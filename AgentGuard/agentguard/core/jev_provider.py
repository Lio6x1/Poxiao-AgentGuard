"""One bounded Jev request. Typed replies and raw evidence remain separate."""
from contextvars import copy_context
from dataclasses import dataclass
import os
import hashlib
from queue import Queue, Empty
from threading import Lock, Thread
import time
from urllib.error import HTTPError
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener

from .jev_contract import MODEL, ENDPOINT, validate_response
from .model_contract import (AdapterInfo, ModelDecisionRequest, canonical_json, digest_json,
                             normalize_capabilities, parse_bounded_json)
from .model_providers import AdapterOutcome, ProviderError


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs): return None


@dataclass(frozen=True)
class TypedEvidence:
    request_json: str
    response_json: str | None
    metadata: dict
    sent: bool


class JevAdapter:
    adapter_id = 'jev-system-one-v1'

    def __init__(self, profile, *, api_key=None, opener=None, stop=None):
        c = profile.config
        if (set(c) - {'model', 'api_key_env', 'timeout'} or c.get('model') != MODEL
                or c.get('api_key_env') != 'JEV_API_KEY'
                or type(c.get('timeout', 90)) not in (int, float)
                or not 0 < c.get('timeout', 90) <= 90):
            raise ProviderError('invalid Jev profile')
        self.profile, self._key, self._opener, self._stop = profile, api_key, opener, stop
        self._lock, self._worker = Lock(), None
        self.info = AdapterInfo(adapter_id=self.adapter_id, deployment='remote-api', engine='jev',
                                alignment_variant='unknown', base_model=MODEL)

    def capabilities(self):
        return normalize_capabilities(dict(text=False, tools=False, structured_output='json_schema',
            context_tokens=64000, max_output_tokens=None, cancel=False,
            token_evidence='none', verification='declared'))

    def invoke(self, profile, request):
        # Serial transport also protects late completion from producing a new call.
        with self._lock:
            return self._invoke(profile, request)

    def _invoke(self, profile, request):
        sent, raw_text, raw, usage, budget_send = False, None, None, None, None
        wire = None
        error, state, status = None, 'not_sent', 'error'
        result = None
        closed = True
        stop, timeout = self._stop, profile.config.get('timeout', 90)
        try:
            if not isinstance(request, ModelDecisionRequest):
                status = 'unsupported'; raise ValueError('JevTypedOnly')
            if request.profile_id != profile.profile_id or profile.config_sha256 != self.profile.config_sha256:
                raise ValueError('JevProfileMismatch')
            wire = dict(model=MODEL, state=request.state, questions=request.questions)
            key = self._key if self._key is not None else os.environ.get('JEV_API_KEY')
            if (type(key) is not str or not 1 <= len(key) <= 8192 or not key.isascii()
                    or any(c.isspace() or ord(c)<33 or ord(c)==127 for c in key)):
                raise ValueError('JevCredentialMissing')
            if os.environ.get('AGENTGUARD_REGRESSION_NO_PAID_API') == '1' and self._opener is None:
                raise ValueError('JevRegressionNoNetwork')
            from agentguard.agent.model_calls import _CURRENT, begin_send, finish_send
            scope = _CURRENT.get()
            if scope is not None:
                stop = scope.stop or stop
                timeout = min(timeout, scope.ledger.view(scope.ctx).deadline - scope.ledger.clock())
            if stop is not None and stop.is_set(): raise ValueError('JevCancelled')
            if timeout <= 0: raise ValueError('JevDeadline')
            if self._worker is not None and self._worker.is_alive(): raise ValueError('JevTransportPending')
            data = canonical_json(wire).encode('utf-8')
            http = Request(ENDPOINT, data=data, headers={'Authorization': 'Bearer ' + key,
                                                       'Content-Type': 'application/json'}, method='POST')
            q = Queue(maxsize=1)
            def acquire():
                try:
                    opener = self._opener or build_opener(ProxyHandler({}), _NoRedirect())
                    try: response = opener.open(http, timeout=timeout)
                    except HTTPError as exc: response = exc
                    with response:
                        code, body = response.status, response.read(1024 * 1024 + 1)
                    q.put((code, body, None))
                except Exception as exc:
                    q.put((None, None, type(exc).__name__))
            budget_send = begin_send(digest_json(wire))
            sent = True; state = 'unknown'
            self._worker = Thread(target=copy_context().run, args=(acquire,), name='agentguard-jev', daemon=True)
            end = time.monotonic() + timeout
            self._worker.start()
            while True:
                if stop is not None and stop.is_set(): raise ValueError('JevCancelled')
                if time.monotonic() >= end: raise ValueError('JevDeadline')
                try: code, raw, failure = q.get(timeout=min(.05, max(.001, end - time.monotonic()))); break
                except Empty: pass
            self._worker.join(timeout=max(0, end - time.monotonic()))
            if failure: raise ValueError('JevTransportError')
            state = 'sent'
            if code != 200: raise ValueError('JevHTTP' + str(code))
            if type(raw) is not bytes or len(raw) > 1024 * 1024: raise ValueError('JevResponseCapacity')
            raw_text = raw.decode('utf-8')
            result = validate_response(parse_bounded_json(raw_text, label='Jev response'), request.questions)
            usage = {'prompt_tokens': result['usage']['input_tokens'], 'completion_tokens': result['usage']['output_tokens']}
            status = 'ok'
        except Exception as exc:
            # Only our finite local codes survive; never exception/provider text.
            label = str(exc) if type(exc) is ValueError else type(exc).__name__
            allowed = {'JevTypedOnly','JevProfileMismatch','JevCredentialMissing','JevRegressionNoNetwork',
                       'JevCancelled','JevDeadline','JevTransportPending','JevTransportError','JevResponseCapacity'}
            error = label if label in allowed or label in {'JevHTTP'+str(c) for c in (400,401,403,413,415,422,429,500,502,503,504,529)} else 'JevInvalidResponse'
            result = None
        finally:
            closed = self._worker is None or not self._worker.is_alive()
            if budget_send is not None:
                finish_send(budget_send, success=status=='ok', response_seen=state=='sent', usage=usage)
        evidence = TypedEvidence(canonical_json(wire) if wire is not None else '{}',
            raw_text, {'backend': 'jev', 'model': MODEL, 'error_type': error}, sent)
        return AdapterOutcome(status, result, error, state, 'provider' if state=='sent' else None,
            digest_json(wire) if wire is not None else request.request_sha256,
            hashlib.sha256(raw).hexdigest() if raw_text is not None else None, usage,
            {'evidence': 'none'}, evidence, transport_closed=closed)


def build_jev(profile, *, root, credentials=None):
    c = credentials or {}
    return JevAdapter(profile, api_key=c.get('jev_api_key'), opener=c.get('jev_opener'))
