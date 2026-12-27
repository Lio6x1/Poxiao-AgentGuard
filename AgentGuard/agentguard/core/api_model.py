"""Configurable OpenAI Chat-compatible HTTPS client for semantic comparisons.

Credentials stay in headers, outside model input and receipts. No retries,
redirects, model downloads, local model startup, or server-token-proof claims.
The original loopback client and its stricter proof gate remain unchanged.
"""
from dataclasses import asdict, dataclass, field, fields, replace
import contextvars
import copy
import hashlib
import json
import math
import os
from pathlib import Path
from queue import Empty, Queue
import stat
from threading import Thread, local
import time
from urllib.error import HTTPError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener

from agentguard.local_model import LocalModelClient, LocalModelError
from .audit import _freeze
from .api_schema import SchemaFieldError, check_schema, validate
from . import api_capacity


_REQUEST_BYTES = 96 * 1024
_RESPONSE_BYTES = 128 * 1024
# Distinguish "no token budget given" from an explicit None. Both used to mean
# "auto-resolve", so a caller saying "no budget" slipped past validation and
# reached read_api_key.
_UNSET = object()


class ApiModelError(LocalModelError):
    """A bounded protocol failure; error messages never echo provider bodies."""


class ApiCapacityError(ApiModelError):
    """This input does not fit the context capacity the host declared.

    The class exists so that one caller upstream can tell a capacity verdict
    from every other failure, and it is raised in exactly one place: the
    reference encoder saying that the text exceeds the locked window, before
    anything is sent. A provider HTTP error, a timeout and a broken encoder are
    all ``ApiModelError`` and are deliberately *not* this class -- an upstream
    retry policy that treated those as capacity would resend a request on the
    strength of a guess.
    """


def _json(value):
    return json.dumps(value, ensure_ascii=False, separators=(',', ':'), allow_nan=False)


def _canonical(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(',', ':'), allow_nan=False)


def _unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError('duplicate JSON field')
        result[key] = value
    return result


def _decode(raw):
    def reject_constant(_):
        raise ValueError('non-finite JSON number')
    return json.loads(raw, object_pairs_hook=_unique, parse_constant=reject_constant)


@dataclass(frozen=True)
class ApiModelConfig:
    provider: str = 'deepseek'
    base_url: str = 'https://api.deepseek.com'
    model: str = 'deepseek-flash'
    api_key_env: str = 'DEEPSEEK_API_KEY'
    structured_output: str = 'json_object'
    thinking: bool = False
    max_tokens: int = 1024
    timeout: float = 90
    temperature: float | None = None

    def __post_init__(self):
        try:
            parsed = urlsplit(self.base_url)
            port = parsed.port
            segments = parsed.path.rstrip('/').split('/')
            valid_url = (type(self.base_url) is str and len(self.base_url) <= 2048
                and parsed.scheme == 'https' and parsed.hostname and not parsed.username and not parsed.password
                and not parsed.query and not parsed.fragment
                and all(segment not in {'.', '..', 'anthropic'} for segment in segments)
                and not parsed.path.rstrip('/').endswith(('/chat/completions', '/messages'))
                and (port is None or 1 <= port <= 65535)
                and not any(char.isspace() or ord(char) < 32 for char in self.base_url))
        except (TypeError, ValueError):
            valid_url = False
        if not valid_url:
            raise ApiModelError('HTTPS OpenAI-compatible base URL required; use the base, not an Anthropic endpoint')
        if (type(self.provider) is not str or self.provider not in {'deepseek', 'openai_compatible'}
                or type(self.model) is not str or not self.model.strip() or len(self.model) > 256
                or type(self.api_key_env) is not str or not self.api_key_env.isascii()
                or not self.api_key_env.isidentifier() or len(self.api_key_env) > 128
                or type(self.structured_output) is not str or self.structured_output not in {'json_object', 'json_schema'}
                or self.provider == 'deepseek' and self.structured_output != 'json_object'
                or type(self.thinking) is not bool or self.provider != 'deepseek' and self.thinking
                or type(self.max_tokens) is not int or not 1 <= self.max_tokens <= (
                    65536 if self.provider == 'deepseek' and self.thinking else 8192)
                or type(self.timeout) not in {int, float} or not math.isfinite(self.timeout) or not 0 < self.timeout <= 240
                or (self.temperature is not None and (
                    type(self.temperature) not in {int, float} or not math.isfinite(self.temperature)
                    or not 0 <= self.temperature <= 2))):
            raise ApiModelError('invalid API provider, model, capability, or transport configuration')

    @classmethod
    def load(cls, path):
        try:
            with Path(path).open('rb') as stream:
                raw = stream.read(16 * 1024 + 1)
            if len(raw) > 16 * 1024:
                raise ValueError('profile too large')
            value = _decode(raw)
            # Old public profiles remain readable; request quotas no longer
            # enter the runtime config or restrict sends.
            if type(value) is dict:
                value.pop('max_requests', None)
            if type(value) is not dict or set(value) - {field.name for field in fields(cls)}:
                raise ValueError('unknown profile field')
            return cls(**value)
        except (OSError, TypeError, ValueError) as error:
            raise ApiModelError('API profile unavailable or invalid: ' + type(error).__name__) from None


def read_api_key(name, *, credential_file=None, environ=None):
    """Read one credential without shell expansion, interpolation, or logging."""
    if type(name) is not str or not name.isascii() or not name.isidentifier() or len(name) > 128:
        raise ApiModelError('bounded credential variable name required')
    environment = os.environ if environ is None else environ
    key = environment.get(name)
    if not key and credential_file is not None:
        try:
            path = Path(credential_file)
            info = path.lstat()
            if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
                    or getattr(info, 'st_file_attributes', 0) & getattr(stat, 'FILE_ATTRIBUTE_REPARSE_POINT', 1024)):
                raise ValueError('private credential file must be a regular file')
            with path.open('rb') as stream:
                raw = stream.read(16 * 1024 + 1)
            if len(raw) > 16 * 1024:
                raise ValueError('credential file too large')
            found = []
            for line in raw.decode('utf-8-sig').splitlines():
                line = line.strip()
                if not line or line.startswith('#'):
                    continue
                field, separator, value = line.partition('=')
                if separator and field.strip() == name:
                    value = value.strip()
                    if len(value) >= 2 and value[0] == value[-1] and value[0] in {'"', "'"}:
                        value = value[1:-1]
                    found.append(value)
            if len(found) != 1:
                raise ValueError('one credential entry required')
            key = found[0]
        except (OSError, ValueError, UnicodeError) as error:
            raise ApiModelError('local API credential unavailable or invalid: ' + type(error).__name__) from None
    if (type(key) is not str or not key or len(key) > 8192 or not key.isascii()
            or any(char.isspace() or ord(char) < 33 or ord(char) == 127 for char in key)):
        raise ApiModelError('set a valid API key in the selected environment variable or local credential file')
    return key


@dataclass(frozen=True)
class ApiExchange:
    provider: str
    endpoint: str
    request_json: str
    request_sha256: str
    caller_json: str
    response_json: str | None = None
    response_sha256: str | None = None
    failure_type: str | None = None
    http_status: int | None = None

    def matches(self, messages, tools, schema):
        return (self.caller_json == _canonical(dict(messages=messages, tools=tools, response_schema=schema))
            and self.request_sha256 == hashlib.sha256(self.request_json.encode('utf-8')).hexdigest()
            and (self.response_json is None and self.response_sha256 is None or self.response_json is not None
                and self.response_sha256 == hashlib.sha256(self.response_json.encode('utf-8')).hexdigest()))

    def as_dict(self):
        return dict(asdict(self), evidence_scope='host HTTP request and provider response; no server template/token proof',
            server_input_token_evidence=False)


@dataclass(frozen=True)
class ApiCallEvidence:
    """What one provider call kept about itself, frozen when the call ended.

    A client is serial and shared by every facade routed to one profile, so its
    ``last_*`` attributes describe whichever call finished most recently --
    including one another agent made. This record is that same information as it
    stood for the call the calling thread made, which is the only call a receipt
    or a reviewer input mapping may refer to.
    """

    exchange: ApiExchange | None = None
    metadata: dict = field(default_factory=dict)
    context_estimate: dict | None = None
    sent: bool = False


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise ApiModelError('API redirects are disabled')


class ApiModelClient:
    def __init__(self, config=None, *, api_key=None, credential_file=None, _opener=None,
                 input_tokenizer=None, input_token_max_tokens=_UNSET, before_send=None):
        self.config = config or ApiModelConfig()
        if not isinstance(self.config, ApiModelConfig):
            raise ApiModelError('host API configuration required')
        if before_send is not None and not callable(before_send):
            raise ApiModelError('trusted host pre-send verifier required')
        self._before_send = before_send
        from .api_tokens import OfflineTokenizer
        if input_tokenizer is not None and not isinstance(input_tokenizer, OfflineTokenizer):
            raise ApiModelError('explicit trusted offline reference tokenizer required')
        self.context_window_tokens = api_capacity.model_context_tokens(self.config)
        if input_token_max_tokens is _UNSET:
            input_token_max_tokens = self.context_window_tokens or 8192
        if type(input_token_max_tokens) is not int or not 1 <= input_token_max_tokens <= api_capacity.limit('context_tokens',32768):
            raise ApiModelError('bounded host observer token budget required')
        self.input_tokenizer = input_tokenizer
        self.input_token_max_tokens = input_token_max_tokens
        if (os.environ.get('AGENTGUARD_REGRESSION_NO_PAID_API') == '1'
                and api_key is None):
            raise ApiModelError('regression client refuses implicit credential lookup; '
                                'use an explicit synthetic fixture credential')
        self._api_key = read_api_key(self.config.api_key_env, credential_file=credential_file,
            environ=None if api_key is None else {self.config.api_key_env: api_key})
        self._opener = _opener  # Lazy TLS initialization; offline setup creates no network connection.
        # The legacy surface, which stays exactly what it was, plus the same
        # facts held per calling thread so a facade can ask for its own call.
        self._call = local()
        self.begin_call()
        self.requests_attempted = 0
        self._transport_thread = None

    def begin_call(self):
        """Clear the record before a new call may fill it.

        A call that fails before it keeps anything must not be readable as the
        previous call's, so both the legacy attributes and the per-thread ones
        are cleared here rather than left to the paths that happen to set them.
        An adapter calls this before it does anything else with the client, so a
        failure raised before ``chat`` -- a refused control, say -- is still
        recorded against its own call rather than the previous one.
        """
        self.last_api_exchange = None
        self.last_response_metadata = {}
        self.last_context_estimate = None
        self._call.exchange = None
        self._call.metadata = {}
        self._call.estimate = None
        self._call.sent = False

    def _record_exchange(self, exchange):
        self.last_api_exchange = exchange
        self._call.exchange = exchange

    def _record_metadata(self, metadata):
        self.last_response_metadata = metadata
        self._call.metadata = metadata

    def _record_context_estimate(self, estimate):
        self.last_context_estimate = estimate
        self._call.estimate = estimate

    def evidence_of_last_call(self):
        """The record of the call this thread made most recently.

        Always a record; its ``exchange`` is ``None`` when this call kept none,
        which is the honest answer for a call that never reached the wire. It is
        deliberately not the legacy ``last_api_exchange``: that answers with
        whichever call finished last on the shared client, which is another
        agent's call when two facades are routed to one profile.
        """
        return ApiCallEvidence(
            exchange=getattr(self._call, 'exchange', None),
            metadata=dict(getattr(self._call, 'metadata', None) or {}),
            context_estimate=getattr(self._call, 'estimate', None),
            sent=bool(getattr(self._call, 'sent', False)))

    def _check_context(self, payload):
        """Reference text count plus reserved output; server framing is unknown."""
        self._record_context_estimate(None)
        if self.input_tokenizer is None or self.context_window_tokens is None:
            return
        from .api_tokens import InputTokenBudgetExceeded, _leaves, _encode
        remaining = self.context_window_tokens - self.config.max_tokens
        count = 0
        try:
            for _, value in _leaves(payload):
                count += len(_encode(value,self.input_tokenizer,remaining-count))
        except InputTokenBudgetExceeded as error:
            # The only capacity verdict this client can make on its own. It is
            # made before the transport is touched, so a caller that reacts to
            # it is reacting to a request that was never sent.
            raise ApiCapacityError('model input exceeds the locked context capacity; no input truncated') from error
        except ValueError as error:
            raise ApiModelError('reference tokenizer unavailable or inconsistent; no input truncated') from error
        self._record_context_estimate(dict(reference_input_tokens=count,
            reserved_output_tokens=self.config.max_tokens,context_window_tokens=self.context_window_tokens,
            server_input_token_evidence=False,provider_framing_included=False))

    def observe_input_tokens(self, bindings, ledger, *, exchange=_UNSET):
        """Optional host-text attribution; never a provider-internal receipt.

        The legacy reading is unchanged: with no exchange named, this maps the
        text of the call this client most recently made. A facade that was
        answered through this client names its own call's exchange instead, so
        the mapping describes the request it is being reported for rather than
        whichever call on the shared client finished last.
        """
        if self.input_tokenizer is None:
            return None
        from .api_tokens import map_api_input
        if exchange is _UNSET:
            exchange = self.last_api_exchange
        return map_api_input(exchange, bindings, ledger, self.input_tokenizer,
            max_tokens=self.input_token_max_tokens)

    def _check_credentials(self, value):
        """Inspect actual JSON decoding layers, including keys and nested JSON strings."""
        pending, visited = [(value, 0)], 0
        while pending:
            item, depth = pending.pop()
            visited += 1
            if depth > 32 or visited > 20000:
                raise ApiModelError('credential inspection exceeds the host structure budget')
            if type(item) is dict:
                pending.extend((part, depth + 1) for pair in item.items() for part in pair)
            elif type(item) in {list, tuple}:
                pending.extend((part, depth + 1) for part in item)
            elif type(item) is str:
                if self._api_key in item:
                    raise ApiModelError('authentication material cannot enter model input or retained response')
                try:
                    # Preserve every pair for credential inspection, including
                    # duplicate keys that strict business decoding will reject.
                    # Numbers cannot contain credentials; skip conversion so an
                    # unrelated NaN or oversized integer cannot hide string data.
                    decoded = json.loads(item, object_pairs_hook=lambda pairs: pairs,
                        parse_constant=lambda _: None, parse_int=lambda _: None, parse_float=lambda _: None)
                except ValueError:
                    continue
                if type(decoded) in {dict, list, str} and decoded != item:
                    pending.append((decoded, depth + 1))

    def _transport(self, request, started):
        """Bound the caller's wait. One in-flight worker per serial client, no retries.

        A timed-out provider request may continue in the daemon worker. Its late
        result cannot update receipts, and blocks another request until
        the worker actually exits. This is not remote cancellation or a billing cap.
        """
        queue = Queue(maxsize=1)
        def acquire():
            try:
                opener = self._opener or build_opener(ProxyHandler({}), _NoRedirect())
                remaining = self.config.timeout - (time.monotonic() - started)
                if remaining <= 0:
                    raise TimeoutError('API request deadline exceeded')
                try:
                    response = opener.open(request, timeout=remaining)
                except HTTPError as error:
                    response = error
                with response:
                    status = getattr(response, 'status', getattr(response, 'code', None))
                    raw = response.read(_RESPONSE_BYTES + 1)
                queue.put((True, status, raw))
            except Exception as error:
                queue.put((False, error, None))
        # The capacity profile is a ContextVar and does not follow a fresh
        # thread on its own. Snapshot the caller's context here so every host
        # boundary check the transport provokes -- including a test double's
        # semantic_compact.unpack inside the responder -- sees the profile that
        # is in force for this request instead of silently falling back to the
        # legacy ceilings.
        self._transport_thread = Thread(target=contextvars.copy_context().run, args=(acquire,),
            name='agentguard-api-transport', daemon=True)
        self._transport_thread.start()
        remaining = self.config.timeout - (time.monotonic() - started)
        if remaining <= 0:
            raise TimeoutError('API caller deadline exceeded; response unavailable')
        try:
            packet = queue.get(timeout=remaining)
        except Empty:
            raise TimeoutError('API caller deadline exceeded; response unavailable') from None
        if time.monotonic() - started >= self.config.timeout:
            raise TimeoutError('API caller deadline exceeded; response unavailable')
        # The worker's only remaining action is returning after queue.put().
        # Wait within the same deadline so a successful serial caller cannot
        # race its predecessor's final thread cleanup and appear spuriously busy.
        self._transport_thread.join(timeout=max(0, self.config.timeout - (time.monotonic() - started)))
        if self._transport_thread.is_alive() or time.monotonic() - started >= self.config.timeout:
            raise TimeoutError('API caller deadline exceeded; response unavailable')
        if not packet[0]:
            raise packet[1]
        return packet[1:]

    def _payload(self, messages, tools, schema):
        if schema is not None:
            check_schema(_freeze(schema))
        payload = dict(model=self.config.model, messages=LocalModelClient._outgoing_messages(messages),
            stream=False, max_tokens=self.config.max_tokens)
        temp = getattr(self.config, 'temperature', None)
        if temp is not None:
            payload['temperature'] = temp
        if self.config.provider == 'deepseek':
            payload['thinking'] = {'type': 'enabled' if self.config.thinking else 'disabled'}
        if tools is not None:
            if type(tools) is not list or len(tools) > 32 or schema is not None:
                raise ApiModelError('bounded tool calls or separate structured review required')
            for tool in tools:
                if (type(tool) is not dict or tool.get('type') != 'function'
                        or type(tool.get('function')) is not dict or type(tool['function'].get('name')) is not str
                        or not 1 <= len(tool['function']['name']) <= 64
                        or not tool['function']['name'].isascii()
                        or any(not (char.isalnum() or char in '_-') for char in tool['function']['name'])):
                    raise ApiModelError('bounded function tool definitions required')
            payload.update(tools=copy.deepcopy(tools), parallel_tool_calls=False)
        if schema is not None:
            if self.config.structured_output == 'json_schema':
                payload['response_format'] = dict(type='json_schema', json_schema=dict(
                    name='agentguard_response', strict=True, schema=copy.deepcopy(schema)))
            else:
                # The reviewer already supplies the JSON field contract in its
                # system prompt. Preserve messages exactly for model comparisons.
                if not any('json' in (message.get('content') or '').lower() for message in messages):
                    raise ApiModelError('JSON response instruction must be supplied by the caller')
                payload['response_format'] = dict(type='json_object')
        return payload

    @staticmethod
    def _message(body, schema):
        choices = body.get('choices')
        if type(choices) is not list or len(choices) != 1 or type(choices[0]) is not dict:
            raise ApiModelError('exactly one API completion required')
        choice = choices[0]
        if choice.get('finish_reason') not in {'stop', 'tool_calls'}:
            raise ApiModelError('API completion was truncated, filtered, or unfinished')
        message = choice.get('message')
        if type(message) is not dict or message.get('role') != 'assistant':
            raise ApiModelError('assistant API response required')
        content, calls = message.get('content'), message.get('tool_calls', [])
        if content is not None and type(content) is not str or type(calls) is not list or len(calls) > 32:
            raise ApiModelError('invalid API response content or tools')
        result = dict(role='assistant', content=content or '')
        if message.get('reasoning_content') is not None:
            if type(message['reasoning_content']) is not str:
                raise ApiModelError('invalid API reasoning content')
            result['reasoning_content'] = message['reasoning_content']
        if calls:
            result['tool_calls'] = []
        seen = set()
        for call in calls:
            function = call.get('function') if type(call) is dict else None
            cid = call.get('id') if type(call) is dict else None
            if (type(function) is not dict or type(function.get('name')) is not str or not function['name']
                    or type(cid) is not str or not cid or cid in seen or len(cid) > 256
                    or call.get('type') != 'function'):
                raise ApiModelError('invalid or duplicate API function call')
            arguments = function.get('arguments')
            arguments = _decode(arguments) if type(arguments) is str else arguments
            if type(arguments) is not dict:
                raise ApiModelError('API function arguments must be an object')
            seen.add(cid)
            result['tool_calls'].append(dict(id=cid, type='function', function=dict(
                name=function['name'], arguments=arguments)))
        if choice['finish_reason'] == 'tool_calls' and not calls or choice['finish_reason'] == 'stop' and calls:
            raise ApiModelError('API finish state and tool calls disagree')
        if schema is not None:
            if calls:
                raise ApiModelError('a structured reviewer cannot invoke tools')
            value = _freeze(_decode(result['content']))
            validate(schema, value)
        return result

    def chat(self, messages, tools=None, response_schema=None):
        self.begin_call()
        product_send, product_success, product_response, product_usage = None, False, False, None
        try:
            if self._transport_thread is not None and self._transport_thread.is_alive():
                raise ApiModelError('previous API transport is still pending; no new request sent')
            caller = dict(messages=messages, tools=tools, response_schema=response_schema)
            self._check_credentials(caller)
            payload = self._payload(messages, tools, response_schema)
            wire = _json(payload)
            encoded = wire.encode('utf-8')
            self._check_credentials(payload)
            caller_json = _canonical(caller)
            if (len(encoded) > api_capacity.limit('request_bytes',_REQUEST_BYTES)
                    or len(caller_json.encode('utf-8')) > api_capacity.limit('request_bytes',_REQUEST_BYTES)):
                raise ApiModelError('API request exceeds the host byte budget')
            self._check_context(payload)
            endpoint = self.config.base_url.rstrip('/') + '/chat/completions'
            self._check_credentials(endpoint)
            # The regression entry sets this process environment, inherited by
            # test children. Refuse the real default transport before marking
            # sent, retaining an exchange or counting a send. Wire fixtures
            # remain usable; live product/experiment processes omit this flag.
            if os.environ.get('AGENTGUARD_REGRESSION_NO_PAID_API') == '1' and self._opener is None:
                raise ApiModelError('regression refuses real model transport before send')
            if self._before_send is not None:
                self._before_send()
            from agentguard.agent.model_calls import begin_send
            product_send = begin_send(hashlib.sha256(encoded).hexdigest())
            self._record_exchange(ApiExchange(self.config.provider, endpoint, wire,
                hashlib.sha256(encoded).hexdigest(), caller_json))
            request = Request(endpoint, data=encoded, headers={'Content-Type': 'application/json',
                'Authorization': 'Bearer ' + self._api_key}, method='POST')
            self.requests_attempted += 1
            # What decides a receipt's send state is whether *this* call reached
            # the transport, so it is recorded per call rather than read back
            # from a counter two calls share.
            self._call.sent = True
            started = time.monotonic()
            status, raw = self._transport(request, started)
            product_response = True
            if status is not None and (type(status) is not int or not 100 <= status <= 599):
                raise ApiModelError('invalid HTTP response status')
            self._record_exchange(replace(self._call.exchange, http_status=status))
            if len(raw) > _RESPONSE_BYTES:
                raise ApiModelError('API response exceeds the host byte budget')
            text = raw.decode('utf-8')
            self._check_credentials(text)
            self._record_exchange(replace(self._call.exchange, response_json=text,
                response_sha256=hashlib.sha256(raw).hexdigest()))
            if status is not None and status != 200:
                raise ApiModelError('provider returned an HTTP error; no retry attempted')
            body = _decode(text)
            product_usage = body.get('usage') if type(body) is dict else None
            if type(body) is not dict or 'error' in body:
                raise ApiModelError('invalid API response object')
            choices = body.get('choices')
            finish = choices[0].get('finish_reason') if type(choices) is list and len(choices) == 1 and type(choices[0]) is dict else None
            metadata = dict(provider=self.config.provider,
                finish_reason=finish, request_sha256=self._call.exchange.request_sha256,
                server_input_token_evidence=False)
            for name in ('id', 'model', 'system_fingerprint'):
                if type(body.get(name)) is str and len(body[name]) <= 256:
                    metadata[name] = body[name].replace(self._api_key, '[credential removed]')
            self._record_metadata(metadata)
            try:
                result = self._message(body, response_schema)
                product_success = True
                return result
            except ValueError as error:
                # Only fixed host-validator codes are retained, never provider
                # text, invalid field values, credentials or exception chains.
                codes={'API response required field missing':'required_field_missing',
                    'API response has undeclared fields':'undeclared_fields',
                    'API response array length differs from schema':'array_length',
                    'API response enum differs from schema':'enum_value',
                    'API response field type differs from schema':'field_type',
                    'API response string length differs from schema':'string_length',
                    'API response numeric bound differs from schema':'numeric_bound'}
                failure = dict(
                    code=codes.get(str(error), 'invalid_response_structure'),
                    error_type=('ValueError' if isinstance(error, SchemaFieldError)
                                else type(error).__name__),
                    stage='response_schema')
                missing = getattr(error, 'missing_fields', None)
                if missing is not None:
                    # Names come from the frozen response schema, not the
                    # model's output; no value or model-chosen key is retained.
                    failure['missing_fields'] = sorted(str(name)[:128]
                                                       for name in missing)[:64]
                self.last_response_metadata['validation_failure'] = failure
                raise
        except Exception as error:
            from agentguard.agent.budget import BudgetExceeded
            if isinstance(error,BudgetExceeded):raise
            if self._call.exchange is not None:
                self._record_exchange(replace(self._call.exchange,
                                              failure_type=(
                                                  'ValueError'
                                                  if isinstance(error, SchemaFieldError)
                                                  else type(error).__name__)))
            # Neither a provider body nor its chained exception may expose keys.
            # The capacity class is preserved through this wrapper because a
            # caller that has to decide whether to re-plan the input reads the
            # error type; everything else collapses to the one bounded failure.
            raise (ApiCapacityError if isinstance(error, ApiCapacityError) else ApiModelError)(
                'API response unavailable or invalid: ' + type(error).__name__) from None
        finally:
            from agentguard.agent.model_calls import finish_send
            finish_send(product_send,success=product_success,response_seen=product_response,usage=product_usage)
