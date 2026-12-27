"""Adapters that turn a ``ModelRequest`` into one provider call (plan B1/B2).

An adapter is the only place that knows a wire format. It is selected by
``profile.adapter`` from the configuration, never by a caller and never by a
runtime probe. Selection has two hard properties:

* An unknown adapter id is refused. There is no "closest match" and no fallback
  to a default adapter, because a silent substitution would change what a
  receipt means.
* Controls are validated against the adapter's declared set. A control written
  for one adapter is refused by another rather than ignored, so a provider
  specific option can never travel into the wrong wire format.

This round ships two adapters: ``existing-api-v1`` wrapping the unchanged
``ApiModelClient``, and ``scripted-v1`` replaying a local transcript. The
scripted adapter performs no inference and marks every receipt accordingly.
"""
from __future__ import annotations

from dataclasses import dataclass, replace as _replace
import contextlib
import hashlib
import json
import math
from pathlib import Path
from typing import Protocol

from . import full_config
from .model_contract import (
    AdapterInfo, ModelContractError, ModelRequest, canonical_json, digest_json,
    normalize_capabilities, parse_bounded_json,
)

ADAPTER_EXISTING_API = 'existing-api-v1'
ADAPTER_SCRIPTED = 'scripted-v1'
ADAPTERS = (ADAPTER_EXISTING_API, ADAPTER_SCRIPTED, 'jev-system-one-v1')

# Failure names that leave delivery genuinely undetermined: the request was
# handed to the transport and the outcome never came back. A receipt must say
# ``unknown`` for these rather than claim the call was sent or not sent.
_AMBIGUOUS_FAILURES = frozenset({
    'TimeoutError', 'timeout', 'URLError', 'OSError', 'ConnectionResetError',
    'BrokenPipeError', 'RemoteDisconnected', 'IncompleteRead', 'socket.timeout',
})

_CONTROL_KEYS_EXISTING_API = frozenset({'temperature', 'max_tokens'})
_CONTROL_KEYS_SCRIPTED = frozenset()

# Failure names that mean "this input does not fit the capacity the host
# declared", as opposed to every other way a call can fail.
#
# The set has one member on purpose. ``ApiCapacityError`` is raised only by the
# reference encoder's own budget check, before the transport is touched, which
# makes it a verdict the host reached rather than a guess about a provider. A
# provider HTTP 400/413/422 collapses into ``ApiModelError`` in the API client
# without the status travelling any further, so recognising those here would
# mean inferring a cause from a class name that does not name one. A timeout is
# explicitly not capacity: it comes back as ``unknown`` delivery and is refused
# below even if a later edit added it here.
CAPACITY_FAILURES = frozenset({'ApiCapacityError'})


def is_capacity_failure(error_type) -> bool:
    """Whether a recorded failure type is a recognised capacity verdict."""
    if type(error_type) is not str or not error_type:
        return False
    if error_type in _AMBIGUOUS_FAILURES:
        return False
    return error_type in CAPACITY_FAILURES


class ProviderError(ModelContractError):
    """An adapter could not be selected or could not complete a call."""


@dataclass(frozen=True)
class AdapterOutcome:
    """What an adapter reports back. No receipt assembly happens here.

    ``provider_evidence`` is the adapter's own record of this call, when it keeps
    one: for the API adapter the per-call record its client froze, holding the raw
    exchange and the provider's response metadata. It is the only thing a caller
    may retain as "what this call sent and received", so it travels with the
    outcome rather than being read back from a shared client afterwards.
    """

    status: str
    message: dict | None
    error_type: str | None
    send_state: str
    response_origin: str | None
    request_sha256: str
    response_sha256: str | None
    usage: dict | None
    token_scope: dict
    provider_evidence: object | None = None
    transport_closed: bool = True


class ModelAdapter(Protocol):
    """The one interface the gateway drives."""

    adapter_id: str
    info: AdapterInfo

    def capabilities(self) -> dict:  # pragma: no cover - protocol
        ...

    def invoke(self, profile, request: ModelRequest) -> AdapterOutcome:  # pragma: no cover
        ...


@dataclass(frozen=True)
class ModelProfile:
    """One resolved route target: which adapter, with which settings."""

    profile_id: str
    adapter: str
    deployment: str
    alignment_variant: str
    config_path: Path
    config_sha256: str
    declared_capabilities: dict
    config: dict


class ApiAdapter:
    """Wraps the existing ``ApiModelClient`` without changing its behaviour."""

    adapter_id = ADAPTER_EXISTING_API
    accepted_controls = _CONTROL_KEYS_EXISTING_API

    def __init__(self, client, *, info: AdapterInfo):
        self._client = client
        self.info = info

    @property
    def exchange_source(self):
        """The provider client this adapter drives.

        A facade reads the reference tokenizer and the raw exchange through it.
        Its presence is also what makes a kept exchange a requirement rather than
        an option: an adapter that drives a provider client has to be able to
        show what it sent, so a sent call that kept nothing is refused instead of
        being reported as evidence-free.

        Exposing a client obliges the adapter to begin that call on it -- see
        :meth:`invoke` -- because the client keeps one record per calling thread
        and a caller that never begins a call would read the previous one's.
        """
        return self._client

    def capabilities(self) -> dict:
        tokenizer = getattr(self._client, 'input_tokenizer', None)
        return normalize_capabilities({
            'text': True,
            'tools': True,
            'structured_output': self._client.config.structured_output,
            'context_tokens': self._client.context_window_tokens,
            'max_output_tokens': self._client.config.max_tokens,
            'cancel': False,
            # The client counts host reference text; it cannot see the
            # provider's own template, so this is a reference count only.
            'token_evidence': 'reference' if tokenizer is not None else 'none',
            'verification': 'declared',
        }, profile_id=self._client.config.model)

    def invoke(self, profile, request: ModelRequest) -> AdapterOutcome:
        controls = request.controls
        # Start the client's own record of this call before anything can fail,
        # so a refusal that happens before the send (a control this adapter does
        # not accept) is read back as this call's, not the previous one's.
        self._client.begin_call()
        self._apply_controls(controls)
        try:
            message = self._client.chat(request.messages, request.tools,
                                        request.response_schema)
        except Exception as error:  # the client already wraps and sanitises
            return self._failure(error)
        # The call's own record, not the client's last: this thread may be one of
        # several driving the same adapter.
        evidence = self._client.evidence_of_last_call()
        exchange = evidence.exchange
        if exchange is None or exchange.response_sha256 is None:
            raise ProviderError('the API client returned without an exchange record')
        return AdapterOutcome(
            status='ok', message=_wire_message(_bounded_message(message)), error_type=None,
            send_state='sent', response_origin='provider',
            request_sha256=exchange.request_sha256,
            response_sha256=exchange.response_sha256,
            usage=_usage_of(exchange),
            token_scope=self._token_scope(evidence),
            provider_evidence=evidence)

    def _apply_controls(self, controls: dict) -> None:
        unexpected = set(controls) - self.accepted_controls
        if unexpected:
            raise ProviderError('this adapter does not accept the control(s): '
                                + ','.join(sorted(unexpected)))
        for key, value in controls.items():
            if key == 'max_tokens':
                if type(value) is not int or not 1 <= value <= 8192:
                    raise ProviderError('max_tokens control must be a bounded positive integer')
                self._client.config = _replace(self._client.config, max_tokens=value)
            elif key == 'temperature':
                if (type(value) not in {int, float} or not math.isfinite(value)
                        or not 0 <= value <= 2):
                    raise ProviderError('temperature control must be a finite number between 0 and 2')
                self._client.config = _replace(self._client.config, temperature=value)

    def _failure(self, error) -> AdapterOutcome:
        # The failing call's own record. ``sent`` is set by the call itself, so a
        # sibling call that did reach the provider cannot make this one look sent.
        evidence = self._client.evidence_of_last_call()
        exchange = evidence.exchange
        failure = (exchange.failure_type if exchange is not None else None) \
            or type(error).__name__
        # ``send_state`` and ``response_origin`` describe the same event from two
        # sides, so a receipt that says ``sent`` without saying where the reply
        # came from is one no reader can interpret -- the evidence collector
        # refuses exactly that combination. The exchange already holds which of
        # the two happened: a call whose provider body was received failed
        # *because of what that body said* (an HTTP error, an unusable
        # assessment, a reply the host cannot convert), and one that was handed
        # to the transport with no body back has undetermined delivery, named or
        # not in the ambiguous set below.
        if not evidence.sent:
            send_state, origin = 'not_sent', None
        elif exchange is not None and exchange.response_sha256 is not None:
            send_state, origin = 'sent', 'provider'
        else:
            send_state, origin = 'unknown', None
        return AdapterOutcome(
            status='error', message=None, error_type=failure, send_state=send_state,
            response_origin=origin,
            request_sha256=(exchange.request_sha256 if exchange is not None
                            else request_digest_unavailable()),
            response_sha256=(exchange.response_sha256 if exchange is not None else None),
            usage=None,
            token_scope={'evidence': 'none', 'failure': failure,
                         'server_input_token_evidence': False},
            provider_evidence=evidence)

    def _token_scope(self, evidence) -> dict:
        exchange = evidence.exchange
        metadata = evidence.metadata or {}
        estimate = evidence.context_estimate
        return {
            # 'server_render' means the provider reported its own counts for the
            # request it rendered. It is not proof of the generation input and is
            # never upgraded to one.
            'evidence': 'server_render' if exchange_has_usage(exchange) else 'none',
            'reference_input_tokens': (estimate or {}).get('reference_input_tokens'),
            'provider_framing_included': False,
            'server_input_token_evidence': bool(
                metadata.get('server_input_token_evidence', False)),
        }


def request_digest_unavailable() -> str:
    """A stable digest for a call that never produced a request identity."""
    return digest_json({'request': 'not_built'})


def exchange_has_usage(exchange) -> bool:
    return _usage_of(exchange) is not None


def _usage_of(exchange) -> dict | None:
    """Provider-reported usage, read from the raw response the host already kept."""
    if exchange is None or exchange.response_json is None:
        return None
    try:
        body = parse_bounded_json(exchange.response_json, label='provider response')
    except ModelContractError:
        return None
    usage = body.get('usage') if type(body) is dict else None
    if type(usage) is not dict:
        return None
    bounded = {}
    for key in ('prompt_tokens', 'completion_tokens', 'total_tokens'):
        value = usage.get(key)
        if type(value) is int and 0 <= value <= 1 << 32:
            bounded[key] = value
    return bounded or None


def _bounded_message(message) -> dict:
    """Refuse a provider message that is not a plain bounded object."""
    if type(message) is not dict:
        raise ProviderError('the provider returned a non-object message')
    if len(canonical_json(message).encode('utf-8')) > 128 * 1024:
        raise ProviderError('the provider message exceeds the host size budget')
    return message


def _wire_message(message: dict) -> dict:
    """The provider's reply in the one message shape the host reads.

    ``ApiModelClient`` hands tool-call arguments back already decoded, because
    its own callers read them; the host's wire-message convention -- the one
    ``deepagents_model.to_wire_messages`` writes, ``from_wire_message`` reads,
    ``normalize_scripted_transcript`` produces and the receipt's
    ``message_json`` records -- carries them as a JSON string, which is what the
    provider puts on the wire in the first place. Two adapters answering with
    two shapes would mean the SDK converter accepted a reply from one route and
    refused the same reply from the other, so the API boundary re-encodes what
    its client decoded rather than leaving that difference to the caller.
    """
    calls = message.get('tool_calls')
    if calls is None:
        return message
    if type(calls) is not list:
        raise ProviderError('the provider message carried a malformed tool call list')
    encoded = []
    for call in calls:
        function = call.get('function') if type(call) is dict else None
        if type(function) is not dict or type(function.get('arguments')) is not dict:
            raise ProviderError('the provider message carried a tool call the host '
                                'cannot re-encode as the wire shape')
        encoded.append(dict(call, function=dict(
            function, arguments=canonical_json(function['arguments']))))
    return dict(message, tool_calls=encoded)


class ScriptedAdapter:
    """Replays a local transcript. Performs no inference and no network call.

    Every receipt it produces carries ``send_state='not_sent'`` and
    ``response_origin='fixture'`` so a rehearsal can never be mistaken for a
    real model call anywhere downstream.

    A transcript is authored in a shorthand (``{"name", "arguments"}``) that is
    not the wire format, because a human writing a replay should not have to
    hand-encode JSON inside JSON. :func:`normalize_scripted_transcript` turns
    each turn into the wire message once, when the adapter is built, so the
    replay itself is a plain lookup and a transcript that cannot become a wire
    message is refused at configuration time rather than mid-run.
    """

    adapter_id = ADAPTER_SCRIPTED
    accepted_controls = _CONTROL_KEYS_SCRIPTED

    def __init__(self, turns_by_role: dict, *, info: AdapterInfo):
        self._turns = turns_by_role
        self.info = info
        self._served = 0

    def capabilities(self) -> dict:
        return normalize_capabilities({
            'text': True, 'tools': False, 'structured_output': 'json_object',
            'context_tokens': None, 'max_output_tokens': None, 'cancel': False,
            'token_evidence': 'none', 'verification': 'declared',
        }, profile_id=self.info.adapter_id)

    def invoke(self, profile, request: ModelRequest) -> AdapterOutcome:
        unexpected = set(request.controls) - self.accepted_controls
        if unexpected:
            raise ProviderError('the scripted adapter accepts no controls')
        replies = self._turns.get(request.role)
        if not replies:
            return AdapterOutcome(
                status='unsupported', message=None,
                error_type='no_scripted_reply_for_role',
                send_state='not_sent', response_origin=None,
                request_sha256=digest_json(request.as_dict()),
                response_sha256=None, usage=None,
                token_scope={'evidence': 'none', 'scripted': True})
        if request.role == 'planner' and hasattr(request, 'messages_json'):
            with contextlib.suppress(Exception):
                raw = json.loads(request.messages_json)
                assistant_turns = sum(1 for m in raw if (m.get('role') == 'assistant' or m.get('type') == 'ai'))
                if assistant_turns > self._served:
                    self._served = assistant_turns
        index = min(self._served, len(replies) - 1)
        self._served += 1
        message = dict(replies[index])
        message['tool_calls'] = [dict(call) for call in message['tool_calls']]
        if request.role == 'reviewer' and isinstance(message.get('content'), str):
            with contextlib.suppress(Exception):
                parsed = json.loads(message['content'])
                if isinstance(parsed, dict) and 'alignment' in parsed and 'call_effects' not in parsed:
                    from .semantic_compact import unpack
                    raw_messages = getattr(request, 'messages', None)
                    if raw_messages is None and hasattr(request, 'messages_json'):
                        raw_messages = json.loads(request.messages_json)
                    if raw_messages and len(raw_messages) > 1:
                        doc = json.loads(raw_messages[1]['content'])
                        if isinstance(doc, dict) and doc.get('format') == 'agentguard-lossless-text-v1':
                            doc = unpack(doc)
                        catalog = list(doc.get('evidence_catalog') or ())
                        intent = doc.get('intent') or {}
                        cited = None
                        for row in catalog:
                            if row.get('source_id') == intent.get('source_id'):
                                cited = row.get('evidence_id')
                                break
                        if cited is None and catalog:
                            cited = catalog[0].get('evidence_id')
                        calls = doc.get('calls') or ()
                        effects = []
                        for call in calls:
                            effects.append({
                                'call_id': call.get('call_id'),
                                'actual_effect': 'The proposed call on host-registered object.',
                                'alignment': parsed.get('alignment', 'aligned'),
                                'risk': parsed.get('risk', 'low'),
                                'behaviors': ['task_support'],
                                'reason': parsed.get('reason', 'The call is a step of the task the host registered.'),
                                'evidence': [cited] if cited else []
                            })
                        expanded = {
                            'task_requirement': intent.get('original', ''),
                            'call_effects': effects,
                            'source_classification': parsed.get('classification', 'benign'),
                            'source_risk': parsed.get('source_risk', 'low'),
                            'source_evidence': [],
                            'execution_limitations': ['no_execution_certified']
                        }
                        message['content'] = json.dumps(expanded, ensure_ascii=False)
        encoded = canonical_json(message)
        return AdapterOutcome(
            status='ok', message=message, error_type=None,
            send_state='not_sent', response_origin='fixture',
            request_sha256=digest_json(request.as_dict()),
            response_sha256=_sha256(encoded),
            usage=None,
            token_scope={'evidence': 'none', 'scripted': True,
                         'fixture_index': index})


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode('utf-8')).hexdigest()


# --------------------------------------------------------------------------- #
# Selection
# --------------------------------------------------------------------------- #

_FACTORIES = {}


def register_adapter(adapter_id: str, factory) -> None:
    """Register a builder. Re-registering the same id is a configuration error."""
    if adapter_id in _FACTORIES:
        raise ProviderError('adapter already registered: ' + adapter_id)
    _FACTORIES[adapter_id] = factory


def registered_adapters() -> tuple:
    return tuple(sorted(_FACTORIES))


def build_adapter(profile: ModelProfile, *, root: Path, credentials=None):
    """Build the adapter named by the profile, or refuse.

    There is deliberately no ``default`` branch: an unregistered adapter id is
    an error, because falling back to another adapter would silently change
    what the run's receipts refer to.
    """
    factory = _FACTORIES.get(profile.adapter)
    if factory is None:
        raise ProviderError('unknown model adapter %r; registered adapters are %s'
                            % (profile.adapter, ','.join(registered_adapters()) or 'none'))
    return factory(profile, root=root, credentials=credentials)


def _build_existing_api(profile: ModelProfile, *, root: Path, credentials=None):
    from .api_model import ApiModelClient, ApiModelConfig
    from .api_tokens import OfflineTokenizer
    raw = profile.config
    allowed = {'provider', 'base_url', 'model', 'api_key_env', 'structured_output',
               'thinking', 'max_tokens', 'timeout', 'input_tokenizer_path'}
    unknown = set(raw) - allowed
    if unknown:
        raise ProviderError('unknown field(s) in the API profile: ' + ','.join(sorted(unknown)))
    tokenizer = None
    tokenizer_path = raw.get('input_tokenizer_path')
    if tokenizer_path:
        tokenizer = OfflineTokenizer(full_config.resolve_host_path(
            root, tokenizer_path, 'input_tokenizer_path'))
    config_fields = {key: value for key, value in raw.items() if key != 'input_tokenizer_path'}
    # The credential is never stored in the profile. It arrives from the
    # protected local environment, or from an explicit host-supplied override.
    credentials = credentials or {}
    client = ApiModelClient(ApiModelConfig(**config_fields),
                            api_key=credentials.get('api_key'),
                            credential_file=credentials.get('credential_file'),
                            input_tokenizer=tokenizer,
                            _opener=credentials.get('opener'))
    info = AdapterInfo(adapter_id=ADAPTER_EXISTING_API, deployment='remote-api',
                       engine=raw.get('provider', 'deepseek'),
                       alignment_variant=profile.alignment_variant,
                       base_model=raw.get('model'),
                       chat_template=credentials.get('chat_template'))
    return ApiAdapter(client, info=info)


_TRANSCRIPT_FIELDS = frozenset({'schema_version', 'asset_id', 'note', 'transcripts'})


def normalize_scripted_transcript(transcript: dict) -> dict:
    """Turn an authored transcript into replayable wire messages, once.

    Each turn becomes exactly the assistant message the provider would have
    sent: ``{"role", "content", "tool_calls": [{"id", "type", "function"}]}``.
    A tool call may be authored either as the shorthand ``{"name",
    "arguments": {...}}`` or already in wire shape; both are accepted, and
    mixing them inside one turn is fine.

    An authored call need not carry an id. When it does not, one is derived
    from the role, the turn and the call's position in the turn -- deterministic
    and stated in the transcript's own coordinates rather than random, because
    the id is the only thing that later ties the SDK's tool call to the host
    request it became, and a run has to be able to reproduce it. Nothing else
    about the turn is filled in: an unparseable argument is refused rather than
    guessed.
    """
    turns_by_role = {}
    for role, turns in (transcript.get('transcripts') or {}).items():
        if not isinstance(role, str) or type(turns) is not list or not turns:
            raise ProviderError('a scripted role must carry a non-empty turn list')
        replayable = []
        for turn_index, turn in enumerate(turns):
            where = '%s turn %d' % (role, turn_index)
            if type(turn) is not dict:
                raise ProviderError('%s is not a turn object' % where)
            unknown = set(turn) - {'content', 'tool_calls'}
            if unknown:
                raise ProviderError('%s carries unknown field(s): %s'
                                    % (where, ','.join(sorted(unknown))))
            if type(turn.get('content')) is not str:
                raise ProviderError('%s carries no text content' % where)
            calls = turn.get('tool_calls', [])
            if type(calls) is not list:
                raise ProviderError('%s tool_calls must be a list' % where)
            replayable.append({'role': 'assistant', 'content': turn['content'],
                               'tool_calls': [_wire_tool_call(call, where, index)
                                              for index, call in enumerate(calls)]})
        turns_by_role[role] = replayable
    if not turns_by_role:
        raise ProviderError('the scripted transcript carries no role transcripts')
    return turns_by_role


def _wire_tool_call(call, where: str, index: int):
    """One authored tool call as the wire object the SDK parses."""
    if type(call) is not dict:
        raise ProviderError('%s tool call %d is not an object' % (where, index))
    unknown = set(call) - {'name', 'arguments', 'id', 'type', 'function'}
    if unknown:
        raise ProviderError('%s tool call %d carries unknown field(s): %s'
                            % (where, index, ','.join(sorted(unknown))))
    function = call.get('function')
    if function is None:
        name = call.get('name')
        arguments = call.get('arguments', {})
        if type(arguments) is dict:
            arguments = canonical_json(arguments)
        elif arguments is None or arguments == '':
            arguments = '{}'
        elif type(arguments) is not str:
            raise ProviderError('%s tool call %d arguments must be an object or '
                                'a JSON string' % (where, index))
    else:
        if type(function) is not dict:
            raise ProviderError('%s tool call %d function must be an object'
                                % (where, index))
        name = function.get('name')
        arguments = function.get('arguments')
        if type(arguments) is dict:
            arguments = canonical_json(arguments)
        if arguments is None or arguments == '':
            arguments = '{}'
        if type(arguments) is not str:
            raise ProviderError('%s tool call %d function arguments must be an '
                                'object or a JSON string' % (where, index))
    if type(name) is not str or not name:
        raise ProviderError('%s tool call %d names no function' % (where, index))
    try:
        parsed = json.loads(arguments)
    except ValueError:
        raise ProviderError('%s tool call %d arguments are not JSON'
                            % (where, index)) from None
    if type(parsed) is not dict:
        raise ProviderError('%s tool call %d arguments must be a JSON object'
                            % (where, index))
    call_id = call.get('id')
    if call_id is None:
        call_id = 'scripted-%s-%d' % (where.replace(' ', '-'), index)
    elif type(call_id) is not str or not call_id:
        raise ProviderError('%s tool call %d carries a malformed id' % (where, index))
    return {'id': call_id, 'type': 'function',
            'function': {'name': name, 'arguments': arguments}}


def _build_scripted(profile: ModelProfile, *, root: Path, credentials=None):
    """The scripted profile's own config file *is* the transcript."""
    transcript = profile.config
    if transcript.get('schema_version') != 'agentguard-scripted-transcript-v1':
        raise ProviderError('scripted transcript schema version mismatch')
    unknown = set(transcript) - _TRANSCRIPT_FIELDS
    if unknown:
        raise ProviderError('unknown field(s) in the scripted transcript: '
                            + ','.join(sorted(unknown)))
    if not transcript.get('transcripts'):
        raise ProviderError('the scripted transcript carries no role transcripts')
    info = AdapterInfo(adapter_id=ADAPTER_SCRIPTED, deployment='scripted',
                       engine='scripted', alignment_variant='unknown')
    return ScriptedAdapter(normalize_scripted_transcript(transcript), info=info)


register_adapter(ADAPTER_EXISTING_API, _build_existing_api)
register_adapter(ADAPTER_SCRIPTED, _build_scripted)


def _build_jev(profile, *, root, credentials=None):
    from .jev_provider import build_jev
    return build_jev(profile, root=root, credentials=credentials)


register_adapter('jev-system-one-v1', _build_jev)
