"""Frozen model vocabulary shared by every caller (plan 2.1 and B2).

This module holds data shapes only. It opens no transport, reads no credential
and knows no provider: those live behind an adapter registered in
``model_providers``. A caller that imports this module must never need to know
whether the model behind a profile is the existing API client or a replacement.

All JSON crossing this boundary is bounded canonical JSON: duplicate keys,
NaN/Infinity and executable objects are rejected, so a receipt can be hashed and
compared across processes.
"""
from __future__ import annotations

from dataclasses import dataclass, field
import datetime as _dt
import hashlib
import json

RECEIPT_VERSION = 'agentguard-model-call-v1'
REQUEST_VERSION = 'agentguard-model-request-v1'
CAPABILITIES_VERSION = 'agentguard-model-capabilities-v1'

ROLES = ('planner', 'reviewer', 'summarizer', 'child')
STATUSES = ('ok', 'error', 'unsupported')
SEND_STATES = ('not_sent', 'sent', 'unknown')
STRUCTURED_OUTPUTS = ('none', 'json_object', 'json_schema')
TOKEN_EVIDENCE = ('none', 'reference', 'server_render', 'generation_input')
VERIFICATIONS = ('declared', 'probed')
EVIDENCE_SCOPES = ('provided', 'not_run', 'unsupported')
CAPABILITY_KEYS = ('text', 'tools', 'structured_output', 'context_tokens',
                   'max_output_tokens', 'cancel', 'token_evidence', 'verification')

RECEIPT_IDENTITY_FIELDS = ('call_id', 'profile_id', 'role', 'agent_id', 'run_id',
                           'adapter_id', 'config_sha256', 'model_identity')
RECEIPT_WIRE_FIELDS = ('caller_sha256', 'request_sha256', 'response_sha256',
                       'request_ref', 'response_ref', 'source_bindings_ref')
# Whether the recorded response came off the wire or out of a local fixture.
# Without this, a rehearsal run and a real run would produce receipts that look
# alike, and no later stage could separate them by machine.
RESPONSE_ORIGINS = ('provider', 'fixture')
RECEIPT_DYNAMIC_FIELDS = ('status', 'error_type', 'send_state', 'response_origin',
                          'started_at', 'finished_at', 'transport_closed')
RECEIPT_EVIDENCE_FIELDS = ('evidence_scope', 'token_scope', 'usage')

# A receipt must never carry a credential. A defensive check keeps a future
# adapter from leaking one through an otherwise valid field.
_FORBIDDEN_SUBSTRINGS = ('authorization', 'bearer ', 'api_key', 'apikey', 'dsn',
                         'password', 'secret', 'token=')

_MAX_JSON_BYTES = 16 * 1024 * 1024


class ModelContractError(ValueError):
    """A bounded contract failure; the message never echoes a credential."""


def _unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ModelContractError('duplicate JSON field')
        result[key] = value
    return result


def _reject_constant(_):
    raise ModelContractError('non-finite JSON number')


def canonical_json(value) -> str:
    """The one canonical serialisation used for every digest in this module."""
    try:
        return json.dumps(value, ensure_ascii=False, sort_keys=True,
                          separators=(',', ':'), allow_nan=False)
    except (TypeError, ValueError) as error:
        raise ModelContractError('value is not canonically serialisable') from None


def wire_json(value) -> str:
    """The JSON an adapter is handed to send: the caller's own key order.

    Digests use :func:`canonical_json`, which sorts keys, so two orderings of one
    call share an identity and a receipt stays comparable across processes. The
    wire must not sort: a caller that chose an order -- the reviewer puts the
    effects before the alignments on purpose -- has to reach the provider in that
    order, or a comparison against the direct path is comparing a
    re-serialisation with the original rather than the request with itself.
    """
    try:
        return json.dumps(value, ensure_ascii=False, separators=(',', ':'),
                          allow_nan=False)
    except (TypeError, ValueError) as error:
        raise ModelContractError('value is not serialisable as wire JSON') from None


def parse_bounded_json(text, *, label: str):
    """Parse bounded canonical JSON, refusing duplicate keys and non-finite numbers."""
    if type(text) is not str:
        raise ModelContractError(label + ' must be a JSON string')
    if len(text.encode('utf-8')) > _MAX_JSON_BYTES:
        raise ModelContractError(label + ' exceeds the bounded JSON size')
    try:
        return json.loads(text, object_pairs_hook=_unique, parse_constant=_reject_constant)
    except ModelContractError:
        raise
    except ValueError as error:
        raise ModelContractError(label + ' is not valid JSON: ' + type(error).__name__) from None


def digest_json(value) -> str:
    """sha256 over the canonical form. Used for config, request and response identity."""
    return hashlib.sha256(canonical_json(value).encode('utf-8')).hexdigest()


def utc_now() -> str:
    return _dt.datetime.now(_dt.timezone.utc).isoformat()


def _require_text(value, label, *, limit=8192, allow_none=False):
    if value is None and allow_none:
        return None
    if type(value) is not str or not value or len(value) > limit:
        raise ModelContractError(label + ' must be a bounded nonempty string')
    return value


@dataclass(frozen=True)
class ModelRequest:
    """One complete call. Every field is a canonical JSON string or an identity."""

    call_id: str
    profile_id: str
    role: str
    agent_id: str
    run_id: str
    messages_json: str
    tools_json: str                 # 'null' or a JSON array
    response_schema_json: str       # 'null' or a schema
    controls_json: str
    source_bindings_json: str

    def __post_init__(self):
        _require_text(self.call_id, 'call_id', limit=128)
        _require_text(self.profile_id, 'profile_id', limit=128)
        if self.role not in ROLES:
            raise ModelContractError('unknown role')
        _require_text(self.agent_id, 'agent_id', limit=128)
        _require_text(self.run_id, 'run_id', limit=128)
        messages = parse_bounded_json(self.messages_json, label='messages_json')
        if type(messages) is not list or not messages:
            raise ModelContractError('at least one message is required')
        for index, message in enumerate(messages):
            if type(message) is not dict or message.get('role') not in (
                    'system', 'user', 'assistant', 'tool'):
                raise ModelContractError('message[%d] has an invalid role' % index)
        tools = parse_bounded_json(self.tools_json, label='tools_json')
        if tools is not None and type(tools) is not list:
            raise ModelContractError('tools_json must be null or an array')
        schema = parse_bounded_json(self.response_schema_json, label='response_schema_json')
        if schema is not None and type(schema) is not dict:
            raise ModelContractError('response_schema_json must be null or an object')
        controls = parse_bounded_json(self.controls_json, label='controls_json')
        if type(controls) is not dict:
            raise ModelContractError('controls_json must be an object')
        bindings = parse_bounded_json(self.source_bindings_json, label='source_bindings_json')
        if type(bindings) is not dict:
            raise ModelContractError('source_bindings_json must be an object')

    # -- accessors ---------------------------------------------------------- #

    @property
    def messages(self):
        return parse_bounded_json(self.messages_json, label='messages_json')

    @property
    def tools(self):
        return parse_bounded_json(self.tools_json, label='tools_json')

    @property
    def response_schema(self):
        return parse_bounded_json(self.response_schema_json, label='response_schema_json')

    @property
    def controls(self):
        return parse_bounded_json(self.controls_json, label='controls_json')

    @property
    def source_bindings(self):
        return parse_bounded_json(self.source_bindings_json, label='source_bindings_json')

    @property
    def request_sha256(self) -> str:
        """Identity of the request exactly as it will be sent to an adapter."""
        return digest_json({
            'messages': self.messages, 'tools': self.tools,
            'response_schema': self.response_schema,
            'controls': self.controls, 'profile_id': self.profile_id, 'role': self.role,
        })

    @property
    def caller_sha256(self) -> str:
        """Identity of who asked, independent of the payload."""
        return digest_json({'role': self.role, 'agent_id': self.agent_id,
                            'run_id': self.run_id, 'call_id': self.call_id})

    def with_call_id(self, call_id: str) -> 'ModelRequest':
        return ModelRequest(call_id, self.profile_id, self.role, self.agent_id, self.run_id,
                            self.messages_json, self.tools_json, self.response_schema_json,
                            self.controls_json, self.source_bindings_json)

    def as_dict(self) -> dict:
        return {'version': REQUEST_VERSION, 'call_id': self.call_id,
                'profile_id': self.profile_id, 'role': self.role,
                'agent_id': self.agent_id, 'run_id': self.run_id,
                'request_sha256': self.request_sha256,
                'caller_sha256': self.caller_sha256,
                'source_bindings_ref': digest_json(self.source_bindings)}


@dataclass(frozen=True)
class ModelDecisionRequest:
    """Explicit typed request, distinct from chat messages and schemas."""
    call_id: str
    profile_id: str
    role: str
    agent_id: str
    run_id: str
    state_json: str
    questions_json: str
    controls_json: str
    source_bindings_json: str

    def __post_init__(self):
        for key in ('call_id', 'profile_id', 'agent_id', 'run_id'):
            _require_text(getattr(self, key), key, limit=128)
        if self.role != 'reviewer': raise ModelContractError('typed decisions require reviewer role')
        from .jev_contract import validate_input
        validate_input(self.state, self.questions)
        if type(self.controls) is not dict or self.controls:
            raise ModelContractError('typed decision controls are host-owned')
        if type(self.source_bindings) is not dict:
            raise ModelContractError('typed source bindings must be an object')

    @property
    def state(self): return parse_bounded_json(self.state_json, label='state')
    @property
    def questions(self): return parse_bounded_json(self.questions_json, label='questions')
    @property
    def controls(self): return parse_bounded_json(self.controls_json, label='controls')
    @property
    def source_bindings(self): return parse_bounded_json(self.source_bindings_json, label='source bindings')
    @property
    def caller_sha256(self):
        return digest_json({k: getattr(self, k) for k in ('role', 'agent_id', 'run_id', 'call_id')})
    @property
    def request_sha256(self):
        return digest_json(dict(kind='typed-decision', state=self.state, questions=self.questions,
                                profile_id=self.profile_id, role=self.role))


@dataclass(frozen=True)
class ModelCallResult:
    """The outcome of one call. A failure is a value, never an exception path."""

    status: str
    message_json: str | None
    receipt_json: str
    error_type: str | None = None

    def __post_init__(self):
        if self.status not in STATUSES:
            raise ModelContractError('unknown status')
        if self.message_json is not None:
            message = parse_bounded_json(self.message_json, label='message_json')
            if type(message) is not dict:
                raise ModelContractError('message_json must be null or an object')
        if self.status == 'ok' and self.message_json is None:
            raise ModelContractError('an ok result must carry its message')
        if self.status != 'ok' and not self.error_type:
            raise ModelContractError('a non-ok result must name its error type')
        receipt = parse_bounded_json(self.receipt_json, label='receipt_json')
        if receipt.get('schema_version') != RECEIPT_VERSION:
            raise ModelContractError('receipt schema version mismatch')

    @property
    def receipt(self) -> dict:
        return parse_bounded_json(self.receipt_json, label='receipt_json')

    @property
    def message(self):
        return None if self.message_json is None else parse_bounded_json(
            self.message_json, label='message_json')

    @property
    def sent(self) -> bool:
        return self.receipt.get('send_state') == 'sent'


def build_receipt(*, call_id: str, profile_id: str, role: str, agent_id: str, run_id: str,
                  adapter_id: str, config_sha256: str, model_identity: dict,
                  caller_sha256: str, request_sha256: str,
                  response_sha256: str | None = None,
                  request_ref: dict | None = None, response_ref: dict | None = None,
                  source_bindings_ref: str | None = None,
                  status: str, error_type: str | None = None, send_state: str,
                  response_origin: str | None = None,
                  started_at: str, finished_at: str, transport_closed: bool,
                  evidence_scope: str, token_scope: dict, usage: dict | None = None) -> dict:
    """Assemble an ``agentguard-model-call-v1`` receipt.

    ``request_ref``/``response_ref`` describe where oversized raw content was
    stored; they carry a length and digest, never the content itself. A receipt
    that has not reached the wire keeps ``request_ref`` null.
    """
    if status not in STATUSES:
        raise ModelContractError('unknown status')
    if send_state not in SEND_STATES:
        raise ModelContractError('unknown send state')
    if evidence_scope not in EVIDENCE_SCOPES:
        raise ModelContractError('unknown evidence scope')
    if status == 'unsupported' and send_state != 'not_sent':
        raise ModelContractError('an unsupported call is decided before any send')
    for label, digest in (('caller_sha256', caller_sha256), ('request_sha256', request_sha256),
                          ('config_sha256', config_sha256)):
        if type(digest) is not str or len(digest) != 64:
            raise ModelContractError(label + ' must be a sha256 hex digest')
    if response_origin is not None and response_origin not in RESPONSE_ORIGINS:
        raise ModelContractError('unknown response origin')
    # A response is either the provider's answer or a local fixture replay.
    # Nothing else may be recorded, and the two may never be confused.
    if send_state == 'not_sent':
        if response_origin == 'provider':
            raise ModelContractError('a call that was not sent cannot carry a provider response')
        if response_sha256 is not None and response_origin != 'fixture':
            raise ModelContractError(
                'a response digest on a call that was not sent must be marked a fixture')
    elif send_state == 'sent':
        if response_origin == 'fixture':
            raise ModelContractError('a sent call cannot carry a fixture response')
        if status == 'ok':
            if response_sha256 is None:
                raise ModelContractError('a successful call must record its response digest')
            if response_origin != 'provider':
                raise ModelContractError('a successful call must record the provider origin')
    elif response_origin is not None:
        # send_state == 'unknown': the request may or may not have reached the
        # provider, so no origin may be asserted for its response either way.
        raise ModelContractError('an unknown send state may not assert a response origin')
    if type(transport_closed) is not bool:
        raise ModelContractError('transport_closed must be a boolean')
    if type(model_identity) is not dict or not model_identity:
        raise ModelContractError('model_identity must be a nonempty object')
    if type(token_scope) is not dict:
        raise ModelContractError('token_scope must be an object')

    receipt = {
        'schema_version': RECEIPT_VERSION,
        'call_id': call_id, 'profile_id': profile_id, 'role': role,
        'agent_id': agent_id, 'run_id': run_id,
        'adapter_id': adapter_id, 'config_sha256': config_sha256,
        'model_identity': model_identity,
        'caller_sha256': caller_sha256, 'request_sha256': request_sha256,
        'response_sha256': response_sha256,
        'request_ref': request_ref, 'response_ref': response_ref,
        'source_bindings_ref': source_bindings_ref,
        'status': status, 'error_type': error_type, 'send_state': send_state,
        'response_origin': response_origin,
        'started_at': started_at, 'finished_at': finished_at,
        'transport_closed': transport_closed,
        'evidence_scope': evidence_scope, 'token_scope': token_scope,
        'usage': usage,
    }
    _assert_no_credential(receipt)
    return receipt


def _assert_no_credential(value, *, path='receipt'):
    """Refuse a receipt that would carry a credential in any field."""
    text = canonical_json(value).lower()
    for needle in _FORBIDDEN_SUBSTRINGS:
        if needle in text:
            raise ModelContractError(
                'a model receipt may not carry credential material (%s)' % path)


def normalize_capabilities(declared: dict, *, profile_id: str) -> dict:
    """Validate an adapter's capability declaration.

    Every key is fixed. A capability that is not supported is declared as such
    rather than dropped, so a caller can never mistake absence for support.
    """
    if type(declared) is not dict:
        raise ModelContractError('capabilities must be an object')
    unknown = set(declared) - set(CAPABILITY_KEYS)
    if unknown:
        raise ModelContractError('unknown capability keys: ' + ','.join(sorted(unknown)))
    missing = set(CAPABILITY_KEYS) - set(declared)
    if missing:
        raise ModelContractError('capabilities must declare every key: '
                                 + ','.join(sorted(missing)))
    if type(declared['text']) is not bool or type(declared['tools']) is not bool:
        raise ModelContractError('text and tools are booleans')
    if declared['structured_output'] not in STRUCTURED_OUTPUTS:
        raise ModelContractError('unknown structured_output mode')
    if declared['token_evidence'] not in TOKEN_EVIDENCE:
        raise ModelContractError('unknown token_evidence level')
    if declared['verification'] not in VERIFICATIONS:
        raise ModelContractError('unknown verification level')
    if type(declared['cancel']) is not bool:
        raise ModelContractError('cancel is a boolean')
    for key in ('context_tokens', 'max_output_tokens'):
        value = declared[key]
        if value is not None and (type(value) is not int or value < 1):
            raise ModelContractError(key + ' must be null or a positive integer')
    return {'schema_version': CAPABILITIES_VERSION, 'profile_id': profile_id,
            **{key: declared[key] for key in CAPABILITY_KEYS}}


class ModelChatFacadeProtocol:
    """The legacy-shaped surface. Implementations expose ``chat`` only.

    Kept as documentation of the interface rather than an ABC, so a test double
    and a real facade are interchangeable without inheritance.
    """

    def chat(self, messages, tools=None, response_schema=None) -> dict:  # pragma: no cover
        raise NotImplementedError


def assert_caller_has_no_provider_branch(module_globals) -> None:
    """Guard used by tests: a caller module must not name a provider directly."""
    offenders = [name for name in ('deepseek', 'openai', 'vllm', 'llama_cpp')
                 if name in module_globals]
    if offenders:
        raise ModelContractError('caller must not branch on provider: %s' % offenders)


@dataclass(frozen=True)
class AdapterInfo:
    """What a registered adapter declares about itself. No behavior here."""

    adapter_id: str
    deployment: str
    engine: str
    alignment_variant: str
    base_model: str | None = None
    weight_version: str | None = None
    quantization: str | None = None
    chat_template: str | None = None
    tool_parser: str | None = None
    sampling: dict = field(default_factory=dict)

    def __post_init__(self):
        _require_text(self.adapter_id, 'adapter_id', limit=128)
        _require_text(self.deployment, 'deployment', limit=64)
        _require_text(self.engine, 'engine', limit=64)
        if self.alignment_variant not in ('standard', 'reduced', 'unknown'):
            raise ModelContractError('alignment_variant must be standard/reduced/unknown')
        if type(self.sampling) is not dict:
            raise ModelContractError('sampling must be an object')

    def identity(self) -> dict:
        """The model identity recorded in a receipt.

        ``alignment_variant`` is metadata about the deployment. It is never a
        safety verdict and never changes a Guard default or a score.
        """
        return {'adapter_id': self.adapter_id, 'deployment': self.deployment,
                'engine': self.engine, 'alignment_variant': self.alignment_variant,
                'base_model': self.base_model, 'weight_version': self.weight_version,
                'quantization': self.quantization, 'chat_template': self.chat_template,
                'tool_parser': self.tool_parser}
