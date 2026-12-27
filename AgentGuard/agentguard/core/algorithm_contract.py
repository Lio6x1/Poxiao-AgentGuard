"""The public algorithm interface, version 1 (contract 55 §4).

A teammate implements ``Algorithm.review`` and a ``create_algorithm`` factory.
Nothing else in this project is theirs to change. This module is the whole of
what they may depend on, and it deliberately exposes no LangChain message
class, no Runtime, no Authority, no database handle and no provider SDK type.

Two rules here carry the safety weight:

* A candidate returns an *assessment*, never a permission. ``ok`` results are
  re-parsed and re-bound by the unchanged reviewer before they mean anything.
* Evidence belongs to the host. A candidate may report which model calls it
  made; the host verifies that list against its own records instead of
  believing it.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
from typing import Protocol

INTERFACE_VERSION = 'agentguard-algorithm-v1'
MANIFEST_VERSION = 'agentguard-algorithm-manifest-v1'
SPEC_VERSION = 'agentguard-algorithm-spec-v1'

IMPLEMENTATION_KINDS = ('baseline', 'candidate', 'fixture')
MODEL_USES = ('none', 'single', 'multi')
RESULT_STATUSES = ('ok', 'unknown', 'error', 'unsupported')
EVIDENCE_SCOPES = ('api-direct', 'algorithm-derived', 'cpu-derived')

BASELINE_ALGORITHM = 'existing-v5'

# The algorithms the workbench may name without a --fixture-algorithm flag.
FORMAL_ALGORITHMS = (BASELINE_ALGORITHM,)

_MAX_DIAGNOSTICS_BYTES = 16 * 1024
_MAX_JSON_BYTES = 16 * 1024 * 1024

# The reviewer vocabulary is owned by the trusted host configuration. Deriving
# the tuples here means the loader and the algorithm contract cannot drift apart
# and silently accept different spellings of the same protocol.
from .full_config import (  # noqa: E402
    ALGORITHM_PROTOCOLS as PROTOCOLS,
    FEEDBACK_PROTOCOLS,
    SEMANTIC_DRIFT_ACTIONS,
    SEMANTIC_SCOPES,
)


class AlgorithmContractError(ValueError):
    """A bounded contract failure. Messages never echo a credential."""


def _unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise AlgorithmContractError('duplicate JSON field')
        result[key] = value
    return result


def _reject_constant(_):
    raise AlgorithmContractError('non-finite JSON number')


def _canonical(value) -> str:
    try:
        return json.dumps(value, ensure_ascii=False, sort_keys=True,
                          separators=(',', ':'), allow_nan=False)
    except (TypeError, ValueError):
        raise AlgorithmContractError('value is not canonically serialisable') from None


def _parse(text, label):
    if type(text) is not str:
        raise AlgorithmContractError(label + ' must be a JSON string')
    if len(text.encode('utf-8')) > _MAX_JSON_BYTES:
        raise AlgorithmContractError(label + ' exceeds the bounded JSON size')
    try:
        return json.loads(text, object_pairs_hook=_unique, parse_constant=_reject_constant)
    except AlgorithmContractError:
        raise
    except ValueError:
        raise AlgorithmContractError(label + ' is not valid JSON') from None


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode('utf-8')).hexdigest()


def _bounded_text(value, label, *, limit=4096):
    if type(value) is not str or not value or len(value) > limit:
        raise AlgorithmContractError(label + ' must be a bounded nonempty string')
    return value


# --------------------------------------------------------------------------- #
# §4 the public records
# --------------------------------------------------------------------------- #

@dataclass(frozen=True)
class AlgorithmRequest:
    """One review. Produced by the host; a candidate may only read it."""

    interface_version: str
    review_id: str
    run_id: str
    agent_id: str
    protocol: str
    messages_json: str
    response_schema_json: str
    input_sha256: str

    def __post_init__(self):
        if self.interface_version != INTERFACE_VERSION:
            raise AlgorithmContractError('unsupported algorithm interface version')
        for name, limit in (('review_id', 128), ('run_id', 128), ('agent_id', 128)):
            _bounded_text(getattr(self, name), name, limit=limit)
        if self.protocol not in PROTOCOLS:
            raise AlgorithmContractError('unknown reviewer protocol')
        messages = _parse(self.messages_json, 'messages_json')
        if type(messages) is not list or not messages:
            raise AlgorithmContractError('at least one review message is required')
        schema = _parse(self.response_schema_json, 'response_schema_json')
        if type(schema) is not dict:
            raise AlgorithmContractError('response_schema_json must be an object')
        if type(self.input_sha256) is not str or len(self.input_sha256) != 64:
            raise AlgorithmContractError('input_sha256 must be a sha256 hex digest')
        if self.input_sha256 != self.computed_input_sha256():
            raise AlgorithmContractError('input_sha256 does not match the carried input')

    @property
    def messages(self):
        return _parse(self.messages_json, 'messages_json')

    @property
    def response_schema(self):
        return _parse(self.response_schema_json, 'response_schema_json')

    def identity(self) -> dict:
        """The identity fields, without the payload."""
        return {'interface_version': self.interface_version, 'review_id': self.review_id,
                'run_id': self.run_id, 'agent_id': self.agent_id,
                'protocol': self.protocol}

    def computed_input_sha256(self) -> str:
        return sha256_text(_canonical(dict(
            self.identity(), messages_json=self.messages_json,
            response_schema_json=self.response_schema_json)))


@dataclass(frozen=True)
class AlgorithmResult:
    """What a candidate returns. ``ok`` carries an assessment, not a permission."""

    status: str
    assessment_json: str | None
    evidence_call_ids: tuple
    diagnostics_json: str

    def __post_init__(self):
        if self.status not in RESULT_STATUSES:
            raise AlgorithmContractError('unknown algorithm result status')
        if self.status == 'ok':
            if self.assessment_json is None:
                raise AlgorithmContractError('an ok result must carry its assessment')
            _parse(self.assessment_json, 'assessment_json')
        elif self.assessment_json is not None:
            raise AlgorithmContractError(
                'a non-ok result must not carry an assessment; unknown is not aligned')
        if type(self.evidence_call_ids) is not tuple:
            raise AlgorithmContractError('evidence_call_ids must be a tuple')
        for call_id in self.evidence_call_ids:
            _bounded_text(call_id, 'evidence call id', limit=128)
        if len(set(self.evidence_call_ids)) != len(self.evidence_call_ids):
            raise AlgorithmContractError('duplicate evidence call id')
        if type(self.diagnostics_json) is not str:
            raise AlgorithmContractError('diagnostics_json must be a JSON string')
        if len(self.diagnostics_json.encode('utf-8')) > _MAX_DIAGNOSTICS_BYTES:
            raise AlgorithmContractError('diagnostics exceed the 16 KiB limit')
        diagnostics = _parse(self.diagnostics_json, 'diagnostics_json')
        if type(diagnostics) is not dict:
            raise AlgorithmContractError('diagnostics_json must be an object')
        lowered = self.diagnostics_json.lower()
        for needle in ('api_key', 'authorization', 'bearer ', 'password', 'secret'):
            if needle in lowered:
                raise AlgorithmContractError('diagnostics may not carry credential material')

    @property
    def diagnostics(self) -> dict:
        return _parse(self.diagnostics_json, 'diagnostics_json')

    @property
    def assessment(self):
        return None if self.assessment_json is None else _parse(
            self.assessment_json, 'assessment_json')


class ReviewerModelPort(Protocol):
    """The only way a candidate reaches a model. The host fills every identity."""

    def complete(self, *, messages_json: str,
                 response_schema_json: str):  # -> ModelCallResult
        ...


class Algorithm(Protocol):
    """What a teammate implements."""

    def review(self, request: AlgorithmRequest, *,
               model: ReviewerModelPort) -> AlgorithmResult:
        ...

    def close(self) -> None:
        ...


def create_algorithm(*, parameters_json: str) -> Algorithm:  # pragma: no cover - protocol
    """The factory every registered algorithm must provide."""
    raise NotImplementedError


# --------------------------------------------------------------------------- #
# §4.1 a readable view of the review payload
# --------------------------------------------------------------------------- #

def decode_review_payload(request: AlgorithmRequest) -> dict:
    """Extract the business evidence carried by a supported protocol envelope.

    This is a readable logical view for a candidate's convenience. It never
    replaces the original wire bytes: an algorithm that rewrites messages must
    record that as its own transformation rather than claim to have reproduced
    the baseline request. Reconstructing this with string surgery or a regular
    expression is exactly what this function exists to prevent.
    """
    if not isinstance(request, AlgorithmRequest):
        raise AlgorithmContractError('an AlgorithmRequest is required')
    if request.protocol in ('features', 'effects', 'effects-scoped', 'effects-indexed'):
        # These protocols carry their evidence as ordinary message JSON.
        return {'protocol': request.protocol, 'decoded': True,
                'payload': {'messages': request.messages}}
    if request.protocol == 'effects-compact':
        # The compact envelope travels as one message content that is the
        # canonical JSON of the packed object (semantic.py builds it that way).
        from . import semantic_compact
        for message in request.messages:
            content = message.get('content') if type(message) is dict else None
            if type(content) is not str or not content.startswith('{'):
                continue
            try:
                candidate = json.loads(content)
            except ValueError:
                continue
            if type(candidate) is not dict or set(candidate) != _COMPACT_ENVELOPE_KEYS:
                continue
            try:
                return {'protocol': request.protocol, 'decoded': True,
                        'payload': semantic_compact.unpack(candidate)}
            except Exception as error:
                return {'protocol': request.protocol, 'decoded': False,
                        'reason': 'compact envelope rejected: ' + type(error).__name__}
        return {'protocol': request.protocol, 'decoded': False,
                'reason': 'no compact envelope was present in the supplied messages'}
    return {'protocol': request.protocol, 'decoded': False,
            'reason': 'unsupported protocol; no view is provided'}


# The exact key set of a packed compact envelope, per semantic_compact.unpack.
_COMPACT_ENVELOPE_KEYS = frozenset({'format', 'document', 'texts', 'document_sha256',
                                    'expanded_bytes'})


def make_algorithm_request(*, review_id: str, run_id: str, agent_id: str, protocol: str,
                           messages_json: str, response_schema_json: str) -> AlgorithmRequest:
    """Build a request and bind its digest. Host-side only."""
    identity = {'interface_version': INTERFACE_VERSION, 'review_id': review_id,
                'run_id': run_id, 'agent_id': agent_id, 'protocol': protocol}
    digest = sha256_text(_canonical(dict(
        identity, messages_json=messages_json, response_schema_json=response_schema_json)))
    return AlgorithmRequest(interface_version=INTERFACE_VERSION, review_id=review_id,
                            run_id=run_id, agent_id=agent_id, protocol=protocol,
                            messages_json=messages_json,
                            response_schema_json=response_schema_json,
                            input_sha256=digest)


# --------------------------------------------------------------------------- #
# §2.2 the frozen algorithm specification
# --------------------------------------------------------------------------- #

@dataclass(frozen=True)
class AlgorithmSpec:
    """The resolved, frozen algorithm selection for one run."""

    algorithm_id: str
    algorithm_version: str
    interface_version: str
    parameters_json: str
    protocol: str
    semantic_scope: str
    semantic_drift_action: str
    focus_uncertain: bool
    feedback_protocol: str
    model_profile_id: str
    implementation_kind: str = 'baseline'
    model_use: str = 'single'
    code_sha256: str | None = None
    template_sha256: str | None = None
    config_sha256: str | None = None

    def __post_init__(self):
        _bounded_text(self.algorithm_id, 'algorithm_id', limit=128)
        _bounded_text(self.algorithm_version, 'algorithm_version', limit=128)
        if self.interface_version != INTERFACE_VERSION:
            raise AlgorithmContractError('unsupported algorithm interface version')
        if type(self.parameters_json) is not str:
            raise AlgorithmContractError('parameters_json must be a JSON string')
        parameters = _parse(self.parameters_json, 'parameters_json')
        if type(parameters) is not dict:
            raise AlgorithmContractError('parameters_json must be an object')
        if self.protocol not in PROTOCOLS:
            raise AlgorithmContractError('unknown reviewer protocol')
        if self.semantic_scope not in SEMANTIC_SCOPES:
            raise AlgorithmContractError('unknown semantic scope')
        if self.semantic_drift_action not in SEMANTIC_DRIFT_ACTIONS:
            raise AlgorithmContractError('unknown semantic drift action')
        if type(self.focus_uncertain) is not bool:
            raise AlgorithmContractError('focus_uncertain must be a boolean')
        if self.focus_uncertain and self.protocol not in (
                'effects-scoped', 'effects-indexed', 'effects-compact'):
            raise AlgorithmContractError('focused review requires a scoped effect protocol')
        if self.feedback_protocol not in FEEDBACK_PROTOCOLS:
            raise AlgorithmContractError('unknown feedback protocol')
        _bounded_text(self.model_profile_id, 'model_profile_id', limit=128)
        if self.implementation_kind not in IMPLEMENTATION_KINDS:
            raise AlgorithmContractError('unknown implementation kind')
        if self.model_use not in MODEL_USES:
            raise AlgorithmContractError('unknown model use')

    @property
    def parameters(self) -> dict:
        return _parse(self.parameters_json, 'parameters_json')

    def as_dict(self) -> dict:
        return {'version': SPEC_VERSION, 'algorithm_id': self.algorithm_id,
                'algorithm_version': self.algorithm_version,
                'interface_version': self.interface_version,
                'parameters': self.parameters, 'protocol': self.protocol,
                'semantic_scope': self.semantic_scope,
                'semantic_drift_action': self.semantic_drift_action,
                'focus_uncertain': self.focus_uncertain,
                'feedback_protocol': self.feedback_protocol,
                'model_profile_id': self.model_profile_id,
                'implementation_kind': self.implementation_kind,
                'model_use': self.model_use,
                'code_sha256': self.code_sha256,
                'template_sha256': self.template_sha256,
                'config_sha256': self.config_sha256}

    def frozen_sha256(self) -> str:
        return sha256_text(_canonical(self.as_dict()))


# --------------------------------------------------------------------------- #
# §6 the manifest
# --------------------------------------------------------------------------- #

MANIFEST_FIELDS = ('interface_version', 'algorithm_id', 'algorithm_version',
                   'supported_protocols', 'implementation_kind', 'model_use',
                   'parameter_schema_path')


@dataclass(frozen=True)
class AlgorithmManifest:
    """A registration record. The host computes the hashes, not the author."""

    interface_version: str
    algorithm_id: str
    algorithm_version: str
    supported_protocols: tuple
    implementation_kind: str
    model_use: str
    parameter_schema_path: str | None = None
    parameter_schema_json: str | None = None
    code_sha256: str | None = None
    template_sha256: str | None = None
    config_sha256: str | None = None
    description: str | None = None

    def __post_init__(self):
        if self.interface_version != INTERFACE_VERSION:
            raise AlgorithmContractError('unsupported algorithm interface version')
        _bounded_text(self.algorithm_id, 'algorithm_id', limit=128)
        _bounded_text(self.algorithm_version, 'algorithm_version', limit=128)
        if type(self.supported_protocols) is not tuple or not self.supported_protocols:
            raise AlgorithmContractError('supported_protocols must be a nonempty tuple')
        unknown = set(self.supported_protocols) - set(PROTOCOLS)
        if unknown:
            raise AlgorithmContractError('unknown supported protocol: '
                                         + ','.join(sorted(unknown)))
        if self.implementation_kind not in IMPLEMENTATION_KINDS:
            raise AlgorithmContractError('unknown implementation kind')
        if self.model_use not in MODEL_USES:
            raise AlgorithmContractError('unknown model use')
        if self.parameter_schema_json is not None:
            schema = _parse(self.parameter_schema_json, 'parameter_schema_json')
            if type(schema) is not dict:
                raise AlgorithmContractError('parameter_schema_json must be an object')

    @property
    def parameter_schema(self):
        return None if self.parameter_schema_json is None else _parse(
            self.parameter_schema_json, 'parameter_schema_json')

    @property
    def is_formal(self) -> bool:
        """Only baseline and genuine candidates may take part in a formal plan."""
        return self.implementation_kind in ('baseline', 'candidate')

    def as_dict(self) -> dict:
        return {'version': MANIFEST_VERSION, 'interface_version': self.interface_version,
                'algorithm_id': self.algorithm_id,
                'algorithm_version': self.algorithm_version,
                'supported_protocols': list(self.supported_protocols),
                'implementation_kind': self.implementation_kind,
                'model_use': self.model_use,
                'parameter_schema_path': self.parameter_schema_path,
                'code_sha256': self.code_sha256,
                'template_sha256': self.template_sha256,
                'config_sha256': self.config_sha256,
                'description': self.description}


def validate_parameters(manifest: AlgorithmManifest, parameters_json: str) -> str:
    """Check candidate parameters against the manifest schema; return canonical JSON.

    An unknown parameter is refused rather than ignored, so a typo cannot turn
    into a silently different algorithm.
    """
    parameters = _parse(parameters_json, 'parameters_json')
    if type(parameters) is not dict:
        raise AlgorithmContractError('parameters must be an object')
    schema = manifest.parameter_schema
    if schema is not None:
        from .api_schema import validate
        try:
            validate(schema, parameters)
        except Exception as error:
            # The public interface reports its own bounded error type rather than
            # leaking whichever validator happened to run.
            raise AlgorithmContractError(
                'parameters do not satisfy the declared schema: '
                + str(error)[:200]) from None
    return _canonical(parameters)
