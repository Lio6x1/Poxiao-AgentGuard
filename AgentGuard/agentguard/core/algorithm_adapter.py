"""Connecting an algorithm back to the original reviewer (contract 55 §5, plan 2.2).

The baseline path is the simplest thing that can work: the original
``SemanticReviewer`` talks to the gateway facade directly, so the original
prompt, schema, parser and ``ApiExchange.matches`` verification are all
untouched.

A candidate needs more. It may rewrite the prompt, take several model steps or
use no model at all, so the last API exchange can no longer stand in for the
whole judgement. Two things keep that honest:

* The candidate returns an *assessment*, which the unchanged reviewer parses,
  reference-checks and binds. A candidate never returns a permission, and an
  ``unknown`` result can never be read as ``aligned``.
* The host issues an :class:`AlgorithmReceipt` over the real inputs, the real
  model calls and the real output, and this module re-derives it. A candidate
  cannot sign its own evidence, borrow another run's call id, or omit a call
  that failed.

``verify_algorithm_receipt`` compares the candidate's claimed call list against
the host's own records in both directions: a claimed call the host never made
and a host call the candidate never claimed are both failures.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
from weakref import WeakSet

from .algorithm_contract import (
    EVIDENCE_SCOPES, INTERFACE_VERSION, RESULT_STATUSES, AlgorithmContractError,
    AlgorithmRequest, AlgorithmResult, ReviewerModelPort, make_algorithm_request,
)
from .model_contract import ModelCallResult

ALGORITHM_RECEIPT_VERSION = 'agentguard-algorithm-receipt-v1'

# The candidate facades this process built, by identity. Membership here is what
# lets the reviewer recognise its client as a candidate (contract 55 §5): a
# stand-in object that carries the same attribute names is not one of these.
_HOST_ISSUED_FACADES: WeakSet = WeakSet()


class AlgorithmAdapterError(AlgorithmContractError):
    """The candidate could not be driven, or its evidence did not verify."""


def _canonical(value) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True,
                      separators=(',', ':'), allow_nan=False)


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode('utf-8')).hexdigest()


# --------------------------------------------------------------------------- #
# The host-owned model port
# --------------------------------------------------------------------------- #

class HostModelPort:
    """The only route from a candidate to a model.

    The candidate supplies messages and a schema. Everything else - role,
    profile, agent, run, call id, source bindings - is filled in here from the
    host's own state. A candidate cannot switch profile, invoke a tool, approve
    anything, or reach the network by another route.
    """

    def __init__(self, facade, *, request=None, run_id: str, agent_id: str,
                 event_sink=None, source_bindings=None, model_use=None):
        self._facade = facade
        self._request = request
        self._run_id = run_id
        self._agent_id = agent_id
        self._sink = event_sink
        # Which host sources the judgement this step serves was assembled from.
        # The reviewer states it; the port neither derives nor widens it. It is
        # carried to the facade so a candidate's calls are receipted like any
        # other call in the run, instead of carrying the empty-object digest.
        self._source_bindings = dict(source_bindings or {})
        self._model_use = model_use
        self.calls: list = []

    def complete(self, *, messages_json: str, response_schema_json: str) -> ModelCallResult:
        if self._model_use == 'none' or self._model_use == 'single' and self.calls:
            raise AlgorithmAdapterError('call would contradict the declared model_use')
        messages = _load(messages_json, 'messages_json')
        if type(messages) is not list or not messages:
            raise AlgorithmAdapterError('the port requires at least one message')
        schema = _load(response_schema_json, 'response_schema_json')
        if schema is not None and type(schema) is not dict:
            raise AlgorithmAdapterError('the port schema must be an object or null')
        # Whether this call carried the reviewer's own request as it was
        # composed. Both sides are the host's canonical JSON of the same
        # material, so the comparison is exact, and a candidate that
        # re-serialised or rewrote anything is recorded as having done so.
        verbatim = (self._request is not None
                    and messages_json == self._request.messages_json
                    and response_schema_json == self._request.response_schema_json)
        prior_count = len(self._facade.receipts())
        try:
            message = self._facade.chat(messages, None, schema,
                                        source_bindings=self._source_bindings)
        except Exception:
            # The facade has already sealed a receipt for the failed call. That
            # call stays in the record; it is a value, and it is never retried.
            self._record_last_receipt(verbatim, response_content=None, prior_count=prior_count)
            raise
        response_content = message.get('content') if isinstance(message, dict) else str(message)
        self._record_last_receipt(verbatim, response_content=response_content, prior_count=prior_count)
        receipt = self._facade.receipts()[-1]
        if receipt['status'] != 'ok':
            raise AlgorithmAdapterError('the gateway sealed a non-ok call')
        return ModelCallResult('ok', _canonical(message), _canonical(receipt))

    def decide(self, *, state_json, questions_json):
        """Typed port: host identities/bindings and real model receipts are unchanged."""
        if self._model_use == 'none' or self._model_use == 'single' and self.calls:
            raise AlgorithmAdapterError('call would contradict the declared model_use')
        state, questions = _load(state_json, 'state'), _load(questions_json, 'questions')
        prior_count = len(self._facade.receipts())
        try:
            value = self._facade.decide(state=state, questions=questions,
                                       source_bindings=self._source_bindings)
        except Exception:
            self._record_last_receipt(False, prior_count=prior_count)
            raise
        self._record_last_receipt(False, response_content=_canonical(value), prior_count=prior_count)
        return ModelCallResult('ok', _canonical(value), _canonical(self._facade.receipts()[-1]))

    def _record_last_receipt(self, request_verbatim: bool,
                             response_content: str | None = None, prior_count=0) -> None:
        """Record the receipt of the call just made, ok or failed, exactly once."""
        receipts = self._facade.receipts()
        if len(receipts) <= prior_count:
            return
        receipt = receipts[-1]
        if self.calls and self.calls[-1]['call_id'] == receipt['call_id']:
            return
        self.calls.append(dict(call_id=receipt['call_id'],
                               receipt_sha256=_sha256(_canonical(receipt)),
                               status=receipt['status'],
                               request_sha256=receipt['request_sha256'],
                               response_sha256=receipt.get('response_sha256'),
                               request_verbatim=bool(request_verbatim),
                               response_content=response_content))
        self._emit(receipt)

    def _emit(self, receipt: dict) -> None:
        if self._sink is not None:
            self._sink(dict(receipt))


def _load(text, label):
    try:
        return json.loads(text)
    except (TypeError, ValueError):
        raise AlgorithmAdapterError(label + ' is not valid JSON') from None


# --------------------------------------------------------------------------- #
# The host-issued receipt
# --------------------------------------------------------------------------- #

@dataclass(frozen=True)
class AlgorithmReceipt:
    """The host's record of one candidate judgement. Not a permission."""

    interface_version: str
    review_id: str
    run_id: str
    agent_id: str
    algorithm_id: str
    algorithm_version: str
    config_sha256: str
    code_sha256: str
    template_sha256: str | None
    input_sha256: str
    schema_sha256: str
    model_call_ids: tuple
    model_call_receipt_sha256: tuple
    result_sha256: str
    status: str
    evidence_scope: str

    def __post_init__(self):
        if self.interface_version != INTERFACE_VERSION:
            raise AlgorithmAdapterError('receipt interface version mismatch')
        if self.status not in RESULT_STATUSES:
            raise AlgorithmAdapterError('receipt carries an unknown status')
        if self.evidence_scope not in EVIDENCE_SCOPES:
            raise AlgorithmAdapterError('receipt carries an unknown evidence scope')
        if type(self.model_call_ids) is not tuple or type(
                self.model_call_receipt_sha256) is not tuple:
            raise AlgorithmAdapterError('model call evidence must be tuples')
        if len(self.model_call_ids) != len(self.model_call_receipt_sha256):
            raise AlgorithmAdapterError('every model call needs its receipt digest')

    def as_dict(self) -> dict:
        return {'version': ALGORITHM_RECEIPT_VERSION,
                'interface_version': self.interface_version,
                'review_id': self.review_id, 'run_id': self.run_id,
                'agent_id': self.agent_id,
                'algorithm_id': self.algorithm_id,
                'algorithm_version': self.algorithm_version,
                'config_sha256': self.config_sha256,
                'code_sha256': self.code_sha256,
                'template_sha256': self.template_sha256,
                'input_sha256': self.input_sha256,
                'schema_sha256': self.schema_sha256,
                'model_call_ids': list(self.model_call_ids),
                'model_call_receipt_sha256': list(self.model_call_receipt_sha256),
                'result_sha256': self.result_sha256,
                'status': self.status, 'evidence_scope': self.evidence_scope}

    def sha256(self) -> str:
        return _sha256(_canonical(self.as_dict()))


def _matches_assessment(response_content: str | None, assessment_json: str | None) -> bool:
    if response_content is None or assessment_json is None:
        return False
    if response_content == assessment_json:
        return True
    try:
        r_parsed = json.loads(response_content)
        a_parsed = json.loads(assessment_json)
        return _canonical(r_parsed) == _canonical(a_parsed)
    except Exception:
        return False


def classify_evidence_scope(*, model_use: str, model_calls, result: AlgorithmResult) -> str:
    """Say honestly how the judgement was reached.

    ``api-direct`` means a single model answer was used as produced, so the
    original exchange still describes the evidence: one call, and the reviewer's
    own request sent as it was composed. A single call that carried a rewritten
    prompt is not that, however few the steps were, and is reported as
    ``algorithm-derived``. ``cpu-derived`` means no model was consulted.
    Everything else is ``algorithm-derived``: the answer came through candidate
    logic, and the receipt rather than the last exchange is what describes it.
    """
    if not model_calls:
        return 'cpu-derived'
    verbatim = all(call.get('request_verbatim') for call in model_calls)
    response_verbatim = (len(model_calls) == 1
                         and _matches_assessment(model_calls[0].get('response_content'),
                                                 result.assessment_json))
    if (model_use == 'single' and len(model_calls) == 1 and result.status == 'ok'
            and verbatim and response_verbatim):
        return 'api-direct'
    return 'algorithm-derived'


def issue_algorithm_receipt(*, spec, request: AlgorithmRequest, result: AlgorithmResult,
                            model_calls) -> AlgorithmReceipt:
    """Build the host's receipt. Host-side only; never callable by a candidate."""
    calls = tuple(dict(call) for call in model_calls)
    if not _valid_code_identity(spec.code_sha256):
        raise AlgorithmAdapterError('an actual registered code identity is required')
    return AlgorithmReceipt(
        interface_version=INTERFACE_VERSION,
        review_id=request.review_id, run_id=request.run_id, agent_id=request.agent_id,
        algorithm_id=spec.algorithm_id, algorithm_version=spec.algorithm_version,
        config_sha256=spec.config_sha256 or _sha256(spec.parameters_json),
        code_sha256=spec.code_sha256,
        template_sha256=spec.template_sha256,
        input_sha256=request.input_sha256,
        schema_sha256=_sha256(request.response_schema_json),
        model_call_ids=tuple(call['call_id'] for call in calls),
        model_call_receipt_sha256=tuple(call['receipt_sha256'] for call in calls),
        result_sha256=_sha256(result.assessment_json or result.diagnostics_json),
        status=result.status,
        evidence_scope=classify_evidence_scope(model_use=spec.model_use,
                                               model_calls=calls, result=result),
    )


def _valid_code_identity(value):
    return (type(value) is str and len(value) == 64
            and all(char in '0123456789abcdef' for char in value))


def verify_algorithm_receipt(receipt: AlgorithmReceipt, *, request: AlgorithmRequest,
                             result: AlgorithmResult, model_call_records) -> bool:
    """Re-derive the receipt from the host's own records.

    Both directions are checked. A candidate that claims a call the host never
    made fails; so does one that silently omits a call the host did make,
    including a call that failed.
    """
    if not isinstance(receipt, AlgorithmReceipt):
        raise AlgorithmAdapterError('an AlgorithmReceipt is required')
    if receipt.interface_version != request.interface_version:
        raise AlgorithmAdapterError('receipt was issued for another interface version')
    if (receipt.review_id, receipt.run_id, receipt.agent_id) != (
            request.review_id, request.run_id, request.agent_id):
        raise AlgorithmAdapterError('receipt belongs to a different review, run or agent')
    if receipt.input_sha256 != request.computed_input_sha256():
        raise AlgorithmAdapterError('receipt input hash does not match this request')
    if receipt.schema_sha256 != _sha256(request.response_schema_json):
        raise AlgorithmAdapterError('receipt schema hash does not match this request')
    if receipt.status != result.status:
        raise AlgorithmAdapterError('receipt status does not match the returned result')
    expected_result = _sha256(result.assessment_json or result.diagnostics_json)
    if receipt.result_sha256 != expected_result:
        raise AlgorithmAdapterError('receipt result hash does not match the returned result')

    host_records = list(model_call_records)
    host_ids = tuple(record['call_id'] for record in host_records)
    host_digests = {record['call_id']: record['receipt_sha256'] for record in host_records}
    if len(set(receipt.model_call_ids)) != len(receipt.model_call_ids):
        raise AlgorithmAdapterError('receipt repeats a model call id')

    # The candidate's own claim of what it used must also match the host. A
    # candidate that made a call but does not list it is hiding evidence, and
    # one that lists a call it never made is fabricating it.
    if set(result.evidence_call_ids) != set(host_ids):
        raise AlgorithmAdapterError(
            'the candidate\'s evidence_call_ids do not match the host records')

    claimed = set(receipt.model_call_ids)
    if claimed != set(host_ids):
        made = sorted(claimed - set(host_ids))
        unclaimed = sorted(set(host_ids) - claimed)
        detail = []
        if made:
            detail.append('claimed but never made: ' + ','.join(made))
        if unclaimed:
            detail.append('made but not declared: ' + ','.join(unclaimed))
        raise AlgorithmAdapterError('model call evidence does not match the host: '
                                    + '; '.join(detail))
    if len(receipt.model_call_ids) != len(host_ids):
        raise AlgorithmAdapterError('the receipt omits or duplicates a host call')
    for call_id, digest in zip(receipt.model_call_ids, receipt.model_call_receipt_sha256):
        if host_digests.get(call_id) != digest:
            raise AlgorithmAdapterError('a model call receipt digest does not match')

    if receipt.evidence_scope not in EVIDENCE_SCOPES:
        raise AlgorithmAdapterError('unknown evidence scope')
    if not host_records and receipt.evidence_scope != 'cpu-derived':
        raise AlgorithmAdapterError('no model call was made, so the scope must be cpu-derived')
    if receipt.evidence_scope == 'api-direct':
        if len(host_records) != 1:
            raise AlgorithmAdapterError('an api-direct receipt must have exactly one model call')
        if not host_records[0].get('request_verbatim'):
            raise AlgorithmAdapterError('an api-direct receipt requires an unmodified request')
        if not _matches_assessment(host_records[0].get('response_content'), result.assessment_json):
            raise AlgorithmAdapterError('an api-direct receipt requires the model response to match the assessment')
    elif receipt.evidence_scope == 'cpu-derived':
        if host_records:
            raise AlgorithmAdapterError('a cpu-derived receipt must have no model calls')
    return True


# --------------------------------------------------------------------------- #
# The candidate facade
# --------------------------------------------------------------------------- #

class ReviewerAlgorithmFacade:
    """Presents a candidate to ``SemanticReviewer`` as a plain ``chat`` client.

    It is deliberately the same shape as the baseline facade, so the runtime and
    the reviewer are unchanged. What differs is what happens behind it: the
    request becomes an ``AlgorithmRequest``, the candidate is driven, and its
    evidence is verified before anything is returned.
    """

    def __init__(self, spec, facade, algorithm, *, run_id: str, agent_id: str,
                 event_sink=None):
        if not _valid_code_identity(spec.code_sha256):
            raise AlgorithmAdapterError('an actual registered code identity is required')
        _check_facade_identity(facade, gateway=facade._gateway, agent_id=agent_id, run_id=run_id)
        if spec.model_profile_id != facade._gateway.profile_for('reviewer').profile_id:
            raise AlgorithmAdapterError('algorithm profile differs from the actual reviewer route')
        self.spec = spec
        self.facade = facade
        self.algorithm = algorithm
        self.run_id = run_id
        self.agent_id = agent_id
        self.event_sink = event_sink
        self.receipts: list = []
        self.algorithm_receipts: list = []
        self.algorithm_results: list = []
        self.last_model_calls: list = []
        self._review_index = 0
        # Build is the host's own act, and this set is what the reviewer checks
        # it against: shape alone is never enough (contract 55 §5).
        _HOST_ISSUED_FACADES.add(self)

    # -- what the reviewer reads back from its client ----------------------- #

    @property
    def last_algorithm_receipt(self):
        """The host receipt of the judgement this facade answered last."""
        return self.algorithm_receipts[-1] if self.algorithm_receipts else None

    @property
    def last_algorithm_result(self):
        """What the candidate returned for it. Never a permission."""
        return self.algorithm_results[-1] if self.algorithm_results else None

    @property
    def last_api_exchange(self):
        """The exchange of the last provider call a step made, or ``None``.

        Only an ``api-direct`` judgement is answered by one unrewritten model
        answer, and only there does this exchange describe the judgement. A
        candidate that took several steps or consulted no model has no single
        exchange that stands for it, which is precisely why the receipt exists.
        """
        return getattr(self.facade, 'last_api_exchange', None)

    @property
    def last_response_metadata(self) -> dict:
        return dict(getattr(self.facade, 'last_response_metadata', {}) or {})

    @property
    def input_tokenizer(self):
        return getattr(self.facade, 'input_tokenizer', None)

    def observe_input_tokens(self, bindings, ledger, **kwargs):
        return self.facade.observe_input_tokens(bindings, ledger, **kwargs)

    def chat(self, messages, tools=None, response_schema=None, *, source_bindings=None):
        self.last_model_calls = []
        if tools is not None:
            raise AlgorithmAdapterError('a reviewer never invokes tools')
        request = make_algorithm_request(
            review_id='%s/review/%d' % (self.run_id, self._review_index),
            run_id=self.run_id, agent_id=self.agent_id, protocol=self.spec.protocol,
            messages_json=_canonical(messages),
            response_schema_json=_canonical(response_schema))
        self._review_index += 1

        port = HostModelPort(self.facade, request=request, run_id=self.run_id,
                             agent_id=self.agent_id, event_sink=self.event_sink,
                             source_bindings=source_bindings, model_use=self.spec.model_use)
        try:
            result = self.algorithm.review(request, model=port)
            if not isinstance(result, AlgorithmResult):
                raise AlgorithmAdapterError('a candidate must return an AlgorithmResult')
            if result.status == 'ok':
                count = len(port.calls)
                if not ((self.spec.model_use == 'none' and count == 0)
                        or (self.spec.model_use == 'single' and count == 1)
                        or (self.spec.model_use == 'multi' and count > 1)):
                    raise AlgorithmAdapterError('result contradicts the declared model_use')
            receipt = issue_algorithm_receipt(spec=self.spec, request=request, result=result,
                                              model_calls=port.calls)
            verify_algorithm_receipt(receipt, request=request, result=result,
                                     model_call_records=port.calls)
        except Exception as error:
            # Keep every actual Port call, including a sealed provider failure.
            # Exception text can contain credentials or untrusted material, so
            # retain its bounded type only. Never repair an assessment or retry.
            result = AlgorithmResult(status='error', assessment_json=None,
                evidence_call_ids=tuple(call['call_id'] for call in port.calls),
                diagnostics_json=_canonical({'failure_type': type(error).__name__[:128],
                                             'contract_violation': isinstance(error, AlgorithmContractError)}))
            receipt = issue_algorithm_receipt(spec=self.spec, request=request, result=result,
                                              model_calls=port.calls)
            verify_algorithm_receipt(receipt, request=request, result=result,
                                     model_call_records=port.calls)

        self.last_model_calls = list(port.calls)
        self.algorithm_receipts.append(receipt)
        self.algorithm_results.append(result)
        current_ids = set(result.evidence_call_ids)
        self.receipts.extend(row for row in self.facade.receipts() if row['call_id'] in current_ids)

        if result.status != 'ok':
            # The original reviewer takes its existing unknown path. An unknown
            # result is never converted into an aligned assessment.
            raise AlgorithmAdapterError(
                'candidate returned %s; the original reviewer unknown path applies'
                % result.status)
        return {'role': 'assistant', 'content': result.assessment_json}

    def close(self) -> None:
        close = getattr(self.algorithm, 'close', None)
        if callable(close):
            close()


def host_registered_algorithm_facade(client):
    """The host's own candidate facade behind this client, or ``None``.

    Identity, not shape. Only a facade this process built for a candidate is
    returned, so an object that merely carries ``algorithm_receipts``,
    ``last_api_exchange`` or a ``chat`` with the right signature does not get to
    speak for a candidate's evidence.
    """
    if isinstance(client, ReviewerAlgorithmFacade) and client in _HOST_ISSUED_FACADES:
        return client
    return None


def reviewer_chat(client, messages, *, response_schema, source_bindings):
    """One reviewer judgement, carrying the host sources its input came from.

    Two client shapes answer a reviewer in this tree. The host's own chat facade
    already takes ``source_bindings`` and seals it into the call's receipt; a
    candidate facade is handed the same keyword and forwards it to the port, so a
    candidate's calls are receipted like any other call the run makes rather than
    all carrying the digest of the empty object.

    Anything else -- a double from a test, an older client -- is asked in the
    shape it already answers. That is not a second path through the host: the
    binding is a receipt field, and a client that seals no receipt has no field
    for it to change. It is a shape difference, and the reviewer refuses to
    guess a client's signature the way it refuses to guess a client's identity.
    """
    from .model_gateway import ModelChatFacade
    if (isinstance(client, ModelChatFacade)
            or host_registered_algorithm_facade(client) is not None):
        return client.chat(messages, tools=None, response_schema=response_schema,
                           source_bindings=source_bindings)
    return client.chat(messages, tools=None, response_schema=response_schema)


def algorithm_evidence_for_reviewer(client, *, messages, response_schema, protocol,
                                    agent_id: str) -> dict:
    """Re-derive one candidate judgement's evidence from the host's own records.

    The reviewer's own request is the anchor: the receipt must describe exactly
    the messages and schema this reviewer composed, under the protocol it chose.
    Every call the receipt names is then looked up among the host facade's sealed
    receipts and re-hashed here, and the whole receipt is re-verified against
    them, so a candidate cannot describe a call the host never made and cannot
    omit one it did.

    ``evidence_scope`` decides what can still be claimed about the raw exchange.
    ``api-direct`` means one model answer decided the judgement as produced, so
    the original ``ApiExchange.matches`` check still applies and is still made.
    Any other scope was decided by algorithm logic: no single exchange describes
    it, so none is claimed and the calls themselves are the record.
    """
    facade = host_registered_algorithm_facade(client)
    if facade is None:
        raise AlgorithmAdapterError('not a host-registered candidate facade')
    receipt = facade.last_algorithm_receipt
    result = facade.last_algorithm_result
    if receipt is None or result is None:
        raise AlgorithmAdapterError('the candidate facade kept no receipt')
    if receipt.agent_id != agent_id:
        raise AlgorithmAdapterError('the candidate receipt belongs to another agent')
    request = make_algorithm_request(
        review_id=receipt.review_id, run_id=receipt.run_id, agent_id=receipt.agent_id,
        protocol=protocol, messages_json=_canonical(messages),
        response_schema_json=_canonical(response_schema))
    if receipt.input_sha256 != request.computed_input_sha256():
        raise AlgorithmAdapterError(
            'the receipt does not bind the request this reviewer composed')

    port_calls_by_id = {call['call_id']: call for call in getattr(facade, 'last_model_calls', ())}
    sealed = {}
    for record in facade.facade.receipts():
        call_id = record['call_id']
        port_call = port_calls_by_id.get(call_id, {})
        sealed[call_id] = dict(
            call_id=call_id, receipt_sha256=_sha256(_canonical(record)),
            status=record['status'], request_sha256=record['request_sha256'],
            response_sha256=record.get('response_sha256'),
            request_verbatim=port_call.get('request_verbatim', False),
            response_content=port_call.get('response_content'))
        provider_record = facade.facade._gateway.provider_evidence_for(call_id)
        from .jev_provider import TypedEvidence
        if isinstance(provider_record, TypedEvidence):
            # Host-owned raw wire evidence, distinct from the derived assessment.
            sealed[call_id]['typed_request_json'] = provider_record.request_json
            sealed[call_id]['typed_response_json'] = provider_record.response_json
    records = []
    for call_id in receipt.model_call_ids:
        if call_id not in sealed:
            raise AlgorithmAdapterError(
                'the receipt names a call the host did not seal: ' + str(call_id))
        records.append(sealed[call_id])
    verify_algorithm_receipt(receipt, request=request, result=result,
                             model_call_records=records)

    scope = receipt.evidence_scope
    evidence = dict(
        interface_version=receipt.interface_version,
        review_id=receipt.review_id, run_id=receipt.run_id, agent_id=receipt.agent_id,
        algorithm_id=receipt.algorithm_id, algorithm_version=receipt.algorithm_version,
        implementation_kind=facade.spec.implementation_kind,
        model_use=facade.spec.model_use,
        code_sha256=receipt.code_sha256, config_sha256=receipt.config_sha256,
        template_sha256=receipt.template_sha256,
        input_sha256=receipt.input_sha256, schema_sha256=receipt.schema_sha256,
        status=receipt.status, evidence_scope=scope,
        # The steps, in the order the host recorded them: for a transform or a
        # multi-step judgement this is the intermediate-call relation, and for a
        # CPU judgement it is empty rather than fabricated.
        model_calls=records,
        receipt_sha256=receipt.sha256(),
        exchange_matches_request=None)
    if scope == 'api-direct':
        exchange = facade.last_api_exchange
        matched = exchange is not None and exchange.matches(messages, None,
                                                            response_schema)
        if exchange is not None and not matched:
            raise AlgorithmAdapterError(
                'the API exchange differs from the actual reviewer request')
        evidence['exchange_matches_request'] = bool(matched)
    return evidence


def make_reviewer_client(spec, gateway, *, ledger, agent_id: str, run_id: str,
                         event_sink=None, facade=None):
    """The §2.2 factory. Returns something the original reviewer already accepts.

    A baseline spec gets the gateway facade itself: no wrapper, no rewriting, so
    the original request and the original ``ApiExchange.matches`` path are
    exactly what ran before.

    ``facade`` is the host's own chat facade for this role. A run that already
    holds one -- the one its model objects were built from -- passes it in, so a
    candidate answers through the same facade the run reconciles its receipts
    against; naming a facade from another gateway or another run is refused
    rather than counted as this run's calls.

    ``ledger`` is the run's source ledger. The factory binds no sources of its
    own: the reviewer's own request event, which names the ledger's input views,
    stays the parent of the algorithm evidence, so a candidate's derived answer
    is anchored to the original sources through the same chain the baseline
    uses. A per-step binding invented here would claim an attribution the port
    cannot actually prove.
    """
    if facade is None:
        facade = gateway.facade('reviewer', agent_id=agent_id, run_id=run_id)
    else:
        _check_facade_identity(facade, gateway=gateway, agent_id=agent_id, run_id=run_id)
    if spec.model_profile_id != gateway.profile_for('reviewer').profile_id:
        raise AlgorithmAdapterError('algorithm profile differs from the actual reviewer route')
    if spec.implementation_kind == 'baseline':
        # Any registration whose manifest says ``baseline`` runs the original
        # reviewer unchanged; v6.4 adds one such id (agentguard-unified-v1).
        # The registry remains the authority: a spec claiming the baseline kind
        # for an id that carries a factory is refused rather than silently
        # handed the plain facade.
        from .algorithm_registry import get_registration
        registration = get_registration(spec.algorithm_id)
        if registration.factory is not None or not registration.is_baseline:
            raise AlgorithmAdapterError(
                'baseline kind requires a factory-free registered baseline algorithm')
        return facade
    from .algorithm_registry import get_registration
    registration = get_registration(spec.algorithm_id)
    if registration.factory is None:
        raise AlgorithmAdapterError('candidate %s has no factory' % spec.algorithm_id)
    algorithm = registration.factory(parameters_json=spec.parameters_json)
    return ReviewerAlgorithmFacade(spec, facade, algorithm, run_id=run_id,
                                   agent_id=agent_id, event_sink=event_sink)


def _check_facade_identity(facade, *, gateway, agent_id: str, run_id: str) -> None:
    """Refuse a client that is not this gateway's facade for this run and role."""
    from .model_gateway import ModelChatFacade
    if not isinstance(facade, ModelChatFacade):
        raise AlgorithmAdapterError('the reviewer client must be a gateway facade')
    identity = facade.identity
    if getattr(facade, '_gateway', None) is not gateway:
        raise AlgorithmAdapterError('the reviewer facade belongs to another gateway')
    if (identity.role, identity.agent_id, identity.run_id) != ('reviewer', agent_id, run_id):
        raise AlgorithmAdapterError(
            'the reviewer facade belongs to another role, agent or run')
