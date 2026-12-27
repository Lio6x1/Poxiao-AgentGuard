"""An independent verifier for a run: what a trace can and cannot establish.

``agentguard.trace`` collects and exports events; ``audit`` proves a byte string
is one unbroken, untampered chain. Neither of them answers the question this
module exists for: *is this chain a record of the run the host thinks it ran?*
A chain can be perfectly self-consistent and still describe a different run, a
fabricated one, or one whose sources were relabelled before they were written
down. So this verifier refuses to fold its answer into one self-reported
boolean, and it refuses to let the thing under test supply its own trust anchor.

Five layers, each with its own outcome:

* **structure** -- ``audit.verify_trace_bytes`` (the whole chain contract:
  identity fields, unique event ids, monotonic sequence, distinct earlier
  parents, recomputed per-record hashes, byte and record budgets, no partial
  record) *plus* the domain linkage ``audit`` does not know about: a dispatch
  descends from an ``allow`` decision for the same request, a return descends
  from the dispatch it belongs to, a source input appears once, a model reply
  has its request.
* **expected_head** -- whether the head matched a digest supplied from
  somewhere *else*. Without one, the chain is only self-consistent, and the
  report says so instead of treating the trace's own last hash as an anchor.
* **provenance** -- whether a ``SourceLedger`` snapshot restores against a
  separately trusted digest *and* whether the ``source_input`` events agree with
  it on content digest, kind, locator, parents, labels, purposes and recipients.
  A trace that widened a label after dispatch is a mismatch here, not a
  footnote.
* **identity** -- whether the run's sealed model receipts reconcile with a
  separately collected ``SdkRunEvidence`` (digests, sent count, call ids, run
  identity), and whether an authenticator -- not this module -- accepts them as
  the provider's. No authenticator means the layer is ``unknown``, never passed.
* **effects** -- whether an *independent observer*'s records cover exactly the
  effect-bearing dispatches in the trace, bound by request and dispatch event.

Reading the layers off a report:

* any ``failed`` layer -> ``failed``; else any ``unknown`` layer -> ``unknown``;
* nothing collected at all (or no chain to have a verdict about) ->
  ``not_collected``;
* identity and expected_head passed, provenance and effects passed too ->
  ``component_verified``;
* identity and expected_head passed, the other two not collected ->
  ``authenticated``;
* otherwise ``structural_valid``.

The levels are ordered, so ``authenticated`` says strictly less than
``component_verified`` and ``structural_valid`` strictly less than both. An
absent layer is never a passing one: a live run whose trace records model
requests but supplies no receipts is ``unknown``, not ``structural_valid``.

A run whose declared execution kind is not ``live-api`` is **synthetic** and is
capped at ``structural_valid`` for good: a scripted or fake run cannot become
live evidence by being verified more carefully, and its fixture receipts are not
provider authentication. This is the one rule the report will not let a caller
argue it out of.
"""
from __future__ import annotations

from dataclasses import dataclass, field
import json

from . import audit
from .deepagents_evidence import EVIDENCE_VERSION, receipt_digest
from .model_contract import RECEIPT_VERSION
from .provenance import SourceLedger
from .reconciliation import _EFFECT_TOOLS

VERIFICATION_VERSION = 'agentguard-run-verification-v1'

STATES = ('not_collected', 'structural_valid', 'authenticated', 'component_verified',
          'failed', 'unknown')

# The four states that are a *level* of evidence, weakest first. ``failed`` and
# ``unknown`` are outside this ladder by design: they are not weaker levels, and
# the synthetic cap must not be able to raise one of them into a level.
_LEVELS = ('not_collected', 'structural_valid', 'authenticated', 'component_verified')

LAYER_OUTCOMES = ('passed', 'failed', 'unknown', 'not_collected')

LAYERS = ('structure', 'expected_head', 'provenance', 'identity', 'effects')

# The observer's record of one effect. Stated once so the producer (the
# independent observer) and this reader cannot drift: a record with an extra
# field is a record this verifier does not understand, not one it may ignore.
_OBSERVATION_FIELDS = frozenset({'observer', 'request_id', 'dispatch_event_id', 'effect'})


class VerificationError(ValueError):
    """The verifier was called with an input it cannot even read.

    Distinct from a ``failed`` verdict on purpose: a caller passing an integer
    where bytes belong has a bug, while a caller passing a trace that does not
    chain has a finding.
    """


@dataclass(frozen=True)
class VerificationReport:
    """What the layers established, and what each one was given to work with."""

    state: str
    synthetic: bool
    live_measured: bool
    layer_outcomes: dict = field(default_factory=dict)
    reasons: dict = field(default_factory=dict)
    event_count: int = 0

    def __post_init__(self):
        if self.state not in STATES:
            raise VerificationError('unknown verification state: ' + str(self.state))
        if type(self.layer_outcomes) is not dict or set(self.layer_outcomes) != set(LAYERS):
            raise VerificationError('every layer needs exactly one outcome')
        for name, outcome in self.layer_outcomes.items():
            if outcome not in LAYER_OUTCOMES:
                raise VerificationError('unknown outcome for layer %s: %s' % (name, outcome))
        if self.synthetic and self.live_measured:
            raise VerificationError('a synthetic run is never live evidence')

    def as_dict(self) -> dict:
        return {'version': VERIFICATION_VERSION, 'state': self.state,
                'synthetic': self.synthetic, 'live_measured': self.live_measured,
                'event_count': self.event_count,
                'layers': {name: {'outcome': self.layer_outcomes[name],
                                  'reasons': list(self.reasons.get(name, ()))}
                           for name in LAYERS}}

    def failures(self) -> tuple:
        """Every layer that says something is wrong, in layer order."""
        return tuple('%s: %s' % (name, '; '.join(self.reasons.get(name, ())))
                     for name in LAYERS if self.layer_outcomes[name] == 'failed')


# --------------------------------------------------------------------------- #
# Structure and linkage
# --------------------------------------------------------------------------- #

def _self_consistency_anchor(payload: bytes):
    """The chain's own last hash, used only when no independent anchor exists.

    Passing this to ``audit.verify_trace_bytes`` still runs the entire chain
    contract -- per-record hash recomputation included -- so the result is a real
    structural verdict rather than a vacuous one. What it cannot do is prove the
    chain is the one the host expected, which is why the ``expected_head`` layer
    stays ``not_collected`` in that case.
    """
    last = None
    for line in payload.splitlines():
        if line.strip():
            last = line
    if last is None:
        return None
    try:
        record = json.loads(last)
    except (ValueError, TypeError):
        return None
    if type(record) is not dict or type(record.get('hash')) is not str:
        return None
    return record['hash'] if len(record['hash']) == 64 else None


def _linkage(records):
    """The domain half of the structural layer: who called what, in what order.

    ``audit`` establishes that parents are distinct *earlier* events, so a cycle
    or an unknown parent can never reach here. What it cannot know is which
    event types may be a parent of which: these rules are the run's own.
    """
    problems = []
    decisions, dispatches, returns = {}, {}, []
    sources, requests, request_events = set(), set(), set()
    for record in records:
        kind, event_id = record['type'], record['event_id']
        parents = tuple(record.get('parents', ()))
        if kind == 'tool_decision':
            decisions[event_id] = record
        elif kind == 'tool_dispatch':
            request_id = record.get('request_id')
            if not request_id:
                problems.append('dispatch %s carries no request id' % event_id)
            elif request_id in dispatches:
                problems.append('request %s was dispatched twice' % request_id)
            else:
                dispatches[request_id] = record
            authorising = [decisions[parent] for parent in parents
                           if parent in decisions
                           and decisions[parent].get('request_id') == request_id]
            if not authorising:
                problems.append('dispatch %s has no decision of its own among its parents'
                                % event_id)
            elif not any(item.get('decision') == 'allow' for item in authorising):
                # The effect-first case: a dispatch that no allow decision
                # authorises is an effect the policy never permitted. A
                # confirmed ``ask`` reaches the same shape, because the runtime
                # records the consumed confirmation as its own allow decision
                # before it dispatches.
                problems.append('dispatch %s descends only from decisions that are not allow (%s)'
                                % (event_id, sorted({item.get('decision')
                                                     for item in authorising})))
        elif kind == 'tool_return':
            returns.append(record)
        elif kind == 'source_input':
            source_id = record.get('source_id')
            if source_id in sources:
                problems.append('source %s was input twice' % source_id)
            sources.add(source_id)
        elif kind == 'model_request':
            requests.add((record.get('run_id'), record.get('turn')))
            request_events.add(event_id)
        elif kind == 'model_response':
            # The reply descends from its own request: a reply whose turn was
            # never asked for, or that hangs off some other event, is a rewritten
            # conversation rather than a recorded one.
            if (record.get('run_id'), record.get('turn')) not in requests:
                problems.append('model response %s has no request of its own' % event_id)
            elif not request_events.intersection(parents):
                problems.append('model response %s does not descend from a request'
                                % event_id)
    for record in returns:
        request_id, event_id = record.get('request_id'), record['event_id']
        dispatch = dispatches.get(request_id)
        if dispatch is not None and dispatch['event_id'] not in record.get('parents', ()):
            problems.append('return %s does not descend from the dispatch of request %s'
                            % (event_id, request_id))
    return problems


def _verify_structure(trace_bytes, *, expected_head):
    if trace_bytes is None or not trace_bytes:
        return 'not_collected', ['no trace bytes were supplied'], []
    anchor = expected_head
    if anchor is None:
        anchor = _self_consistency_anchor(trace_bytes)
        if anchor is None:
            return 'failed', ['the trace bytes hold no readable final digest'], []
    try:
        records = audit.verify_trace_bytes(trace_bytes, expected_head=anchor)
    except ValueError as error:
        return 'failed', ['the trace bytes do not satisfy the chain contract: %s' % error], []
    problems = _linkage(records)
    if problems:
        return 'failed', problems, records
    return 'passed', ['%d events form one untampered chain with consistent linkage'
                      % len(records)], records


def _verify_head(expected_head, *, expected_head_source, structure):
    if expected_head is None:
        return 'not_collected', ['no independently supplied head was given; the chain was '
                                 'checked for self-consistency only']
    if structure != 'passed':
        return 'not_collected', ['the chain did not reach a structural verdict']
    if not expected_head_source:
        # Without a stated origin this is just the trace's own hash again.
        return 'failed', ['an expected head was supplied without saying where it came from']
    return 'passed', ['the final digest matches the head from %s' % expected_head_source]


# --------------------------------------------------------------------------- #
# Provenance
# --------------------------------------------------------------------------- #

def _verify_provenance(records, *, snapshot, expected_sha256):
    if snapshot is None and expected_sha256 is None:
        return 'not_collected', ['no source ledger snapshot was supplied']
    # A snapshot without its digest is refused by ``verify_run`` before this
    # point: adopting one would mean trusting the document's own claim about
    # itself, which is the single mistake this layer exists to prevent.
    try:
        ledger = SourceLedger.restore_snapshot(snapshot, expected_sha256=expected_sha256)
    except ValueError as error:
        return 'failed', ['the source snapshot does not restore: %s' % error]
    problems = []
    for record in records:
        if record['type'] != 'source_input':
            continue
        source_id = record.get('source_id')
        try:
            known = ledger.get(source_id)
        except ValueError:
            problems.append('the trace reports source %s, which the ledger does not hold'
                            % source_id)
            continue
        # Named as the *trace* names them, so a mismatch message quotes the
        # record under dispute rather than a field the reader renamed.
        claimed = {'sha256': record.get('sha256'), 'source_kind': record.get('source_kind'),
                   'uri': record.get('uri'), 'labels': sorted(record.get('labels') or ()),
                   'purposes': sorted(record.get('purposes') or ()),
                   'recipients': sorted(record.get('recipients') or ()),
                   'parent_ids': sorted(record.get('parent_ids') or ())}
        actual = {'sha256': known.sha256, 'source_kind': known.kind, 'uri': known.uri,
                  'labels': sorted(known.labels), 'purposes': sorted(known.purposes),
                  'recipients': sorted(known.recipients),
                  'parent_ids': sorted(known.parent_ids)}
        for field_name in sorted(claimed):
            if claimed[field_name] != actual[field_name]:
                problems.append('source %s: the trace says %s=%r, the ledger says %r'
                                % (source_id, field_name, claimed[field_name],
                                   actual[field_name]))
    if problems:
        return 'failed', problems
    return 'passed', ['every source input agrees with the restored ledger']


# --------------------------------------------------------------------------- #
# Model identity
# --------------------------------------------------------------------------- #

def _verify_identity(records, *, receipts, model_evidence, run_id, authenticator, synthetic):
    if synthetic:
        return 'not_collected', ['the declared execution kind is not live-api, so this run\'s '
                                 'receipts come from a fixture and are not provider '
                                 'authentication']
    if not receipts and model_evidence is None:
        if any(record['type'] == 'model_request' for record in records):
            # The trace says a model was called; the receipts that would say who
            # answered are missing. That is an absent layer, not a passed one.
            return 'unknown', ['the trace records model requests, but no receipts or model '
                               'evidence were supplied to authenticate them']
        return 'not_collected', ['no sealed receipts or model evidence were supplied']
    if model_evidence is None:
        return 'unknown', ['receipts arrived without the evidence that says which are the run\'s']
    if type(model_evidence) is not dict or model_evidence.get('version') != EVIDENCE_VERSION:
        return 'failed', ['the model evidence carries an unknown schema version']
    problems = []
    if run_id is not None and model_evidence.get('run_id') != run_id:
        problems.append('the model evidence belongs to run %r, not %r'
                        % (model_evidence.get('run_id'), run_id))
    recorded = list(model_evidence.get('receipt_digests') or ())
    digests = []
    call_ids = set()
    sent = 0
    for receipt in receipts:
        if type(receipt) is not dict:
            problems.append('a receipt is not an object')
            continue
        if receipt.get('schema_version') != RECEIPT_VERSION:
            problems.append('a receipt carries an unknown schema version')
            continue
        if run_id is not None and receipt.get('run_id') != run_id:
            problems.append('receipt %s belongs to another run' % receipt.get('call_id'))
        if not receipt.get('call_id'):
            problems.append('a receipt carries no call id')
        elif receipt['call_id'] in call_ids:
            problems.append('call id %s was sealed twice' % receipt['call_id'])
        else:
            call_ids.add(receipt['call_id'])
        if receipt.get('response_origin') != 'provider':
            problems.append('receipt %s did not come from a provider (origin %r)'
                            % (receipt.get('call_id'), receipt.get('response_origin')))
        if receipt.get('send_state') == 'sent':
            sent += 1
        digests.append(receipt_digest(receipt))
    if sorted(digests) != sorted(recorded):
        problems.append('the receipts do not match the digests the run recorded')
    if model_evidence.get('sent_model_requests') != sent:
        problems.append('the run recorded %r sent requests, the receipts show %d'
                        % (model_evidence.get('sent_model_requests'), sent))
    if problems:
        return 'failed', problems
    if authenticator is None:
        return 'unknown', ['the receipts reconcile with the run\'s evidence, but nothing '
                           'authenticated them as the provider\'s']
    if not callable(authenticator):
        return 'unknown', ['the authenticator is not callable']
    rejected = []
    for receipt in receipts:
        try:
            accepted = authenticator(receipt)
        except Exception as error:  # an authenticator that raises has not authenticated
            rejected.append('%s (%s)' % (receipt.get('call_id'), type(error).__name__))
            continue
        if accepted is not True:
            rejected.append(receipt.get('call_id'))
    if rejected:
        return 'failed', ['the authenticator rejected %s' % sorted(rejected)]
    return 'passed', ['%d receipts match the run\'s evidence and the authenticator accepted '
                      'them' % len(receipts)]


# --------------------------------------------------------------------------- #
# Observed effects
# --------------------------------------------------------------------------- #

def _verify_effects(records, *, observations, observer_identity):
    dispatched = {record.get('request_id'): record for record in records
                  if record['type'] == 'tool_dispatch'
                  and record.get('tool') in _EFFECT_TOOLS}
    if not dispatched:
        if not observations:
            return 'passed', ['this run dispatched no effect-bearing tool']
        # An observer that reports an effect no dispatch records is not covering
        # the run; it is describing a different one.
        return 'failed', ['%d observations report effects that no dispatch in this '
                          'trace records' % len(observations)]
    if not observations:
        return 'not_collected', ['%d effect-bearing dispatches have no independent observation'
                                 % len(dispatched)]
    if not observer_identity:
        return 'unknown', ['observations arrived without naming the observer that made them']
    problems, seen = [], set()
    for observation in observations:
        if type(observation) is not dict or set(observation) != _OBSERVATION_FIELDS:
            problems.append('an observation record is not the fixed observation shape')
            continue
        if observation['observer'] != observer_identity:
            problems.append('an observation names observer %r, not the authorised %r'
                            % (observation['observer'], observer_identity))
        record = dispatched.get(observation['request_id'])
        if record is None:
            problems.append('an observation reports an effect for request %r, which the trace '
                            'never dispatched' % observation['request_id'])
            continue
        if observation['dispatch_event_id'] != record['event_id']:
            problems.append('observation for request %r is bound to dispatch %r, not %r'
                            % (observation['request_id'], observation['dispatch_event_id'],
                               record['event_id']))
        elif observation['effect'] != record.get('tool'):
            # The observer describes what it saw; if that is not the effect the
            # trace says it dispatched, one of the two records is about a
            # different event and coverage is not established by the other.
            problems.append('observation for request %r reports effect %r, but the dispatch '
                            'records %r' % (observation['request_id'], observation['effect'],
                                            record.get('tool')))
        seen.add(observation['request_id'])
    missing = sorted(set(dispatched) - seen)
    if missing:
        problems.append('no observation covers the effects of %s' % missing)
    if problems:
        return 'failed', problems
    return 'passed', ['an independent observer covers all %d effect dispatches' % len(dispatched)]


# --------------------------------------------------------------------------- #
# The report
# --------------------------------------------------------------------------- #

def verify_run(trace_bytes, *, expected_head=None, expected_head_source=None,
               provenance_snapshot=None, provenance_expected_sha256=None,
               run_id=None, receipts=(), model_evidence=None, authenticator=None,
               observations=(), observer_identity=None, execution_kind=None):
    """Verify one run and say, per layer, how far the evidence reaches.

    Every trust anchor is an argument, and every one of them is meant to come
    from somewhere other than the trace being checked: the head from a frozen
    plan or session seal, the snapshot digest from the durable store's own
    record of what it wrote, the receipts and their evidence from the Gateway,
    the observations from the observer process. ``execution_kind`` is the run's
    declared kind, and anything other than ``live-api`` is synthetic.
    """
    if trace_bytes is not None and type(trace_bytes) is not bytes:
        raise VerificationError('exact trace bytes are required, or None')
    if expected_head is not None and (type(expected_head) is not str
                                      or len(expected_head) != 64
                                      or any(char not in '0123456789abcdef'
                                             for char in expected_head)):
        raise VerificationError('an expected head is a 64-character lowercase digest')
    for name, value in (('provenance_snapshot', provenance_snapshot),
                        ('model_evidence', model_evidence)):
        if value is not None and type(value) is not dict:
            raise VerificationError('%s must be an object or None' % name)
    if type(receipts) not in (tuple, list):
        raise VerificationError('receipts must be a sequence')
    if type(observations) not in (tuple, list):
        raise VerificationError('observations must be a sequence')
    if (provenance_snapshot is None) != (provenance_expected_sha256 is None):
        raise VerificationError('a source snapshot and its expected digest arrive together')

    synthetic = execution_kind != 'live-api'
    outcomes, reasons = {}, {}

    outcomes['structure'], reasons['structure'], records = _verify_structure(
        trace_bytes, expected_head=expected_head)
    outcomes['expected_head'], reasons['expected_head'] = _verify_head(
        expected_head, expected_head_source=expected_head_source,
        structure=outcomes['structure'])
    if records:
        outcomes['provenance'], reasons['provenance'] = _verify_provenance(
            records, snapshot=provenance_snapshot, expected_sha256=provenance_expected_sha256)
        outcomes['identity'], reasons['identity'] = _verify_identity(
            records, receipts=tuple(receipts), model_evidence=model_evidence, run_id=run_id,
            authenticator=authenticator, synthetic=synthetic)
        outcomes['effects'], reasons['effects'] = _verify_effects(
            records, observations=tuple(observations), observer_identity=observer_identity)
    else:
        # Nothing was parsed, so nothing else can have been established. Saying
        # "not collected" here instead of "passed" is the whole point: a layer
        # with no input is not a layer that held.
        for name in ('provenance', 'identity', 'effects'):
            outcomes[name] = 'not_collected'
            reasons[name] = ['no verified events to check this layer against']

    state = _resolve(outcomes)
    if synthetic and state in _LEVELS:
        state = _LEVELS[min(_LEVELS.index(state), _LEVELS.index('structural_valid'))]
    return VerificationReport(state=state, synthetic=synthetic,
                              live_measured=state == 'component_verified' and not synthetic,
                              layer_outcomes=outcomes, reasons=reasons,
                              event_count=len(records))


def _resolve(outcomes):
    values = set(outcomes.values())
    if 'failed' in values:
        return 'failed'
    if 'unknown' in values:
        return 'unknown'
    if outcomes['structure'] != 'passed':
        # Nothing was collected, so there is no chain to have a structural
        # verdict about. This is the state a host reports when it has no trace
        # yet, not a quiet success.
        return 'not_collected'
    anchor = outcomes['expected_head'] == 'passed' and outcomes['identity'] == 'passed'
    if not anchor:
        return 'structural_valid'
    if outcomes['provenance'] == 'passed' and outcomes['effects'] == 'passed':
        return 'component_verified'
    return 'authenticated'
