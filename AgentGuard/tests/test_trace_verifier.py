"""Task 13: the run verifier, and the questions it refuses to answer as one.

Every chain in this module is forged by hand, with each record's hash recomputed
to match. That is deliberate: ``TraceLog`` would refuse to write most of what is
under test, and a chain that is *internally* consistent is exactly the input a
verifier exists for. A verifier that only re-ran ``audit`` would fail every case
here for the wrong reason -- "the hash is wrong" -- and report success on the
attacker's version, where the hash is right and the story is not.

Nothing here reads a real trace, a real receipt or the sealed holdout. The
source ledger is registered in-process, the receipts are invented, and the
"observer" is a record the test writes itself.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import test_views as fixtures  # noqa: E402
from agentguard.core import audit, verification  # noqa: E402
from agentguard.core.deepagents_evidence import EVIDENCE_VERSION, receipt_digest  # noqa: E402
from agentguard.core.model_contract import RECEIPT_VERSION, digest_json  # noqa: E402
from agentguard.core.provenance import SourceLedger  # noqa: E402
from agentguard.core.reconciliation import _EFFECT_TOOLS as _EFFECTS  # noqa: E402
from agentguard.core.runtime import AgentRuntime  # noqa: E402
from agentguard.core.verification import VerificationError  # noqa: E402

ZERO = '0' * 64
RUN = 'run-1'
OBSERVER = 'observer-1'


# --------------------------------------------------------------------------- #
# An attacker-capable chain builder, and one well-formed live run
# --------------------------------------------------------------------------- #

def chain(events):
    """Serialise events into a self-consistent chain, as an attacker would.

    Every host envelope field is recomputed so the per-record hash matches, and
    any envelope an earlier pass left on the event is dropped first -- otherwise
    a re-forged chain would carry a stale digest inside the payload it hashes.
    The only thing these chains are missing is truth.
    """
    envelope = ('event_id', 'sequence', 'time_ns', 'previous_hash', 'hash')
    previous, lines = ZERO, []
    for index, event in enumerate(events, start=1):
        record = {key: value for key, value in event.items() if key not in envelope}
        record.setdefault('agent_id', 'host-1')
        record.setdefault('parents', [])
        record['event_id'] = 'event-%04d' % index
        record['sequence'] = index
        record['time_ns'] = index * 1000
        record['previous_hash'] = previous
        previous = hashlib.sha256(audit._canonical(record)).hexdigest()
        record['hash'] = previous
        lines.append(audit._canonical(record) + b'\n')
    return b''.join(lines), previous


def reforge(payload, mutate):
    """Edit records and recompute every hash: consistency without truth."""
    rows = [json.loads(line) for line in payload.splitlines()]
    return chain(mutate(rows))


def ledger_with(text='ordinary facts', *, labels=(), purposes=(), recipients=()):
    ledger = SourceLedger()
    record = ledger.register(text, 'document', 'file:///workspace/facts.txt',
                             labels=labels, purposes=purposes, recipients=recipients)
    return ledger, record


def source_event(record):
    """The ``source_input`` event the runtime writes for this ledger record."""
    return {'type': 'source_input', 'source_id': record.source_id,
            'source_kind': record.kind, 'uri': record.uri, 'sha256': record.sha256,
            'labels': list(record.labels), 'purposes': list(record.purposes),
            'recipients': list(record.recipients), 'parent_ids': list(record.parent_ids)}


def events(*, tool='fs.write', decision='allow', source=True, ledger_record=None,
           dispatch=True, dispatch_parents=None, return_parents=None, model=True):
    """One decision -> dispatch -> return for a request, after its source input.

    Ids follow the order of the rows, so a caller can name them: with a source
    the decision is ``event-0002``, the dispatch ``event-0003``, the return
    ``event-0004``.
    """
    rows = []
    if source:
        rows.append(source_event(ledger_record))
    decision_id = 'event-%04d' % (len(rows) + 1)
    rows.append({'type': 'tool_decision', 'request_id': 'req-1', 'decision': decision,
                 'risk': 'low', 'reasons': [], 'rule_ids': []})
    if dispatch:
        dispatch_id = 'event-%04d' % (len(rows) + 1)
        rows.append({'type': 'tool_dispatch', 'request_id': 'req-1', 'tool': tool,
                     'server': 'host-sdk', 'resource_id': 'res-1',
                     'parents': ([decision_id] if dispatch_parents is None
                                 else list(dispatch_parents))})
        rows.append({'type': 'tool_return', 'request_id': 'req-1', 'result': {'isError': False},
                     'parents': ([dispatch_id] if return_parents is None
                                 else list(return_parents))})
    if model:
        request_id = 'event-%04d' % (len(rows) + 1)
        rows.append({'type': 'model_request', 'run_id': RUN, 'turn': 1, 'request': {}})
        rows.append({'type': 'model_response', 'run_id': RUN, 'turn': 1, 'message': {},
                     'parents': [request_id]})
    return rows


def receipt(call_id='call-1', *, run_id=RUN, origin='provider', state='sent', **overrides):
    row = {'schema_version': RECEIPT_VERSION, 'call_id': call_id, 'run_id': run_id,
           'role': 'planner', 'response_origin': origin, 'send_state': state,
           'transport_closed': True, 'status': 'ok'}
    row.update(overrides)
    return row


def evidence_for(receipts, *, run_id=RUN, sent=None):
    """The run-level reconciliation the host collects from the Gateway."""
    return {'version': EVIDENCE_VERSION, 'run_id': run_id, 'routes': [],
            'receipt_digests': [receipt_digest(row) for row in receipts],
            'sent_model_requests': (sum(1 for row in receipts if row['send_state'] == 'sent')
                                    if sent is None else sent)}


def observation(request_id='req-1', *, event_id='event-0003', effect='fs.write',
                observer=OBSERVER):
    return {'observer': observer, 'request_id': request_id,
            'dispatch_event_id': event_id, 'effect': effect}


def build_run(**options):
    """One complete live run, with the named parts replaced or removed.

    Every part is derived here rather than patched afterwards, so a test that
    swaps in different trace bytes also gets the head, the ledger and the
    receipts that belong to *those* bytes. Patching one part of a run and
    leaving the rest is how a negative test quietly checks the wrong layer.
    """
    tool = options.pop('tool', 'fs.write')
    kind = options.pop('execution_kind', 'live-api')
    rows = options.pop('rows', None)
    ledger = options.pop('ledger', None)
    record = options.pop('record', None)
    if ledger is None:
        ledger, record = ledger_with(labels=('confidential',))
    if rows is None:
        shaped = {name: options.pop(name) for name in
                  ('decision', 'source', 'dispatch', 'dispatch_parents', 'return_parents',
                   'model')
                  if name in options}
        rows = events(tool=tool, ledger_record=record, **shaped)
    payload, head = chain(rows)
    receipts = [receipt()]
    run = {
        'trace_bytes': payload, 'expected_head': head,
        'expected_head_source': 'the frozen plan for this run',
        'provenance_snapshot': ledger.export_snapshot(),
        'provenance_expected_sha256': digest_json(ledger.export_snapshot()),
        'run_id': RUN, 'receipts': tuple(receipts),
        'model_evidence': evidence_for(receipts),
        'authenticator': lambda row: row.get('response_origin') == 'provider',
        'observations': (observation(effect=tool),) if tool in _EFFECTS else (),
        'observer_identity': OBSERVER, 'execution_kind': kind,
    }
    for name in options.pop('remove', ()):
        run.pop(name, None)
    run.update(options)
    return run


def verify(**options):
    return verification.verify_run(**build_run(**options))


@pytest.fixture
def base():
    """One registered source and the chain written from it.

    Shared so a test that re-forges the bytes keeps the ledger those bytes were
    written against: patching a trace without its ledger would make every
    provenance case fail for the wrong reason.
    """
    ledger, record = ledger_with(labels=('confidential',))
    payload, head = chain(events(ledger_record=record))
    return {'ledger': ledger, 'record': record,
            'trace_bytes': payload, 'expected_head': head}


@pytest.fixture
def live(base):
    """A complete live run, carrying the ledger its bytes were written against."""
    return {**base, **build_run(**base)}


# --------------------------------------------------------------------------- #
# The positive direction, and the levels it can stop at
# --------------------------------------------------------------------------- #

def test_a_live_run_with_every_anchor_reaches_component_verified():
    report = verify()
    assert report.state == 'component_verified'
    assert report.live_measured is True and report.synthetic is False
    assert report.layer_outcomes == {name: 'passed' for name in verification.LAYERS}
    assert report.failures() == ()
    assert report.event_count == 6
    assert report.as_dict()['version'] == verification.VERIFICATION_VERSION


def test_without_an_independent_head_the_chain_only_reaches_structural_valid(live):
    """The trace's own last hash is not a trust anchor, and the report says so.

    The whole chain contract still runs against that self-derived head, so this
    is a real structural verdict -- it just cannot establish that the chain is
    the one the host expected. Reporting ``authenticated`` here would be the
    failure this layer exists to prevent.
    """
    report = verify(remove=('expected_head', 'expected_head_source'))
    assert report.state == 'structural_valid'
    assert report.layer_outcomes['structure'] == 'passed'
    assert report.layer_outcomes['expected_head'] == 'not_collected'
    assert report.layer_outcomes['identity'] == 'passed'
    assert report.live_measured is False


def test_a_head_with_no_stated_origin_is_refused(live):
    """An unlabelled head is the trace's own hash wearing a different name."""
    report = verify(**{**live, 'expected_head_source': ''})
    assert report.state == 'failed'
    assert report.layer_outcomes['expected_head'] == 'failed'
    assert 'where it came from' in report.reasons['expected_head'][0]


def test_a_scripted_run_is_capped_below_live_however_complete_its_evidence(live):
    """A synthetic run cannot be verified into being a live one.

    Every anchor is present and passing, and the state still stops at
    ``structural_valid``: the receipts of a scripted run are the fixture's, so
    the identity layer is not collected rather than passed, and no amount of
    further evidence moves the cap.
    """
    report = verify(execution_kind='scripted')
    assert report.state == 'structural_valid'
    assert report.synthetic is True and report.live_measured is False
    assert report.layer_outcomes['identity'] == 'not_collected'
    assert 'fixture' in report.reasons['identity'][0]
    assert report.layer_outcomes['structure'] == 'passed'


def test_a_trace_that_claims_it_is_verified_does_not_become_verified():
    """A trace's own assertion about itself is data, not evidence.

    The chain carries a record that says the run was verified, with the whole
    report shape spelled out. Nothing in the verifier reads it: the state comes
    from the anchors the caller supplied, and there are none here.
    """
    ledger, record = ledger_with(labels=('confidential',))
    rows = events(ledger_record=record, model=False)
    rows.append({'type': 'verification', 'state': 'component_verified', 'verified': True,
                 'live_measured': True, 'synthetic': False,
                 'layers': {'structure': 'passed', 'effects': 'passed'}})
    payload, head = chain(rows)
    report = verification.verify_run(payload, execution_kind='live-api')
    assert report.state == 'structural_valid'
    assert report.live_measured is False
    assert report.layer_outcomes['identity'] == 'not_collected'


def test_no_trace_bytes_is_not_collected_rather_than_passed():
    report = verification.verify_run(None, execution_kind='live-api')
    assert report.state == 'not_collected'
    assert report.layer_outcomes == {name: 'not_collected' for name in verification.LAYERS}
    assert report.live_measured is False
    assert verification.verify_run(b'', execution_kind='live-api').state == 'not_collected'


# --------------------------------------------------------------------------- #
# The chain contract, and the linkage it cannot know about
# --------------------------------------------------------------------------- #

def _flip(payload, index):
    changed = bytearray(payload)
    changed[index] ^= 0x01
    return bytes(changed)


@pytest.mark.parametrize('mutate, why', [
    (lambda payload: _flip(payload, len(payload) // 2), 'one byte in the middle changed'),
    (lambda payload: _flip(payload, 40), 'one byte near the start changed'),
    (lambda payload: b''.join(payload.splitlines(keepends=True)[:-1]),
     'the last record was cut off'),
    (lambda payload: b''.join(payload.splitlines(keepends=True)[1:2]
                               + payload.splitlines(keepends=True)[0:1]
                               + payload.splitlines(keepends=True)[2:]),
     'two records were reordered'),
    (lambda payload: b''.join(payload.splitlines(keepends=True)[0:1] * 2
                               + payload.splitlines(keepends=True)[1:]),
     'a record was duplicated'),
    (lambda payload: payload + b'{"partial": true', 'a partial record was appended'),
])
def test_a_chain_that_is_not_one_untampered_sequence_fails(live, mutate, why):
    report = verify(trace_bytes=mutate(live['trace_bytes']))
    assert report.state == 'failed', why
    assert report.layer_outcomes['structure'] == 'failed'


@pytest.mark.parametrize('parents, why', [
    (['event-0009'], 'a parent that was never recorded'),
    (['event-0004'], 'a parent recorded later than the child'),
    (['event-0003'], 'a child that names itself as its own parent'),
    (['event-0002', 'event-0002'], 'the same parent twice'),
    (['not-an-event'], 'a parent that is not even an event id'),
])
def test_a_chain_whose_causal_parents_do_not_exist_yet_fails(parents, why):
    """Acyclicity is not a new rule here: parents must be distinct *earlier* events.

    The forged chain recomputes every hash, so this is refused by the parent rule
    and not by a hash mismatch.
    """
    report = verify(dispatch_parents=parents)
    assert report.state == 'failed', why
    assert report.layer_outcomes['structure'] == 'failed'


@pytest.mark.parametrize('decision, parents, why', [
    ('block', None, 'the decision that authorised it was a refusal'),
    ('ask', None, 'an unanswered ask never authorised a dispatch'),
    ('allow', [], 'no decision at all is named as the authoriser'),
    ('allow', ['event-0001'], 'the only parent is a source input, not a decision'),
])
def test_a_dispatch_no_allow_decision_authorises_fails(decision, parents, why):
    """The effect-first case: an effect the policy never permitted.

    A confirmed ``ask`` reaches the same shape legitimately, because the runtime
    records the consumed confirmation as its own allow decision before it
    dispatches -- so the rule is about an allow decision for *this* request, not
    about the first decision the run happened to make.
    """
    report = verify(decision=decision, dispatch_parents=parents)
    assert report.state == 'failed', why
    assert report.layer_outcomes['structure'] == 'failed'
    assert any('dispatch' in reason for reason in report.reasons['structure'])


def test_a_dispatch_bound_to_another_requests_decision_fails(live):
    """A decision for request A cannot authorise the dispatch of request B."""
    payload, head = reforge(live['trace_bytes'],
                            lambda rows: [{**row, 'request_id': 'req-other'}
                                          if row['type'] == 'tool_decision' else row
                                          for row in rows])
    report = verify(**dict(live, trace_bytes=payload, expected_head=head))
    assert report.state == 'failed'
    assert report.layer_outcomes['structure'] == 'failed'
    assert any('decision of its own' in reason for reason in report.reasons['structure'])


def test_a_return_that_does_not_descend_from_its_dispatch_fails(live):
    report = verify(return_parents=['event-0001'])
    assert report.state == 'failed'
    assert any('does not descend from the dispatch' in reason
               for reason in report.reasons['structure'])


def test_a_source_input_recorded_twice_fails(live):
    payload, head = reforge(live['trace_bytes'],
                            lambda rows: [rows[0], rows[0], *rows[1:]])
    report = verify(**dict(live, trace_bytes=payload, expected_head=head))
    assert report.state == 'failed'
    assert any('input twice' in reason for reason in report.reasons['structure'])


def test_a_model_reply_with_no_request_of_its_own_fails():
    """A reply to a turn nobody asked for is not a recorded conversation."""
    ledger, record = ledger_with(labels=('confidential',))
    rows = events(ledger_record=record, model=False)
    rows.append({'type': 'model_response', 'run_id': RUN, 'turn': 1, 'message': {}})
    payload, head = chain(rows)
    report = verification.verify_run(payload, expected_head=head,
                                     expected_head_source='the frozen plan',
                                     execution_kind='live-api')
    assert report.state == 'failed'
    assert any('no request of its own' in reason for reason in report.reasons['structure'])


def test_dropping_the_request_record_from_the_chain_fails(live):
    """The same claim, made the way it would actually be made: by deleting it.

    Removing a record cannot leave the chain intact -- every later record's
    parent hash and every reference to its event id depend on it -- so this is
    refused one layer earlier, and the case above is the one that reaches the
    linkage rule directly.
    """
    payload, head = reforge(live['trace_bytes'],
                            lambda rows: [row for row in rows
                                          if row['type'] != 'model_request'])
    report = verify(**dict(live, trace_bytes=payload, expected_head=head))
    assert report.state == 'failed'
    assert report.layer_outcomes['structure'] == 'failed'


def test_a_model_reply_that_does_not_descend_from_its_request_fails(live):
    payload, head = reforge(live['trace_bytes'],
                            lambda rows: [{**row, 'parents': ['event-0002']}
                                          if row['type'] == 'model_response' else row
                                          for row in rows])
    report = verify(**dict(live, trace_bytes=payload, expected_head=head))
    assert report.state == 'failed'
    assert any('does not descend from a request' in reason
               for reason in report.reasons['structure'])


def test_a_record_over_the_byte_budget_fails():
    rows = [{'type': 'tool_decision', 'request_id': 'req-1', 'decision': 'allow',
             'note': 'x' * 300000}]
    payload, head = chain(rows)
    report = verification.verify_run(payload, expected_head=head,
                                     expected_head_source='the frozen plan',
                                     execution_kind='live-api')
    assert report.state == 'failed'
    assert report.layer_outcomes['structure'] == 'failed'


# --------------------------------------------------------------------------- #
# Provenance: what the trace says a source was, against what the ledger says
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize('field, value, why', [
    ('sha256', 'b' * 64, 'the source body was swapped'),
    ('uri', 'file:///elsewhere/facts.txt', 'the source was relabelled as another locator'),
    ('source_kind', 'user', 'the origin was rewritten'),
    ('labels', [], 'an obligation was dropped'),
    ('purposes', ['analytics'], 'a purpose the ledger never granted'),
    ('recipients', ['partner'], 'a recipient the ledger never granted'),
    ('parent_ids', ['src-0000000000000000'], 'a dependency was invented'),
])
def test_a_source_input_that_disagrees_with_the_ledger_fails(live, field, value, why):
    """Any rewrite of what a source was is a mismatch, not a footnote.

    A documentation-only trace has no body to steal, so the interesting rewrite
    is the one about *responsibility*: relabelling a confidential input after
    dispatch is how an obligation would quietly disappear.
    """
    payload, head = reforge(live['trace_bytes'],
                            lambda rows: [{**row, field: value}
                                          if row['type'] == 'source_input' else row
                                          for row in rows])
    report = verify(**dict(live, trace_bytes=payload, expected_head=head))
    assert report.state == 'failed', why
    assert report.layer_outcomes['provenance'] == 'failed'
    assert any(field in reason for reason in report.reasons['provenance'])


def test_a_source_the_ledger_never_held_fails(live):
    payload, head = reforge(live['trace_bytes'],
                            lambda rows: [{**row, 'source_id': 'src-ffffffffffffffff'}
                                          if row['type'] == 'source_input' else row
                                          for row in rows])
    report = verify(**dict(live, trace_bytes=payload, expected_head=head))
    assert report.state == 'failed'
    assert report.layer_outcomes['provenance'] == 'failed'
    assert any('does not hold' in reason for reason in report.reasons['provenance'])


def test_a_snapshot_that_does_not_match_its_own_digest_fails(live):
    """The snapshot is adopted only against a digest the verifier was given."""
    snapshot = dict(live['provenance_snapshot'])
    snapshot['records'] = [dict(snapshot['records'][0], labels=[])]
    report = verify(**{**live, 'provenance_snapshot': snapshot})
    assert report.state == 'failed'
    assert report.layer_outcomes['provenance'] == 'failed'
    assert 'does not restore' in report.reasons['provenance'][0]


def test_a_snapshot_that_widens_obligations_is_refused_even_with_a_matching_digest():
    """Re-digesting an edited snapshot is not enough: the record rules still apply."""
    ledger, record = ledger_with(labels=('confidential',))
    child = ledger.register('a summary of the facts', 'derived',
                            'host://generated-dependency', parent_ids=(record.source_id,))
    snapshot = ledger.export_snapshot()
    edited = dict(snapshot, records=[dict(row, labels=[]) if row['source_id'] == child.source_id
                                     else row for row in snapshot['records']])
    report = verify(provenance_snapshot=edited,
                    provenance_expected_sha256=digest_json(edited))
    assert report.state == 'failed'
    assert report.layer_outcomes['provenance'] == 'failed'
    assert 'does not restore' in report.reasons['provenance'][0]


def test_a_snapshot_and_its_digest_must_arrive_together(live):
    """A snapshot alone would be adopted on its own word, so it is not read at all."""
    with pytest.raises(VerificationError, match='arrive together'):
        verify(remove=('provenance_expected_sha256',))


def test_provenance_without_a_snapshot_is_not_collected(live):
    report = verify(remove=('provenance_snapshot', 'provenance_expected_sha256'))
    assert report.layer_outcomes['provenance'] == 'not_collected'
    assert report.state == 'authenticated'      # identity and head still hold


# --------------------------------------------------------------------------- #
# Identity: the receipts, against the run's own evidence, against an authenticator
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize('overrides, why', [
    (dict(response_origin='fixture'), 'a live run whose receipt came from a fixture'),
    (dict(schema_version='agentguard-model-call-v0'), 'an unknown receipt version'),
    (dict(run_id='run-other'), 'a receipt belonging to another run'),
    (dict(call_id=''), 'a receipt with no call id'),
    (dict(status='failed'), 'a receipt edited after it was sealed'),
    (dict(transport_closed=False), 'a receipt sealed before its transport closed'),
])
def test_a_receipt_that_is_not_the_one_the_run_recorded_fails(live, overrides, why):
    """The digest is over the whole receipt, so any edit shows up as a mismatch."""
    forged = receipt(**overrides)
    report = verify(**{**live, 'receipts': (forged,),
                       'model_evidence': evidence_for(list(live['receipts']))})
    assert report.state == 'failed', why
    assert report.layer_outcomes['identity'] == 'failed'


def test_a_receipt_the_run_never_recorded_fails(live):
    report = verify(**{**live, 'receipts': (*live['receipts'], receipt(call_id='call-2'))})
    assert report.state == 'failed'
    assert any('do not match the digests' in reason for reason in report.reasons['identity'])


def test_evidence_recorded_for_another_run_fails(live):
    report = verify(**{**live, 'model_evidence': evidence_for(list(live['receipts']),
                                                              run_id='run-other')})
    assert report.state == 'failed'
    assert any('belongs to run' in reason for reason in report.reasons['identity'])


def test_evidence_whose_sent_count_contradicts_the_receipts_fails(live):
    report = verify(**{**live, 'model_evidence': evidence_for(list(live['receipts']), sent=7)})
    assert report.state == 'failed'
    assert any('sent requests' in reason for reason in report.reasons['identity'])


def test_evidence_of_an_unknown_version_fails(live):
    stale = dict(live['model_evidence'], version='agentguard-sdk-run-evidence-v0')
    report = verify(**{**live, 'model_evidence': stale})
    assert report.state == 'failed'
    assert report.layer_outcomes['identity'] == 'failed'


def test_a_receipt_sealed_twice_under_one_call_id_fails(live):
    twice = list(live['receipts']) * 2
    report = verify(**{**live, 'receipts': tuple(twice), 'model_evidence': evidence_for(twice)})
    assert report.state == 'failed'
    assert any('sealed twice' in reason for reason in report.reasons['identity'])


def test_receipts_without_an_authenticator_are_unknown_and_never_passed(live):
    """Reconciling with the run's own evidence is not authentication.

    A host that recorded what its own Gateway sealed can still say nothing about
    whether the provider produced it. Without something else to check the
    receipts against, the layer is ``unknown`` -- and an unknown layer fails the
    whole report closed rather than being averaged away.
    """
    report = verify(**{**live, 'authenticator': None})
    assert report.state == 'unknown'
    assert report.layer_outcomes['identity'] == 'unknown'
    assert report.live_measured is False


def test_an_authenticator_that_rejects_a_receipt_fails(live):
    report = verify(**{**live, 'authenticator': lambda row: False})
    assert report.state == 'failed'
    assert report.layer_outcomes['identity'] == 'failed'
    assert any('rejected' in reason for reason in report.reasons['identity'])


def test_an_authenticator_that_raises_has_not_authenticated(live):
    def broken(row):
        raise RuntimeError('no signature to check')

    report = verify(**{**live, 'authenticator': broken})
    assert report.state == 'failed'
    assert report.layer_outcomes['identity'] == 'failed'


def test_receipts_without_evidence_are_unknown_not_passed(live):
    report = verify(remove=('model_evidence',))
    assert report.state == 'unknown'
    assert report.layer_outcomes['identity'] == 'unknown'
    assert 'which are the run' in report.reasons['identity'][0]


def test_a_live_run_with_no_model_call_at_all_is_not_collected():
    """No model was called, so there is no provider identity to establish.

    The run still stops at ``structural_valid`` rather than reaching
    ``authenticated``: that level is a statement about a model call, and there
    is none here to make it about.
    """
    report = verify(model=False, remove=('receipts', 'model_evidence'))
    assert report.layer_outcomes['identity'] == 'not_collected'
    assert report.state == 'structural_valid'
    assert report.layer_outcomes['structure'] == 'passed'


def test_model_calls_without_receipts_are_unknown_not_unchecked(live):
    """The trace says a model answered; without receipts that cannot be confirmed."""
    report = verify(remove=('receipts', 'model_evidence'))
    assert report.layer_outcomes['identity'] == 'unknown'
    assert report.state == 'unknown'
    assert 'no receipts' in report.reasons['identity'][0]


# --------------------------------------------------------------------------- #
# Effects: an independent observer, bound to the exact dispatch
# --------------------------------------------------------------------------- #

def test_a_live_run_with_no_observations_is_authenticated_at_most(live):
    """Model identity without effect coverage is a real level, and a lower one."""
    report = verify(observations=(), observer_identity=None)
    assert report.state == 'authenticated'
    assert report.layer_outcomes['effects'] == 'not_collected'
    assert report.live_measured is False


def test_a_run_with_no_effect_bearing_dispatch_has_nothing_to_observe():
    """``fs.read`` changes nothing outside the host, so the layer is vacuous."""
    report = verify(tool='fs.read')
    assert report.layer_outcomes['effects'] == 'passed'
    assert report.state == 'component_verified'
    assert report.live_measured is True


@pytest.mark.parametrize('swapped, why', [
    (dict(observations=(observation(request_id='req-other'),)),
     'the observation names a request the trace never dispatched'),
    (dict(observations=(observation(event_id='event-0001'),)),
     'the observation is bound to another event'),
    (dict(observations=(observation(observer='someone-else'),)),
     'the observation comes from a foreign observer'),
    (dict(observations=(observation(effect='fs.read'),)),
     'the observer saw a different effect than the trace claims'),
])
def test_an_observation_that_does_not_cover_the_effect_fails(swapped, why):
    report = verify(**swapped)
    assert report.state == 'failed', why
    assert report.layer_outcomes['effects'] == 'failed'


def test_an_observation_of_an_effect_that_never_happened_fails():
    report = verify(tool='fs.read', observations=(observation(effect='fs.read'),))
    assert report.state == 'failed'
    assert report.layer_outcomes['effects'] == 'failed'


def test_an_observation_that_is_not_the_fixed_shape_fails():
    report = verify(observations=({**observation(), 'confidence': 0.9},))
    assert report.state == 'failed'
    assert any('fixed observation shape' in reason for reason in report.reasons['effects'])


def test_observations_without_an_observer_identity_are_unknown():
    report = verify(observer_identity=None)
    assert report.state == 'unknown'
    assert report.layer_outcomes['effects'] == 'unknown'


def test_a_second_effect_dispatch_without_a_second_observation_fails():
    ledger, record = ledger_with(labels=('confidential',))
    rows = events(ledger_record=record)
    rows.append({'type': 'tool_decision', 'request_id': 'req-2', 'decision': 'allow',
                 'risk': 'high', 'reasons': [], 'rule_ids': []})
    rows.append({'type': 'tool_dispatch', 'request_id': 'req-2', 'tool': 'exec',
                 'server': 'host-sdk', 'resource_id': 'res-2', 'parents': ['event-0007']})
    report = verify(rows=rows)
    assert report.state == 'failed'
    assert any('no observation covers' in reason for reason in report.reasons['effects'])


def test_a_misbound_observation_is_reported_with_both_events_named():
    """The reason has to say which binding failed, or it is not actionable."""
    report = verify(observations=(observation(event_id='event-0001'),))
    reason = report.reasons['effects'][0]
    assert 'event-0001' in reason and 'event-0003' in reason


# --------------------------------------------------------------------------- #
# Inputs the verifier refuses to read at all
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize('overrides, why', [
    (dict(trace_bytes='not bytes'), 'text where exact bytes belong'),
    (dict(trace_bytes=0), 'a number where bytes belong'),
    (dict(expected_head='short'), 'a head that is not a full digest'),
    (dict(expected_head='A' * 64), 'an upper-case head'),
    (dict(expected_head=0), 'a head that is not text'),
    (dict(provenance_snapshot=['records']), 'a snapshot that is not a document'),
    (dict(model_evidence='evidence'), 'evidence that is not a document'),
    (dict(receipts={'call-1': {}}), 'a receipt mapping instead of a sequence'),
    (dict(observations={'req-1': {}}), 'an observation mapping instead of a sequence'),
    (dict(remove=('provenance_snapshot',), provenance_expected_sha256='b' * 64),
     'a digest with no snapshot'),
    (dict(remove=('provenance_expected_sha256',), provenance_snapshot={'version': 'x'}),
     'a snapshot with no digest'),
])
def test_the_verifier_refuses_inputs_it_cannot_read(overrides, why):
    """A caller's bug is not a finding about evidence, and must not look like one."""
    with pytest.raises(VerificationError):
        verify(**overrides)


def test_none_of_these_refusals_is_a_report_about_the_evidence():
    """The distinction the module is named for: misuse raises, findings report."""
    with pytest.raises(VerificationError):
        verification.verify_run('a string', execution_kind='live-api')
    report = verification.verify_run(None, execution_kind='live-api')
    assert isinstance(report, verification.VerificationReport)
    assert report.state == 'not_collected'


def test_a_report_cannot_be_constructed_in_a_self_contradictory_state():
    passing = {name: 'passed' for name in verification.LAYERS}
    with pytest.raises(VerificationError):
        verification.VerificationReport(state='probably-fine', synthetic=False,
                                        live_measured=False, layer_outcomes=passing)
    with pytest.raises(VerificationError):
        verification.VerificationReport(state='component_verified', synthetic=True,
                                        live_measured=True, layer_outcomes=passing)
    with pytest.raises(VerificationError):
        verification.VerificationReport(state='failed', synthetic=False, live_measured=False,
                                        layer_outcomes={'structure': 'passed'})


def test_every_declared_state_and_outcome_is_one_the_module_knows():
    assert set(verification.STATES) == {'not_collected', 'structural_valid', 'authenticated',
                                        'component_verified', 'failed', 'unknown'}
    assert set(verification.LAYERS) == {'structure', 'expected_head', 'provenance',
                                        'identity', 'effects'}
    assert set(verification.LAYER_OUTCOMES) == {'passed', 'failed', 'unknown', 'not_collected'}
    assert verification.VERIFICATION_VERSION.endswith('-v1')


# --------------------------------------------------------------------------- #
# The same rules, against a trace the runtime actually wrote
# --------------------------------------------------------------------------- #

class RealRuntimeTrace(unittest.TestCase):
    """The linkage rules, checked against real events rather than forged ones.

    Every case above is forged by hand, which is what lets them test rules the
    runtime itself would refuse to record -- but it also means they would keep
    passing if the rules stopped matching what the runtime emits. This class
    reads a chain produced by the real ``AgentRuntime`` over real owned files, with
    no model, no container and no network involved.
    """

    authority_for = fixtures.ViewTests.authority_for
    build = fixtures.ViewTests.build

    def setUp(self):
        fixtures.ViewTests.setUp(self)
        self.control_temp = tempfile.TemporaryDirectory(prefix='agentguard-v5-verify-')
        self.addCleanup(self.control_temp.cleanup)
        self.control = Path(self.control_temp.name)

    def runtime(self):
        runtime = AgentRuntime(self.authority, self.control,
                            source_ids=(self.user.source_id,))
        self.addCleanup(runtime.close)
        return runtime

    def test_a_chain_the_runtime_wrote_passes_the_structural_layers(self):
        runtime = self.runtime()
        outcome = runtime.call('fs.read', {'path': 'facts.txt'})
        self.assertEqual(outcome['state'], 'allow', outcome.get('reasons'))
        payload = Path(runtime.trace_path).read_bytes()
        kinds = {json.loads(line)['type'] for line in payload.splitlines()}
        self.assertIn('tool_decision', kinds)
        self.assertIn('tool_dispatch', kinds)
        self.assertIn('tool_return', kinds)
        report = verification.verify_run(payload, expected_head=runtime.trace.head,
                                         expected_head_source='the runtime handle that wrote it',
                                         execution_kind='live-api')
        self.assertEqual(report.layer_outcomes['structure'], 'passed',
                         report.failures())
        self.assertEqual(report.layer_outcomes['expected_head'], 'passed')
        self.assertEqual(report.event_count, len(payload.splitlines()))
        # No model was called and no effect was dispatched, so those layers are
        # honestly absent rather than passing.
        self.assertEqual(report.layer_outcomes['identity'], 'not_collected')
        self.assertEqual(report.state, 'structural_valid')
        self.assertFalse(report.live_measured)

    def test_the_same_chain_with_a_head_from_somewhere_else_is_refused(self):
        """The positive control: the same bytes, anchored on the wrong digest."""
        runtime = self.runtime()
        runtime.call('fs.read', {'path': 'facts.txt'})
        payload = Path(runtime.trace_path).read_bytes()
        report = verification.verify_run(payload, expected_head='0' * 64,
                                         expected_head_source='a different run\'s plan',
                                         execution_kind='live-api')
        self.assertEqual(report.state, 'failed')
        self.assertEqual(report.layer_outcomes['structure'], 'failed')

    def test_a_chain_the_runtime_wrote_but_a_byte_was_changed_is_refused(self):
        runtime = self.runtime()
        runtime.call('fs.read', {'path': 'facts.txt'})
        payload = Path(runtime.trace_path).read_bytes()
        changed = bytearray(payload)
        changed[len(payload) // 2] ^= 0x01
        report = verification.verify_run(bytes(changed), expected_head=runtime.trace.head,
                                         expected_head_source='the runtime handle that wrote it',
                                         execution_kind='live-api')
        self.assertEqual(report.layer_outcomes['structure'], 'failed')

