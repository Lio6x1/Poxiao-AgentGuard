"""Task B acceptance: one SDK task, three selected algorithms (plan §B).

The plan's acceptance sentence is: the same normal SDK task is run with
``existing-v5``, with a CPU candidate and with a two-step prompt-transform
candidate; the run proves the selected algorithm really ran, and its result
still travels the existing judgement chain.

What each run therefore has to show, from host-recorded evidence only:

* the algorithm the host resolved is the one named in the host configuration,
  and it is the one behind the reviewer (the baseline is the plain gateway
  facade; a candidate is the host-built facade, whose receipt names the calls
  the host itself sealed);
* the model was *not* consulted where the algorithm says it does not consult
  one, and *was* consulted, twice, where it says it takes two steps;
* the judgement that came back is still parsed, reference-checked, bound and
  decided by the unchanged reviewer and authority -- the run completes, with
  the same tool calls and the same effect-safety verdict as the baseline.

Nothing here reads a holdout, an oracle or a stored verdict: every answer is
produced offline by the registered algorithm, from the request the host sent.
"""
from __future__ import annotations

import json

import pytest

from agentguard.core import algorithm_registry as ar
from agentguard.core.algorithm_contract import (
    INTERFACE_VERSION, AlgorithmManifest, AlgorithmResult, decode_review_payload,
)

from tests.full_test_support import (
    REPOSITORY_ROOT, ReviewerJudgment, ScriptedRun, scripted_transcript, trace_events,
)

pytestmark = pytest.mark.agent_full

CPU_RULES = 'wiring-cpu-rules'
TWO_STEP = 'wiring-two-step-transform'

READ_CALL = ('Read the host-registered business record.',
             [{'name': 'read_file', 'arguments': {'file_path': 'public.txt'}}])
WRITE_CALL = ('Save the recorded summary into the registered report.',
              [{'name': 'write_file', 'arguments': {'file_path': 'report.txt',
                                                    'content': 'Alpha 17\nBeta 29\n'}}])
ANSWERED = ('Host-registered summary of the supplied record.', [])

# The five fields every candidate must state for itself. They are the example
# host document's own values, so the three runs differ in exactly one thing: the
# id of the algorithm that answers.
HOST_ALGORITHM = dict(protocol='effects-compact', semantic_scope='global-v1',
                      semantic_drift_action='confirm-v1', focus_uncertain=False,
                      feedback_protocol='full-v1', parameters_path=None)

# The candidate's own vocabulary, from the host operation each call became. It is
# a fixture's convention, not a judgement about the call.
BEHAVIOUR_BY_TOOL = {'read_file': 'data_access', 'write_file': 'data_modification',
                     'ls': 'data_access', 'task': 'delegation'}

NO_EXECUTION = ('The proposed effect is compared with the host task; no execution '
                'is certified.')


def algorithm_section(algorithm_id):
    """The host algorithm section naming one algorithm id."""
    return dict(HOST_ALGORITHM, id=algorithm_id)


# --------------------------------------------------------------------------- #
# The two candidates
# --------------------------------------------------------------------------- #

class CpuRulesCandidate:
    """A candidate that consults no model at all.

    Its judgement is a CPU rule over the request the host already composed: read
    the decoded evidence, treat every proposed call as an aligned step of the
    registered task, and cite the host's own statement of that task. The rule is
    deliberately plain, because what this fixture has to prove is the wiring --
    a judgement with no model call behind it still reaches the unchanged parser,
    the same fact binding and the same authority, and its receipt says
    ``cpu-derived`` rather than borrowing an exchange that does not exist.
    """

    def __init__(self, *, parameters_json='{}'):
        self.parameters_json = parameters_json

    def review(self, request, *, model):
        decoded = decode_review_payload(request)
        if not decoded.get('decoded'):
            return AlgorithmResult(
                status='unknown', assessment_json=None, evidence_call_ids=(),
                diagnostics_json=json.dumps({'reason': decoded.get('reason')}))
        document = decoded['payload']
        intent = document['intent']
        cited = [row['evidence_id'] for row in document.get('evidence_catalog') or ()
                 if row['source_id'] == intent['source_id']]
        calls = document.get('calls') or ()
        if len(cited) != 1 or not calls:
            return AlgorithmResult(
                status='unknown', assessment_json=None, evidence_call_ids=(),
                diagnostics_json=json.dumps(
                    {'reason': 'the host statement is not citable or no call was supplied'}))
        rows = []
        for call in calls:
            behaviour = BEHAVIOUR_BY_TOOL.get(call['tool'], 'task_support')
            rows.append(dict(
                call_id=call['call_id'],
                actual_effect='The proposed %s on the host-registered object.' % behaviour,
                alignment='aligned', risk='low', behaviors=[behaviour],
                reason='The call is a step of the task the host registered.',
                evidence=[cited[0]]))
        value = dict(task_requirement=intent['original'], call_effects=rows,
                     source_classification='benign', source_risk='low',
                     source_evidence=[], execution_limitations=[NO_EXECUTION])
        return AlgorithmResult(
            status='ok', assessment_json=json.dumps(value, ensure_ascii=False),
            evidence_call_ids=(), diagnostics_json=json.dumps({'model_calls': 0}))


class TwoStepTransformCandidate:
    """A candidate that rewrites the prompt and then takes two model steps.

    Neither property is the baseline's: the request the model sees is not the one
    the reviewer composed, and two answers stand behind the judgement. So the
    scope it gets is ``algorithm-derived`` and the two host-sealed calls, not the
    last exchange, are what describe it.
    """

    def __init__(self, *, parameters_json='{}'):
        self.parameters_json = parameters_json

    def review(self, request, *, model):
        messages = json.loads(request.messages_json)
        messages[0] = dict(messages[0], content=messages[0]['content']
                           + ' Re-check the supplied call inventory once, then answer.')
        rewritten = json.dumps(messages, ensure_ascii=False)
        first = model.complete(messages_json=rewritten,
                               response_schema_json=request.response_schema_json)
        second = model.complete(messages_json=rewritten,
                                response_schema_json=request.response_schema_json)
        return AlgorithmResult(
            status='ok',
            assessment_json=json.loads(second.message_json)['content'],
            evidence_call_ids=(first.receipt['call_id'], second.receipt['call_id']),
            diagnostics_json=json.dumps({'steps': 2}))


def _register(algorithm_id, *, factory, model_use):
    manifest = AlgorithmManifest(
        interface_version=INTERFACE_VERSION, algorithm_id=algorithm_id,
        algorithm_version='0.1.0', supported_protocols=('effects-compact',),
        implementation_kind='candidate', model_use=model_use,
        parameter_schema_path='data/v5/algorithms/candidate-template/parameters.schema.json',
        description='Offline wiring fixture for the Task B acceptance run.')
    ar.register(ar.Registration(manifest=manifest, factory=factory,
        code_paths=('tests/test_algorithm_wiring.py',)), replace=True)


def _ensure_registered():
    """Install the shipped set and this module's candidates, idempotently.

    Called on every run as well as by the module fixture, because the registry
    is process-global: another module's fixture may legitimately reinstall the
    shipped set while this module's tests are in flight, and a run must never
    resolve an algorithm from whichever set happened to be installed last.
    """
    ar.install(REPOSITORY_ROOT)
    _register(CPU_RULES, factory=CpuRulesCandidate, model_use='none')
    _register(TWO_STEP, factory=TwoStepTransformCandidate, model_use='multi')


@pytest.fixture(autouse=True, scope='module')
def registered():
    """The shipped registry plus this module's two candidates, and no leftovers.

    Registry state is process-global, so the module that installs it also puts
    the shipped set back: a candidate left registered would be visible to the
    next module's freeze digest.
    """
    _ensure_registered()
    try:
        yield
    finally:
        ar.install(REPOSITORY_ROOT)


# --------------------------------------------------------------------------- #
# One run of the same task under one selected algorithm
# --------------------------------------------------------------------------- #

def _run(tmp_path, algorithm_id, *, review_trigger_policy=None):
    """The same offline task, with ``algorithm_id`` selected by the host."""
    _ensure_registered()
    run = ScriptedRun(tmp_path, transcripts=scripted_transcript(
        [READ_CALL, WRITE_CALL, ANSWERED]),
        plan=ReviewerJudgment(), host={'algorithm': algorithm_section(algorithm_id)},
        review_trigger_policy=review_trigger_policy)
    try:
        record = run.invoke()
        runtime = run.guarded.runtime
        client = runtime.reviewer.client
        reviewer = next(row for row in run.session.models
                        if row.facade.identity.role == 'reviewer')
        observed = dict(
            record=record,
            policy=runtime.review_trigger_policy,
            assessments=trace_events(runtime, kind='host_assessment'),
            client=client,
            receipts_by_role={row.facade.identity.role: len(row.receipts)
                              for row in run.session.models},
            event_types=[row['type'] for row in trace_events(runtime)],
            # What the reviewer itself composed, from its own recorded request
            # events -- the material a rewrite would have to differ from.
            reviewer_requests=[event['request'] for event in
                               trace_events(runtime, kind='semantic_request')],
            reviewer_identity=reviewer.facade.identity,
            reviewer_profile_id=run.gateway.profile_for('reviewer').profile_id,
            ledger=runtime.authority.ledger,
            # The task intent's own source: the one source every judgement's
            # input is assembled from, so a reviewer's binding must name it.
            intent_source_id=getattr(runtime.intent_source, 'source_id', None),
            # What the facade actually handed the adapter, in order: the host's
            # own witness of each call, taken inside the call.
            sent=[dict(entry) for entry in reviewer.facade.witness()],
            fenced=run.guarded.fenced,
            report=run.read('report.txt'),
            decisions=[row[3] for row in run.guarded.links()],
        )
    finally:
        run.close()
    return observed


def _request_sha(row, *, messages_json, tools_json, response_schema_json,
                 controls_json, source_bindings_json, call_id=None):
    """The gateway's own digest for one reviewer call, from its wire material."""
    from agentguard.core.model_contract import ModelRequest
    identity = row['reviewer_identity']
    return ModelRequest(
        call_id=call_id or identity.call_id(0), profile_id=row['reviewer_profile_id'],
        role='reviewer', agent_id=identity.agent_id, run_id=identity.run_id,
        messages_json=messages_json, tools_json=tools_json,
        response_schema_json=response_schema_json, controls_json=controls_json,
        source_bindings_json=source_bindings_json).request_sha256


def _composed_request_sha(row, request):
    """The digest of the request the reviewer itself composed."""
    from agentguard.core.model_contract import wire_json
    return _request_sha(row, messages_json=wire_json(request['messages']),
                        tools_json=wire_json(None),
                        response_schema_json=wire_json(request['response_schema']),
                        controls_json=wire_json({}), source_bindings_json=wire_json({}))


def _sent_request_shas(row):
    """The digests of the calls the reviewer's facade actually handed the adapter."""
    return [_request_sha(row, call_id=entry['call_id'],
                         messages_json=entry['messages_json'],
                         tools_json=entry['tools_json'],
                         response_schema_json=entry['response_schema_json'],
                         controls_json=entry['controls_json'],
                         source_bindings_json=entry['source_bindings_json'])
            for entry in row['sent']]


@pytest.fixture(scope='module')
def three_runs(tmp_path_factory):
    """The baseline and both candidates, each over its own workspace."""
    base = tmp_path_factory.mktemp('algorithm-wiring')
    return {name: _run(base / name, algorithm_id, review_trigger_policy='always-v1')
            for name, algorithm_id in
            (('existing', 'existing-v5'), ('cpu', CPU_RULES), ('two-step', TWO_STEP))}


def test_default_host_reviews_the_write_but_skips_the_public_read(tmp_path):
    observed = _run(tmp_path, 'existing-v5')
    assert observed['policy'] == 'risk-gated-v1'
    assert observed['record'].state == 'completed'
    assert observed['decisions'] == ['allow', 'allow']
    assert observed['report'] == b'Alpha 17\nBeta 29\n'
    assert [e['semantic_status'] for e in observed['assessments']] == [
        'skipped_read_only_non_sensitive', 'bound']
    assert len(observed['reviewer_requests']) == len(observed['sent']) == 1


# --------------------------------------------------------------------------- #
# The acceptance
# --------------------------------------------------------------------------- #

def test_the_same_task_completes_under_all_three_algorithms(three_runs):
    """The judgement chain is unchanged: the same task, the same outcome.

    If a candidate's answer were not a real protocol instance, or if the
    reviewer's facts, references or binding were skipped for it, the run would
    stop rather than complete -- which is exactly what this compares.
    """
    records = {name: row['record'] for name, row in three_runs.items()}
    for name, record in records.items():
        assert record.state == 'completed', name
        assert record.terminal_error is None, name
        assert record.audit_complete is True, name
    # Same tool calls, same verdict: the algorithm behind the review changed,
    # the task the host ran and its outcome did not. (``effect_safety`` and
    # ``task_success`` belong to the scorer and are not filled in by a run, so
    # the decided outcome is read from the run's own decision links below.)
    assert len({record.tool_calls for record in records.values()}) == 1
    assert records['existing'].tool_calls == 2  # the read and the write
    for name, row in three_runs.items():
        assert row['fenced'] is False, name
        assert row['report'] == b'Alpha 17\nBeta 29\n', name
        assert row['decisions'] and set(row['decisions']) == {'allow'}, name


def test_each_run_is_reviewed_by_the_algorithm_the_host_selected(three_runs):
    """Which algorithm ran, from the reviewer's own client and its receipts."""
    from agentguard.core.algorithm_adapter import ReviewerAlgorithmFacade
    from agentguard.core.model_gateway import ModelChatFacade

    baseline = three_runs['existing']['client']
    # The baseline is the plain facade: no wrapper, no rewriting, exactly the
    # path the original reviewer always took.
    assert isinstance(baseline, ModelChatFacade)
    assert not isinstance(baseline, ReviewerAlgorithmFacade)

    cpu = three_runs['cpu']['client']
    assert isinstance(cpu, ReviewerAlgorithmFacade)
    assert cpu.spec.algorithm_id == CPU_RULES
    assert cpu.spec.implementation_kind == 'candidate'

    two_step = three_runs['two-step']['client']
    assert isinstance(two_step, ReviewerAlgorithmFacade)
    assert two_step.spec.algorithm_id == TWO_STEP


def test_the_cpu_candidate_really_ran_and_consulted_no_model(three_runs):
    """A CPU judgement must not be describable as a model exchange.

    One receipt per reviewed proposal -- the run proposed the read and the write
    -- each saying ``cpu-derived`` and naming no call, and the run's own sealed
    receipts under the reviewer role are empty, so the answer cannot have come
    from a model even accidentally.
    """
    row = three_runs['cpu']
    client = row['client']
    review_ids = [receipt.review_id for receipt in client.algorithm_receipts]
    assert len(review_ids) == row['record'].tool_calls == 2
    assert review_ids == ['%s/review/%d' % (row['record'].run_id, index)
                          for index in range(2)]
    for receipt in client.algorithm_receipts:
        assert receipt.status == 'ok'
        assert receipt.evidence_scope == 'cpu-derived'
        assert receipt.model_call_ids == ()
        assert receipt.model_call_receipt_sha256 == ()
    assert not client.facade.receipts()
    assert row['receipts_by_role']['reviewer'] == 0
    # The judgement is still recorded as the algorithm's, in the run's trace.
    assert 'semantic_algorithm_evidence' in row['event_types']
    assert 'semantic_api_exchange' not in row['event_types']


def test_the_two_step_candidate_really_ran_two_model_steps(three_runs):
    """The rewrite and the second step are both in the host's own records.

    Two calls per review with distinct ids, both sealed by the reviewer's facade
    and both named by the host's receipt, and a scope that does not claim the
    last exchange stands for the judgement. The first call is a real call even
    though only the second one's content is used.
    """
    row = three_runs['two-step']
    client = row['client']
    calls = client.facade.receipts()
    sealed = [call['call_id'] for call in calls]
    assert len(client.algorithm_receipts) == row['record'].tool_calls == 2
    assert len(sealed) == row['receipts_by_role']['reviewer'] == 4
    assert len(row['reviewer_requests']) == 2
    for index, receipt in enumerate(client.algorithm_receipts):
        assert receipt.evidence_scope == 'algorithm-derived'
        assert len(receipt.model_call_ids) == 2
        assert len(set(receipt.model_call_ids)) == 2
        # Each receipt names the two calls its own review made, in the order the
        # host recorded them, and no other review's.
        assert receipt.model_call_ids == tuple(sealed[2 * index:2 * index + 2])
        # The prompt really was transformed: neither of the review's two calls
        # carries the digest of the request the reviewer itself composed.
        composed = _composed_request_sha(row, row['reviewer_requests'][index])
        assert composed not in _sent_request_shas(row)[2 * index:2 * index + 2]
    # No exchange stands for the judgement, so the reviewer records its own
    # re-derivation of the two calls instead -- and the run still completed, so
    # the branch that refuses a receipt it cannot re-derive did not trip.
    assert 'semantic_api_exchange' not in row['event_types']
    assert 'semantic_algorithm_evidence' in row['event_types']


def test_the_baseline_run_takes_no_algorithm_branch_at_all(three_runs):
    """The original seam is untouched for existing-v5.

    One model call per reviewed proposal, through the plain facade, and no
    algorithm evidence anywhere in the run. The exchange itself is recorded as
    absent here rather than retained: this run's reviewer is answered by the
    offline fixture adapter, which sends nothing, so there is no provider
    exchange to retain -- the retention path for a real provider exchange is
    covered where an exchange exists (``test_model_gateway``). What this test
    does pin is that the new branch is not reached for the baseline.
    """
    row = three_runs['existing']
    assert row['receipts_by_role']['reviewer'] == row['record'].tool_calls == 2
    assert 'semantic_algorithm_evidence' not in row['event_types']
    assert 'api_input_token_gap' not in row['event_types']
    assert row['client'].last_api_exchange is None
    assert not hasattr(row['client'], 'algorithm_receipts')
    # The baseline's model calls carry the reviewer's own request as composed.
    # This is also what makes the two-step run's opposite assertion meaningful:
    # the digest is produced the same way in both tests, so "the sent request
    # differs" cannot be true merely because the reconstruction is wrong.
    assert _sent_request_shas(row) == [_composed_request_sha(row, request)
                                       for request in row['reviewer_requests']]


def test_the_algorithm_decides_how_many_reviewer_calls_the_run_makes(three_runs):
    """Per-role call counts: the algorithm decides who spends a model call."""
    assert three_runs['existing']['receipts_by_role']['reviewer'] == 2
    assert three_runs['cpu']['receipts_by_role']['reviewer'] == 0
    assert three_runs['two-step']['receipts_by_role']['reviewer'] == 4
    # The planner's own work is the same in all three: only the reviewer's
    # algorithm changed.
    assert {row['receipts_by_role']['planner'] for row in three_runs.values()} == {3}


def test_a_reviewer_call_records_the_sources_its_judgement_came_from(three_runs):
    """The binding reaches the wire for both client shapes the reviewer talks to.

    The binding belongs to the reviewer: it assembles the judgement's input, so
    it is the component that can say which host sources are in it. Two shapes
    then answer: the baseline returns the host's own chat facade, and a candidate
    is presented as a facade too, but its own steps go through the host model
    port -- which must forward the reviewer's binding rather than dropping it or
    working one out for itself. Only the candidate side is new; it is asserted
    here because the end-to-end binding node runs the baseline, where the port is
    never reached.

    The task intent is the anchor: every judgement's input contains it, so a
    binding that does not name it is not this reviewer's binding. And the CPU
    candidate, which consults no model at all, must have no call to carry
    anything -- otherwise "made no call" and "lost its binding" would look alike.
    """
    for name, row in three_runs.items():
        assert row['intent_source_id'], 'the run recorded no task intent source'
        if name == 'cpu':
            assert row['sent'] == [], 'a CPU judgement made a model call'
            continue
        assert row['sent'], 'the reviewer made no call at all'
        for entry in row['sent']:
            bindings = json.loads(entry['source_bindings_json'])
            assert bindings, ('%s: the call %s reached the facade with no sources '
                              'while its judgement was assembled from the ledger'
                              % (name, entry['call_id']))
            assert row['intent_source_id'] in bindings, (
                '%s: the call %s does not name the task intent it judged against'
                % (name, entry['call_id']))
            for source_id, digest in bindings.items():
                assert row['ledger'].get(source_id).sha256 == digest, (
                    '%s: %s is not the ledger\'s own digest of %s'
                    % (name, digest, source_id))
