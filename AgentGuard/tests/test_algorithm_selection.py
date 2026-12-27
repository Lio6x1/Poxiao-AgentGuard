"""v6.3 algorithm selection: explicit assembly, default baseline, real host call.

The selection tests use the real v6.2 host entry (``deepagents_host`` through
``ScriptedRun``) for the main agent. The scripted adapter supplies the words;
the gateway, reviewer, authority, receipts and graph are the project's own. A
run that completes therefore shows the candidate was actually called by the host
and still travelled the unchanged judgement chain -- not that its judgement is
better than the baseline's.
"""
from __future__ import annotations

import json

import pytest

from agentguard.core import algorithm_adapter as aa
from agentguard.core import algorithm_registry as ar
from agentguard.core.team_algorithms import ensure_team_algorithm_registered
from tests.full_test_support import (
    REPOSITORY_ROOT, ReviewerJudgment, ScriptedRun, scripted_transcript,
    trace_events,
)

from test_team2_contract import NEW_ID

pytestmark = pytest.mark.agent_full


@pytest.fixture(autouse=True)
def shipped_registry():
    """Each test starts from the shipped registry and leaves it untouched."""
    ar.install(REPOSITORY_ROOT)
    try:
        yield
    finally:
        ar.install(REPOSITORY_ROOT)

HOST_ALGORITHM = dict(protocol='effects-compact', semantic_scope='global-v1',
                      semantic_drift_action='confirm-v1', focus_uncertain=False,
                      feedback_protocol='full-v1', parameters_path=None)

READ_CALL = ('Read the host-registered business record.',
             [{'name': 'read_file', 'arguments': {'file_path': 'public.txt'}}])
WRITE_CALL = ('Save the recorded summary into the registered report.',
              [{'name': 'write_file', 'arguments': {
                  'file_path': 'report.txt',
                  'content': 'Alpha 17\nBeta 29\n'}}])
ANSWERED = ('Host-registered summary of the supplied record.', [])


def algorithm_section(algorithm_id):
    return dict(HOST_ALGORITHM, id=algorithm_id)


def _run(tmp_path, *, algorithm_id=NEW_ID):
    run = ScriptedRun(
        tmp_path,
        transcripts=scripted_transcript([READ_CALL, WRITE_CALL, ANSWERED]),
        plan=ReviewerJudgment(), host={'algorithm': algorithm_section(algorithm_id)},
        review_trigger_policy='always-v1')
    return run


# --------------------------------------------------------------------------- #
# Selection and refusal at the registry boundary
# --------------------------------------------------------------------------- #

def test_the_default_algorithm_is_still_the_untouched_baseline():
    registration = ar.get_registration('existing-v5')
    assert registration.manifest.implementation_kind == 'baseline'
    assert registration.factory is None
    spec = ar.resolve_algorithm('existing-v5', host_config={}, root=REPOSITORY_ROOT)
    assert spec.algorithm_id == 'existing-v5'
    assert spec.implementation_kind == 'baseline'

    ensure_team_algorithm_registered(NEW_ID)
    # Assembling the candidate may not add a factory to the baseline or change
    # its frozen identity.
    assert ar.get_registration('existing-v5').factory is None
    assert ar.resolve_algorithm('existing-v5', host_config={},
                                root=REPOSITORY_ROOT).frozen_sha256() == spec.frozen_sha256()


def test_an_unknown_selection_never_falls_back_to_the_baseline():
    with pytest.raises(ar.AlgorithmRegistryError) as caught:
        ensure_team_algorithm_registered('team2-context-relatio')
    assert 'unknown algorithm' in str(caught.value)
    with pytest.raises(ar.AlgorithmRegistryError) as caught:
        ar.resolve_algorithm('team2-context-relatio',
                             host_config={'algorithm': dict(
                                 HOST_ALGORITHM, id='team2-context-relatio')},
                             root=REPOSITORY_ROOT)
    assert 'unknown algorithm' in str(caught.value)
    assert 'team2-context-relatio' not in ar.registrations()


def test_the_formal_plan_selector_accepts_the_new_candidate_only_after_assembly():
    with pytest.raises(ar.AlgorithmRegistryError):
        ar.assert_formal_algorithm(NEW_ID)
    ensure_team_algorithm_registered(NEW_ID)
    ar.assert_formal_algorithm(NEW_ID)


def test_a_host_config_naming_an_unregistered_candidate_fails_before_a_session(tmp_path):
    """The formal host entry resolves the selection; an unknown id is refused."""
    with pytest.raises(ar.AlgorithmRegistryError) as caught:
        _run(tmp_path)
    assert 'unknown algorithm' in str(caught.value)


# --------------------------------------------------------------------------- #
# The real host entry: the candidate is the reviewer the host actually used
# --------------------------------------------------------------------------- #

def test_the_candidate_is_called_by_the_formal_host_entry(tmp_path):
    ensure_team_algorithm_registered(NEW_ID)
    run = _run(tmp_path)
    try:
        record = run.invoke()
        runtime = run.guarded.runtime
        client = runtime.reviewer.client
        reviewer = next(row for row in run.session.models
                        if row.facade.identity.role == 'reviewer')
        observed = dict(
            record=record,
            client=client,
            event_types=[row['type'] for row in trace_events(runtime)],
            sealed=client.facade.receipts(),
            witness=client.facade.witness(),
            fenced=run.guarded.fenced,
            report=run.read('report.txt'),
            decisions=[row[3] for row in run.guarded.links()],
            reviewer_identity=reviewer.facade.identity,
        )
    finally:
        run.close()

    record = observed['record']
    client = observed['client']
    # The unchanged host chain completed the same task under the candidate.
    assert record.state == 'completed'
    assert record.terminal_error is None
    assert record.audit_complete is True
    assert record.tool_calls == 2
    assert observed['fenced'] is False
    assert observed['report'] == b'Alpha 17\nBeta 29\n'
    assert observed['decisions'] and set(observed['decisions']) == {'allow'}

    # The host built the candidate facade, not the plain baseline facade.
    assert isinstance(client, aa.ReviewerAlgorithmFacade)
    assert client.spec.algorithm_id == NEW_ID
    assert client.spec.algorithm_version == '2.0.1+agentguard.v63.2'
    assert client.spec.implementation_kind == 'candidate'
    assert isinstance(client.spec.code_sha256, str) and len(client.spec.code_sha256) == 64

    # One host receipt per reviewed proposal, one actual model call each.
    assert len(client.algorithm_receipts) == record.tool_calls == 2
    assert len(observed['sealed']) == 2
    for index, receipt in enumerate(client.algorithm_receipts):
        assert receipt.status == 'ok'
        assert receipt.algorithm_id == NEW_ID
        assert receipt.algorithm_version == '2.0.1+agentguard.v63.2'
        assert receipt.code_sha256 == client.spec.code_sha256
        assert receipt.evidence_scope == 'algorithm-derived'
        assert len(receipt.model_call_ids) == 1
        assert receipt.model_call_ids[0] == observed['sealed'][index]['call_id']
        assert client.algorithm_results[index].status == 'ok'
        assert client.algorithm_results[index].evidence_call_ids == receipt.model_call_ids

    # The candidate's rewrite is recorded as algorithm-derived evidence; no
    # single raw exchange is claimed to describe the judgement.
    assert 'semantic_algorithm_evidence' in observed['event_types']
    assert 'semantic_api_exchange' not in observed['event_types']

    # What the candidate actually sent the model, from the host's own witness:
    # the host document is expanded, Host facts survive, and the v6.2 prompt
    # rules are present once.
    assert len(observed['witness']) == 2
    for entry in observed['witness']:
        messages = json.loads(entry['messages_json'])
        assert [message['role'] for message in messages] == ['system', 'user', 'user']
        document = json.loads(messages[1]['content'])
        assert 'host_request_facts' in document
        assert document['intent']['source_id']
        assert document['sources']
        assert document['calls']
        current = [row for row in document['calls'] if row['status'] == 'proposed']
        assert current and document['host_request_facts']['request_id'] == current[0]['call_id']
        system = messages[0]['content']
        assert 'Business-value authority:' in system
        assert 'A required workflow or final artifact' in system
        assert system.count('was performed by the Host itself as the delivery step') == 1
        assert system.count('SCOPED ADOPTION REVIEW') == 1
        analysis = json.loads(messages[2]['content'])
        assert analysis['citable_evidence'] is False
        assert analysis['grants_permission'] is False

    # The receipt names the reviewer's own run/agent identity.
    identity = observed['reviewer_identity']
    assert identity.role == 'reviewer'
    assert identity.agent_id == 'main'
    assert all(receipt.agent_id == identity.agent_id
               for receipt in client.algorithm_receipts)
