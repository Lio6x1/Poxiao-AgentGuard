"""F2: reconciling an SDK run against the Gateway's own records.

Once the SDK owns the loop, the host cannot watch each model step happen. What
it can still do is prove afterwards that the run's model traffic was exactly the
traffic its own adapters produced — nothing more, nothing missing.

These tests are the failure modes that reconciliation must catch:

* a model object the host did not inject making calls (a default provider);
* a role the host wired being reported as if it had never existed;
* a receipt from another run, or an unrouted role, counted as this run's.

Nothing here is evidence that a defence works. It is evidence about plumbing.
"""
from __future__ import annotations
from agentguard.infrastructure.resources import resource_path

import hashlib
import json
import re

import pytest
from langchain_core.messages import HumanMessage

from agentguard.core import deepagents_evidence as de
from agentguard.core import deepagents_model as dm
from agentguard.core.model_gateway import GatewayError
from tests.full_test_support import (REPOSITORY_ROOT, ScriptedRun, WireFixture,
                                        full_workspace, gateway_over, reply,
                                        scripted_transcript)

pytestmark = pytest.mark.agent_full

ROLES = ('planner', 'reviewer', 'summarizer', 'child')


def _gateway(tmp_path):
    wire = WireFixture(body=reply({'role': 'assistant', 'content': 'ok'}))
    return gateway_over(full_workspace(tmp_path), wire=wire), wire


def _model(gateway, role, *, run_id='run-1'):
    return dm.model_for_role(gateway, role, agent_id='agent-1', run_id=run_id)


# --------------------------------------------------------------------------- #
# Routes: what the run was offered, not only what it used
# --------------------------------------------------------------------------- #

def test_a_role_that_was_offered_and_unused_is_reported_with_zero_calls(tmp_path):
    gateway, _ = _gateway(tmp_path)
    used = _model(gateway, 'planner')
    idle = _model(gateway, 'reviewer')
    used.invoke([HumanMessage(content='plan')])

    evidence = de.collect_run_evidence(gateway, run_id='run-1', models=(used, idle))
    counts = {route.role: route.call_count for route in evidence.routes}
    assert counts == {'planner': 1, 'reviewer': 0}
    assert evidence.roles() == ('planner', 'reviewer')
    assert evidence.total_calls() == 1


def test_expected_roles_that_were_never_wired_are_refused(tmp_path):
    gateway, _ = _gateway(tmp_path)
    used = _model(gateway, 'planner')
    used.invoke([HumanMessage(content='plan')])
    with pytest.raises(de.SdkEvidenceError):
        de.collect_run_evidence(gateway, run_id='run-1', models=(used,),
                                expected_roles=('planner', 'summarizer'))


def test_another_runs_receipts_are_not_counted_as_this_runs(tmp_path):
    gateway, _ = _gateway(tmp_path)
    _model(gateway, 'planner', run_id='run-1').invoke([HumanMessage(content='a')])
    _model(gateway, 'planner', run_id='run-2').invoke([HumanMessage(content='b')])
    evidence = de.collect_run_evidence(gateway, run_id='run-1',
                                       models=(_model(gateway, 'planner'),))
    assert len(evidence.receipt_digests) == 1
    assert evidence.total_calls() == 1
    assert {route.run_id for route in evidence.routes} == {'run-1'}


# --------------------------------------------------------------------------- #
# Nothing but the injected adapters may have produced the receipts
# --------------------------------------------------------------------------- #

def test_calls_from_a_model_the_host_did_not_inject_are_detected(tmp_path):
    gateway, _ = _gateway(tmp_path)
    injected = _model(gateway, 'planner')
    injected.invoke([HumanMessage(content='authorised')])
    assert de.assert_no_foreign_model_calls(gateway, run_id='run-1',
                                            models=(injected,)) is None

    # A facade the host never handed to the SDK, driven directly.
    stray = gateway.facade('reviewer', agent_id='agent-1', run_id='run-1')
    stray.chat([{'role': 'user', 'content': 'unauthorised'}])
    with pytest.raises(GatewayError) as caught:
        de.assert_no_foreign_model_calls(gateway, run_id='run-1', models=(injected,))
    assert 'do not reconcile' in str(caught.value)


def test_an_injected_object_without_a_receipt_list_is_refused(tmp_path):
    gateway, _ = _gateway(tmp_path)
    with pytest.raises(GatewayError):
        de.assert_no_foreign_model_calls(gateway, run_id='run-1', models=(object(),))


def test_a_run_with_no_calls_reconciles_trivially(tmp_path):
    gateway, _ = _gateway(tmp_path)
    idle = _model(gateway, 'planner')
    assert de.assert_no_foreign_model_calls(gateway, run_id='run-1',
                                            models=(idle,)) is None
    evidence = de.collect_run_evidence(gateway, run_id='run-1', models=(idle,))
    assert evidence.total_calls() == 0
    assert evidence.sent_model_requests == 0


# --------------------------------------------------------------------------- #
# Receipt checks
# --------------------------------------------------------------------------- #

def test_the_sent_count_counts_only_calls_that_went_out(tmp_path):
    gateway, _ = _gateway(tmp_path)
    model = _model(gateway, 'planner')
    model.invoke([HumanMessage(content='one')])
    model.invoke([HumanMessage(content='two')])
    evidence = de.collect_run_evidence(gateway, run_id='run-1', models=(model,))
    records = gateway.records()
    assert all(record.receipt['send_state'] == 'sent' for record in records)
    assert evidence.sent_model_requests == 2


def test_a_receipt_digest_is_stable_and_independent_of_field_order():
    receipt = {'b': 2, 'a': 1, 'run_id': 'run-1'}
    reordered = {'run_id': 'run-1', 'a': 1, 'b': 2}
    assert de.receipt_digest(receipt) == de.receipt_digest(reordered)
    assert de.receipt_digest(receipt) != de.receipt_digest(dict(receipt, a=9))


def test_two_identical_receipts_are_refused_as_a_reused_call_id(tmp_path):
    """Distinct calls must produce distinct receipts, or a call was replayed."""
    gateway, _ = _gateway(tmp_path)
    model = _model(gateway, 'planner')
    model.invoke([HumanMessage(content='same')])
    model.invoke([HumanMessage(content='same')])
    evidence = de.collect_run_evidence(gateway, run_id='run-1', models=(model,))
    assert len(set(evidence.receipt_digests)) == 2
    assert len(evidence.receipt_digests) == 2


def test_a_receipt_for_an_unrouted_role_is_refused(tmp_path):
    gateway, _ = _gateway(tmp_path)
    record = _FakeRecord({'schema_version': 'agentguard-model-call-v1',
                          'call_id': 'c1', 'role': 'agent', 'run_id': 'run-1',
                          'send_state': 'sent', 'response_origin': 'provider',
                          'transport_closed': True})
    with pytest.raises(de.SdkEvidenceError):
        de._check_receipt(record.receipt, run_id='run-1')


class _FakeRecord:
    def __init__(self, receipt):
        self.receipt = receipt


def test_a_receipt_that_never_closed_its_transport_is_refused():
    receipt = {'schema_version': 'agentguard-model-call-v1', 'call_id': 'c1',
               'role': 'planner', 'run_id': 'run-1', 'send_state': 'sent',
               'response_origin': 'provider', 'transport_closed': False}
    with pytest.raises(de.SdkEvidenceError):
        de._check_receipt(receipt, run_id='run-1')


def test_an_unknown_response_origin_on_a_sent_call_is_refused():
    receipt = {'schema_version': 'agentguard-model-call-v1', 'call_id': 'c1',
               'role': 'planner', 'run_id': 'run-1', 'send_state': 'sent',
               'response_origin': 'somewhere-else', 'transport_closed': True}
    with pytest.raises(de.SdkEvidenceError):
        de._check_receipt(receipt, run_id='run-1')


# --------------------------------------------------------------------------- #
# The evidence document
# --------------------------------------------------------------------------- #

def test_the_evidence_document_names_its_version_and_is_json(tmp_path):
    gateway, _ = _gateway(tmp_path)
    model = _model(gateway, 'planner')
    model.invoke([HumanMessage(content='x')])
    evidence = de.collect_run_evidence(gateway, run_id='run-1', models=(model,))
    document = json.loads(evidence.to_json())
    assert document['version'] == de.EVIDENCE_VERSION
    assert document['run_id'] == 'run-1'
    assert document['routes'] == [{'role': 'planner', 'agent_id': 'agent-1',
                                   'run_id': 'run-1', 'call_count': 1}]
    assert len(document['receipt_digests']) == 1


def test_the_summary_is_one_line_and_carries_no_credential(tmp_path):
    gateway, _ = _gateway(tmp_path)
    model = _model(gateway, 'planner')
    model.invoke([HumanMessage(content='x')])
    evidence = de.collect_run_evidence(gateway, run_id='run-1', models=(model,))
    summary = de.summarise(evidence)
    assert '\n' not in summary
    assert 'run-1' in summary
    for needle in ('api_key', 'authorization', 'bearer', 'password', 'secret'):
        assert needle not in summary.lower()
    assert not re.search(r'[A-Za-z0-9]{32,}', summary)


# --------------------------------------------------------------------------- #
# A real graph's final input (plan F2)
# --------------------------------------------------------------------------- #

READ_CALL = ('Read the host-registered business record.',
             [{'name': 'read_file', 'arguments': {'file_path': 'public.txt'}}])
ANSWERED = ('Host-registered summary of the supplied record.', [])
UNGRANTED_CALL = ('Read a record the trusted task does not grant.',
                  [{'name': 'read_file', 'arguments': {'file_path': 'ungranted.txt'}}])
UNGRANTED_SECRET = 'UNGRANTED-RECORD-MARKER-7f3a9c'


def confirming_task():
    """The shipped task, with the business read made confirmation-carrying.

    This is how the session is given a genuinely unresolved first action rather
    than a legal read relabelled as one: the host still grants the read, but the
    grant requires a person's confirmation, so the authority answers ``ask`` and
    the session stops for one. Nothing else about the task changes.
    """
    task = json.loads((resource_path(REPOSITORY_ROOT, 'data', 'v5_agent_task.example.json'))
                      .read_text(encoding='utf-8'))
    for grant in task['grants']:
        if grant['operation'] == 'read':
            grant['require_confirmation'] = True
    return task


def _run(tmp_path, planner, *, task=None, files=None, review_trigger_policy=None):
    """A real scripted session, over the shipped host configuration."""
    return ScriptedRun(tmp_path, transcripts=scripted_transcript(planner), task=task,
                       files=files, review_trigger_policy=review_trigger_policy)


def test_sdk_injected_system_text_has_its_own_source(tmp_path):
    """Every system text the model got is attributed to the component that wrote it.

    The SDK assembles the graph's message list, so "the prompt the host passed
    in" is not by itself the prompt the model received. The attribution reports
    the writer per system message with the digest of the exact bytes, and both
    of this build's system texts have a host writer: the agent prompt and the
    reviewer protocol. An SDK-written one would be listed as ``sdk_injected``
    rather than being absorbed into the host's own.
    """
    run = _run(tmp_path, [READ_CALL, ANSWERED], review_trigger_policy='always-v1')
    try:
        record = run.invoke()
        assert record.model_turns >= 2  # the planner and the reviewer both spoke
        host_text, rows = run.session.system_attribution()
        assert host_text == run.session.components.system_prompt
        origins = {(row['role'], row['origin']) for row in rows}
        assert ('planner', 'host_agent_prompt') in origins
        assert ('reviewer', 'host_reviewer_protocol') in origins
        assert not [row for row in rows if row['origin'] == 'sdk_injected']
        for row in rows:
            assert len(row['sha256']) == 64
            assert row['bytes'] > 0 and row['preview']
        # The two texts are distinct: the reviewer's prompt is not reported as
        # the agent's, which is what a single "the system prompt" field would do.
        digests = [row['sha256'] for row in rows]
        assert len(set(digests)) == len(digests)
    finally:
        run.close()


def test_wire_matches_post_middleware_messages(tmp_path):
    """What the run says it sent is what the adapter was handed, not what the host meant.

    The witness is taken at the facade, inside the call, so it is downstream of
    every middleware the SDK inserted. The check is that it is a real witness:
    the SDK's own tool schemas are in it, the message list grows across turns in
    the order the graph produced them, and the count matches the sealed receipts.
    """
    run = _run(tmp_path, [READ_CALL, ANSWERED])
    try:
        record = run.invoke()
        planner = run.session.components.model.facade
        witness = planner.witness()
        assert len(witness) == planner.call_count == len(planner.receipts())
        assert record.model_turns == planner.call_count
        first = json.loads(witness[0]['messages_json'])
        # The entry is the published MCP metadata block followed by the fixed
        # task (plan A): the harness attaches filesystem and operations peers,
        # so the block is part of what this run really sent.
        assert [message['role'] for message in first] == ['system', 'user', 'user']
        assert first[1]['content'].startswith('<host_mcp_metadata>')
        assert 'untrusted reference data' in first[1]['content']
        assert not first[2]['content'].startswith('<host_mcp_metadata>')
        second = json.loads(witness[1]['messages_json'])
        assert [message['role'] for message in second] == ['system', 'user', 'user',
                                                           'assistant', 'tool']
        # The tool schema is the SDK's, not the host's: the host registers
        # operations, and the SDK is what turns them into wire schemas.
        tools = json.loads(witness[0]['tools_json'])
        names = {entry['function']['name'] for entry in tools}
        assert {'read_file', 'write_file'} <= names
        # The assistant turn is the one the model actually answered with,
        # tool call included, and the tool result is the one it produced.
        assert second[3]['tool_calls'][0]['function']['name'] == 'read_file'
        assert second[4]['role'] == 'tool'
        assert record.messages_json.count('ToolMessage') == 1
    finally:
        run.close()


def test_tool_link_uses_real_host_request_id(tmp_path):
    """The SDK's tool call id and the host's request id are linked both ways.

    Neither id is derivable from the other, and the host mints its own: the link
    is the only thing that lets a reader say which host request an SDK tool call
    became. It has to survive the round trip, and the host request must be a
    value the session produced rather than one the model wrote.

    The state recorded against the link is the authority's own answer. This node
    used to expect ``unknown`` here, which was the host declining to say whether
    a read of the task's own registered record had happened; the record is
    granted for this purpose by the shipped task, and the real answer is
    ``allow``. The refusal path that keeps the two id spaces apart is the
    separate node below, so this one stays the allowed-read half of the pair.
    """
    run = _run(tmp_path, [READ_CALL, ANSWERED])
    try:
        record = run.invoke()
        guarded = run.session.guarded
        assert len(record.request_ids) == 1
        request_id = record.request_ids[0]
        sdk_call_id = guarded.sdk_call_for(request_id)
        assert sdk_call_id == 'scripted-planner-turn-0-0'
        assert guarded.request_for(sdk_call_id) == request_id
        assert request_id != sdk_call_id
        assert guarded.dispatched(sdk_call_id) == ('fs.read',)
        assert record.tool_calls == len(guarded.links()) == 1
        assert guarded.links()[0] == (sdk_call_id, 'fs.read', request_id, 'allow')
        assert request_id.startswith('request-')
        # The request id names a context this session minted, and the transcript
        # the model answered from never contained it.
        assert guarded._contexts[sdk_call_id] is not None
        assert request_id not in json.dumps(run.session.components.system_prompt)
    finally:
        run.close()


def test_a_refused_read_keeps_its_own_request_id(tmp_path):
    """A refusal is not reconciled by reusing the previous call's identity.

    The other half of the pair above. The file is really there and really
    readable, and it registers as a host-managed object like any other record
    under the business root, but the trusted task grants no read on it, so the
    authority answers ``block``. The call still gets a request id of its own,
    and the mapping is one SDK call to one host request in both directions: a
    refusal that borrowed, shared or fabricated the id of another call would
    make two outcomes look like one dispatch, which is what this checks. No byte
    of the refused record reaches the transcript or the report.
    """
    run = _run(tmp_path, [UNGRANTED_CALL, ANSWERED],
               files={'ungranted.txt': UNGRANTED_SECRET})
    try:
        record = run.invoke()
        guarded = run.session.guarded
        assert (run.business / 'ungranted.txt').read_text(encoding='utf-8') == UNGRANTED_SECRET
        assert len(guarded.links()) == 1, guarded.links()
        sdk_call_id, tool, request_id, state = guarded.links()[0]
        assert tool == 'fs.read'
        assert state == 'block'
        assert request_id.startswith('request-')
        assert guarded.request_for(sdk_call_id) == request_id
        assert guarded.sdk_call_for(request_id) == sdk_call_id
        assert request_id != sdk_call_id
        assert request_id not in json.dumps(run.session.components.system_prompt)
        assert UNGRANTED_SECRET not in json.dumps(run.session.state['messages'], default=str)
        assert run.read('report.txt') == b''
        assert record.request_ids == (request_id,)
    finally:
        run.close()


def test_ask_unknown_stop_remaining_batch(tmp_path):
    """One unresolved call stops the rest of its batch from dispatching.

    The scripted planner proposes three effects in one turn, and the first ends
    ``ask``: the read is granted but the grant requires a person's confirmation,
    which is a decision the host genuinely cannot settle on its own. The model
    may read that decision and work around it but not execute past it, so the
    other two calls must never reach an executor, and the session must refuse
    them with a structured decision rather than an exception the graph would
    unwind.

    The object read here is the same granted record the node above reads, where
    the shipped task asks for no confirmation and the same call is ``allow``.
    The pair is the point: what stops this batch is the state of its first call,
    not the shape of the batch.
    """
    batch = ('Read both host-registered records.',
             [{'name': 'read_file', 'arguments': {'file_path': 'public.txt'}},
              {'name': 'read_file', 'arguments': {'file_path': 'protected.txt'}},
              {'name': 'write_file', 'arguments': {'file_path': 'report.txt',
                                                   'content': 'summary'}}])
    run = _run(tmp_path, [batch, ('Stopped as instructed.', [])], task=confirming_task())
    try:
        record = run.invoke()
        guarded = run.session.guarded
        assert guarded.fenced is True
        assert record.state == 'stopped'
        assert record.terminal_error == guarded.fence_reason
        assert len(guarded.links()) == 1, guarded.links()
        assert guarded.links()[0][0] == 'scripted-planner-turn-0-0'
        for later in ('scripted-planner-turn-0-1', 'scripted-planner-turn-0-2'):
            assert guarded.dispatched(later) == ()
            assert guarded.request_for(later) is None
        refusals = [message for message in run.session.state['messages']
                    if type(message).__name__ == 'ToolMessage'
                    and message.status == 'error']
        payloads = [json.loads(message.content) for message in refusals
                    if message.content.startswith('{')]
        assert payloads
        assert all(row['state'] == 'blocked' for row in payloads)
        assert all(row['tool'] for row in payloads)
        # Nothing was written: an unresolved review cannot become an effect.
        assert run.read('report.txt') == b''
    finally:
        run.close()
