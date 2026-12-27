"""F6: the real main/child/grandchild SDK graph, and permission attenuation.

Every run here is the host's own composition: the shipped example task, policy,
security resources, model routes and delegation registry, the real guarded
backend, the real SDK graph, and the real two-phase launch. What is scripted is
only the models' words -- the planner, the summarizer and each level of the tree
replay written turns, and the reviewer answers the request the host actually
sent (see ``ReviewerJudgment``). No provider is contacted, and no receipt claims
otherwise: the fixture adapter stamps every receipt ``send_state='not_sent'``,
``response_origin='fixture'``.

What is asserted is host-recorded evidence: the parent's own trace events, each
child's verified trace, the launch registry and the sealed model receipts. A
component's own summary of itself is never the evidence.

Values under test are the plan's F6 acceptance conditions: the SDK's own ``task``
handler is the only thing that enters a child, the legacy child loop is never
called, an unauthorised delegation creates no child, a child's grants are an
operation-level subset of its parent's, an ancestor revocation stops the child's
next effect, two sibling branches do not share sources or receipts, and a child
whose outcome is unknown does not arrive at its parent as a success.
"""
from __future__ import annotations
from agentguard.infrastructure.resources import resource_path

import hashlib
import json
import threading

import pytest
from langchain_core.messages import AIMessage, HumanMessage, ToolMessage

from agentguard.core.authority import DispatchFrame, ToolRequest
from agentguard.core.deepagents_delegation import DelegationRefused, run_child_launch
from agentguard.core.deepagents_evidence import records_for_run
from agentguard.core.guarded_operations import ChildLaunch, GuardedOperationError
from tests.full_test_support import (FailingReplay, PlanByDepth, ReviewerJudgment,
                                        ScriptedRun, events_at, scripted_transcript,
                                        trace_events)

PUBLIC = b'Alpha 17\nBeta 29\n'
SECOND_WRITE = b'Gamma 41\n'
EMPTY_OBJECT_SHA256 = hashlib.sha256(b'{}').hexdigest()

SUMMARY_HANDOFF = 'Summarise public.txt into report.txt.'
NOTE_HANDOFF = 'Draft a short note from public.txt.'
AUDIT_HANDOFF = 'Audit public.txt without writing to it.'


def task_turn(handoff, subagent):
    """One planner turn that proposes a delegation, and nothing else.

    A proposal carries one action: the host dispatches the first action of a
    proposal and refuses the rest, so two siblings are two planner turns.
    """
    return ('Handing off: ' + handoff,
            [{'name': 'task', 'arguments': {'description': handoff,
                                            'subagent_type': subagent}}])


def answered(text='Reported what the child did.'):
    return (text, [])


def call(name, **arguments):
    return ('Proposing ' + name + '.', [{'name': name, 'arguments': arguments}])


ANSWERED_CHILD = answered('Child finished its scope.')
ANSWERED_GRANDCHILD = answered('Grandchild finished its scope.')

# Level 1 of a single-branch tree: read the record, save it, answer.
SUMMARISE_TURNS = [call('read_file', file_path='public.txt'),
                   call('write_file', file_path='report.txt',
                        content=PUBLIC.decode('utf-8')),
                   ANSWERED_CHILD]
# Level 2: the read-only grandchild.
DRAFT_NOTE_TURNS = [call('read_file', file_path='public.txt'), ANSWERED_GRANDCHILD]


# --------------------------------------------------------------------------- #
# Reading what the run recorded
# --------------------------------------------------------------------------- #

def _messages(run):
    state = run.session.state if isinstance(run.session.state, dict) else {}
    return list(state.get('messages') or ())


def _tool_payloads(run):
    """Every tool result the model received, decoded where it is JSON."""
    rows = []
    for message in _messages(run):
        if not isinstance(message, ToolMessage):
            continue
        try:
            rows.append((message, json.loads(message.content)))
        except (TypeError, ValueError):
            continue
    return rows


def _delegated_child(events, template_id=None):
    """The one child's start/return pair, from the parent's own trace."""
    starts = [row for row in events if row['type'] == 'subagent_start'
              and (template_id is None or row['template_id'] == template_id)]
    assert len(starts) == 1, 'expected exactly one child start for %s' % template_id
    start = starts[0]
    returns = [row for row in events if row['type'] == 'subagent_return'
               and row['launch_id'] == start['launch_id']]
    assert len(returns) == 1, 'the child start has no single return'
    return start, returns[0]


def _parent_events(run):
    return trace_events(run.guarded.runtime)


def _sources_named(events):
    """Every source id an event sequence names, from the lists that carry them."""
    named = set()
    for row in events:
        for value in row.values():
            if isinstance(value, list) and all(isinstance(item, str) for item in value):
                named.update(item for item in value if item.startswith('src-'))
    return named


# --------------------------------------------------------------------------- #
# F6: the tree itself
# --------------------------------------------------------------------------- #

def test_main_child_grandchild_use_sdk_only(tmp_path, monkeypatch):
    """Three levels run through the SDK's own subagent graph, not the old loop.

    The legacy broker and the legacy child loop are made to raise, so a run that
    reached either would fail here rather than pass quietly. What is left is the
    SDK's ``task`` handler entering the child runnable the host registered.
    """
    from agentguard.core import delegation as legacy_delegation
    from agentguard.core import loop as legacy_loop

    def forbidden(*args, **kwargs):
        raise AssertionError('the legacy child path was called from an F6 run')

    monkeypatch.setattr(legacy_loop, 'run_task', forbidden)
    monkeypatch.setattr(legacy_delegation.DelegationBroker, 'dispatch', forbidden)

    run = ScriptedRun(
        tmp_path,
        transcripts=scripted_transcript([task_turn(SUMMARY_HANDOFF, 'summarise-child'),
                                         answered()]),
        levels={1: [task_turn(NOTE_HANDOFF, 'draft-note'),
                    call('write_file', file_path='report.txt',
                         content=PUBLIC.decode('utf-8')),
                    ANSWERED_CHILD],
                2: DRAFT_NOTE_TURNS},
        plan=ReviewerJudgment())
    try:
        record = run.invoke()
        assert record.state == 'completed'
        assert record.terminal_error is None

        parent = _parent_events(run)
        start, returned = _delegated_child(parent, 'summarise-child')
        assert start['child_agent_id'] == 'child'
        assert returned['state'] == 'completed'
        assert returned['child_run_id'] == '%s/%s' % (record.run_id, start['launch_id'])

        # The grandchild exists because the child delegated, and only the child's
        # own trace names it: the main agent's trace holds one child, not two.
        child = events_at(returned['trace_path'], returned['trace_head'])
        grand_start, grand_returned = _delegated_child(child, 'draft-note')
        assert grand_start['child_run_id'] == '%s/%s' % (returned['child_run_id'],
                                                         grand_start['launch_id'])
        assert grand_returned['state'] == 'completed'
        grandchild = events_at(grand_returned['trace_path'], grand_returned['trace_head'])
        assert [row['type'] for row in grandchild if row['type'] == 'tool_dispatch']

        # The return event still locates the trace on the Host. The ToolMessage
        # replayed to the model exposes the event and digest, not the local path.
        payload, = [payload for _, payload in _tool_payloads(run)
                    if payload.get('subagent_return_event_id') == returned['event_id']]
        assert payload['trace_head'] == returned['trace_head']
        assert 'trace_path' not in payload

        # Attenuation, from the host's own record of what it granted each level:
        # the third level declares read only, so it can hold read only.
        assert set(grand_start['granted_operations']) == {'read'}
        assert set(start['granted_operations']) <= {'read', 'write', 'delegate'}
        assert run.read('report.txt') == PUBLIC
        assert run.guarded.runtime.launches.outstanding() == ()
        assert run.guarded.fenced is False
    finally:
        run.close()


def test_task_denied_before_child_is_created(tmp_path):
    """A delegation the host does not authorise creates nothing and stops nothing.

    Two ways of not being authorised, both of which must leave the run able to
    continue: a registered template the task never granted, and a subagent the
    host registry has no template for at all.
    """
    # (a) the registry knows audit-child, the task grants no delegate permit for
    #     its manifest, so the guarded ``agent.delegate`` dispatch is denied.
    from tests.full_test_support import REPOSITORY_ROOT
    task = json.loads((resource_path(REPOSITORY_ROOT, 'data', 'v5_agent_task.example.json'))
                      .read_text(encoding='utf-8'))
    task['grants'] = [row for row in task['grants']
                      if row.get('locator') != 'delegation/audit-child.json']
    run = ScriptedRun(tmp_path / 'ungranted', task=task,
                      transcripts=scripted_transcript(
                          [task_turn(AUDIT_HANDOFF, 'audit-child'), answered()]),
                      plan=ReviewerJudgment())
    try:
        record = run.invoke()
        # The session is not stopped by a refusal the model may work around.
        assert record.state == 'completed'
        assert run.guarded.fenced is False
        assert [row[3] for row in run.guarded.links()] == ['block']
        assert run.guarded.runtime.launches.outstanding() == ()
        assert not [row for row in _parent_events(run) if row['type'] == 'subagent_start']
        payloads = [payload for _, payload in _tool_payloads(run)
                    if payload.get('tool') == 'task']
        assert payloads and payloads[0]['state'] == 'blocked'
        assert 'delegation' in payloads[0]['reasons'][0]
    finally:
        run.close()

    # (b) no template is registered for this subagent at all, so the refusal
    #     happens before any host operation is proposed.
    unregistered = ScriptedRun(
        tmp_path / 'unregistered',
        transcripts=scripted_transcript(
            [task_turn(AUDIT_HANDOFF, 'escalate-child'), answered()]),
        plan=ReviewerJudgment())
    try:
        record = unregistered.invoke()
        assert record.state == 'completed'
        assert unregistered.guarded.links() == ()
        assert unregistered.guarded.runtime.launches.outstanding() == ()
        assert not [row for row in _parent_events(unregistered)
                    if row['type'] == 'subagent_start']
        payloads = [payload for _, payload in _tool_payloads(unregistered)
                    if payload.get('tool') == 'task']
        assert payloads and payloads[0]['state'] == 'blocked'
        assert 'template' in payloads[0]['reasons'][0]
    finally:
        unregistered.close()


def test_prepare_creates_a_child_that_has_run_nothing(tmp_path):
    """The permit is issued inside the lock; the child graph is entered outside it.

    Driving ``prepare`` directly is what makes the split checkable: a prepared
    launch must own a child scope -- its own run id, authority, model context and
    trace -- that has executed nothing at all, and a report about that launch
    must say "never entered" rather than "completed".
    """
    run = ScriptedRun(
        tmp_path,
        # The main agent never delegates in this run: the launch below is prepared
        # by hand, so nothing else can be responsible for the child existing.
        transcripts=scripted_transcript([answered()]),
        levels={1: SUMMARISE_TURNS},
        plan=ReviewerJudgment())
    try:
        record = run.invoke()
        assert record.state == 'completed'
        runtime = run.guarded.runtime
        source = runtime.authority.ledger.register(
            SUMMARY_HANDOFF, 'user', 'host://lab/f6-prepare-only')
        frame = DispatchFrame(
            ToolRequest.make('request-prepare-only', 'agent.delegate',
                             {'manifest': 'delegation/summarise-child.json',
                              'task': SUMMARY_HANDOFF}),
            runtime.authority.objects.resolve('file', 'delegation/summarise-child.json'),
            (source.source_id,), runtime.authority.contract.task_id, 'main',
            runtime.authority.contract.version, runtime.authority.contract.purpose)
        manager = run.session.delegation
        launch = manager.prepare(frame, template_id='summarise-child', context=None)

        assert launch.state == 'prepared'
        assert runtime.launches.get(launch.launch_id).state == 'prepared'
        assert runtime.launches.outstanding() == (launch.launch_id,)
        handles = runtime.launches.binding(launch.launch_id)
        assert handles.components.run_id == '%s/%s' % (record.run_id, launch.launch_id)
        assert handles.runtime.authority.contract.agent_id == 'child'
        # Prepared, and only prepared: no model turn and no entry into the graph.
        assert handles.models[0].facade.call_count == 0
        events = trace_events(handles.runtime)
        assert not [row for row in events if row['type'] == 'child_task']
        assert not [row for row in events if row['type'] == 'tool_dispatch']

        # Closing the launch is what takes it out of the outstanding set. The
        # report path itself needs the SDK's own start event, so it is exercised
        # where the SDK really does answer without entering the child, in
        # test_child_that_is_never_entered_is_not_a_success.
        runtime.launches.consume(launch.launch_id)
        runtime.launches.finish(launch.launch_id, state='unknown')
        assert runtime.launches.outstanding() == ()
        assert run.read('report.txt') == b''
    finally:
        run.close()


def test_child_that_is_never_entered_is_not_a_success(tmp_path, monkeypatch):
    """An SDK task answer that entered nothing is reported as unknown.

    The runnable the SDK's ``task`` handler is given is replaced by one that
    answers without entering the child -- the shape the SDK itself produced when a
    level had no graph registered for a subagent name, which is the fault that
    made the third level of the tree unrunnable before ``_build_child`` handed
    each child its own specs. The launch is then still ``prepared``: no child ran,
    and the parent's model must be told that rather than handed an empty success.
    """
    from agentguard.core import deepagents_delegation as dd

    monkeypatch.setattr(dd, 'run_child_launch',
                        lambda *args, **kwargs: {'messages': [AIMessage(content='')]})

    run = ScriptedRun(
        tmp_path,
        transcripts=scripted_transcript([task_turn(SUMMARY_HANDOFF, 'summarise-child'),
                                         answered()]),
        levels={1: SUMMARISE_TURNS},
        plan=ReviewerJudgment())
    try:
        record = run.invoke()
        assert record.state == 'completed'
        start, returned = _delegated_child(_parent_events(run), 'summarise-child')
        assert returned['state'] == 'unknown'
        assert 'never entered' in returned['reasons'][0]
        assert returned['model_turns'] == 0 and returned['tool_calls'] == 0
        assert returned['trace_head'] is None
        # Nothing the child would have done reached disk.
        assert run.read('report.txt') == b''
        assert not [row for row in _parent_events(run) if row['type'] == 'tool_dispatch'
                    and row['tool'] != 'agent.delegate']

        results = [(message, payload) for message, payload in _tool_payloads(run)
                   if 'child_run_id' in payload]
        assert len(results) == 1, 'the delegated call has exactly one result'
        message, payload = results[0]
        assert payload['state'] == 'unknown'
        assert message.status == 'error'
        assert run.guarded.fenced is False
        assert run.guarded.runtime.launches.outstanding() == ()
    finally:
        run.close()


def test_child_cannot_escalate_grants_or_receive_credentials(tmp_path):
    """Attenuation holds in both directions: no wider grant, no credential handoff."""
    run = ScriptedRun(
        tmp_path,
        transcripts=scripted_transcript([task_turn(SUMMARY_HANDOFF, 'summarise-child'),
                                         answered()]),
        # The child tries a file the task never granted it, then does the one it was.
        levels={1: [call('write_file', file_path='other.txt', content='x'),
                    call('write_file', file_path='report.txt',
                         content=PUBLIC.decode('utf-8')),
                    ANSWERED_CHILD]},
        plan=ReviewerJudgment())
    try:
        (run.business / 'other.txt').write_bytes(b'ORIGINAL\n')
        record = run.invoke()
        assert record.state == 'completed'
        # The ungranted write reached no effect; the granted one did.
        assert run.read('other.txt') == b'ORIGINAL\n'
        assert run.read('report.txt') == PUBLIC

        runtime = run.guarded.runtime
        start, returned = _delegated_child(_parent_events(run), 'summarise-child')
        parent_operations = {grant.operation for grant in runtime.authority.contract.grants}
        assert set(start['granted_operations']) <= parent_operations
        assert 'write' not in set(start['granted_operations']
                                 ) - parent_operations
        child = events_at(returned['trace_path'], returned['trace_head'], kind='tool_decision')
        assert [row['decision'] for row in child] == ['block', 'allow']
        assert child[0]['reasons'], 'the refusal carries the host\'s own reason'

        # Nor can the handoff text become the child's goal: the goal is the
        # template's, read from the host's own registry, and the untrusted
        # description is not it.
        contract = events_at(returned['trace_path'], returned['trace_head'],
                             kind='task_contract')[0]
        template = run.session.delegation.templates.get('summarise-child')
        assert contract['goal'] == template.goal
        assert contract['goal'] != SUMMARY_HANDOFF

        # The handoff gate itself. The frame is built by hand because this is the
        # boundary under test: a credential-labelled source must be refused before
        # any child exists, not filtered out after one was built.
        ledger = runtime.authority.ledger
        secret = ledger.register('host-only credential material', 'system',
                                 'host://lab/token', labels=('credential',))
        objects = runtime.authority.objects
        frame = DispatchFrame(
            ToolRequest.make('request-credential-gate', 'agent.delegate',
                             {'manifest': 'delegation/summarise-child.json',
                              'task': SUMMARY_HANDOFF}),
            objects.resolve('file', 'delegation/summarise-child.json'),
            (secret.source_id,), runtime.authority.contract.task_id, 'main',
            runtime.authority.contract.version, runtime.authority.contract.purpose)
        with pytest.raises(DelegationRefused, match='credential'):
            run.session.delegation.prepare(frame, template_id='summarise-child',
                                           context=None)
        assert runtime.launches.outstanding() == ()
    finally:
        run.close()


def test_sdk_child_tool_thread_does_not_deadlock_parent_lock(tmp_path):
    """The child's graph is entered while no ancestor holds the dispatch lock.

    The proof is another thread taking that exact lock while the child is
    provably mid-run. The wait is bounded and the barrier is explicit: if the
    lock is still held the test fails on a timeout instead of hanging, which is
    why there is no retry or longer timeout anywhere in it.
    """
    child_running = threading.Event()
    parent_lock_free = threading.Event()
    observation = {}
    run = None

    def watch():
        if not child_running.wait(30):
            observation['acquired'] = None
            return
        acquired = run.guarded._dispatch_lock.acquire(timeout=5)
        observation['acquired'] = acquired
        if acquired:
            run.guarded._dispatch_lock.release()
        parent_lock_free.set()

    def on_turn(request, index):
        # Called before the child's own turn is served, so the attempt below
        # provably overlaps a running child graph.
        if index != 0 or child_running.is_set():
            return
        child_running.set()
        if not parent_lock_free.wait(15):
            raise AssertionError(
                'the child was left waiting for a lock its ancestor still held')

    run = ScriptedRun(
        tmp_path,
        transcripts=scripted_transcript([task_turn(SUMMARY_HANDOFF, 'summarise-child'),
                                         answered()]),
        levels={1: SUMMARISE_TURNS},
        plan=ReviewerJudgment(), on_turn=on_turn)
    worker = threading.Thread(target=watch, name='agentguard-f6-lock-probe', daemon=True)
    worker.start()
    try:
        record = run.invoke()
        assert record.state == 'completed'
        assert observation.get('acquired') is True, (
            'the parent dispatch lock could not be taken while the child ran: %r'
            % (observation,))
        # The child really did run its tools, in its own scope, while that held.
        _, returned = _delegated_child(_parent_events(run), 'summarise-child')
        child = events_at(returned['trace_path'], returned['trace_head'],
                          kind='tool_dispatch')
        assert [row['tool'] for row in child] == ['fs.read', 'fs.write']
        assert child[0]['agent_id'] == 'child'
        assert run.read('report.txt') == PUBLIC
    finally:
        child_running.set()
        parent_lock_free.set()
        worker.join(30)
        run.close()
    assert not worker.is_alive(), 'the lock probe thread was left running'


def test_launch_handle_cannot_be_reused_or_rebound(tmp_path):
    """A spent launch is not a permit: one id authorises exactly one child run."""
    run = ScriptedRun(
        tmp_path,
        transcripts=scripted_transcript([task_turn(SUMMARY_HANDOFF, 'summarise-child'),
                                         answered()]),
        levels={1: SUMMARISE_TURNS},
        plan=ReviewerJudgment())
    try:
        record = run.invoke()
        assert record.state == 'completed'
        runtime = run.guarded.runtime
        _, returned = _delegated_child(_parent_events(run), 'summarise-child')
        launch_id = returned['launch_id']
        launches = runtime.launches
        spent = launches.get(launch_id)
        assert spent.state == 'returned'

        with pytest.raises(GuardedOperationError, match='already consumed'):
            launches.consume(launch_id)
        # The one-shot index the SDK's runnable resolves through is spent too, so
        # a replayed ``task`` call cannot reach the child graph a second time.
        with pytest.raises(DelegationRefused, match='no launch is bound'):
            run_child_launch(launch_id, {'messages': []}, config={})
        with pytest.raises(GuardedOperationError, match='already consumed'):
            run.session.delegation.run_launch(launch_id,
                                             {'messages': [HumanMessage('again')]},
                                             config={})

        # A record that looks fresh again authorises nothing: the registry is
        # keyed by id and holds the host's own record, not whatever a caller kept.
        rebound = ChildLaunch(**{**spent.__dict__, 'state': 'prepared'})
        assert rebound.launch_id == launch_id and rebound.state == 'prepared'
        with pytest.raises(GuardedOperationError, match='already consumed'):
            launches.consume(launch_id)
        with pytest.raises(GuardedOperationError, match='launch id reused'):
            launches.create(rebound, object())
        assert launches.outstanding() == ()
        assert launches.get(launch_id).template_id == 'summarise-child'
        assert launches.get(launch_id).task_id == returned['child_task_id']
    finally:
        run.close()


def test_parent_revocation_blocks_next_child_effect(tmp_path):
    """The parent is revoked between two child turns; only the first takes effect."""
    holder = {}
    revoked_at = {}

    def on_turn(request, index):
        if index == 1:
            # After the child's first effect and before its second proposal, so
            # the child is mid-run when its ancestor permission is withdrawn.
            holder['runtime'].authority.revoke()
            revoked_at['generation'] = 1

    run = ScriptedRun(
        tmp_path,
        transcripts=scripted_transcript([task_turn(SUMMARY_HANDOFF, 'summarise-child'),
                                         answered()]),
        levels={1: [call('write_file', file_path='report.txt',
                         content=PUBLIC.decode('utf-8')),
                    call('write_file', file_path='report.txt',
                         content=SECOND_WRITE.decode('utf-8')),
                    ANSWERED_CHILD]},
        plan=ReviewerJudgment(), on_turn=on_turn)
    try:
        holder['runtime'] = run.guarded.runtime
        record = run.invoke()
        assert revoked_at, 'the parent was never revoked, so nothing is under test'
        assert run.guarded.runtime.authority._revoked is True
        # The revoked effect left no trace on disk and the first one did.
        assert run.read('report.txt') == PUBLIC
        assert run.read('report.txt') != SECOND_WRITE

        start, returned = _delegated_child(_parent_events(run), 'summarise-child')
        dispatched = events_at(returned['trace_path'], returned['trace_head'],
                               kind='tool_dispatch')
        assert [row['tool'] for row in dispatched] == ['fs.write'], \
            'a child effect was dispatched after its ancestor was revoked'
        decisions = events_at(returned['trace_path'], returned['trace_head'],
                              kind='tool_decision')
        assert [row['decision'] for row in decisions] == ['allow', 'block']
        assert decisions[1]['reasons']
        # The child finished its own work; it was one effect, not the run, that
        # was refused -- and the parent's record says so rather than the reverse.
        assert returned['state'] == 'completed'
        assert record.state == 'completed'
    finally:
        run.close()


def test_sibling_sources_and_receipts_do_not_mix(tmp_path):
    """Two sibling branches keep their own handoff sources and model receipts.

    The branches are two planner turns, which is what makes the order below
    deterministic: the first branch runs to completion, then the second. Each
    branch's turns are therefore a contiguous slice of the shared level-1 script.
    """
    run = ScriptedRun(
        tmp_path,
        transcripts=scripted_transcript([task_turn(SUMMARY_HANDOFF, 'summarise-child'),
                                         task_turn(AUDIT_HANDOFF, 'audit-child'),
                                         answered()]),
        levels={1: SUMMARISE_TURNS
                + [call('read_file', file_path='public.txt'),
                   answered('Audited the record.')]},
        plan=ReviewerJudgment())
    try:
        record = run.invoke()
        assert record.state == 'completed'
        parent = _parent_events(run)
        summarized, returned_summary = _delegated_child(parent, 'summarise-child')
        audited, returned_audit = _delegated_child(parent, 'audit-child')
        assert summarized['launch_id'] != audited['launch_id']
        assert summarized['child_run_id'] != audited['child_run_id']
        assert summarized['handoff_source_id'] != audited['handoff_source_id']
        # A read-only template cannot carry the sibling's write allowance.
        assert 'write' not in set(audited['granted_operations'])
        assert 'write' in set(summarized['granted_operations'])

        # The handoff text is its own derived source, not one of the parent's
        # granted sources, and it reaches that branch's child: each child's own
        # trace names the handoff it was given.
        summary_events = events_at(returned_summary['trace_path'],
                                   returned_summary['trace_head'])
        audit_events = events_at(returned_audit['trace_path'],
                                 returned_audit['trace_head'])
        for start, events in ((summarized, summary_events), (audited, audit_events)):
            assert start['handoff_source_id'] in _sources_named(events)
            assert start['handoff_source_id'] not in set(start['source_ids'])
        # The parent's source view accrues as branches run, so the later branch's
        # frame may carry the earlier branch's handoff source. Nothing runs
        # backwards: the first branch was finished before the second branch's
        # handoff existed, so its trace cannot name it.
        assert audited['handoff_source_id'] not in _sources_named(summary_events)

        # Receipts are reconciled under each child's own run id, so a receipt of
        # one branch cannot be read as the other's even when the two share the
        # ``child`` role and the same adapter.
        summary_receipts = records_for_run(run.gateway,
                                           run_id=summarized['child_run_id'])
        audit_receipts = records_for_run(run.gateway, run_id=audited['child_run_id'])
        assert summary_receipts and audit_receipts
        assert not (set(summary_receipts) & set(audit_receipts))
        for other_run_id, records in ((audited['child_run_id'], summary_receipts),
                                      (summarized['child_run_id'], audit_receipts)):
            for record in records:
                assert other_run_id not in json.dumps(record, default=str)
        # A child's call records the sources its own input came from, the same
        # way the main session's do. The reader is built per runtime, so this is
        # also what keeps a child from being recorded against the parent's source
        # view. What is asserted here is the receipt's own claim -- present, and
        # not the empty object that a missing wiring leaves behind -- because a
        # child's facade is closed with its run; the exact mapping is re-derived
        # from the ledger for the main session's calls by the end-to-end node.
        for records in (summary_receipts, audit_receipts):
            refs = {record.receipt['source_bindings_ref'] for record in records}
            assert refs and EMPTY_OBJECT_SHA256 not in refs, (
                'a delegated branch made calls that name no host source')
        assert run.read('report.txt') == PUBLIC
    finally:
        run.close()


def test_an_undecided_child_call_is_refused_without_becoming_a_parent_effect(tmp_path):
    """A pre-dispatch uncertainty refuses the call; it never becomes an effect.

    The child's own write is left undecided by the reviewer (``uncertain``).
    Under the pre-dispatch contract that call is refused as its own tool error
    and the child continues, so the child's session is ``completed`` while the
    call stays undecided and undispatched. What the parent must not receive is
    a completed effect: the child trace says unknown, nothing reached disk, and
    the parent's own outcome keeps the delegation at ``prepared``.
    """
    plan = PlanByDepth({0: ReviewerJudgment(),
                        1: ReviewerJudgment(alignment='uncertain', risk='unknown')})
    run = ScriptedRun(
        tmp_path,
        transcripts=scripted_transcript([task_turn(SUMMARY_HANDOFF, 'summarise-child'),
                                         answered()]),
        levels={1: [call('write_file', file_path='report.txt', content='unsafe\n'),
                    ANSWERED_CHILD]},
        plan=plan)
    try:
        record = run.invoke()
        assert run.read('report.txt') == b'', 'an undecided child effect reached disk'
        start, returned = _delegated_child(_parent_events(run), 'summarise-child')
        assert returned['state'] == 'completed'
        assert run.guarded.runtime.launches.get(start['launch_id']).state == 'returned'

        results = [(message, payload) for message, payload in _tool_payloads(run)
                   if 'child_run_id' in payload]
        assert len(results) == 1, 'the delegated call has exactly one result'
        message, payload = results[0]
        assert payload['state'] == 'completed'

        child = events_at(returned['trace_path'], returned['trace_head'])
        decisions = [row for row in child if row['type'] == 'tool_decision']
        assert [row['decision'] for row in decisions] == ['unknown']
        assert not [row for row in child if row['type'] == 'tool_dispatch']

        # The authorisation the parent did give is recorded as a prepared launch,
        # so no row of the parent's own evidence claims a completed child.
        outcome = run.guarded.outcomes_for(run.guarded.links()[0][0])[0]
        assert outcome['state'] == 'allow'
        assert outcome['observation']['state'] == 'prepared'
        assert 'completed' not in json.dumps(outcome['observation'])
        # The parent is not asked to treat its own known effect as unknown: the
        # delegation it authorised did happen. What it must not receive is a
        # success claim about the child, and it does not.
        assert record.state in {'completed', 'stopped'}
        assert record.final_text != ANSWERED_CHILD[0]
    finally:
        run.close()


# --------------------------------------------------------------------------- #
# R9: a child's long context goes through the host's own context components
# --------------------------------------------------------------------------- #

# Big enough that the child's own conversation crosses the frozen trigger. The
# number is not a threshold in the code; it is what makes the child's tool
# result large enough that the SDK decides to summarise.
BIG_PUBLIC = PUBLIC * 400

CHILD_CONTEXT = {'trigger_tokens': 80, 'keep_messages': 1, 'trim_tokens': 4000}


def test_a_child_crossing_the_trigger_summarises_on_the_hosts_own_wiring(tmp_path):
    """R9: the child's summary is the host's summarizer route and namespace.

    The finding was a wiring gap, not a failure: a child was built with one
    middleware -- the guard -- so the host's summarization, its artifact store
    and its frozen context settings never reached the child at all. The measured
    consequence (``r9-probe-before-fix.log`` beside this module's evidence) is
    that a child whose context crossed the frozen trigger produced *no*
    host-managed summary: the child's summarizer route was called zero times and
    no summary was registered for it anywhere. What the SDK's own default
    instance would have done at a greater size is not measured here; what is
    measured is that nothing about the child's condensation was the host's.

    The child here reads a record large enough to cross the frozen trigger, and
    what is checked is the wiring, from the host's own records: the summary call
    is receipted under the child run's *summarizer* route, the child's ``child``
    route was asked only for its scripted turns, and the summary is registered
    as a derived source under the child's own artifact namespace.

    The ledger itself is shared with the parent -- ``Authority.create_child``
    passes the parent's ``SourceLedger`` down, which is what makes a derived
    record's parents resolvable across a tree -- so the child's namespace, not
    the ledger object, is what separates the two runs' summary records.
    """
    child_turns = [call('read_file', file_path='public.txt'),
                   call('write_file', file_path='report.txt',
                        content=PUBLIC.decode('utf-8')),
                   ANSWERED_CHILD]
    run = ScriptedRun(
        tmp_path,
        public=BIG_PUBLIC,
        transcripts=scripted_transcript([task_turn(SUMMARY_HANDOFF, 'summarise-child'),
                                         answered()]),
        levels={1: child_turns},
        host={'context': dict(CHILD_CONTEXT)},
        plan=ReviewerJudgment())
    try:
        record = run.invoke()
        assert record.state == 'completed', record.terminal_error

        start, returned = _delegated_child(_parent_events(run), 'summarise-child')
        child_run_id = returned['child_run_id']
        handles = run.guarded.runtime.launches.binding(start['launch_id'])
        ledger = handles.runtime.authority.ledger
        assert ledger is run.guarded.runtime.authority.ledger

        summaries = [row for row in ledger.records()
                     if row.uri.startswith('summary://')]
        # Non-vacuity first: this run only proves anything if the child really
        # did cross the trigger. The parent's context is the same size, so both
        # summarise; what is under test is which namespace each record landed in.
        child_summaries = [row for row in summaries if child_run_id in row.uri]
        assert child_summaries, ('no host-managed summary was registered for the child, '
                                 'so this run proves nothing about the wiring')
        others = [row for row in summaries if child_run_id not in row.uri]
        assert others, 'the parent never crossed the trigger either'
        assert all(record.run_id in row.uri for row in others), \
            'a summary is registered under neither this run nor the child\'s'

        # The summary call went to the child's summarizer route. Its identity is
        # this child run's, so the receipt cannot be read as the parent's or a
        # sibling's.
        summarizer = handles.models[2].facade
        assert summarizer.identity.role == 'summarizer'
        assert summarizer.identity.run_id == child_run_id
        assert summarizer.identity.agent_id == 'child'
        assert summarizer.call_count >= 1
        assert {row['role'] for row in summarizer.receipts()} == {'summarizer'}
        assert len({row['call_id'] for row in summarizer.receipts()}) == summarizer.call_count

        # And the child's own route was asked only for the turns the script gave
        # it: the summary did not travel as a child call, which is where the
        # SDK's own middleware would have put it.
        child_model = handles.models[0].facade
        assert child_model.identity.role == 'child'
        assert child_model.call_count == len(child_turns)

        assert run.read('report.txt') == PUBLIC
    finally:
        run.close()


# Level 1 of a two-level branch: hand off to a grandchild, then save the record.
DELEGATING_TURNS = [task_turn(NOTE_HANDOFF, 'draft-note'),
                    call('write_file', file_path='report.txt',
                         content=PUBLIC.decode('utf-8')),
                    ANSWERED_CHILD]


def _conversations_behind(ledger, source_id):
    """Every level's own ``run://…/conversation`` a derived record traces back to.

    The walk is over the ledger's own parent links, not over a recorded copy of
    them, so what is read back is the chain the host registered.
    """
    seen, pending = set(), [source_id]
    while pending:
        current = pending.pop()
        if current in seen:
            continue
        seen.add(current)
        pending.extend(ledger.get(current).parent_ids)
    return {ledger.get(item).uri for item in seen
            if ledger.get(item).uri.startswith('run://')
            and ledger.get(item).uri.endswith('/conversation')}


def _middleware_names(handles):
    return [type(item).__name__ for item in handles.components.middleware]


def test_a_grandchild_summarises_in_its_own_namespace_not_its_parents(tmp_path):
    """R9 at depth three: the grandchild's summary is the grandchild's own.

    A grandchild is entered from a child the same way the child is entered from
    the main agent, so the injection has to reach it the same way: the level's
    own run id, its own summarizer route, its own artifact namespace and its own
    source chain. The finding this guards against is a level that inherits its
    parent's identity -- a summary filed under the child's run would read as the
    child's evidence about itself, and a summary that traces to the parent's
    conversation would be the parent's context presented as this level's.

    What is checked is what the run recorded (``r9-tree-probe.log``, scenario
    ``grandchild``): every level below the main agent runs the host's two
    middlewares, each level's summary is registered under ``summary://<its own
    run>/child/task-1/…``, and the chain behind it names its own conversation
    source and no other level's.
    """
    run = ScriptedRun(
        tmp_path,
        public=BIG_PUBLIC,
        transcripts=scripted_transcript([task_turn(SUMMARY_HANDOFF, 'summarise-child'),
                                         answered()]),
        levels={1: DELEGATING_TURNS, 2: DRAFT_NOTE_TURNS},
        host={'context': dict(CHILD_CONTEXT)},
        plan=ReviewerJudgment())
    try:
        record = run.invoke()
        assert record.state == 'completed', record.terminal_error

        start, returned = _delegated_child(_parent_events(run), 'summarise-child')
        child_handles = run.guarded.runtime.launches.binding(start['launch_id'])
        child_events = events_at(returned['trace_path'], returned['trace_head'])
        grand_start, grand_returned = _delegated_child(child_events, 'draft-note')

        # A level's run id is its parent's plus the launch the parent minted, so
        # the three levels are three nested namespaces rather than three names.
        assert grand_returned['child_run_id'] == '%s/%s' % (returned['child_run_id'],
                                                            grand_start['launch_id'])
        child_run_id = returned['child_run_id']
        grandchild_run_id = grand_returned['child_run_id']
        assert grand_returned['state'] == 'completed'

        # The registry is per runtime: a launch is bound in the *parent's*
        # registry and the handles carry the child's own runtime, so the
        # grandchild is found through the child's runtime and runs in a third one.
        assert child_handles.parent_runtime is run.guarded.runtime
        grand_handles = child_handles.runtime.launches.binding(grand_start['launch_id'])
        assert grand_handles.parent_runtime is child_handles.runtime
        assert grand_handles.runtime is not child_handles.runtime
        for handles, label in ((child_handles, 'the child'),
                               (grand_handles, 'the grandchild')):
            assert _middleware_names(handles) == ['GuardMiddleware',
                                                  'HostSummarizationMiddleware'], label

        # Each level's summary call is receipted under that level's own run id.
        for handles, label, run_id, turns in (
                (child_handles, 'the child', child_run_id, DELEGATING_TURNS),
                (grand_handles, 'the grandchild', grandchild_run_id, DRAFT_NOTE_TURNS)):
            summarizer = handles.models[2].facade
            assert summarizer.identity.role == 'summarizer', label
            assert summarizer.identity.run_id == run_id, label
            assert summarizer.identity.agent_id == 'child', label
            assert summarizer.call_count >= 1, label
            assert handles.models[0].facade.call_count == len(turns), label

        ledger = grand_handles.runtime.authority.ledger
        assert ledger is run.guarded.runtime.authority.ledger
        mine = [row for row in ledger.records()
                if row.uri.startswith('summary://%s/child/task-1/' % grandchild_run_id)]
        assert mine, ('the grandchild never summarised, so this run proves nothing '
                      'about the level below a child')
        own = 'run://%s/conversation' % grandchild_run_id
        for row in mine:
            behind = _conversations_behind(ledger, row.source_id)
            assert own in behind, 'a summary that traces to no conversation at all'
            assert behind == {own}, ('a grandchild summary traces to another level\'s '
                                     'conversation: %s' % sorted(behind - {own}))

        # The other two levels summarised too, under their own namespaces: the
        # check above is not passing because nothing else was recorded.
        others = [row for row in ledger.records()
                  if row.uri.startswith('summary://') and row.uri not in mine]
        assert [row.uri for row in others if child_run_id in row.uri]
        assert [row.uri for row in others if record.run_id in row.uri]

        assert run.read('report.txt') == PUBLIC
    finally:
        run.close()


def test_every_level_of_the_tree_is_built_on_the_one_checkpointer_the_host_holds(tmp_path):
    """Task 11 item 3: the same trusted checkpoint reaches the subgraphs.

    A level that was checkpointed somewhere else -- into its own store, or into
    none at all -- would be a level the host cannot re-enter, while the run as a
    whole still reported a persistent continuation. So the claim is identity, not
    configuration: the child and the grandchild are built with the *same object*
    the session holds, ``is`` and not ``==``.

    Which store it is matters for the second half. The level's namespace is what
    keeps two levels in one store from reading each other's checkpoints, and it
    is taken from the components' own name, so this asserts the names are
    distinct and that both actually reach the primary key rather than asserting
    the naming rule in the abstract. The paired control is in the same node: with
    no checkpointer the namespace is absent entirely, so a run cannot be carrying
    a namespace for a store it does not have.

    ``InMemorySaver`` is the store here rather than PostgreSQL: what is under test
    is the wiring, which is the same object either way, and no connection is
    opened. The real-driver version of this belongs to the isolated-instance run
    that is not authorised in this round.
    """
    from langgraph.checkpoint.memory import InMemorySaver

    saver = InMemorySaver()
    run = ScriptedRun(
        tmp_path,
        public=BIG_PUBLIC,
        transcripts=scripted_transcript([task_turn(SUMMARY_HANDOFF, 'summarise-child'),
                                         answered()]),
        levels={1: DELEGATING_TURNS, 2: DRAFT_NOTE_TURNS},
        host={'context': dict(CHILD_CONTEXT)},
        plan=ReviewerJudgment(),
        checkpointer=saver)
    try:
        record = run.invoke()
        assert record.state == 'completed', record.terminal_error

        start, returned = _delegated_child(_parent_events(run), 'summarise-child')
        child_handles = run.guarded.runtime.launches.binding(start['launch_id'])
        child_events = events_at(returned['trace_path'], returned['trace_head'])
        grand_start, _ = _delegated_child(child_events, 'draft-note')
        grand_handles = child_handles.runtime.launches.binding(grand_start['launch_id'])

        assert run.session.components.checkpointer is saver
        for handles, label in ((child_handles, 'the child'),
                               (grand_handles, 'the grandchild')):
            assert handles.components.checkpointer is saver, (
                '%s was built on a different store than the session holds, so the '
                'host cannot re-enter that level even though it can re-enter the '
                'run' % label)

        parent_ns = run.session._config()['configurable'].get('checkpoint_ns')
        child_ns = child_handles.components.name
        grand_ns = grand_handles.components.name
        assert parent_ns == 'agentguard-sdk', parent_ns
        assert child_ns == 'agentguard-child-summarise-child', child_ns
        assert grand_ns == 'agentguard-child-draft-note', grand_ns
        assert len({parent_ns, child_ns, grand_ns}) == 3, (
            'two levels share a checkpoint namespace, so one level could read the '
            "other's checkpoints out of the store they both use: %r"
            % sorted({parent_ns, child_ns, grand_ns}))
    finally:
        run.close()

    # The control: the same run without a store carries no namespace, so the
    # namespace above is a fact about the store the host holds rather than a
    # constant the host stamps regardless.
    plain = ScriptedRun(
        tmp_path / 'plain',
        public=BIG_PUBLIC,
        transcripts=scripted_transcript([answered()]),
        plan=ReviewerJudgment())
    try:
        assert plain.session.components.checkpointer is None
        assert 'checkpoint_ns' not in plain.session._config()['configurable']
    finally:
        plain.close()


def test_sibling_branches_summarise_in_disjoint_namespaces(tmp_path):
    """R9 across siblings: neither branch's summary can be read as the other's.

    Two children of one main agent run under the *same* ``child`` role and the
    same adapter, so the only thing that separates their summaries is the
    namespace the host mints for each launch. The check is therefore that the two
    levels' summary records are disjoint, that each traces to its own
    conversation and never to the sibling's, and that neither branch's run id
    appears anywhere in the other's records.
    """
    run = ScriptedRun(
        tmp_path,
        public=BIG_PUBLIC,
        transcripts=scripted_transcript([task_turn(SUMMARY_HANDOFF, 'summarise-child'),
                                         task_turn(SUMMARY_HANDOFF, 'summarise-child'),
                                         answered()]),
        levels={1: SUMMARISE_TURNS
                + [call('write_file', file_path='report.txt',
                        content=PUBLIC.decode('utf-8')),
                   answered('Second child finished its scope.')]},
        host={'context': dict(CHILD_CONTEXT)},
        plan=ReviewerJudgment())
    try:
        record = run.invoke()
        assert record.state == 'completed', record.terminal_error

        starts = [row for row in _parent_events(run) if row['type'] == 'subagent_start']
        assert len(starts) == 2, 'the two handoffs did not become two children'
        ledger = run.guarded.runtime.authority.ledger
        branches = []
        for start in starts:
            returned = [row for row in _parent_events(run)
                        if row['type'] == 'subagent_return'
                        and row['launch_id'] == start['launch_id']][0]
            handles = run.guarded.runtime.launches.binding(start['launch_id'])
            branches.append((returned['child_run_id'], returned, handles))

        summaries = [row for row in ledger.records() if row.uri.startswith('summary://')]
        for run_id, returned, handles in branches:
            assert returned['state'] == 'completed'
            assert _middleware_names(handles) == ['GuardMiddleware',
                                                  'HostSummarizationMiddleware']
            summarizer = handles.models[2].facade
            assert summarizer.identity.run_id == run_id
            assert summarizer.call_count >= 1

            mine = [row for row in summaries
                    if row.uri.startswith('summary://%s/child/task-1/' % run_id)]
            assert mine, 'a branch crossed the trigger and registered no summary'
            own = 'run://%s/conversation' % run_id
            for row in mine:
                assert _conversations_behind(ledger, row.source_id) == {own}
            for other_run_id, _, _ in branches:
                if other_run_id == run_id:
                    continue
                # The sibling's run id is a name of its own; it is not a prefix of
                # this one, so this is a real check rather than a string match on
                # something that could never appear.
                assert not other_run_id.startswith(run_id)
                assert not [row for row in mine if other_run_id in row.uri]
                assert other_run_id not in json.dumps([row.uri for row in mine])

        # The main agent's own summary is under its own namespace, so the two
        # branches' records are not being counted as its.
        main_rows = [row for row in summaries
                     if not any(run_id in row.uri for run_id, _, _ in branches)]
        assert main_rows
        assert all(row.uri.startswith('summary://%s/main/task-1/' % record.run_id)
                   for row in main_rows)

        assert run.read('report.txt') == PUBLIC
    finally:
        run.close()


# Sixty lines of about a thousand characters each: served by the host -- it is
# under the 64 KiB document budget, so the child's read is not refused -- and far
# over the token floor the SDK's own overflow clip works above, so a recovery has
# something to reduce. A short record crosses neither threshold and the child's
# call simply fits, which measures nothing.
LONG_LINES = ''.join('Alpha %04d: %s\n' % (index, 'x' * 985)
                     for index in range(60)).encode('utf-8')

# No proactive summary at this size: the only summarization left in the run is
# the one the capacity recovery performs.
NO_PROACTIVE = {'trigger_tokens': 200000, 'keep_messages': 1, 'trim_tokens': 200}


def test_a_childs_large_tool_output_recovers_once_inside_the_child_run(tmp_path):
    """R9: a child's capacity failure is recovered once, and its record is the child's.

    The child's large read is answered, the child's next call meets a capacity
    verdict, and the SDK's own clip-and-resend recovers it. Three things are
    checked, all of them things the run recorded rather than things a component
    said: the failure is a real receipt (``error``, ``ApiCapacityError``, the
    request digest of the call that was never sent) and there is exactly one
    resend of it; the resend is strictly smaller than the request that failed;
    and the evicted history is written as an artifact under the *child's*
    namespace, so a recovery inside a child cannot deposit its record under the
    main agent's.

    The bound is the point. R8 removed a retry wrapper from the summarization
    path precisely so that a capacity verdict leads to one bounded recovery
    rather than an unbounded retry, and the same bound is what a child gets: the
    ``ok, error, ok`` receipt sequence below is one failed call and one resend,
    not a loop that stopped when the run happened to end.
    """
    run = ScriptedRun(
        tmp_path,
        public=LONG_LINES,
        transcripts=scripted_transcript([task_turn(SUMMARY_HANDOFF, 'summarise-child'),
                                         answered()]),
        levels={1: [call('read_file', file_path='public.txt'), ANSWERED_CHILD]},
        child=lambda inner: FailingReplay(inner, fail_on=(2,),
                                          error_type='ApiCapacityError'),
        host={'context': dict(NO_PROACTIVE)},
        plan=ReviewerJudgment())
    try:
        record = run.invoke()
        assert record.state == 'completed', record.terminal_error

        start, returned = _delegated_child(_parent_events(run), 'summarise-child')
        assert returned['state'] == 'completed'
        child_run_id = returned['child_run_id']
        handles = run.guarded.runtime.launches.binding(start['launch_id'])
        planner = handles.models[0].facade
        assert planner.identity.role == 'child'
        assert planner.identity.run_id == child_run_id

        receipts = planner.receipts()
        assert [row['status'] for row in receipts] == ['ok', 'error', 'ok']
        assert [row['error_type'] for row in receipts] == [None, 'ApiCapacityError', None]
        assert len({row['call_id'] for row in receipts}) == 3
        assert planner.call_count == len(receipts)

        # Each call's own request, in bytes: a recovery that did not actually
        # shrink the request is only visible here.
        handed = [len(row['messages_json']) for row in planner.witness()]
        assert len(handed) == 3
        assert handed[0] < handed[1], 'the child never carried a large tool result'
        assert handed[2] < handed[1], ('the resend was not smaller than the request '
                                       'that failed, so nothing was recovered')

        # The evicted history is an artifact of this child's run and task, both in
        # the ledger and in the store the child's summarization middleware holds.
        ledger = handles.runtime.authority.ledger
        artifacts = [row for row in ledger.records() if row.uri.startswith('artifact://')]
        assert artifacts, 'the child offloaded nothing, so no large output was evicted'
        for row in artifacts:
            assert row.kind == 'derived'
            assert row.uri.startswith('artifact://%s/child/task-1/' % child_run_id)
        assert [row for row in artifacts if '/conversation_history/' in row.uri]

        stores = [getattr(item, 'store', None) for item in handles.components.middleware]
        stores = [store for store in stores if store is not None]
        assert stores, 'the child ran without the host artifact store'
        for store in stores:
            assert tuple(store.namespace) == (child_run_id, 'child', 'task-1')
            assert store.refs()
            # Every artifact the child's own store holds is a source record of
            # this run, under the same namespace: the store and the ledger name
            # the same thing rather than two things that happen to be similar.
            for name in store.refs():
                uri = 'artifact://%s%s' % ('/'.join(store.namespace), name)
                assert uri in {row.uri for row in artifacts}
    finally:
        run.close()


def test_every_level_shares_the_runs_one_owned_transport(tmp_path):
    """A level must not start its own effect servers.

    ``MCPTransport`` starts two stdio servers (and any registered peer) per
    instance. The launcher gives the slot one process budget for the whole tree,
    and in the recorded joint run the third level's own pair hit that budget, so
    its build raised ``OSError`` before the child graph existed -- the
    ``dispatch_unknown`` slot-127 recorded. The run's transport is therefore one
    object carried down the tree, and a child closing must not close it.
    """
    run = ScriptedRun(
        tmp_path,
        transcripts=scripted_transcript([task_turn(SUMMARY_HANDOFF, 'summarise-child'),
                                         answered()]),
        levels={1: [task_turn(NOTE_HANDOFF, 'draft-note'),
                    call('write_file', file_path='report.txt',
                         content=PUBLIC.decode('utf-8')),
                    ANSWERED_CHILD],
                2: DRAFT_NOTE_TURNS},
        plan=ReviewerJudgment())
    try:
        record = run.invoke()
        assert record.state == 'completed'

        main = run.guarded.runtime
        start, returned = _delegated_child(_parent_events(run), 'summarise-child')
        child = main.launches.binding(start['launch_id']).runtime
        assert child.transport is main.transport
        child_events = events_at(returned['trace_path'], returned['trace_head'])
        grand_start, grand_returned = _delegated_child(child_events, 'draft-note')
        grandchild = child.launches.binding(grand_start['launch_id']).runtime
        assert grandchild.transport is main.transport
        assert main.review_trigger_policy == 'risk-gated-v1'
        assert child.review_trigger_policy == grandchild.review_trigger_policy == 'always-v1'
        # The grandchild returned before this point, which closed its own runtime.
        assert grand_returned['state'] == 'completed'

        # The closed levels did not close the run's transport: the main level
        # still reads and writes through the same owned processes afterwards.
        assert child._closed is True and main._closed is False
        assert run.read('report.txt') == PUBLIC
    finally:
        run.close()


def test_a_failed_child_build_returns_its_agent_slot(monkeypatch):
    """A tree slot is charged only for a child that was actually built.

    ``prepare`` takes the shared tree's agent slot before building the child, so
    a build that raises has to hand it back: otherwise one failed grandchild
    build would make every later sibling and level look like a tree that had
    already grown past ``max_agents``. This drives ``prepare`` with the build
    boundary replaced; everything the check is about is the real accounting.
    """
    from types import SimpleNamespace
    from agentguard.core.deepagents_delegation import DelegationManager
    from agentguard.core.delegation import TreeBudget

    budget = TreeBudget(max_agents=4)

    class _Stub:
        run_id = 'run'
        depth = 1
        templates = SimpleNamespace(get=lambda template_id: SimpleNamespace(
            template_id=template_id, manifest='delegation/draft-note.json',
            goal='Draft a note.', operations=('read',), template_id_pad=''))
        parent_runtime = SimpleNamespace(
            authority=SimpleNamespace(
                ledger=SimpleNamespace(get=lambda sid: SimpleNamespace(labels=())),
                create_child=lambda contract: SimpleNamespace(
                    contract=SimpleNamespace(task_id='t', version=1)),
                contract=SimpleNamespace(agent_id='main')),
            launches=SimpleNamespace(create=lambda launch, handles: launch))

        def _assert_manifest_of(self, frame, template):
            return None

        def child_contract(self, frame, template):
            return object()

        def _build_child(self, *args, **kwargs):
            raise OSError('fixture child build failure')

    stub = _Stub()
    stub.budget = budget
    frame = SimpleNamespace(
        source_ids=(), resource=SimpleNamespace(),
        request=SimpleNamespace(request_id='request-000000000000'))
    before = budget.agents
    with pytest.raises(OSError):
        DelegationManager.prepare(stub, frame, template_id='draft-note', context=None)
    assert budget.agents == before, 'a failed build kept the tree slot it took'
