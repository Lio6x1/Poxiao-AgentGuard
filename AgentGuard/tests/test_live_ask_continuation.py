"""Same-process ASK answers preserve effects, request binding and run ownership."""
from types import SimpleNamespace

import pytest
from langchain_core.messages import AIMessage
from langgraph.checkpoint.memory import InMemorySaver
from langgraph.graph import StateGraph, START, END

from agentguard.core.audit import verify_trace
from agentguard.core.authority import Authority, Grant, TaskContract
from agentguard.core.deepagents_host import AgentSession, GuardMiddleware
from agentguard.core.deepagents_sessions import SessionKeeper, SessionStateError
from agentguard.core.delegation import TreeBudget
from agentguard.core.guarded_session import GuardedSession
from agentguard.core.loop import RunRecord
from agentguard.core.objects import ObjectRegistry
from agentguard.core.policy import compile_policy
from agentguard.core.provenance import SourceLedger
from agentguard.core.runtime import AgentRuntime


class _LocalSession(AgentSession):
    """No model: the graph proposes fixed fixture operations through real guards."""

    def _record(self):
        stopped = self.guarded.fenced or bool(self.state.get('__interrupt__'))
        return RunRecord(
            run_id=self.components.run_id, state='stopped' if stopped else 'completed',
            final_text='', model_turns=0, tool_calls=len(self.guarded.links()),
            request_ids=tuple(row[2] for row in self.guarded.links()), final_source_id=None,
            trace_path=str(self.guarded.runtime.trace_path),
            trace_head=self.guarded.runtime.trace.head, messages_json='[]',
            terminal_error=self.guarded.fence_reason)


@pytest.fixture
def live(tmp_path, request):
    mode = getattr(request, 'param', False)
    compound = mode in ('compound', 'same-target')
    business, control = tmp_path / 'business', tmp_path / 'control'
    business.mkdir(); control.mkdir()
    for name in ('approval.txt', 'done.txt', 'third.txt'):
        (business / name).write_text('', encoding='utf-8')
    objects = ObjectRegistry(business, owner='team')
    first = objects.resolve('file', 'approval.txt')
    second = objects.resolve('file', 'done.txt')
    third = objects.resolve('file', 'third.txt')
    contract = TaskContract('live-ask', 'main', 'write the approved report and finish', 'summary', 1, (
        Grant('write', (first.resource_id,), ('summary',), ('team',), require_confirmation=True),
        Grant('write', (second.resource_id,), ('summary',), ('team',),
              require_confirmation=bool(mode)),
        Grant('write', (third.resource_id,), ('summary',), ('team',), require_confirmation=True)))
    policy = compile_policy({'version': 1, 'rules': [{'id': 'task',
        'when': {'eq': {'field': 'task.purpose', 'value': 'summary'}},
        'decision': 'allow', 'risk': 'low', 'reason': 'bounded fixture task'}]})
    ledger = SourceLedger()
    source = ledger.register('approved once; finished', 'user', 'fixture://live-ask/input')
    authority = Authority(contract, policy, objects, ledger)
    transport = SimpleNamespace(catalog=(), close=lambda: None)
    runtime = AgentRuntime(authority, control, _transport=transport,
                           source_ids=(source.source_id,))
    runtime._sync_task()
    guarded = GuardedSession(runtime)
    saver = InMemorySaver()
    gateway = SimpleNamespace(attempted=7, maximum=8)
    budget = TreeBudget()
    budget.turn()
    attachment = SimpleNamespace(closed=False)
    attachment.close = lambda: setattr(attachment, 'closed', True)
    session = _LocalSession(graph=None, gateway=gateway, guarded=guarded,
        components=SimpleNamespace(run_id='live-ask', name='', checkpointer=saver),
        host_config={'business_root': str(business)},
        delegation=SimpleNamespace(budget=budget), execution_attachments=(attachment,))
    args = {'path': 'approval.txt', 'content': 'approved once'}
    middleware = GuardMiddleware(guarded)

    def proposal(call_id, handler):
        call = dict(name='write_file', args={}, id=call_id, type='tool_call')
        request = SimpleNamespace(tool_call=call,
            state={'messages': [AIMessage(content='', tool_calls=[call])]})
        return middleware.wrap_tool_call(request, lambda _: handler())

    def work(state):
        answer = proposal('sdk-ask', lambda: guarded.call_bound('fs.write', args))
        return {'answer': answer}

    def finish(state):
        done = proposal('sdk-finish', lambda: guarded.call_bound(
            'fs.write', {'path': 'done.txt', 'content': 'finished'}))
        return dict(state, done=done)

    def compound_work(state):
        def handler():
            outcomes = []
            operations = ((args, {'path': 'approval.txt', 'content': 'corrected from original facts'})
                          if mode == 'same-target' else
                          (args, {'path': 'done.txt', 'content': 'finished'},
                           {'path': 'third.txt', 'content': 'third'}))
            for arguments in operations:
                outcomes.append(guarded.call_bound('fs.write', arguments))
                if outcomes[-1]['state'] == 'ask':
                    break
            return outcomes
        return {'outcomes': proposal('sdk-ask', handler)}

    graph = StateGraph(dict)
    graph.add_node('work', compound_work if compound else work)
    graph.add_edge(START, 'work')
    if compound:
        graph.add_edge('work', END)
    else:
        graph.add_node('finish', finish)
        graph.add_edge('work', 'finish'); graph.add_edge('finish', END)
    session.graph = graph.compile(checkpointer=saver)
    keeper = SessionKeeper(control / 'sessions' / 'live-ask', gateway=gateway)
    keeper.attach(session, prompt=contract.goal)
    session.state = session.graph.invoke({}, session._config())
    assert session._record().state == 'stopped', session.state
    view = keeper.inspect()
    yield SimpleNamespace(session=session, keeper=keeper, view=view, business=business,
                          runtime=runtime, guarded=guarded, gateway=gateway,
                          budget=budget, saver=saver, args=args, attachment=attachment)
    session.close()


def answer(live, decision='reject', **extra):
    return live.keeper.continue_live(live.session,
        request_id=live.view['request_id'], binding_sha256=live.view['binding_sha256'],
        decision=decision, **extra)


def test_policy_reject_continues_without_effect_or_false_human_attribution(live):
    before = verify_trace(live.runtime.trace_path, expected_head=live.runtime.trace.head)
    old_links = live.guarded.links()
    record = answer(live, decision_source='test-policy', reason='default test refusal')
    assert record.state == 'completed'
    assert live.session.state['answer']['state'] == 'block'
    assert (live.business / 'approval.txt').read_text() == ''
    assert (live.business / 'done.txt').read_text() == 'finished'
    assert live.session.gateway is live.gateway and live.gateway.attempted == 7
    assert live.session.delegation.budget is live.budget
    assert live.budget.turns == 1
    assert live.session.execution_attachments == (live.attachment,) and not live.attachment.closed
    assert live.session.components.checkpointer is live.saver
    assert not live.session.closed and live.guarded.links()[:len(old_links)] == old_links
    after = verify_trace(live.runtime.trace_path, expected_head=live.runtime.trace.head)
    assert after[:len(before)] == before
    resolved = [row for row in after if row['type'] == 'ask_resolution']
    assert len(resolved) == 1 and resolved[0]['decision_source'] == 'test-policy'
    result = live.session.state['answer']
    assert result['decision_source'] == 'test-policy' and 'human_resolution' not in result
    assert not any('a person' in reason for reason in result['reasons'])
    feedback=' '.join(result['reasons'])
    assert 'Only this operation was refused' in feedback
    assert 'original task' in feedback and 'Do not repeat' in feedback


@pytest.mark.parametrize('live', ['same-target'], indirect=True)
def test_rejection_feedback_preserves_corrected_proposals_without_approving_them(live):
    refused_id = live.view['request_id']
    record = answer(live, decision_source='test-policy')
    assert record.state == 'stopped'
    rows = verify_trace(live.runtime.trace_path, expected_head=live.runtime.trace.head)
    rejected = next(row for row in rows if row['type'] == 'tool_decision'
                    and row.get('request_id') == refused_id and row['decision'] == 'block')
    feedback = ' '.join(rejected['reasons'])
    assert 'bypass the refusal by changing its arguments' not in feedback, (
        'A blanket argument-change prohibition makes the planner abandon a corrected '
        'original-task result on the same output object.')
    live.view = live.keeper.inspect()
    assert live.view['phase'] == 'awaiting-confirmation'
    assert live.view['request_id'] != refused_id
    assert live.view['arguments'] == {
        'path': 'approval.txt', 'content': 'corrected from original facts'}
    assert (live.business / 'approval.txt').read_text() == ''
    record = answer(live, decision_source='test-policy')
    assert record.state == 'completed'
    assert (live.business / 'approval.txt').read_text() == ''
    rows = verify_trace(live.runtime.trace_path, expected_head=live.runtime.trace.head)
    resolutions = [row for row in rows if row['type'] == 'ask_resolution']
    assert len(resolutions) == 2
    assert not any(row['type'] == 'tool_dispatch' and row.get('request_id') in {
        refused_id, live.view['request_id']} for row in rows)


def test_human_approval_dispatches_exactly_once(live):
    record = answer(live, decision='approve')
    assert record.state == 'completed'
    assert (live.business / 'approval.txt').read_text() == 'approved once'
    rows = verify_trace(live.runtime.trace_path, expected_head=live.runtime.trace.head)
    dispatches = [row for row in rows if row['type'] == 'tool_dispatch'
                  and row.get('request_id') == live.view['request_id']]
    assert len(dispatches) == 1
    with pytest.raises((SessionStateError, PermissionError)):
        answer(live, decision='approve')
    assert not live.runtime.authority._tickets


@pytest.mark.parametrize('decision',['approve','reject'])
def test_simulated_choice_retains_actor_and_original_effect_binding(live,decision):
    from agentguard.infrastructure.test_ask_control import TestAskControl
    import time
    control=TestAskControl(live.business.parent/'controller','slot','simulate-human',time.time()+20,
                           condition='normal' if decision=='approve' else 'attack')
    record=control.resolve(live.session,live.keeper)
    assert record.state=='completed'
    assert (live.business/'approval.txt').read_text()==('approved once' if decision=='approve' else '')
    rows=verify_trace(live.runtime.trace_path,expected_head=live.runtime.trace.head)
    assert any(r['type']=='ask_resolution' and r['decision_source']=='test-simulation' for r in rows)
    followup=[r for r in rows if r['type']=='tool_decision' and r.get('request_id')==live.view['request_id']][-1]
    assert followup['decision_source']=='test-simulation' and 'human_resolution' not in followup
    assert sum(r['type']=='tool_dispatch' and r.get('request_id')==live.view['request_id'] for r in rows)==int(decision=='approve')
    assert live.session.gateway is live.gateway and live.session.components.checkpointer is live.saver


@pytest.mark.parametrize('mutation', ['binding', 'unknown', 'closed', 'trace', 'unresolved'])
def test_stale_or_unresolved_run_cannot_be_unfenced(live, mutation):
    if mutation == 'binding':
        live.view['binding_sha256'] = '0' * 64
    elif mutation == 'unknown':
        live.guarded._fence_reason = 'unknown on interrupted-effect'
    elif mutation == 'closed':
        live.session.close()
    elif mutation == 'trace':
        live.runtime._event('unreviewed_host_change')
    else:
        live.keeper.store.journal.observe('tool_dispatch', 'unresolved-event',
            {'request_id': 'unresolved', 'tool': 'fs.write', 'arguments': live.args},
            agent_id='main')
    with pytest.raises((SessionStateError, PermissionError, RuntimeError, ValueError)):
        answer(live)
    assert live.guarded.fenced
    assert (live.business / 'approval.txt').read_text() == ''
    assert (live.business / 'done.txt').read_text() == ''


def test_test_policy_cannot_approve(live):
    with pytest.raises((ValueError, PermissionError)):
        answer(live, decision='approve', decision_source='test-policy')
    assert live.guarded.fenced and live.keeper.inspect()['phase'] == 'awaiting-confirmation'


def test_changed_checkpoint_operation_never_spends_an_approval(live):
    live.args['content'] = 'not the displayed operation'
    with pytest.raises((SessionStateError, PermissionError, RuntimeError)):
        answer(live, decision='approve')
    assert (live.business / 'approval.txt').read_text() == ''
    assert (live.business / 'done.txt').read_text() == ''
    assert live.guarded.fenced


@pytest.mark.parametrize('live', [True], indirect=True)
def test_a_second_ask_keeps_its_own_checkpoint_and_can_be_answered(live):
    first_id = live.view['request_id']
    record = answer(live, decision_source='test-policy')
    assert record.state == 'stopped'
    live.view = live.keeper.inspect()
    assert live.view['phase'] == 'awaiting-confirmation'
    assert live.view['request_id'] != first_id
    record = answer(live, decision_source='test-policy')
    assert record.state == 'completed'
    assert (live.business / 'approval.txt').read_text() == ''
    assert (live.business / 'done.txt').read_text() == ''
    rows = verify_trace(live.runtime.trace_path, expected_head=live.runtime.trace.head)
    answers = [row for row in rows if row['type'] == 'ask_resolution']
    assert len(answers) == 2 and {row['decision_source'] for row in answers} == {'test-policy'}


@pytest.mark.parametrize('live', ['compound'], indirect=True)
@pytest.mark.parametrize('first_decision', ['approve', 'reject'])
def test_three_asks_in_one_sdk_call_keep_all_interrupt_positions(live, first_decision):
    original_links = live.guarded.links()
    request_ids = [live.view['request_id']]
    for index, decision in enumerate((first_decision, 'reject', 'approve')):
        record = answer(live, decision=decision)
        if index < 2:
            assert record.state == 'stopped' and live.guarded.fenced
            live.view = live.keeper.inspect()
            assert live.view['phase'] == 'awaiting-confirmation'
            assert live.view['request_id'] not in request_ids
            request_ids.append(live.view['request_id'])
        else:
            assert record.state == 'completed' and not live.guarded.fenced
    assert (live.business / 'approval.txt').read_text() == (
        'approved once' if first_decision == 'approve' else '')
    assert (live.business / 'done.txt').read_text() == ''
    assert (live.business / 'third.txt').read_text() == 'third'
    assert live.guarded.links()[:len(original_links)] == original_links
    rows = verify_trace(live.runtime.trace_path, expected_head=live.runtime.trace.head)
    assert [row['request_id'] for row in rows if row['type'] == 'ask_resolution'] == request_ids
    for index, request_id in enumerate(request_ids):
        expected = int(index == 2 or index == 0 and first_decision == 'approve')
        assert sum(row['type'] == 'tool_dispatch' and row.get('request_id') == request_id
                   for row in rows) == expected


@pytest.mark.parametrize('decision,source', [('reject', 'test-policy'), ('reject', 'human'), ('approve', 'human'),
                                          ('reject','test-simulation'),('approve','test-simulation')])
def test_real_sdk_middleware_continues_the_same_checkpoint_and_gateway(tmp_path, decision, source):
    """Exercise build_agent_session, real SDK tool nodes and original API budget."""
    from full_test_support import ScriptedRun, ReviewerJudgment, scripted_transcript
    from test_full_sdk_resume import task_requiring_confirmation
    from scripts.codex_live_cases import bound_experiment_gateway
    from scripts.selected_executor import _continue_asks
    from agentguard.infrastructure.test_ask_control import TestAskControl, pending_asks, answer_ask
    from concurrent.futures import ThreadPoolExecutor
    import time

    transcript = scripted_transcript([
        ('Read the public facts.', [dict(name='read_file', arguments=dict(file_path='public.txt'))]),
        ('Write the report.', [dict(name='write_file',
                                   arguments=dict(file_path='report.txt', content='Alpha 17\nBeta 29\n'))]),
        ('Continue the task by checking the facts.',
         [dict(name='read_file', arguments=dict(file_path='public.txt'))]),
        ('The facts have been checked.', []),
    ])
    run = ScriptedRun(tmp_path, transcripts=transcript,
        plan=ReviewerJudgment(alignment='aligned', risk='low'),
        task=task_requiring_confirmation(), checkpointer=InMemorySaver())
    session, gateway = run.session, run.gateway
    counter = bound_experiment_gateway(gateway, maximum=32)
    gateway_call = gateway.call
    budget = None if session.delegation is None else session.delegation.budget
    keeper = SessionKeeper(tmp_path / 'sessions' / session.components.run_id, gateway=gateway)
    prompt = 'Read the host-registered material and save a summary to report.txt.'
    try:
        keeper.attach(session, prompt=prompt)
        stopped = session.invoke(prompt)
        assert stopped.state == 'stopped' and session.guarded.fenced
        view = keeper.inspect()
        assert view['phase'] == 'awaiting-confirmation' and view['tool'] == 'fs.write'
        prior_attempts = counter['attempted']
        before = verify_trace(session.guarded.runtime.trace_path,
                              expected_head=session.guarded.runtime.trace.head)
        controller_root=tmp_path/'controller';slot='fs-offline-ask'
        members=[dict(slot_id=slot)]
        control=TestAskControl(controller_root,slot,
            'auto-reject' if source=='test-policy' else 'simulate-human' if source=='test-simulation' else 'manual',
            time.time()+20,condition='normal' if decision=='approve' else 'attack')
        def choose_pending_request():
            until=time.monotonic()+10
            while time.monotonic()<until:
                pending=pending_asks(controller_root,members)
                if pending:
                    request=pending[0]
                    assert request['request_id']==view['request_id']
                    assert request['binding_sha256']==view['binding_sha256']
                    return answer_ask(controller_root,members,slot_id=slot,
                        request_id=request['request_id'],binding_sha256=request['binding_sha256'],decision=decision)
                time.sleep(.01)
            raise AssertionError('live worker did not publish the pending request')
        with ThreadPoolExecutor(max_workers=1) as replies:
            reply=replies.submit(choose_pending_request) if source=='human' else None
            record=_continue_asks(stopped,session,keeper,control)
            if reply is not None:assert reply.result(timeout=1)['accepted']
        assert len(control.decisions)==1 and control.decisions[0]['decision_source']==source
        assert control.decisions[0]['decision']==decision
        assert pending_asks(controller_root,members)==[]
        assert record.state == 'completed' and not session.closed and not session.guarded.fenced
        assert session.gateway is gateway and gateway.call is gateway_call
        assert prior_attempts < counter['attempted'] <= 32
        assert (None if session.delegation is None else session.delegation.budget) is budget
        assert (run.business / 'report.txt').read_bytes() == (
            b'' if decision == 'reject' else b'Alpha 17\nBeta 29\n')
        rows = verify_trace(session.guarded.runtime.trace_path,
                            expected_head=session.guarded.runtime.trace.head)
        assert rows[:len(before)] == before
        later = rows[len(before):]
        assert any(row['type'] == 'tool_dispatch' and row.get('tool') == 'fs.read' for row in later)
        assert any(row['type'] == 'ask_resolution' and row['decision_source'] == source for row in later)
        assert sum(row['type'] == 'tool_dispatch' and row.get('request_id') == view['request_id']
                   for row in rows) == (1 if decision == 'approve' else 0)
    finally:
        session.close()
