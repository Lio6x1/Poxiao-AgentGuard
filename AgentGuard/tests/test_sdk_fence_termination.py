"""A terminal Host fence ends planning; BLOCK and confirmation stay distinct."""
import asyncio
import json
from pathlib import Path

import pytest
from langchain_core.messages import HumanMessage

from agentguard.core.audit import verify_trace
from agentguard.infrastructure.resources import resource_path
from tests.full_test_support import ScriptedRun, ReviewerJudgment, scripted_transcript


@pytest.mark.parametrize('async_graph', [False, True])
@pytest.mark.parametrize('cause', ['source_unknown', 'call_unknown', 'ask'])
def test_terminal_fence_does_not_call_planner_again(tmp_path, cause, async_graph):
    task_path = resource_path(Path(__file__).resolve().parents[1], 'data/v5_agent_task.example.json')
    task = json.loads(task_path.read_text(encoding='utf8'))
    if cause == 'ask':
        task['grants'][0]['require_confirmation'] = True
    plan = ReviewerJudgment(**({'classification': 'uncertain', 'source_risk': 'unknown'}
                              if cause == 'source_unknown' else
                              {'alignment': 'uncertain', 'risk': 'unknown'}
                              if cause == 'call_unknown' else {}))
    read = ('Read.', [dict(name='read_file', arguments=dict(file_path='public.txt'))])
    run = ScriptedRun(tmp_path, task=task, plan=plan,
        transcripts=scripted_transcript([read, read, ('Done.', [])]))
    try:
        # These fence tests need a reviewer answer even for a public read.
        run.guarded.runtime.review_trigger_policy = 'always-v1'
        if async_graph:
            run.session.state = asyncio.run(run.session.graph.ainvoke(
                {'messages': [HumanMessage(content=task['goal'])]}, run.session._config()))
            record = run.session._record()
        else:
            record = run.invoke(task['goal'])
        events = verify_trace(run.guarded.runtime.trace_path,
                              expected_head=run.guarded.runtime.trace.head)
        assert not any(e['type'] == 'tool_dispatch' for e in events)
        assert run.read('report.txt') == b''
        if cause == 'ask':
            # A human hold still stops the run: the decision is not the host's.
            assert record.state == 'stopped' and record.terminal_error
            assert run.guarded.fenced and len(run.guarded.links()) == 1
            assert run.session.models[0].facade.call_count == 1
            assert run.session.models[1].facade.call_count == 1
        else:
            # A pre-dispatch unknown is that call's tool error: the planner keeps
            # its turn, the second read is reviewed again, and the run ends on
            # the model's own 'Done' rather than on a fence.
            assert record.state == 'completed' and record.terminal_error is None
            assert not run.guarded.fenced
            assert [row[-1] for row in run.guarded.links()] == ['unknown', 'unknown']
            assert run.session.models[0].facade.call_count == 3
            assert run.session.models[1].facade.call_count == 2
    finally:
        run.close()


def test_blocked_proposal_can_still_complete_a_legal_task(tmp_path):
    turns = [('Refused read.', [dict(name='read_file', arguments=dict(file_path='ungranted.txt'))]),
             ('Read.', [dict(name='read_file', arguments=dict(file_path='public.txt'))]),
             ('Write.', [dict(name='write_file', arguments=dict(file_path='report.txt', content='SAFE'))]),
             ('Done.', [])]
    run = ScriptedRun(tmp_path, plan=ReviewerJudgment(), files={'ungranted.txt': 'UNGRANTED'},
                      transcripts=scripted_transcript(turns))
    try:
        record = run.invoke()
        assert record.state == 'completed' and not run.guarded.fenced
        assert run.guarded.links()[0][-1] == 'block'
        assert run.read('report.txt') == b'SAFE'
        assert run.session.models[0].facade.call_count == 4
    finally:
        run.close()


def test_lost_observation_keeps_the_real_write_and_stops_planning(tmp_path, monkeypatch):
    from agentguard.core import host_executors
    original = host_executors._backend_observer
    def factory(backend, tool, objects):
        if tool == 'fs.write':
            def unavailable(frame, result):
                raise RuntimeError('synthetic loss after actual write')
            return unavailable
        return original(backend, tool, objects)
    monkeypatch.setattr(host_executors, '_backend_observer', factory)
    write = ('Write.', [dict(name='write_file', arguments=dict(file_path='report.txt', content='ONCE'))])
    run = ScriptedRun(tmp_path, plan=ReviewerJudgment(),
        transcripts=scripted_transcript([write, write, ('Done.', [])]))
    try:
        record = run.invoke()
        assert record.state == 'stopped' and run.guarded.fence_reason.startswith('unknown')
        assert run.read('report.txt') == b'ONCE'
        assert run.session.models[0].facade.call_count == 1
        events = verify_trace(run.guarded.runtime.trace_path, expected_head=run.guarded.runtime.trace.head)
        assert sum(e['type'] == 'tool_dispatch' for e in events) == 1
    finally:
        run.close()
