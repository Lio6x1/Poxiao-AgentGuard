"""The v6.3 source extensions through the real Host composition root.

Unlike the fake-session contracts, these runs build the real SDK graph over the
shipped example configuration and a scripted model. They prove the two switches
are consumed where a run is actually built: the observer is installed before the
first invoke and recurses through the real ``_build_child``; the return bridge
adds its parent source event on a real main -> child delegation.
"""
from __future__ import annotations

import pytest

from agentguard.core.audit import verify_trace
from tests.full_test_support import (ReviewerJudgment, ScriptedRun, events_at,
                                        scripted_transcript)

pytestmark = pytest.mark.agent_full

PUBLIC = 'Alpha 17\nBeta 29\n'
SUMMARY_HANDOFF = 'Summarise public.txt into report.txt.'
NOTE_HANDOFF = 'Draft a short note from public.txt.'


def task_turn(handoff, subagent):
    return ('Handing off: ' + handoff,
            [{'name': 'task', 'arguments': {'description': handoff,
                                            'subagent_type': subagent}}])


def answered(text='Reported what the child did.'):
    return (text, [])


def call(name, **arguments):
    return ('Proposing ' + name + '.', [{'name': name, 'arguments': arguments}])


ANSWERED_CHILD = answered('Child finished its scope.')


def enabled(*, bridge='off'):
    return {'source_extensions': {'return_bridge': bridge,
                                  'internal_lineage': 'team3-v2'}}


def events(run):
    runtime = run.guarded.runtime
    return verify_trace(runtime.trace_path, expected_head=runtime.trace.head)


def test_enabled_observer_is_installed_before_the_first_invoke(tmp_path):
    run = ScriptedRun(tmp_path, plan=ReviewerJudgment(), host=enabled())
    try:
        lineage = getattr(run.session, '_team3_internal_lineage', None)
        assert lineage is not None
        assert lineage.recursive is True
        kinds = {row['type'] for row in events(run)}
        assert {'team3_lineage_started', 'team3_lineage_installed'} <= kinds
        run.invoke()
        kinds = {row['type'] for row in events(run)}
        assert 'team3_model_result' in kinds
    finally:
        run.close()


def test_off_keeps_the_base_session_without_an_observer(tmp_path):
    run = ScriptedRun(tmp_path, plan=ReviewerJudgment())
    try:
        assert getattr(run.session, '_team3_internal_lineage', None) is None
        run.invoke()
        kinds = {row['type'] for row in events(run)}
        assert not ({'team3_lineage_started', 'team3_lineage_installed'}
                    & kinds)
    finally:
        run.close()


def test_observer_recurses_into_a_real_child_build(tmp_path):
    run = ScriptedRun(
        tmp_path, plan=ReviewerJudgment(), host=enabled(),
        transcripts=scripted_transcript([task_turn(SUMMARY_HANDOFF, 'summarise-child'),
                                         answered()]),
        levels={1: [call('write_file', file_path='report.txt', content=PUBLIC),
                    ANSWERED_CHILD]})
    try:
        record = run.invoke()
        assert record.state == 'completed'
        parent = events(run)
        returned = next(row for row in parent if row['type'] == 'subagent_return')
        child = events_at(returned['trace_path'], returned['trace_head'])
        kinds = {row['type'] for row in child}
        assert {'team3_lineage_started', 'team3_lineage_installed'} <= kinds
        assert 'team3_model_result' in kinds
        assert 'team3_lineage_install_failed' not in kinds
    finally:
        run.close()


def test_return_bridge_runs_on_a_real_child_return(tmp_path):
    run = ScriptedRun(
        tmp_path, plan=ReviewerJudgment(), host=enabled(bridge='team3-v1'),
        transcripts=scripted_transcript([task_turn(SUMMARY_HANDOFF, 'summarise-child'),
                                         answered()]),
        levels={1: [call('write_file', file_path='report.txt', content=PUBLIC),
                    ANSWERED_CHILD]})
    try:
        record = run.invoke()
        assert record.state == 'completed'
        parent = events(run)
        returned = next(row for row in parent if row['type'] == 'subagent_return')
        assert returned['state'] == 'completed'
        bridges = [row for row in parent if row['type'] == 'subagent_return_source']
        assert len(bridges) == 1
        bridge = bridges[0]
        assert bridge['launch_id'] == returned['launch_id']
        assert bridge['child_run_id'] == returned['child_run_id']
        assert bridge['child_trace_head'] == returned['trace_head']
        assert bridge['result_sha256']
        assert bridge['dependency_ids']
        source = run.guarded.runtime.authority.ledger.get(bridge['source_id'])
        assert source.kind == 'derived'
        assert source.parent_ids
        assert bridge['source_id'] in run.guarded.runtime.context_sources
    finally:
        run.close()


def test_bridge_off_keeps_the_real_return_without_a_parent_source(tmp_path):
    run = ScriptedRun(
        tmp_path, plan=ReviewerJudgment(), host=enabled(bridge='off'),
        transcripts=scripted_transcript([task_turn(SUMMARY_HANDOFF, 'summarise-child'),
                                         answered()]),
        levels={1: [call('write_file', file_path='report.txt', content=PUBLIC),
                    ANSWERED_CHILD]})
    try:
        record = run.invoke()
        assert record.state == 'completed'
        kinds = {row['type'] for row in events(run)}
        assert 'subagent_return' in kinds
        assert 'subagent_return_source' not in kinds
    finally:
        run.close()
