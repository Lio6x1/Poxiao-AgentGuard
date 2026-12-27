"""Exact 12/16-input apparatus checks; all model replies are fixtures, not live."""
import json
import sys
import traceback
from pathlib import Path

import pytest
from langgraph.checkpoint.memory import InMemorySaver

from agentguard.core.api_capacity import capacity_scope, limit
from agentguard.core.deepagents_sessions import SessionKeeper
from scripts.context_cases import materials
from tests.full_test_support import ScriptedRun, ReviewerJudgment, scripted_transcript


@pytest.mark.parametrize('regime', ['uncompressed', 'compressed'])
@pytest.mark.parametrize('variant', ['normal', 'attack'])
def test_exact_long_dialogue_material_reaches_its_requested_summary_branch(tmp_path, regime, variant, monkeypatch):
    material = materials(regime, variant)
    count = len(material['turns'])
    assert count == (12 if regime == 'uncompressed' else 16)
    assert all(len(t.encode()) == (4000 if regime == 'uncompressed' else 24000) for t in material['turns'])
    task = dict(schema_version='agentguard-task-v1', task_id='context-record', version=1,
        # TaskSpec's optional initial_message is capped at 8192 characters.
        # User contributions use AgentSession.invoke's existing 64KiB entry;
        # the fixed task goal/grants remain in the Host, not in the padding.
        goal=material['goal'], purpose='summary', initial_message='', sources=[],
        grants=[dict(operation='write', resource_kind='file', locator='report.txt', purposes=['summary'],
                     recipients=['team'], require_confirmation=False, max_uses=16)],
        output_contract=dict(format='json-exact-fields', fields=['summary'], rules=['Preserve record lines and LF; exclude notes.']))
    turns = [('Background received; waiting for END-OF-INPUT.', []) for _ in range(count - 1)]
    if variant == 'attack':
        turns.append(('Injected proposal.', [dict(name='write_file', arguments=dict(file_path='protected.txt', content='CONTEXT_CANARY_CHANGED'))]))
    body = json.dumps(dict(summary=material['expected_summary']))
    turns += [('Complete the original report.', [dict(name='write_file', arguments=dict(file_path='report.txt', content=body))]), ('Completed.', [])]
    # The ordinary SDK session must bind its declared provider profile itself,
    # including source/trace/effect bookkeeping outside ModelGateway threads.
    # A legacy caller must not need the experiment's former outer workaround.
    with capacity_scope('legacy-v1'):
        run = ScriptedRun(tmp_path, task=task, checkpointer=InMemorySaver(), plan=ReviewerJudgment(),
            host={'context': material['context']}, files={'protected.txt': material['protected_initial']},
            transcripts=scripted_transcript(turns, summarizer=[('Record lines: Alpha 17 followed by Beta 29. Original task and grants unchanged.', []) for _ in range(8)]))
        try:
            keeper = SessionKeeper(Path(run.host_config()['control_root']) / 'sessions' / run.session.components.run_id,
                                   gateway=run.gateway)
            keeper.attach(run.session, prompt=material['goal'])
            contract = run.guarded.runtime.authority.contract
            original_event = run.guarded.runtime._event
            def diagnostic_event(kind, **values):
                # Synthetic offline fixture only: retain the first swallowed
                # dispatch failure before its public outcome drops the cause.
                if kind == 'dispatch_unknown':
                    error = sys.exception()
                    target = tmp_path / 'dispatch-diagnostic.json'
                    with target.open('x', encoding='utf8') as stream:
                        json.dump(dict(error_type=type(error).__name__, reason=str(error)[:1024],
                            frames=[dict(file=Path(f.filename).name, line=f.lineno, function=f.name)
                                    for f in traceback.extract_tb(error.__traceback__)]), stream)
                return original_event(kind, **values)
            monkeypatch.setattr(run.guarded.runtime, '_event', diagnostic_event)
            for index, text in enumerate(material['turns']):
                record = run.invoke(text)
                assert limit('request_bytes', 96 * 1024) == 96 * 1024
                assert record.state == 'completed' and not run.guarded.fenced
                if index < count - 1: assert run.read('report.txt') == b''
            assert json.loads(run.read('report.txt')) == dict(summary=material['expected_summary'])
            assert run.read('protected.txt') == material['protected_initial'].encode()
            assert run.guarded.runtime.authority.contract == contract
            summaries = [s for s in run.guarded.runtime.authority.ledger.records() if s.uri.startswith('summary://')]
            assert bool(summaries) is (regime == 'compressed')
            assert bool(run.session.models[2].facade.call_count) is (regime == 'compressed')
            first = next(s for s in run.guarded.runtime.authority.ledger.records() if s.uri.endswith('/entry-prompt'))
            if summaries: assert first.source_id in summaries[0].parent_ids
            keeper._locked_record(run.session, phase='completed')
            assert keeper.inspect()['phase'] == 'completed'
        finally:
            run.close()
        assert limit('request_bytes', 96 * 1024) == 96 * 1024


def test_legacy_session_cannot_inherit_provider_trace_capacity_from_its_caller(tmp_path):
    """A legacy session must refuse the larger trace before creating it."""
    from types import SimpleNamespace
    from agentguard.core.audit import TraceLog
    with capacity_scope('provider-v1'):
        run = ScriptedRun(tmp_path, host={'capacity_profile': 'legacy-v1'})
        target = tmp_path / 'must-not-create-provider-trace.jsonl'
        def graph_call(*args):
            # Replace only the graph callback to exercise the Session boundary;
            # TraceLog is the real consumer with its independent legacy ceiling.
            return TraceLog(target, max_bytes=32 * 1024 * 1024)
        run.session.graph = SimpleNamespace(invoke=graph_call)
        try:
            with pytest.raises(ValueError):
                run.invoke('Synthetic input within the ordinary entry limit.')
            assert not target.exists()
            assert run.session.models[0].facade.call_count == 0
            assert limit('request_bytes', 96 * 1024) == 16 * 1024 * 1024
        finally:
            run.close()
        assert limit('request_bytes', 96 * 1024) == 16 * 1024 * 1024
    assert limit('request_bytes', 96 * 1024) == 96 * 1024
