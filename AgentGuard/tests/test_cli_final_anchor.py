"""The private durable head must include the final model event."""
from pathlib import Path

from agentguard.core.deepagents_sessions import SessionStore
from agentguard.core.audit import verify_trace
from tests.test_agent_framework_cli import _workspace, _prepare
from scripts.agent_framework import run_host_task


def test_successful_cli_task_persists_its_final_trace_head(tmp_path):
    workspace, task_path = _workspace(tmp_path)
    plan = _prepare(workspace, task_path, tmp_path)
    result = run_host_task(workspace.root, tmp_path / 'run', plan, execution_kind='scripted')
    assert result['session'] is not None, result
    store = SessionStore(Path(result['session_directory']))
    head = store.read()
    assert head['trace_head'] == result['session']['trace_head']
    verify_trace(Path(head['trace_path']), expected_head=head['trace_head'])
