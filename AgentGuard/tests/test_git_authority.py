"""Git text cannot bypass the installed AgentGuard read binding."""
import pytest
from tests.test_git_tools import repo,pytestmark
from tests.test_project_guarded_ranges import make_host


def test_git_diff_traverses_core_and_carries_restricted_current_source(repo):
    from tests.test_project_obligations import restricted
    from tests.test_project_patch_authority import patch
    root,project,git=repo;first=make_host(project);restricted(first,'restricted code material','confidential')
    try:assert first.call('patch_project_files',dict(edits=[patch('app.py',b'value=1\n',6,7,'2')]))['ok']
    finally:first.close()
    host=make_host(project)
    try:
        result=host.git_query('diff',paths=['app.py'])
        assert result['ok'] and 'value=2' in result['result']['text']
        assert any(r.request.tool=='project.git_query' and r.status=='completed' for r in host.runtime._call_records.values())
        assert host.runtime._server('project.git_query','bound-project-git-query')=='host-sdk'
        assert any(s.text=='restricted code material' and 'confidential' in s.labels for s in host.ledger.records())
        from agentguard.core.guarded_operations import GuardedOperationError
        with pytest.raises(GuardedOperationError):host.runtime.call('project.git_query',{})
    finally:host.close()


def test_public_git_tool_uses_new_immutable_capability_set(repo):
    from judge_ui.chat_projects import project_tool_definitions
    names=lambda key:{r['function']['name'] for r in project_tool_definitions(key)}
    assert 'query_project_git' in names('project-git')
    assert 'query_project_git' not in names('project-command-outputs')
    root,project,git=repo;host=make_host(project)
    try:assert host.call('query_project_git',dict(action='log',paths=[],staged=False,limit=10))['ok']
    finally:host.close()


def test_git_observation_loss_cannot_be_reported_as_success(repo,monkeypatch):
    root,project,git=repo;host=make_host(project)
    monkeypatch.setattr(host,'_observe_git',lambda *a:(_ for _ in ()).throw(OSError('observer unavailable')))
    try:
        from agentguard.core.chat_stream import ChatStreamError
        with pytest.raises(ChatStreamError):host.git_query('log')
    finally:host.close()
