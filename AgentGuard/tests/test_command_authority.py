"""New commands traverse original binding, semantic approval and real journals."""
import pytest
from tests.test_project_ranges import project
from tests.test_project_guarded_ranges import make_host
from tests.test_command_contracts import CommandDocker,IMAGE


def setup_host(project):
    from agentguard.workspaces.execution import ExecutionSpec,WorkspaceRunner
    (project.root/'app.py').write_bytes(b'print(1)\n');host=make_host(project)
    docker=CommandDocker();host.command_runner=WorkspaceRunner(project,project.registry.state_root,cli=docker,capacity=lambda:8*1024**3)
    docker.volume_directory=host.command_runner.directory/'fake-volume-data'
    return host,docker,ExecutionSpec(IMAGE,('python3','app.py'))


def test_command_requires_approval_and_has_independent_receipt(project):
    host,cli,spec=setup_host(project);previews=[];host.user_confirm=lambda p:previews.append(p) or True
    try:
        result=host.run_command(spec)
        assert result['ok'] and result['command_run']['exit_code']==0
        assert previews and previews[0]['tool']=='run_project_command' and previews[0]['argv']==list(spec.argv)
        assert any(r.request.tool=='project.run_command' and r.status=='completed' for r in host.runtime._call_records.values())
        project.require_resolved()
    finally:host.close()


def test_declined_command_creates_no_container(project):
    from agentguard.core.chat_stream import ChatStreamError
    host,cli,spec=setup_host(project);host.user_confirm=lambda p:False
    try:
        with pytest.raises(ChatStreamError):host.run_command(spec)
        assert not any(a[1]=='create' for a in cli.calls)
    finally:host.close()


def test_command_unbound_entry_and_lost_observation_never_release_fence(project,monkeypatch):
    from agentguard.core.chat_stream import ChatStreamError
    from agentguard.core.guarded_operations import GuardedOperationError
    from agentguard.tools.project_host import ensure_project_runtime
    host,cli,spec=setup_host(project)
    try:
        def lost(*args):raise OSError('Synthetic observer loss')
        monkeypatch.setattr(host,'_observe_command',lost)
        runtime=ensure_project_runtime(host,'.')
        with pytest.raises(GuardedOperationError):runtime.call('project.run_command',{})
        with pytest.raises(ChatStreamError):host.run_command(spec)
        assert any(a[1]=='create' for a in cli.calls) and not cli.exists
        with pytest.raises(ChatStreamError):project.require_resolved()
    finally:host.close()


def test_active_dispatch_check_does_not_reconcile_or_unlock_its_pending_effect(project):
    host,cli,spec=setup_host(project);checked=[]
    def effect(config):
        with pytest.raises(RuntimeError):host.runtime.effect_reconciler.require_resolved()
        assert host.runtime._effect_marker.exists();checked.append(True)
    cli.effect=effect
    try:
        assert host.run_command(spec)['ok'] and checked
        project.require_resolved()
    finally:host.close()


def test_unavailable_docker_is_a_known_preflight_refusal_not_unknown_effect(project):
    host,cli,spec=setup_host(project)
    def unavailable(*args,**kwargs):raise RuntimeError('Docker daemon is not running; start Docker first.')
    host.command_runner.cli=unavailable
    try:
        result=host.run_command(spec)
        assert result['ok'] is False and result['state']=='block'
        assert 'Docker' in result['error']
        assert host.runtime is None and not host.command_runner.marker.exists()
        assert not host.command_runner.capacity_manager.active()
        project.require_resolved()
    finally:host.close()


def test_git_unknown_appearing_after_command_preview_prevents_dispatch(project):
    from agentguard.core.chat_stream import ChatStreamError
    host,cli,spec=setup_host(project)
    def confirm(proposal):
        (project.control/'unresolved-project-git.json').write_bytes(b'{}')
        return True
    host.user_confirm=confirm
    try:
        with pytest.raises(ChatStreamError):host.run_command(spec)
        assert not any(args[1]=='create' for args in cli.calls)
    finally:host.close()
