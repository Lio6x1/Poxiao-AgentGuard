"""Legacy read-only tests and writable commands share aggregate reservations."""
import pytest
from tests.test_project_test_runner import runner,prepare,execute
from tests.test_project_ranges import context
from agentguard.workspaces.execution import ExecutionCapacity


def test_legacy_profile_reserves_during_dispatch_then_releases(tmp_path):
    root,project,tester,cli=runner(tmp_path);prepared=prepare(tester);observed=[]
    capacity=ExecutionCapacity(project.registry.state_root/'execution-capacity',available=lambda:8*1024**3)
    original=cli.__call__
    def checking(args,**kwargs):
        if args[1]=='create':observed.extend(capacity.active().values())
        return original(args,**kwargs)
    tester._cli=checking
    result=execute(tester,project,prepared)
    assert result['cleanup_confirmed'] and len(observed)==1
    assert observed[0]['memory_bytes']==512*1024**2 and observed[0]['pids']==8
    assert capacity.active()=={}


def test_legacy_profile_cannot_oversubscribe_new_runner_and_unknown_keeps_lease(tmp_path):
    root,project,tester,cli=runner(tmp_path,capacity=lambda:5*1024**3);prepared=prepare(tester)
    capacity=ExecutionCapacity(project.registry.state_root/'execution-capacity',available=lambda:5*1024**3)
    held=capacity.acquire(context(),768*1024**2,8)
    with pytest.raises(RuntimeError):execute(tester,project,prepared)
    assert not any(a[1]=='create' for a in cli.calls)
    capacity.release(held,cleanup_confirmed=True)
    cli.cleanup_fails=True
    with pytest.raises(RuntimeError):execute(tester,project,prepared)
    assert tester.marker.exists() and len(capacity.active())==1
