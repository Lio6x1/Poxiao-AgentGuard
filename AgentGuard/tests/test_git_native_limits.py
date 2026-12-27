"""Native Git transport receives real kernel limits, not a UI-only label."""
import os
import json
import sys
import pytest
from tests.test_git_tools import repo,pytestmark


def test_git_transport_is_bounded_before_child_execution(repo,monkeypatch):
    import ctypes
    import agentguard.core.execution as module
    from agentguard.tools.git import GitTools
    from agentguard.core.execution import BoundedCLI
    from agentguard.core.model_process import ExtendedLimits
    root,project,git=repo;tools=GitTools(project)
    assert tools.cli._memory_mib==512 and tools.cli._pids==8
    seen=[];real=module.ProcessTree
    def owned_tree(*args,**kwargs):
        tree=real(*args,**kwargs);limits=ExtendedLimits()
        assert tree._kernel.QueryInformationJobObject(tree._job,9,ctypes.byref(limits),ctypes.sizeof(limits),None)
        seen.append(dict(memory=limits.job_memory,pids=limits.basic.active_process_limit))
        return tree
    # NULL queries the outer job in a nested hierarchy. Inspect this exact
    # transport's real owned handle instead of attributing parent limits to it.
    monkeypatch.setattr(module,'ProcessTree',owned_tree)
    result=BoundedCLI(sys.executable,memory_mib=512,pids=8).run(['-B','-c','print("bounded child")'],timeout=5)
    assert result.state=='completed' and result.returncode==0
    assert seen==[dict(memory=512*1024**2,pids=8)]


def test_temporary_git_environment_preserves_process_limits(repo,monkeypatch):
    import agentguard.tools.git as module
    root,project,git=repo;tools=module.GitTools(project);seen=[];real=module.BoundedCLI
    def transport(*args,**kwargs):seen.append(kwargs);return real(*args,**kwargs)
    monkeypatch.setattr(module,'BoundedCLI',transport)
    tools._run(['rev-parse','HEAD'],private_index=tools.state.directory/'unused-private-index')
    assert seen and seen[0]['memory_mib']==512 and seen[0]['pids']==8


def test_git_queries_share_resource_reservations_and_keep_low_memory_gate(repo):
    from agentguard.tools.git import GitTools
    root,project,git=repo
    tools=GitTools(project,capacity=lambda:4*1024**3)
    with pytest.raises(RuntimeError):tools._run(['rev-parse','HEAD'])
    tools=GitTools(project,capacity=lambda:8*1024**3);observed=[];run=tools.cli.run
    def tracked(*args,**kwargs):
        observed.extend(tools.capacity_manager.active().values())
        return run(*args,**kwargs)
    tools.cli.run=tracked
    tools._run(['rev-parse','HEAD'])
    assert len(observed)==1 and observed[0]['memory_bytes']==512*1024**2
    assert tools.capacity_manager.active()=={}
