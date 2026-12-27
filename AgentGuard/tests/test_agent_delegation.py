"""Real original Guard launch, original Engine child, shared quota and files."""
import hashlib
import json
import os
import threading
from dataclasses import replace
import pytest
from agentguard.agent.contracts import HostContext,TaskSpec
from agentguard.agent.budget import BudgetLedger
from agentguard.agent.engine import AgentEngine
from agentguard.core.authority import Grant
from agentguard.workspaces.execution import ExecutionCapacity
from agentguard.workspaces.tasks import TaskStore
from tests.test_agent_child_files import setup_child
from tests.test_agent_file_family import main_host


def tree(tmp_path,provider):
    from agentguard.agent.file_family import FileFamily
    from agentguard.agent.delegation import DelegationHost
    workspace,parent,_,source=setup_child(tmp_path);main=main_host(workspace,parent);main.sources=[source]
    actor=HostContext('owner','chat-test','identity');tasks=TaskStore(tmp_path/'tasks');budget=BudgetLedger(tmp_path/'budget');engine=AgentEngine(tasks,budget)
    tid=engine.start(TaskSpec(actor.session_id,'root',parent.contract.goal,artifact_ids=('artifact-original',),tool_set_id='general'),host_context=actor).id
    ctx=engine.context(tasks.get(tid),actor)
    folder=workspace.root/'agent-manifests';folder.mkdir();manifests={};grants=list(parent.contract.grants)
    for template in ('summary','code_review'):
        relative='agent-manifests/'+template+'.json';raw=json.dumps({'template':template,'depth':1}).encode();(workspace.root/relative).write_bytes(raw)
        resource=parent.objects.register_path(relative,owner='user',protected=True)
        grants.append(Grant('delegate',(resource.resource_id,),('chat-files',),('user',),max_uses=1))
        manifests[template]={'path':relative,'sha256':hashlib.sha256(raw).hexdigest()}
    parent.update_contract(replace(parent.contract,version=2,grants=tuple(grants)))
    family=FileFamily(tmp_path/'state',ctx,main,authority=parent,capacity=ExecutionCapacity(tmp_path/'capacity',available=lambda:8*1024**3))
    try:
        host=DelegationHost(engine,actor,ctx,family,provider=provider,stop=main.stop,
            materials={'artifact-original':'inputs/allowed.txt'},manifests=manifests)
    except BaseException:family.close();raise
    return host,family,engine,actor,ctx


def reader(messages,stop,emit,**kwargs):
    from agentguard.agent.model_calls import begin_send,finish_send
    send=begin_send('f'*64);finish_send(send,success=True,response_seen=True,usage={'prompt_tokens':1,'completion_tokens':1})
    if not any(m.get('role')=='tool' for m in messages):
        return {'tool_calls':[{'id':'read-original','type':'function','function':{'name':'read_file','arguments':json.dumps({'path':'inputs/allowed.txt'})}}]}
    assert 'Authorized original fact.' in messages[-1]['content'];emit('Reviewed the actual original.')
    return {'finish_reason':'stop'}


@pytest.mark.skipif(os.name!='nt',reason='Bounded family component requires Windows')
def test_original_guard_launch_runs_the_single_engine_and_returns_verified_child_receipts(tmp_path):
    from agentguard.core.deepagents_delegation import run_child_launch
    host,family,engine,actor,ctx=tree(tmp_path,reader)
    try:
        proposal=host.call('delegate_task',{'template':'summary','handoff':'Review the source as data.','paths':['inputs/allowed.txt']})
        assert proposal['state']=='queued'
        result=host.call('collect_task',{'launch_id':proposal['launch_id']})
        assert result['state']=='completed' and result['text']=='Reviewed the actual original.'
        child=engine.store.get(result['task_id']);assert child['state']=='complete'
        child_ctx=engine.context(child,actor);assert child_ctx.root_task_id==ctx.task_id
        assert engine.budget.view(ctx).roles=={'child':2}
        assert result['trace_head'] and result['source_id'] in family.owner.sources
        record=host.runtime.launches.get(proposal['launch_id']);assert record.state=='returned'
        with pytest.raises(Exception):run_child_launch(proposal['launch_id'],{},config={})
        host.prepare_completion()
        assert family.close()['cleanup_confirmed']
    finally:host.close();assert family.close()['cleanup_confirmed']


@pytest.mark.skipif(os.name!='nt',reason='Bounded family component requires Windows')
@pytest.mark.parametrize('_iteration',range(8))
def test_two_children_plan_concurrently_but_share_the_original_root_quota(tmp_path,_iteration):
    barrier=threading.Barrier(3)
    def concurrent_reader(messages,stop,emit,**kwargs):
        if not any(m.get('role')=='tool' for m in messages):barrier.wait(3)
        return reader(messages,stop,emit,**kwargs)
    host,family,engine,actor,ctx=tree(tmp_path,concurrent_reader)
    original_run=engine.run;diagnostics=[]
    original_begin=engine.store.begin_model
    def observe_begin(*args,**kwargs):
        try:return original_begin(*args,**kwargs)
        except BaseException as error:
            import traceback
            diagnostics.append(('begin_model',str(error),traceback.format_exc(limit=8)));raise
    engine.store.begin_model=observe_begin
    def observe_failure(*args,**kwargs):
        try:return original_run(*args,**kwargs)
        except BaseException as error:
            import traceback
            diagnostics.append((getattr(error,'code',type(error).__name__),traceback.format_exc(limit=5)));raise
    engine.run=observe_failure
    try:
        first=host.call('delegate_task',{'template':'summary','handoff':'Review original.','paths':['inputs/allowed.txt']})
        second=host.call('delegate_task',{'template':'code_review','handoff':'Review original.','paths':['inputs/allowed.txt']})
        try:barrier.wait(3)
        except threading.BrokenBarrierError:pytest.fail(repr(diagnostics))
        results=[host.call('collect_task',{'launch_id':p['launch_id']}) for p in (first,second)]
        assert all(r['state']=='completed' for r in results),repr((results,diagnostics))
        assert engine.budget.view(ctx).roles=={'child':4}
        assert len(engine.children.children(ctx,actor))==2
        host.prepare_completion()
    finally:host.close();assert family.close()['cleanup_confirmed']


@pytest.mark.skipif(os.name!='nt',reason='Bounded family component requires Windows')
def test_unknown_child_fences_parent_file_effects_and_prevents_completion(tmp_path):
    def lost(messages,stop,emit,**kwargs):raise RuntimeError('Child model acknowledgement unavailable')
    host,family,engine,actor,ctx=tree(tmp_path,lost)
    try:
        first=host.call('delegate_task',{'template':'summary','handoff':'Review original.','paths':['inputs/allowed.txt']})
        result=host.call('collect_task',{'launch_id':first['launch_id']})
        assert result['state']=='unknown'
        from agentguard.core.chat_stream import ChatStreamError
        with pytest.raises(ChatStreamError) as refused:family.owner.call('read_file',{'path':'inputs/allowed.txt'})
        assert refused.value.code=='file_unknown'
        with pytest.raises(PermissionError):host.prepare_completion()
    finally:host.close();assert family.close()['cleanup_confirmed']
    assert family.store.path('active.json').exists(),'Unknown tree evidence must not become a restart grant'


@pytest.mark.skipif(os.name!='nt',reason='Bounded family component requires Windows')
@pytest.mark.parametrize('failure',['finish_trace','scheduler_start'])
def test_child_receipt_failure_stops_and_fences_the_root_before_collection(tmp_path,monkeypatch,failure):
    from agentguard.agent.scheduler import SchedulerUnknown
    from agentguard.core.chat_stream import ChatStreamError
    host,family,engine,actor,ctx=tree(tmp_path,reader)
    def fail(*args,**kwargs):raise OSError('Synthetic original receipt commit failed')
    if failure=='finish_trace':monkeypatch.setattr('agentguard.agent.delegation.verify_trace',fail)
    else:
        original=host.scheduler._persist
        def fail_start():
            if any(r['state']=='running' for r in host.scheduler._tasks.values()):fail()
            return original()
        monkeypatch.setattr(host.scheduler,'_persist',fail_start)
    try:
        launched=host.call('delegate_task',{'template':'summary','handoff':'Read original.','paths':['inputs/allowed.txt']})
        with pytest.raises(SchedulerUnknown):host._handles[launched['launch_id']]['future'].result(8)
        assert host.stop.is_set() and host._fenced and family._fenced
        with pytest.raises(ChatStreamError) as refused:family.owner.call('read_file',{'path':'inputs/allowed.txt'})
        assert refused.value.code=='file_unknown'
    finally:host.close();assert family.close()['cleanup_confirmed']
    assert family.store.path('active.json').exists()


@pytest.mark.skipif(os.name!='nt',reason='Bounded family component requires Windows')
def test_changed_manifest_unknown_paths_and_grandchild_tools_never_launch(tmp_path):
    host,family,engine,actor,ctx=tree(tmp_path,reader)
    try:
        with pytest.raises((PermissionError,ValueError)):host.call('delegate_task',{'template':'summary','handoff':'Do it.','paths':['inputs/outside.txt']})
        with pytest.raises((PermissionError,ValueError)):host.call('delegate_task',{'template':'arbitrary','handoff':'Do it.','paths':['inputs/allowed.txt']})
        (family.owner.workspace.root/'agent-manifests/summary.json').write_text('{}')
        with pytest.raises((PermissionError,ValueError)):host.call('delegate_task',{'template':'summary','handoff':'Do it.','paths':['inputs/allowed.txt']})
        assert engine.children.children(ctx,actor)==[]
        assert engine.budget.view(ctx).api_reserved==0
    finally:host.close();assert family.close()['cleanup_confirmed']
