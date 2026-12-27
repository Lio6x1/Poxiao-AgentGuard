"""Product restart decisions and catalog capabilities, without model dispatch."""
from dataclasses import replace
import copy
import pytest

from tests.test_agent_tool_catalog import context,schema


class Host:
    def __init__(self):self.calls=[];self.closed=False
    def call(self,name,args):self.calls.append(name);return dict(ok=True)
    def close(self):self.closed=True


def catalog(ctx,names):
    from agentguard.agent.tools import ToolCatalog
    host=Host();value=ToolCatalog(ctx)
    for name in names:value.register(schema(name),host)
    return value,host


def test_catalog_restart_retains_original_subset_without_new_tool_dispatch(tmp_path):
    from agentguard.agent.recovery import CatalogBinding
    ctx=context();first,_=catalog(ctx,['inspect'])
    bound=CatalogBinding(tmp_path).bind(ctx,first,new_task=True)
    assert [r['function']['name'] for r in bound]==['inspect']
    restored,host=catalog(ctx,['inspect','new_write'])
    tools=CatalogBinding(tmp_path).bind(ctx,restored,new_task=False)
    assert [r['function']['name'] for r in tools]==['inspect']
    with pytest.raises(ValueError):restored.call('new_write',dict(text='x'))
    assert host.calls==[]
    with pytest.raises(ValueError):restored.register(schema('late_write'),host)
    restored.close();assert host.closed


def test_catalog_changed_original_schema_and_foreign_context_are_refused(tmp_path):
    from agentguard.agent.recovery import CatalogBinding
    ctx=context();first,_=catalog(ctx,['inspect']);CatalogBinding(tmp_path).bind(ctx,first,new_task=True)
    changed,host=catalog(ctx,[]);definition=copy.deepcopy(schema('inspect'))
    definition['function']['parameters']['properties']['text']['maxLength']=100
    changed.register(definition,host)
    with pytest.raises((ValueError,PermissionError)):CatalogBinding(tmp_path).bind(ctx,changed,new_task=False)
    foreign=replace(ctx,owner_id='other-owner');other,_=catalog(foreign,['inspect'])
    with pytest.raises(PermissionError):CatalogBinding(tmp_path).bind(foreign,other,new_task=False)


def test_missing_historical_tool_catalog_is_not_upgraded_to_current_tools(tmp_path):
    from agentguard.agent.recovery import CatalogBinding
    ctx=context();current,_=catalog(ctx,['inspect'])
    with pytest.raises((ValueError,PermissionError)):CatalogBinding(tmp_path).bind(ctx,current,new_task=False)
    empty,_=catalog(context('c'),[])
    assert CatalogBinding(tmp_path).bind(context('c'),empty,new_task=False)==[]


def test_corrupt_catalog_is_preserved_without_fallback_or_dispatch(tmp_path):
    from agentguard.agent.recovery import CatalogBinding
    ctx=context();first,_=catalog(ctx,['inspect']);binding=CatalogBinding(tmp_path)
    binding.bind(ctx,first,new_task=True);path=binding.storage.directory/(ctx.task_id+'.json')
    raw=b'broken original catalog';path.write_bytes(raw);current,host=catalog(ctx,['inspect','new_write'])
    with pytest.raises(ValueError):binding.bind(ctx,current,new_task=False)
    assert path.read_bytes()==raw and host.calls==[]


@pytest.fixture
def task(tmp_path):
    from judge_ui.chat import ChatManager
    from agentguard.agent.contracts import TaskSpec,TaskBudget
    manager=ChatManager(tmp_path/'chats',project_state_root=tmp_path/'state',provider=lambda *a,**k:pytest.fail('No model dispatch in recovery inspection'))
    sid=manager.create()['id'];host=manager._host_context(sid);engine=manager._engine()
    view=engine.start(TaskSpec(sid,'recover','Keep original goal and budget.',budget=TaskBudget(api_requests=2,tool_calls=3)),host_context=host)
    try:yield manager,engine,host,view.id,tmp_path/'recovery'
    finally:manager.close()


def test_recovery_inspection_preserves_original_budget_deadline_and_completed_task(task):
    from agentguard.agent.recovery import Recovery
    manager,engine,host,tid,root=task;engine.store.pause(tid,'human_stop')
    before=engine.store.get(tid);path=engine.store._path(tid);raw=path.read_bytes()
    view=Recovery(engine,root).inspect(host,tid)
    assert view['actions']==['resume'] and view['deadline']==before['deadline']
    assert view['budget']['api_reserved']==0 and view['budget']['limits']['api_requests']==2
    assert path.read_bytes()==raw
    engine.resume(tid,host_context=host,human_request=True);engine.store.complete(tid)
    view=Recovery(engine,root).inspect(host,tid);assert view['state']=='complete' and view['actions']==[]


def test_unknown_or_expired_dispatch_has_no_resume_action(task):
    from agentguard.agent.recovery import Recovery
    manager,engine,host,tid,root=task
    before=engine.store.get(tid)
    engine.store.begin_model(tid);engine.store.interrupt(tid,'lost_model_ack')
    view=Recovery(engine,root).inspect(host,tid)
    assert view['actions']==['inspect'] and 'unresolved_dispatch' in view['reasons']
    assert engine.store.get(tid)['used']['model_requests']==1
    with pytest.raises(PermissionError):Recovery(engine,root).inspect(replace(host,owner_id='other'),tid)


def test_deadline_is_not_replaced_with_a_fresh_window(task):
    from agentguard.agent.recovery import Recovery
    manager,engine,host,tid,root=task;engine.store.pause(tid,'human_stop');before=engine.store.get(tid)
    view=Recovery(engine,root,clock=lambda:before['deadline']+1).inspect(host,tid)
    assert view['actions']==['new_task'] and 'deadline' in view['reasons']
    assert view['deadline']==before['deadline']


@pytest.mark.parametrize('change',['extra_tool','changed_original'])
def test_chat_restart_checks_original_catalog_before_model_dispatch(tmp_path,monkeypatch,change):
    import json
    from judge_ui.chat import ChatManager
    from judge_ui import chat_files
    from tests.test_chat_task_manager import settled
    calls=[];sent=[]
    class SyntheticFiles:
        def __init__(self,workspace,**options):pass
        def call(self,name,args):calls.append(name);manager.stop(sid);return dict(ok=True,files=[])
        def close(self):pass
    def first(mode,messages,stop,emit,**kwargs):
        sent.append('first')
        return dict(tool_calls=[dict(id='original-list',type='function',function=dict(name='list_files',arguments='{}'))])
    manager=ChatManager(tmp_path/'chat',project_state_root=tmp_path/'state',provider=first,file_host_factory=SyntheticFiles)
    sid=manager.create()['id']
    try:
        manager.send(sid,'Inspect accepted files only.','first',files=True)
        row=settled(manager,sid);assert row['state']=='cancelled';tid=row['turns'][-1]['task_id']
        before=manager._task_store().get(tid)
    finally:manager.close()
    changed=copy.deepcopy(chat_files.FILE_TOOLS)
    if change=='extra_tool':changed.append(schema('new_write'))
    else:changed[0]['function']['description']='A different meaning after upgrade.'
    monkeypatch.setattr(chat_files,'FILE_TOOLS',changed)
    def resumed(mode,messages,stop,emit,*,tools=None):
        sent.append('resumed');assert 'new_write' not in {r['function']['name'] for r in tools}
        emit('Original accepted scope inspected.');return dict(finish_reason='stop')
    restored=ChatManager(tmp_path/'chat',project_state_root=tmp_path/'state',provider=resumed,file_host_factory=SyntheticFiles)
    try:
        restored.resume_task(sid,tid);row=settled(restored,sid)
        after=restored._task_store().get(tid)
        assert after['deadline']==before['deadline'] and calls==['list_files']
        if change=='extra_tool':assert row['state']=='completed' and sent==['first','resumed']
        else:
            assert row['state']=='failed' and sent==['first']
            assert after['used']==before['used']
            assert '工具' in row['turns'][-1]['error'] and '新建' in row['turns'][-1]['error']
    finally:restored.close()


def test_task_view_exposes_recovery_actions_without_executing(task):
    manager,engine,host,tid,root=task;engine.store.pause(tid,'human_stop')
    view=manager.task_view(host.session_id,tid)
    assert view['recovery']['actions']==['resume'] and view['recovery']['reasons']==[]


def test_recovery_uses_shared_planner_and_reviewer_send_budget(task):
    from agentguard.agent.recovery import Recovery
    manager,engine,host,tid,root=task;row=engine.store.get(tid);ctx=engine.context(row,host)
    for role in ('planner','reviewer'):
        call=engine.budget.reserve(ctx,role=role,request_digest='a'*64);engine.budget.mark_sent(call.id)
        engine.budget.settle(call.id,state='completed',usage=None)
    engine.store.pause(tid,'human_stop')
    assert engine.store.get(tid)['used']['model_requests']==0
    view=Recovery(engine,root).inspect(host,tid)
    assert view['actions']==['new_task'] and 'budget' in view['reasons']
