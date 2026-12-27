"""Remote logical identities are host-bound; never server filesystem roots."""
import copy
import importlib
from dataclasses import replace
import pytest
from agentguard.agent.contracts import HostContext,ExecutionTarget,TaskSpec

DEVICE='device-'+'a'*24
PROJECT='project-'+'b'*24


@pytest.fixture
def selected(tmp_path):
    module=importlib.import_module('agentguard.agent.targets')
    host=HostContext('alice','chat-test','local-identity')
    row=dict(id=DEVICE,owner_id=host.owner_id,label='Laptop',identity='c'*64,online=True,revoked=False,
        projects=[dict(id=PROJECT,label='Example',identity='d'*64,catalog_digest='e'*64,capabilities=['list','read'])])
    rows=[row];calls=[]
    def devices(actor):calls.append(actor);return copy.deepcopy(rows)
    router=module.TargetRouter(tmp_path/'targets',devices=devices)
    router.select(host,DEVICE,PROJECT)
    return router,host,rows,calls


def target():return ExecutionTarget('remote_project',PROJECT,DEVICE)


def test_remote_binding_has_no_server_filesystem_fallback(selected):
    router,host,rows,calls=selected
    binding=router.resolve(host,target(),require_online=True)
    assert binding['identity'] and 'business_root' not in binding
    assert binding['permissions']['capabilities']==['list','read']
    assert not any(k in str(binding) for k in ('C:\\','D:\\','token','password'))
    assert calls and all(actor==host for actor in calls)
    assert router.list(host)['devices'][0]['projects'][0]['id']==PROJECT


@pytest.mark.parametrize('other',[HostContext('bob','chat-test','local-identity'),HostContext('alice','other-chat','local-identity'),HostContext('alice','chat-test','another-identity')])
def test_another_host_context_cannot_resolve_an_existing_selection(selected,other):
    router,host,rows,_=selected
    with pytest.raises(PermissionError):router.resolve(other,target())


def test_device_owned_by_another_account_cannot_be_selected(selected):
    router,host,rows,_=selected
    other=replace(host,owner_id='bob')
    assert router.list(other)['devices']==[]
    with pytest.raises(PermissionError):router.select(other,DEVICE,PROJECT)


def test_same_selection_is_idempotent_but_clear_and_reaccept_cannot_revive_old_scope(selected):
    router,host,_,_=selected
    before=router.resolve(host,target())
    router.select(host,DEVICE,PROJECT)
    assert router.resolve(host,target())==before
    router.clear(host)
    with pytest.raises(PermissionError):router.resolve(host,target())
    router.select(host,DEVICE,PROJECT)
    assert router.resolve(host,target())!=before


def test_offline_is_visible_but_execution_refused_without_changing_identity(selected):
    router,host,rows,_=selected;before=router.resolve(host,target())
    rows[0]['online']=False
    assert router.list(host)['devices'][0]['online'] is False
    assert router.resolve(host,target())==before
    with pytest.raises(ConnectionError,match='离线'):router.resolve(host,target(),require_online=True)
    rows[0]['online']=True
    assert router.resolve(host,target(),require_online=True)==before


@pytest.mark.parametrize('change',['device','project','catalog','capabilities','revoked'])
def test_identity_capability_change_or_revoke_rejects_original_scope(selected,change):
    router,host,rows,_=selected
    if change=='device':rows[0]['identity']='f'*64
    elif change=='project':rows[0]['projects'][0]['identity']='f'*64
    elif change=='catalog':rows[0]['projects'][0]['catalog_digest']='f'*64
    elif change=='capabilities':rows[0]['projects'][0]['capabilities'].append('apply')
    else:rows[0]['revoked']=True
    with pytest.raises(PermissionError):router.resolve(host,target())


def test_unselected_project_and_local_target_are_not_remote_routes(selected):
    router,host,_,_=selected
    for value in (ExecutionTarget(),ExecutionTarget('local_project',PROJECT),ExecutionTarget('remote_project','project-'+'f'*24,DEVICE)):
        with pytest.raises(PermissionError):router.resolve(host,value)


@pytest.mark.parametrize('malformation',['extra_secret','duplicate_project','unknown_capability','unbounded_catalog'])
def test_untrusted_directory_cannot_replace_the_original_accepted_descriptor(selected,malformation):
    router,host,rows,_=selected;original=copy.deepcopy(rows)
    before=router.resolve(host,target())
    if malformation=='extra_secret':rows[0]['token']='do-not-persist'
    elif malformation=='duplicate_project':rows[0]['projects']*=2
    elif malformation=='unknown_capability':rows[0]['projects'][0]['capabilities'].append('arbitrary_shell')
    else:rows.extend(copy.deepcopy(rows[0]) for _ in range(50))
    with pytest.raises((ValueError,PermissionError)):router.select(host,DEVICE,PROJECT)
    rows[:]=original
    assert router.resolve(host,target())==before


def test_legacy_project_ids_do_not_prove_a_product_execution_identity(selected):
    router,host,rows,_=selected
    rows[0]['projects']=[PROJECT];rows[0].pop('identity')
    view=router.list(host)['devices'][0]
    assert view['supported'] is False and view['reason']
    with pytest.raises(PermissionError):router.select(host,DEVICE,PROJECT)


def test_task_store_freezes_remote_binding_and_keeps_old_history_read_only(selected,tmp_path):
    from agentguard.workspaces.tasks import TaskStore
    from agentguard.agent.engine import AgentEngine
    from agentguard.agent.budget import BudgetLedger
    router,host,rows,_=selected
    store=TaskStore(tmp_path/'tasks',target_resolver=lambda value,actor:router.resolve(actor,value))
    engine=AgentEngine(store,BudgetLedger(tmp_path/'budget'))
    tid=engine.start(TaskSpec(host.session_id,'first','Read authorized remote source.',target=target()),host_context=host).id
    ctx=engine.context(store.get_general(tid,host),host)
    assert engine.budget.view(ctx).api_reserved==0
    store.pause(tid,'human')
    rows[0]['projects'][0]['identity']='f'*64
    with pytest.raises(PermissionError):store.get_general(tid,host,validate_scope=True)
    assert engine.view(tid,host_context=host).id==tid
    with pytest.raises(PermissionError):engine.resume(tid,host_context=host,human_request=True)
