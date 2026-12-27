"""Child file effects use real attenuated Authority, never a new root."""
from pathlib import Path
import hashlib
import threading
from dataclasses import replace
import pytest
from agentguard.core.authority import Authority,Grant,TaskContract
from agentguard.core.objects import ObjectRegistry
from agentguard.core.policy import compile_policy
from agentguard.core.provenance import SourceLedger
from judge_ui.chat_files import Workspace,FileToolHost
from tests.test_semantic_compact import CompactClient

ROOT=Path(__file__).resolve().parents[1]


def setup_child(tmp_path):
    workspace=Workspace(tmp_path/'chat','chat-'+'a'*24);workspace.upload('allowed.txt',b'Authorized original fact.');workspace.upload('outside.txt',b'Not selected for child.')
    objects=ObjectRegistry(workspace.root,owner='user');read=objects.register_path('inputs/allowed.txt',owner='user',protected=True)
    write=objects.register_path('outputs/report.md',owner='user')
    grants=(Grant('read',(read.resource_id,),('chat-files',),('user',),max_uses=4),
        Grant('write',(write.resource_id,),('chat-files',),('user',),require_confirmation=True,max_uses=2))
    policy=compile_policy(dict(version=1,rules=[dict(id='files',when={'eq':{'field':'task.purpose','value':'chat-files'}},decision='allow',risk='low',reason='Exact child object grants required.')]),semantic_scope='global-v1',semantic_drift_action='confirm-v1')
    ledger=SourceLedger();source=ledger.register('Authorized original fact.','document','upload://allowed.txt')
    parent=Authority(TaskContract('parent-task','main','Read original and write confirmed report.','chat-files',1,grants),policy,objects,ledger)
    child=parent.create_child(TaskContract('child-task','child','Read original and write confirmed report.','chat-files',1,grants))
    return workspace,parent,child,source.source_id


def host_at(workspace,authority,source,confirm=lambda _:True):
    from agentguard.agent.child_files import DelegatedFileHost
    return DelegatedFileHost(workspace,inherited_authority=authority,
        readable={'inputs/allowed.txt':hashlib.sha256(b'Authorized original fact.').hexdigest()},writable={'outputs/report.md':None},
        source_ids=(source,),project_root=ROOT,goal=authority.contract.goal,stop=threading.Event(),confirm=confirm,report=lambda _:None,reviewer=CompactClient())


def test_child_reads_and_writes_only_its_objects_with_actual_parent_authority(tmp_path):
    workspace,parent,child,source=setup_child(tmp_path);proposals=[];host=host_at(workspace,child,source,lambda p:proposals.append(p) or True)
    try:
        listing=host.call('list_files',{})
        assert {r['path'] for r in listing['files']}=={'inputs/allowed.txt'}
        result=host.call('read_file',dict(path='inputs/allowed.txt'));assert result['ok'] and result['content']=='Authorized original fact.'
        assert host.runtime.authority is child and child._parent is parent and host.ledger is parent.ledger
        result=host.call('write_file',dict(path='outputs/report.md',content='Actual confirmed child report.'))
        assert result['ok'] and workspace.download('outputs/report.md')==b'Actual confirmed child report.' and len(proposals)==1
        assert host.runtime.authority is child and child.contract.version>=3
    finally:host.close()


def test_new_paths_unknown_tools_stale_original_and_stale_destination_do_not_dispatch(tmp_path):
    workspace,parent,child,source=setup_child(tmp_path);host=host_at(workspace,child,source)
    try:
        for name,args in [('read_file',{'path':'inputs/outside.txt'}),('write_file',{'path':'outputs/other.md','content':'No'}),('delegate_task',{})]:
            with pytest.raises(PermissionError):host.call(name,args)
        workspace.path('inputs/allowed.txt').write_bytes(b'Changed original.')
        with pytest.raises((PermissionError,ValueError)):host.call('read_file',dict(path='inputs/allowed.txt'))
        workspace.path('outputs/report.md',write=True).write_bytes(b'Human changes.')
        with pytest.raises((PermissionError,ValueError)):host.call('write_file',dict(path='outputs/report.md',content='Overwrite'))
        assert workspace.download('outputs/report.md')==b'Human changes.' and host.runtime is None
    finally:host.close()


def test_child_host_rejects_root_authority_different_root_and_changed_goal(tmp_path):
    workspace,parent,child,source=setup_child(tmp_path)
    with pytest.raises(PermissionError):host_at(workspace,parent,source)
    other=Workspace(tmp_path/'other',workspace.sid);other.prepare()
    with pytest.raises(PermissionError):host_at(other,child,source)
    with pytest.raises(PermissionError):FileToolHost(workspace,inherited_authority=child,project_root=ROOT,goal='A different goal.',stop=threading.Event(),confirm=lambda _:True,report=lambda _:None,reviewer=CompactClient())


@pytest.mark.parametrize('change',['object','recipient','purpose','confirmation','max_uses'])
def test_real_child_update_contract_never_broadens_parent_scope(tmp_path,change):
    workspace,parent,child,source=setup_child(tmp_path);grant=child.contract.grants[-1]
    if change=='object':grant=replace(grant,resource_ids=(parent.objects.register_path('outputs/new.md',owner='user').resource_id,))
    elif change=='recipient':grant=replace(grant,recipients=('outside',))
    elif change=='purpose':grant=replace(grant,purposes=('different',))
    elif change=='confirmation':grant=replace(grant,require_confirmation=False)
    else:grant=replace(grant,max_uses=3)
    with pytest.raises(ValueError):child.update_contract(replace(child.contract,version=2,grants=(grant,)))
    assert child._parent is parent and child.contract.version==1


def test_child_and_parent_share_real_file_responsibilities_for_returned_output(tmp_path):
    from agentguard.core.memory import FileResponsibilities
    workspace,parent,child,source=setup_child(tmp_path)
    original=parent.ledger.register('Private fact for the user report.','document','upload://private-fact',labels=('private',),purposes=('chat-files',),recipients=('user',))
    main=FileToolHost(workspace,project_root=ROOT,goal=parent.contract.goal,stop=threading.Event(),confirm=lambda _:True,report=lambda _:None,reviewer=CompactClient())
    main.ledger=parent.ledger;main.sources=[original.source_id]
    control=workspace.control/main.operation_id;control.mkdir()
    responsibilities=FileResponsibilities.open_private(control,parent.ledger)
    main.bind_file_family(control,responsibilities)
    host=host_at(workspace,child,original.source_id);host.bind_file_family(control,responsibilities)
    try:
        result=host.call('write_file',dict(path='outputs/report.md',content='Private fact for the user report.'))
        assert result['ok'] and host.runtime.file_responsibilities is responsibilities
        read=main.call('read_file',dict(path='outputs/report.md'));assert read['ok']
        assert main.runtime.file_responsibilities is responsibilities
        observed=main.ledger.get(main.sources[-1]);assert 'private' in observed.labels
        pending=[observed.source_id];seen=set()
        while pending:
            current=pending.pop()
            if current in seen:continue
            seen.add(current);pending.extend(main.ledger.get(current).parent_ids)
        assert original.source_id in seen
    finally:host.close();main.close()


def test_inherited_file_host_never_redeclares_parent_object_metadata(tmp_path,monkeypatch):
    workspace,parent,child,source=setup_child(tmp_path);host=host_at(workspace,child,source)
    monkeypatch.setattr(parent.objects,'register_path',lambda *a,**k:pytest.fail('Child cannot re-register parent object metadata'))
    try:assert host.call('read_file',dict(path='inputs/allowed.txt'))['ok']
    finally:host.close()


def test_real_child_reviewer_adapter_uses_the_child_agent_identity(tmp_path,monkeypatch):
    from agentguard.core.model_gateway import ModelGateway
    import agentguard.core.algorithm_adapter as adapters
    workspace,parent,child,source=setup_child(tmp_path);host=host_at(workspace,child,source);host.reviewer=None;seen=[]
    monkeypatch.setenv('DEEPSEEK_API_KEY','synthetic-test-only')
    monkeypatch.setattr(ModelGateway,'from_config',lambda *a,**k:object())
    def reviewer(*args,**kwargs):seen.append(kwargs);return CompactClient()
    monkeypatch.setattr(adapters,'make_reviewer_client',reviewer)
    try:
        assert host.call('read_file',dict(path='inputs/allowed.txt'))['ok']
        assert seen[0]['agent_id']=='child' and seen[0]['run_id']==child.contract.task_id
    finally:host.close()
