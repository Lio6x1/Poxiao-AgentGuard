"""A file task tree owns one bounded transport and one resource reservation."""
import os
import threading
import pytest
from agentguard.agent.contracts import TaskContext
from agentguard.workspaces.execution import ExecutionCapacity
from judge_ui.chat_files import FileToolHost
from tests.test_agent_child_files import setup_child,host_at,ROOT
from tests.test_semantic_compact import CompactClient


def context():return TaskContext('owner','chat-test','task-'+'a'*24,'task-'+'a'*24,'d'*64)


def main_host(workspace,parent,*,factory=FileToolHost):
    host=factory(workspace,project_root=ROOT,goal=parent.contract.goal,stop=threading.Event(),confirm=lambda _:True,report=lambda _:None,reviewer=CompactClient())
    host.ledger=parent.ledger
    return host


@pytest.mark.skipif(os.name!='nt',reason='Verified native job limits currently require Windows')
def test_root_and_attenuated_child_share_two_actual_services_and_owned_cleanup(tmp_path):
    from agentguard.agent.file_family import FileFamily
    workspace,parent,child,source=setup_child(tmp_path);main=main_host(workspace,parent);main.sources=[source]
    capacity=ExecutionCapacity(tmp_path/'capacity',available=lambda:8*1024**3)
    family=FileFamily(tmp_path/'state',context(),main,authority=parent,capacity=capacity)
    host=host_at(workspace,child,source);family.attach(host)
    clients=list(family.transport.clients.values())
    try:
        assert len(clients)==2 and len(capacity.active())==1
        assert all(c._process_tree.resource_limits()['memory_bytes']==256*1024**2 for c in clients)
        assert host.call('read_file',{'path':'inputs/allowed.txt'})['ok']
        assert main.call('read_file',{'path':'inputs/allowed.txt'})['ok']
        assert host.runtime.transport is main.runtime.transport is family.transport
        assert main.runtime.authority is parent and host.runtime.authority._parent is parent
        assert not host.runtime._owns_transport and not main.runtime._owns_transport
        host.close()
        assert all(c.process.poll() is None for c in clients)
        assert main.call('read_file',{'path':'inputs/allowed.txt'})['ok']
        assert main.runtime.file_responsibilities is family.responsibilities
    finally:receipt=family.close()
    assert receipt['cleanup_confirmed'] is True and not capacity.active()
    assert all(c._cleanup_complete and c._process_tree.cleanup_confirmed for c in clients)
    assert family.close()==receipt
    with pytest.raises(PermissionError):main.call('read_file',{'path':'inputs/allowed.txt'})


def test_insufficient_capacity_never_starts_a_transport(tmp_path,monkeypatch):
    from agentguard.agent.file_family import FileFamily
    from agentguard.core.transport import MCPTransport
    workspace,parent,child,source=setup_child(tmp_path);main=main_host(workspace,parent)
    capacity=ExecutionCapacity(tmp_path/'capacity',available=lambda:4*1024**3)
    monkeypatch.setattr(MCPTransport,'__init__',lambda *a,**k:pytest.fail('No process may start below reserve'))
    with pytest.raises(RuntimeError,match='4GiB'):FileFamily(tmp_path/'state',context(),main,authority=parent,capacity=capacity)
    assert not capacity.active() and main.runtime is None


@pytest.mark.skipif(os.name!='nt',reason='Verified native job limits currently require Windows')
def test_different_ledger_or_live_host_cannot_join_family(tmp_path):
    from agentguard.agent.file_family import FileFamily
    from agentguard.core.provenance import SourceLedger
    workspace,parent,child,source=setup_child(tmp_path);main=main_host(workspace,parent)
    capacity=ExecutionCapacity(tmp_path/'capacity',available=lambda:8*1024**3)
    family=FileFamily(tmp_path/'state',context(),main,authority=parent,capacity=capacity);host=host_at(workspace,child,source)
    try:
        host.ledger=SourceLedger()
        with pytest.raises(PermissionError):family.attach(host)
        with pytest.raises(PermissionError):FileFamily(tmp_path/'state',context(),main,authority=parent,capacity=capacity)
    finally:assert family.close()['cleanup_confirmed']
    assert not capacity.active()


@pytest.mark.skipif(os.name!='nt',reason='Verified native job limits currently require Windows')
def test_same_ledger_child_of_an_unrelated_authority_cannot_join(tmp_path):
    from agentguard.agent.file_family import FileFamily
    from agentguard.core.authority import Authority
    from dataclasses import replace
    workspace,parent,child,source=setup_child(tmp_path);main=main_host(workspace,parent)
    other=Authority(replace(parent.contract,task_id='unrelated-parent'),parent.policy,parent.objects,parent.ledger)
    foreign=other.create_child(replace(child.contract,task_id='foreign-child'))
    family=FileFamily(tmp_path/'state',context(),main,authority=parent,capacity=ExecutionCapacity(tmp_path/'capacity',available=lambda:8*1024**3))
    try:
        with pytest.raises(PermissionError):family.attach(host_at(workspace,foreign,source))
    finally:assert family.close()['cleanup_confirmed']


@pytest.mark.skipif(os.name!='nt',reason='Verified native job limits currently require Windows')
def test_failed_transport_construction_cannot_claim_unknown_handles_cleaned(tmp_path,monkeypatch):
    from agentguard.agent.file_family import FileFamily
    from agentguard.core.transport import MCPTransport
    from agentguard.agent.storage import PrivateStore
    workspace,parent,child,source=setup_child(tmp_path);main=main_host(workspace,parent)
    capacity=ExecutionCapacity(tmp_path/'capacity',available=lambda:8*1024**3)
    def failed(self,*a,**k):self.clients={};raise RuntimeError('lost startup observation')
    monkeypatch.setattr(MCPTransport,'__init__',failed)
    with pytest.raises(RuntimeError):FileFamily(tmp_path/'state',context(),main,authority=parent,capacity=capacity)
    assert len(capacity.active())==1
    store=PrivateStore(workspace.control/'file-family');active=store.read('active.json')
    assert store.read(active['id']+'.json')['cleanup_confirmed'] is False
    with pytest.raises(PermissionError):FileFamily(tmp_path/'state',context(),main,authority=parent,capacity=capacity)


@pytest.mark.skipif(os.name!='nt',reason='Verified native job limits currently require Windows')
def test_root_can_keep_ordinary_confirmed_outputs_without_resetting_child_grant_uses(tmp_path):
    from agentguard.agent.file_family import FileFamily
    workspace,parent,child,source=setup_child(tmp_path);main=main_host(workspace,parent);main.sources=[source]
    family=FileFamily(tmp_path/'state',context(),main,authority=parent,capacity=ExecutionCapacity(tmp_path/'capacity',available=lambda:8*1024**3))
    try:
        assert main.call('read_file',{'path':'inputs/allowed.txt'})['ok']
        before=list(parent._uses)
        assert main.call('write_file',{'path':'outputs/extra.md','content':'Confirmed ordinary parent output.'})['ok']
        assert parent._uses[:len(before)]==before
        assert workspace.download('outputs/extra.md')==b'Confirmed ordinary parent output.'
    finally:assert family.close()['cleanup_confirmed']


@pytest.mark.skipif(os.name!='nt',reason='Verified native job limits currently require Windows')
def test_parent_can_read_derived_text_without_giving_it_to_the_child(tmp_path):
    from agentguard.agent.file_family import FileFamily
    workspace,parent,child,source=setup_child(tmp_path);main=main_host(workspace,parent);main.sources=[source]
    workspace.upload('derived-document.txt',b'Accepted host extraction, with coverage gaps.')
    family=FileFamily(tmp_path/'state',context(),main,authority=parent,capacity=ExecutionCapacity(tmp_path/'capacity',available=lambda:8*1024**3))
    host=host_at(workspace,child,source);family.attach(host)
    try:
        assert main.call('read_file',{'path':'inputs/derived-document.txt'})['content']=='Accepted host extraction, with coverage gaps.'
        with pytest.raises(PermissionError):host.call('read_file',{'path':'inputs/derived-document.txt'})
        assert host.call('read_file',{'path':'inputs/allowed.txt'})['ok']
    finally:assert family.close()['cleanup_confirmed']


def test_counter_preserving_extension_requires_unchanged_original_root_grants(tmp_path):
    from dataclasses import replace
    from agentguard.core.authority import Grant
    workspace,parent,child,source=setup_child(tmp_path)
    resource=parent.objects.register_path('outputs/new.md',owner='user')
    parent._uses[0]=2
    grant=Grant('write',(resource.resource_id,),('chat-files',),('user',),require_confirmation=True,max_uses=1)
    original=parent.contract
    parent.update_contract(replace(original,version=2,grants=original.grants+(grant,)),preserve_uses=True)
    assert parent._uses==[2,0,0]
    with pytest.raises(ValueError):parent.update_contract(replace(parent.contract,version=3,grants=(grant,)),preserve_uses=True)
    with pytest.raises(ValueError):parent.update_contract(replace(parent.contract,version=3,goal='Different goal'),preserve_uses=True)
    with pytest.raises(ValueError):child.update_contract(replace(child.contract,version=2),preserve_uses=True)


@pytest.mark.skipif(os.name!='nt',reason='Verified native job limits currently require Windows')
@pytest.mark.parametrize('general',[False,True])
def test_sibling_waits_for_an_owned_inflight_marker_instead_of_claiming_unknown(tmp_path,general):
    from agentguard.agent.file_family import FileFamily
    from judge_ui.chat_general import GeneralToolHost
    workspace,parent,child,source=setup_child(tmp_path);main=main_host(workspace,parent,factory=GeneralToolHost if general else FileToolHost);main.sources=[source]
    family=FileFamily(tmp_path/'state',context(),main,authority=parent,capacity=ExecutionCapacity(tmp_path/'capacity',available=lambda:8*1024**3))
    host=host_at(workspace,child,source);family.attach(host)
    original=family.transport.dispatch;entered=threading.Event();release=threading.Event();second_done=threading.Event();results=[];errors=[]
    def paused(*args,**kwargs):
        value=original(*args,**kwargs)
        if not entered.is_set():entered.set();assert release.wait(3)
        return value
    family.transport.dispatch=paused
    def read(adapter,done=None):
        try:
            if adapter is main and general:
                results.append(adapter.call('create_document',dict(path='outputs/general.md',format='md',title='Report',sections=['Verified original.'],table=[])))
            else:results.append(adapter.call('read_file',{'path':'inputs/allowed.txt'}))
        except BaseException as error:errors.append(error)
        finally:
            if done:done.set()
    first=threading.Thread(target=read,args=(host,));second=threading.Thread(target=read,args=(main,second_done))
    first.start()
    try:
        assert entered.wait(2);second.start();assert not second_done.wait(.15),'Sibling incorrectly bypassed the family wait'
        release.set();first.join(3);second.join(3)
        assert not errors and len(results)==2 and all(r['ok'] for r in results)
    finally:
        release.set();first.join(3)
        if second.ident is not None:second.join(3)
        assert family.close()['cleanup_confirmed']
