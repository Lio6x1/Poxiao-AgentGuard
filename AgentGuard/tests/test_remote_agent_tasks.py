"""Remote tools use the device Guard and the original server root, never a planner on the device."""
import hashlib
import importlib.util
from dataclasses import asdict
from pathlib import Path
import threading
import time

import pytest

from agentguard.agent.contracts import TaskContext
from agentguard.workspaces.projects import ProjectRegistry
from tests.test_semantic_compact import CompactClient


def adapter_api():
    import judge_ui.chat_remote as module
    assert hasattr(module,'ProductConnectorAdapter'),'original-root single-tool device adapter missing'
    return module.ProductConnectorAdapter


def fixture(tmp_path,*,allow_write=True,allow_commands=False):
    root=tmp_path/'local device';root.mkdir();(root/'note.txt').write_bytes(b'original\n')
    registry=ProjectRegistry(tmp_path/'registry');row=registry.register(str(root),allow_write=allow_write)
    project=registry.get(row['id']);stop=threading.Event();calls=[];confirmations=[]
    ctx=TaskContext('alice','session','task-'+'a'*24,'task-'+'a'*24,'f'*64)
    adapter=adapter_api()(project_root=Path(__file__).resolve().parents[1],reviewer=CompactClient(),allow_commands=allow_commands,
        confirm=lambda preview:(confirmations.append(preview) or True))
    descriptor=adapter.describe(project)
    def request(method,payload):
        calls.append((method,payload))
        return {'reservation_id':ctx.root_task_id+':'+'b'*32,'state':{'reserve':'reserved','mark_sent':'sent','settle':payload.get('state')}[method]}
    base=dict(owner='alice',device_id='device-one',project_id=project.id,session_id='session',
        task_id=ctx.task_id,expires_at=time.time()+90,action='tool')
    def job(tool_name,args,**changes):
        payload=dict(context=asdict(ctx),project_identity=descriptor['identity'],catalog_digest=descriptor['catalog_digest'],
            goal='Read note and correct the text only after exact approval.',history=[],deadline=base['expires_at'],name=tool_name,arguments=args)
        payload.update(changes)
        return dict(base,id='job-'+str(len(calls)+len(confirmations))+'-'+tool_name,args=payload)
    return root,project,adapter,ctx,stop,calls,confirmations,request,job


def test_remote_single_tools_read_then_exact_guarded_write_use_same_device_sources(tmp_path):
    root,project,adapter,ctx,stop,calls,confirmations,request,job=fixture(tmp_path)
    try:
        read=adapter.tool(project,job('read_project_file',{'path':'note.txt','start_line':1,'max_lines':20}),stop,request=request)
        assert read['ok'] is True and read['content']=='original\n'
        result=adapter.tool(project,job('propose_project_changes',{'edits':[
            {'path':'note.txt','expected_sha256':hashlib.sha256(b'original\n').hexdigest(),'new_content':'corrected\n'}]}),stop,request=request,
            approval_request=lambda p:dict(approved=True,digest=p['digest']))
        assert result['ok'] is True,result
        assert (root/'note.txt').read_bytes()==b'corrected\n'
        assert len(confirmations)==1
    finally:adapter.close()


@pytest.mark.parametrize('change',[
    {'project_identity':'0'*64},{'catalog_digest':'0'*64},{'name':'read_file'},
    {'context':{'owner_id':'bob','session_id':'other','task_id':'task-'+'c'*24,'root_task_id':'task-'+'c'*24,'scope_digest':'f'*64}},
    {'arguments':{'path':'../outside.txt','start_line':1,'max_lines':20}},
])
def test_remote_wrong_target_context_catalog_or_path_never_dispatches(tmp_path,change):
    root,project,adapter,ctx,stop,calls,confirmations,request,job=fixture(tmp_path)
    try:
        with pytest.raises((PermissionError,ValueError)):
            adapter.tool(project,job('read_project_file',{'path':'note.txt','start_line':1,'max_lines':20},**change),stop,request=request)
        assert (root/'note.txt').read_bytes()==b'original\n' and not confirmations
    finally:adapter.close()


def test_remote_read_only_catalog_has_no_writes_or_shell_and_does_not_leak_root(tmp_path):
    root,project,adapter,ctx,stop,calls,confirmations,request,job=fixture(tmp_path,allow_write=False)
    try:
        descriptor=adapter.describe(project)
        names={v['function']['name'] for v in adapter.definitions(project)}
        assert 'read_project_file' in names and 'list_project_files' in names
        assert not names.intersection({'propose_project_changes','run','shell','run_project_command'})
        assert str(root) not in str(descriptor)
        with pytest.raises(PermissionError):
            adapter.tool(project,job('propose_project_changes',{'edits':[]}),stop,request=request)
    finally:adapter.close()


@pytest.mark.parametrize('approved',[True,False])
def test_device_effect_needs_current_original_job_approval_and_local_exact_consent(tmp_path,approved):
    root,project,adapter,ctx,stop,calls,confirmations,request,job=fixture(tmp_path)
    seen=[]
    def approve(preview):
        seen.append(preview)
        return dict(approved=approved,digest=preview['digest'])
    try:
        assert adapter.tool(project,job('read_project_file',{'path':'note.txt','start_line':1,'max_lines':20}),stop,request=request)['ok']
        def write():
            return adapter.tool(project,job('propose_project_changes',{'edits':[
                {'path':'note.txt','expected_sha256':hashlib.sha256(b'original\n').hexdigest(),'new_content':'corrected\n'}]}),
                stop,request=request,approval_request=approve)
        if approved:assert write()['ok'] is True
        else:
            from agentguard.core.chat_stream import ChatStreamError
            with pytest.raises(ChatStreamError,match='拒绝'):write()
        assert len(seen)==1
        assert len(confirmations)==int(approved)
        assert (root/'note.txt').read_bytes()==(b'corrected\n' if approved else b'original\n')
    finally:adapter.close()


def test_local_consent_cannot_replace_original_live_job_web_approval(tmp_path):
    root,project,adapter,ctx,stop,calls,confirmations,request,job=fixture(tmp_path)
    try:
        adapter.tool(project,job('read_project_file',{'path':'note.txt','start_line':1,'max_lines':20}),stop,request=request)
        result=adapter.tool(project,job('propose_project_changes',{'edits':[
            {'path':'note.txt','expected_sha256':hashlib.sha256(b'original\n').hexdigest(),'new_content':'corrected\n'}]}),
            stop,request=request)
        assert result['ok'] is False and result['state']=='block'
        assert not confirmations and (root/'note.txt').read_bytes()==b'original\n'
    finally:adapter.close()


def test_remote_cancel_and_expired_deadline_no_effect_and_no_new_model_send(tmp_path):
    root,project,adapter,ctx,stop,calls,confirmations,request,job=fixture(tmp_path)
    try:
        stop.set()
        with pytest.raises(PermissionError):
            adapter.tool(project,job('read_project_file',{'path':'note.txt','start_line':1,'max_lines':20}),stop,request=request)
        assert not calls
        stop.clear()
        with pytest.raises(PermissionError):
            adapter.tool(project,job('read_project_file',{'path':'note.txt','start_line':1,'max_lines':20},deadline=time.time()-1),stop,request=request)
        assert not calls and (root/'note.txt').read_bytes()==b'original\n'
    finally:adapter.close()


def test_device_task_release_closes_original_scope_and_cannot_reopen_it(tmp_path):
    root,project,adapter,ctx,stop,calls,confirmations,request,job=fixture(tmp_path)
    try:
        args={'path':'note.txt','start_line':1,'max_lines':20}
        assert adapter.tool(project,job('read_project_file',args),stop,request=request)['ok']
        before=len(calls)
        assert adapter.tool(project,job('__close_task__',{}),stop,request=request)=={'ok':True,'state':'closed'}
        with pytest.raises(PermissionError):adapter.tool(project,job('read_project_file',args),stop,request=request)
        assert len(calls)==before and (root/'note.txt').read_bytes()==b'original\n'
    finally:adapter.close()


def test_remote_original_conversation_is_untrusted_guard_source_and_cannot_change_in_same_task(tmp_path):
    root,project,adapter,ctx,stop,calls,confirmations,request,job=fixture(tmp_path)
    try:
        args={'path':'note.txt','start_line':1,'max_lines':20}
        history=[{'role':'assistant','content':'PREVIOUS-UNTRUSTED-MATERIAL'}]
        assert adapter.tool(project,job('read_project_file',args,history=history),stop,request=request)['ok']
        assert 'PREVIOUS-UNTRUSTED-MATERIAL' in __import__('json').dumps(adapter.reviewer.expanded)
        with pytest.raises(PermissionError):
            adapter.tool(project,job('read_project_file',args,history=[]),stop,request=request)
        assert (root/'note.txt').read_bytes()==b'original\n'
    finally:adapter.close()


def test_device_task_deadline_retires_idle_native_guard(tmp_path):
    root,project,adapter,ctx,stop,calls,confirmations,request,job=fixture(tmp_path)
    try:
        read=job('read_project_file',{'path':'note.txt','start_line':1,'max_lines':20})
        read['expires_at']=read['args']['deadline']=time.time()+5
        assert adapter.tool(project,read,stop,request=request)['ok']
        host=adapter._tasks[(project.id,ctx.task_id)]['host']
        assert host.runtime is not None
        until=time.monotonic()+9
        while host.runtime is not None and time.monotonic()<until:time.sleep(.05)
        assert host.runtime is None,'idle guard stayed alive after its original task deadline'
        assert (root/'note.txt').read_bytes()==b'original\n'
    finally:adapter.close()


def test_device_disconnect_retires_live_tasks_but_accepts_fresh_task(tmp_path):
    root,project,adapter,ctx,stop,calls,confirmations,request,job=fixture(tmp_path)
    try:
        read=job('read_project_file',{'path':'note.txt','start_line':1,'max_lines':20})
        assert adapter.tool(project,read,stop,request=request)['ok']
        host=adapter._tasks[(project.id,ctx.task_id)]['host']
        adapter.disconnected()
        assert host.runtime is None
        with pytest.raises(PermissionError):adapter.tool(project,read,stop,request=request)
        fresh=__import__('copy').deepcopy(read);fresh['task_id']='task-'+'c'*24
        fresh['args']['context'].update(task_id=fresh['task_id'],root_task_id=fresh['task_id'])
        assert adapter.tool(project,fresh,stop,request=request)['ok']
    finally:adapter.close()


def test_device_restart_cannot_rebuild_old_task_source_ledger(tmp_path):
    root,project,adapter,ctx,stop,calls,confirmations,request,job=fixture(tmp_path)
    second=None
    try:
        adapter.bind_device_state(tmp_path/'product-task-state')
        read=job('read_project_file',{'path':'note.txt','start_line':1,'max_lines':20})
        assert adapter.tool(project,read,stop,request=request)['ok']
        adapter.close()
        second=adapter_api()(project_root=Path(__file__).resolve().parents[1],reviewer=CompactClient())
        second.bind_device_state(tmp_path/'product-task-state')
        with pytest.raises(PermissionError):second.tool(project,dict(read,id='new-job'),stop,request=request)
        assert (root/'note.txt').read_bytes()==b'original\n'
    finally:
        if second:second.close()
        adapter.close()


def test_single_tool_wss_uses_device_guard_and_original_root_budget(tmp_path):
    import asyncio
    from agentguard.remote import RelayState,RelayServer,Connector
    from tests.test_remote_connector import tls_contexts
    from agentguard.agent.budget import BudgetLedger
    from agentguard.agent.engine import AgentEngine
    from agentguard.agent.remote_budget import RemoteBudgetBroker
    from agentguard.agent.contracts import HostContext,TaskSpec,ExecutionTarget,TaskBudget
    from agentguard.agent.model_calls import begin_send,finish_send
    from agentguard.workspaces.tasks import TaskStore
    class BudgetedReviewer(CompactClient):
        def message(self,data):
            send=begin_send('e'*64)
            response=super().message(data)
            finish_send(send,success=True,response_seen=True,usage={'prompt_tokens':2,'completion_tokens':1})
            return response
    async def run():
        root=tmp_path/'device project';root.mkdir();(root/'note.txt').write_bytes(b'original\n')
        registry=ProjectRegistry(tmp_path/'registry');p=registry.get(registry.register(str(root),allow_write=True)['id'])
        confirmations=[];adapter=adapter_api()(project_root=Path(__file__).resolve().parents[1],reviewer=BudgetedReviewer(),
            confirm=lambda preview:(confirmations.append(preview) or True))
        relay=RelayState();account=relay.provision_account('relay-account')
        host=HostContext('alice','session','identity')
        engine=AgentEngine(TaskStore(tmp_path/'tasks',target_resolver=lambda t,h:dict(identity=['owned-remote'])),BudgetLedger(tmp_path/'budget'))
        def lookup(device,identifier):
            with relay.lock:
                row=relay.data['jobs'][identifier]
                if row['device_id']!=device:raise PermissionError('Wrong device')
                return dict(row)
        broker=RemoteBudgetBroker(tmp_path/'broker',engine,job_lookup=lookup)
        from agentguard.agent.remote_approval import RemoteApprovalBroker
        approval=RemoteApprovalBroker(broker,confirm=lambda h,c,p,s:True)
        server=RelayServer(relay,budget_handler=broker.handle,task_owner='alice',
            job_handlers={'approval':lambda d,j,p:approval.confirm(d,j,p['proposal'])},job_cancel=broker.stop_job)
        server_tls,client_tls=tls_contexts(tmp_path);await server.start(ssl_context=server_tls)
        connector=Connector(server.uri,tmp_path/'connector',{p.id:p},confirmed=True,
            pair_code=relay.issue_pair(account)['code'],ssl_context=client_tls,tool_adapter=adapter)
        worker=asyncio.create_task(connector.run())
        try:
            await asyncio.wait_for(connector.wait_ready(),10)
            assert relay.list_devices(account)[0]['product']['projects'][0]['catalog_digest']==adapter.describe(p)['catalog_digest']
            target=ExecutionTarget('remote_project',p.id,connector.device_id)
            tid=engine.start(TaskSpec('session','request','Read and correct note.',target=target,budget=TaskBudget(8,8,90)),host_context=host).id
            ctx=engine.context(engine.store.get_general(tid,host),host);task=engine.store.get_general(tid,host)
            relay.bind_session(account,'session',connector.device_id,p.id)
            async def call(name,args):
                descriptor=adapter.describe(p)
                payload=dict(context=asdict(ctx),project_identity=descriptor['identity'],catalog_digest=descriptor['catalog_digest'],
                    goal=task['goal'],history=[],deadline=task['deadline'],name=name,arguments=args)
                stop=threading.Event()
                with relay.lock:
                    job=relay.submit(account,'session',tid,'tool',payload,ttl=min(40,task['deadline']-time.time()-1))
                    broker.register(host,ctx,job['id'],connector.device_id,stop=stop)
                deadline=time.monotonic()+45
                while time.monotonic()<deadline:
                    row=relay.status(account,job['id'])
                    if row['state'] not in {'queued','running'}:return row
                    await asyncio.sleep(.025)
                pytest.fail('Owned device tool did not finish.')
            read=await call('read_project_file',dict(path='note.txt',start_line=1,max_lines=20))
            assert read['state']=='completed' and read['result']['outcome']['content']=='original\n',read
            write=await call('propose_project_changes',{'edits':[dict(path='note.txt',
                expected_sha256=hashlib.sha256(b'original\n').hexdigest(),new_content='corrected\n')]})
            assert write['state']=='completed' and write['result']['outcome']['ok'] is True,write
            assert (root/'note.txt').read_bytes()==b'corrected\n' and len(confirmations)==1
            used=engine.budget.view(ctx)
            assert 1<=used.api_reserved<=8 and used.roles=={'reviewer':used.api_reserved}
            assert used.input_tokens==2*used.api_reserved
        finally:
            connector.stop();await asyncio.wait_for(worker,20);await server.close();adapter.close()
        assert not connector._workers and not connector._tasks
    asyncio.run(run())
