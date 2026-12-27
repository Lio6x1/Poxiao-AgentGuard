"""Chat accepts remote targets without resolving a server project path."""
import threading
import time
from pathlib import Path

import pytest

from agentguard.remote import RelayState
from agentguard.remote.catalog import tool_receipt
from agentguard.agent.contracts import ExecutionTarget
from agentguard.agent.model_calls import begin_send,finish_send
from judge_ui.chat import ChatManager
from judge_ui.chat_remote import RemoteBridge,ProductConnectorAdapter
from agentguard.workspaces.projects import ProjectRegistry
from tests.test_semantic_compact import CompactClient


def setup(tmp_path,provider=lambda *a,**k:None,*,allow_commands=False,allow_write=False):
    manager=ChatManager(tmp_path/'chats',provider=provider)
    sid=manager.create()['id'];relay=RelayState();account=relay.provision_account('legacy-relay-account')
    bridge=RemoteBridge(manager,relay=relay,account_token=account);manager._remote_bridge=bridge
    root=tmp_path/'device';root.mkdir();(root/'note.txt').write_text('Device bytes only.')
    registry=ProjectRegistry(tmp_path/'registry');project=registry.get(registry.register(str(root),allow_write=allow_write)['id'])
    adapter=ProductConnectorAdapter(project_root=Path(__file__).resolve().parents[1],reviewer=CompactClient(),allow_commands=allow_commands)
    device,_=relay.pair(relay.issue_pair(account)['code'],[project.id],['tool'],
        product=dict(identity='a'*64,projects=[adapter.describe(project)]))
    relay.connected(device['id'],True)
    return manager,sid,bridge,relay,account,root,project,adapter,device


def test_chat_target_selection_never_loads_device_project_from_server_registry(tmp_path,monkeypatch):
    manager,sid,bridge,relay,account,root,p,adapter,device=setup(tmp_path)
    try:
        registry=manager._projects()
        monkeypatch.setattr(registry,'get',lambda identifier:pytest.fail('remote id reached local project registry'))
        record=bridge.select_target(sid,device['id'],p.id)
        assert not record.get('project_id')
        assert record['remote_target']==dict(kind='remote_project',device_id=device['id'],project_id=p.id)
        target=ExecutionTarget(**record['remote_target']);host=manager._host_context(sid)
        binding=manager._resolve_task_target(target,host)
        assert 'business_root' not in binding and str(root) not in str(binding)
        listing=bridge.targets(sid)
        assert listing['devices'][0]['projects'][0]['label']=='device'
        assert 'token' not in str(listing)
        assert not bridge.clear_target(sid).get('remote_target')
        with pytest.raises(PermissionError):manager._resolve_task_target(target,host)
    finally:adapter.close();bridge.close();manager.close()


def test_chat_remote_read_uses_same_task_and_returns_actual_device_bytes(tmp_path,monkeypatch):
    calls=[]
    def provider(mode,messages,event,emit,**kwargs):
        import json
        send=begin_send('f'*64);finish_send(send,success=True,response_seen=True,usage=None);calls.append(messages)
        if len(calls)==1:
            return {'finish_reason':'tool_calls','tool_calls':[dict(id='read-one',type='function',function=dict(
                name='read_project_file',arguments=json.dumps(dict(path='note.txt',start_line=1,max_lines=20))))]}
        result=json.loads(messages[-1]['content']);assert result['content']=='Device bytes only.'
        emit(result['content']);return {'finish_reason':'stop'}
    manager,sid,bridge,relay,account,root,p,adapter,device=setup(tmp_path,provider)
    ended=threading.Event();errors=[]
    def worker():
        while not ended.wait(.005):
            job=relay.next_job(device['id'])
            if job is None:continue
            try:
                result=adapter.tool(p,job,threading.Event(),task_owner=manager._host_context(sid).owner_id,
                    request=lambda m,v:bridge.budget_broker.handle(device['id'],m,v))
                relay.record_result(device['id'],job['id'],'completed',tool_receipt(job,result))
            except Exception as error:
                errors.append(type(error).__name__);relay.record_result(device['id'],job['id'],'unknown',{})
    thread=threading.Thread(target=worker)
    try:
        monkeypatch.setattr(manager._projects(),'get',lambda identifier:pytest.fail('server filesystem fallback'))
        bridge.select_target(sid,device['id'],p.id);thread.start()
        manager.send(sid,'Read note.txt from the selected device.','first',attachments=[])
        with manager.condition:
            assert manager.condition.wait_for(lambda:manager.active is None,35)
        row=manager.read(sid);assert row['state']=='completed',row
        assert row['turns'][-1]['assistant'].strip()=='Device bytes only.' and not errors
        task=manager._task_store().get(row['turns'][-1]['task_id'])
        assert task['spec']['target']['kind']=='remote_project'
        assert manager._engine().budget.view(manager._engine().context(task,manager._host_context(sid))).roles=={'planner':2}
        assert manager.task_view(sid,task['id'])['state']=='completed'
    finally:
        if manager.active:manager.stop(sid)
        ended.set()
        if thread.ident:thread.join(10)
        adapter.close();bridge.close();manager.close()


def test_switch_to_local_project_invalidates_old_remote_scope(tmp_path):
    manager,sid,bridge,relay,account,root,p,adapter,device=setup(tmp_path)
    try:
        selected=bridge.select_target(sid,device['id'],p.id);target=ExecutionTarget(**selected['remote_target'])
        local=tmp_path/'server';local.mkdir();registered=manager.register_project(str(local))
        manager.select_project(sid,registered['id'])
        assert not manager.read(sid).get('remote_target')
        with pytest.raises(PermissionError):manager._resolve_task_target(target,manager._host_context(sid))
        assert (root/'note.txt').read_text()=='Device bytes only.'
    finally:adapter.close();bridge.close();manager.close()


def test_target_http_exact_fields_token_and_no_client_asserted_owner(tmp_path):
    import http.client,json
    from judge_ui.server import create_server
    manager,sid,bridge,relay,account,root,p,adapter,device=setup(tmp_path)
    server=create_server({'modes':{}},root=Path(__file__).resolve().parents[1],output=tmp_path/'ui',port=0,chat=manager)
    thread=threading.Thread(target=server.serve_forever);thread.start()
    origin='http://127.0.0.1:'+str(server.server_port)
    def request(path,payload=None,headers=None):
        conn=http.client.HTTPConnection('127.0.0.1',server.server_port,timeout=5)
        conn.request('GET' if payload is None else 'POST',path,body=None if payload is None else json.dumps(payload),headers=headers or {})
        res=conn.getresponse();result=res.status,json.loads(res.read());conn.close();return result
    try:
        token=request('/api/chat/bootstrap')[1]['token'];headers={'X-Judge-Token':token,'Origin':origin,'Content-Type':'application/json'}
        assert request('/api/chat/targets?session_id='+sid)[0]==403
        status,value=request('/api/chat/targets?session_id='+sid,headers=headers)
        assert status==200 and value['devices'][0]['id']==device['id']
        selected=dict(session_id=sid,device_id=device['id'],project_id=p.id)
        assert request('/api/chat/targets/select',dict(selected,owner_id='forged'),headers)[0]==400
        status,value=request('/api/chat/targets/select',selected,headers)
        assert status==200 and value['remote_target']['device_id']==device['id']
        assert request('/api/chat/targets?session_id='+sid+'&owner_id=forged',headers=headers)[0]==400
        assert not request('/api/chat/targets/clear',{'session_id':sid},headers)[1].get('remote_target')
        assert relay.data['jobs']=={}
    finally:
        manager.close();server.shutdown();server.server_close();thread.join(3);adapter.close();bridge.close()


def test_remote_project_only_task_does_not_accept_unusable_ingested_attachment(tmp_path):
    manager,sid,bridge,relay,account,root,p,adapter,device=setup(tmp_path)
    try:
        uploaded=manager.upload_file(sid,'facts.txt',b'Accepted original only.')
        manager.list_artifacts(sid)
        bridge.select_target(sid,device['id'],p.id)
        with pytest.raises(ValueError):
            manager.send(sid,'Read project and chosen facts.','first',files=False,
                attachments=[dict(kind='text',path=uploaded['path'],sha256=uploaded['sha256'])])
        assert manager.active is None and relay.data['jobs']=={}
    finally:
        if manager.active:manager.stop(sid)
        adapter.close();bridge.close();manager.close()


def test_interrupted_remote_view_offers_new_task_without_an_unusable_resume_button(tmp_path):
    from agentguard.agent.contracts import TaskSpec
    from agentguard.agent.tools import ToolCatalog
    from agentguard.agent.recovery import CatalogBinding
    manager,sid,bridge,relay,account,root,p,adapter,device=setup(tmp_path)
    try:
        record=bridge.select_target(sid,device['id'],p.id);host=manager._host_context(sid)
        engine=manager._engine();tid=engine.start(TaskSpec(sid,'manual','Read remote note.',
            target=ExecutionTarget(**record['remote_target']),tool_set_id='remote-project'),host_context=host).id
        ctx=engine.context(engine.store.get_general(tid,host),host);catalog=ToolCatalog(ctx)
        for d in adapter.definitions(p):catalog.register(d,adapter)
        CatalogBinding(manager.project_state_root/'agent'/'catalogs').bind(ctx,catalog,new_task=True)
        engine.store.interrupt(tid,'stop')
        view=manager.task_view(sid,tid)
        assert 'resume' not in view['recovery']['actions'] and 'new_task' in view['recovery']['actions']
        with pytest.raises(ValueError):manager.resume_task(sid,tid)
        assert relay.data['jobs']=={}
    finally:adapter.close();bridge.close();manager.close()


def test_remote_command_receipt_is_recorded_without_treating_device_locator_as_server_file(tmp_path):
    import json
    calls=[]
    def provider(mode,messages,event,emit,**kwargs):
        calls.append(messages)
        if len(calls)==1:
            return {'finish_reason':'tool_calls','tool_calls':[dict(id='command-one',type='function',function=dict(
                name='run_project_command',arguments=json.dumps(dict(environment_id='device-config',action='test'))))]}
        assert json.loads(messages[-1]['content'])['command_run']['run_id']=='run-synthetic-device'
        emit('Synthetic device receipt recorded.');return {'finish_reason':'stop'}
    manager,sid,bridge,relay,account,root,p,adapter,device=setup(tmp_path,provider,allow_commands=True)
    ended=threading.Event()
    def worker():
        # Substitute only the authenticated device boundary; no Docker execution
        # is claimed. The real server loop must persist the bound receipt.
        while not ended.wait(.005):
            job=relay.next_job(device['id'])
            if job is None:continue
            outcome={'ok':True,'state':'closed'} if job['args']['name']=='__close_task__' else dict(ok=True,
                command_run=dict(run_id='run-synthetic-device',status='completed',exit_code=0,cleanup_confirmed=True,
                    synthetic=True,evidence='No command was executed in this offline fixture.'))
            relay.record_result(device['id'],job['id'],'completed',tool_receipt(job,outcome))
    thread=threading.Thread(target=worker)
    try:
        bridge.select_target(sid,device['id'],p.id);thread.start()
        manager.send(sid,'Inspect a remote command receipt.','first',attachments=[])
        with manager.condition:assert manager.condition.wait_for(lambda:manager.active is None,20)
        row=manager.read(sid);assert row['state']=='completed',row
        assert row['turns'][-1]['assistant'].strip()=='Synthetic device receipt recorded.'
        task=manager._task_store().get(row['turns'][-1]['task_id'])
        event=next(e for e in task['events'] if e['tool']=='run_project_command')
        assert event['status']=='observed' and not task['requires_reconciliation']
        assert (root/'note.txt').read_text()=='Device bytes only.'
    finally:
        if manager.active:manager.stop(sid)
        ended.set()
        if thread.ident:thread.join(5)
        adapter.close();bridge.close();manager.close()


def test_real_wss_chat_bridge_reads_approves_writes_and_seals_shared_budget(tmp_path):
    import asyncio,json,hashlib
    from tests.test_remote_connector import tls_contexts
    from agentguard.remote import Connector
    calls=[];approvals=[]
    class BudgetedReviewer(CompactClient):
        def message(self,data):
            send=begin_send('e'*64);response=super().message(data)
            finish_send(send,success=True,response_seen=True,usage={'prompt_tokens':2,'completion_tokens':1})
            return response
    def provider(mode,messages,event,emit,**kwargs):
        send=begin_send('d'*64);calls.append(messages)
        finish_send(send,success=True,response_seen=True,usage=None)
        if len(calls)==1:name,args='read_project_file',dict(path='note.txt',start_line=1,max_lines=20)
        elif len(calls)==2:
            assert json.loads(messages[-1]['content'])['content']=='Device bytes only.'
            name,args='propose_project_changes',dict(edits=[dict(path='note.txt',
                expected_sha256=hashlib.sha256(b'Device bytes only.').hexdigest(),new_content='Actual remote correction.')])
        elif len(calls)==3:
            assert json.loads(messages[-1]['content'])['ok'] is True
            name,args='prepare_remote_file',{'path':'note.txt'}
        elif len(calls)==4:
            prepared=json.loads(messages[-1]['content'])['prepared']
            name,args='publish_remote_download',{'prepared_id':prepared['id']}
        else:emit('Observed remote correction.');return {'finish_reason':'stop'}
        return {'finish_reason':'tool_calls','tool_calls':[dict(id='tool-'+str(len(calls)),type='function',
            function=dict(name=name,arguments=json.dumps(args)))]}
    manager,sid,bridge,relay,account,root,p,adapter,unused_device=setup(tmp_path,provider,allow_write=True)
    adapter.reviewer=BudgetedReviewer();adapter.confirm=lambda preview:(approvals.append(preview) or True)
    async def run():
        server_tls,client_tls=tls_contexts(tmp_path)
        listener=bridge.start_listener(ssl_context=server_tls)
        connector=Connector(listener['url'],tmp_path/'real-connector',{p.id:p},confirmed=True,
            pair_code=bridge.pair()['code'],ssl_context=client_tls,tool_adapter=adapter)
        worker=asyncio.create_task(connector.run())
        try:
            await asyncio.wait_for(connector.wait_ready(),10)
            bridge.select_target(sid,connector.device_id,p.id)
            manager.send(sid,'Read note.txt and change it to the requested correction.','first',attachments=[],
                budget={'api_requests':20,'tool_calls':12,'deadline_seconds':120})
            until=time.monotonic()+60
            web_approvals=[]
            while manager.active is not None and time.monotonic()<until:
                current=manager.read(sid)
                if current['state']=='awaiting_approval':
                    preview=current['turns'][-1]['pending_tool']
                    assert preview['remote_device_id']==connector.device_id and preview['remote_project_id']==p.id
                    web_approvals.append(preview)
                    manager.approve_file(sid,preview['request_id'],preview['digest'],True)
                await asyncio.sleep(.025)
            row=manager.read(sid)
            assert manager.active is None and row['state']=='completed',row
            assert (root/'note.txt').read_text()=='Actual remote correction.' and len(approvals)==2
            assert len(web_approvals)==2 and all(w['original_digest']==a['digest'] for w,a in zip(web_approvals,approvals))
            assert row['turns'][-1]['assistant'].strip()=='Observed remote correction.'
            task=manager._task_store().get(row['turns'][-1]['task_id'])
            used=manager._engine().budget.view(manager._engine().context(task,manager._host_context(sid)))
            assert used.roles['planner']==5 and used.roles['reviewer']>=1
            assert used.api_reserved==used.roles['planner']+used.roles['reviewer']<=20
            artifacts=manager.list_artifacts(sid)
            outputs=[a for a in artifacts if any(s.startswith('remote-download:') for s in a['source_refs'])]
            assert len(outputs)==1 and outputs[0]['task_id']==task['id']
            metadata,raw=manager.download_artifact(sid,outputs[0]['id'])
            assert raw==b'Actual remote correction.' and metadata['sha256']==hashlib.sha256(raw).hexdigest()
            assert row['turns'][-1]['remote_transfer']==dict(name='note.txt',received=len(raw),total=len(raw),state='completed',artifact_id=metadata['id'])
            assert metadata['id'] in manager.task_view(sid,task['id'])['artifact_ids']
            foreign=manager.create()['id']
            with pytest.raises(PermissionError):manager.download_artifact(foreign,metadata['id'])
            assert adapter._tasks[(p.id,task['id'])]['host'].runtime is None
            assert connector.task_owner==manager._host_context(sid).owner_id!='legacy-relay-account'
        finally:
            if manager.active:manager.stop(sid)
            connector.stop();await asyncio.wait_for(worker,20)
        assert not connector._workers and not connector._tasks
    try:asyncio.run(run())
    finally:adapter.close();bridge.close();manager.close()


def test_cancelled_web_approval_and_its_late_reply_do_not_disconnect_fresh_task(tmp_path):
    import asyncio,json,hashlib
    from agentguard.remote import Connector
    from tests.test_remote_connector import tls_contexts
    calls=[]
    def provider(mode,messages,event,emit,**kwargs):
        calls.append(messages)
        if len(calls)==1:name,args='propose_project_changes',{'edits':[dict(path='note.txt',expected_sha256=hashlib.sha256(b'Device bytes only.').hexdigest(),new_content='Must not be written.')]}
        elif len(calls)==2:name,args='read_project_file',dict(path='note.txt',start_line=1,max_lines=20)
        else:
            assert json.loads(messages[-1]['content'])['content']=='Device bytes only.'
            emit('Fresh task still works.');return {'finish_reason':'stop'}
        return {'finish_reason':'tool_calls','tool_calls':[dict(id='call-'+str(len(calls)),type='function',function=dict(name=name,arguments=json.dumps(args)))]}
    manager,sid,bridge,relay,account,root,p,adapter,unused=setup(tmp_path,provider,allow_write=True)
    adapter.confirm=lambda p:pytest.fail('Local effect consent cannot run after webpage cancellation.')
    original=bridge._approval_request;release=threading.Event()
    def delayed(*args):
        try:return original(*args)
        finally:release.wait(15)  # Own fixture delays only the known original ACK.
    bridge._approval_request=delayed
    fresh_root=tmp_path/'fresh device project';fresh_root.mkdir();(fresh_root/'note.txt').write_text('Device bytes only.')
    fresh=p.registry.get(p.registry.register(str(fresh_root),allow_write=False)['id'])
    async def run():
        tls,client_tls=tls_contexts(tmp_path);url=bridge.start_listener(ssl_context=tls)['url']
        connector=Connector(url,tmp_path/'cancel-connector',{p.id:p,fresh.id:fresh},confirmed=True,
            pair_code=bridge.pair()['code'],ssl_context=client_tls,tool_adapter=adapter)
        dispatch_errors=[];original_dispatch=connector._dispatch
        def observed_dispatch(*args):
            try:return original_dispatch(*args)
            except Exception as error:dispatch_errors.append((type(error).__name__,str(error)));raise
        connector._dispatch=observed_dispatch
        worker=asyncio.create_task(connector.run())
        try:
            await asyncio.wait_for(connector.wait_ready(),10);bridge.select_target(sid,connector.device_id,p.id)
            manager.send(sid,'Change note.txt only after confirmation.','cancel-first',attachments=[])
            until=time.monotonic()+15
            while manager.read(sid)['state']!='awaiting_approval' and time.monotonic()<until:await asyncio.sleep(.025)
            pending=manager.read(sid)['turns'][-1]['pending_tool'];assert pending
            manager.stop(sid)
            until=time.monotonic()+12
            while manager.active is not None and time.monotonic()<until:await asyncio.sleep(.025)
            assert manager.active is None
            release.set();await asyncio.sleep(.3)
            assert connector.ready.is_set() and not worker.done(),'cancelled operation permanently disconnected the device'
            assert (root/'note.txt').read_text()=='Device bytes only.'
            with pytest.raises(ValueError):manager.approve_file(sid,pending['request_id'],pending['digest'],True)
            # Cancellation may leave the original project job UNKNOWN. Keep
            # that journal fence; a fresh independent grant can still be used.
            assert any(j['project_id']==p.id and j['state']=='unknown' for j in relay.data['jobs'].values())
            bridge.select_target(sid,connector.device_id,fresh.id)
            manager.send(sid,'Read the original note.txt.','fresh-second',attachments=[])
            until=time.monotonic()+20
            while manager.active is not None and time.monotonic()<until:await asyncio.sleep(.025)
            row=manager.read(sid)
            assert row['state']=='completed',dict(error=row['turns'][-1]['error'],device_error=connector.last_error,dispatch=dispatch_errors,
                jobs=[(j['args']['name'],j['state'],j['result']) for j in relay.data['jobs'].values()],provider_calls=len(calls))
            assert manager.read(sid)['turns'][-1]['assistant'].strip()=='Fresh task still works.'
        finally:
            release.set()
            if manager.active:manager.stop(sid)
            connector.stop();await asyncio.wait_for(worker,15)
    try:asyncio.run(run())
    finally:release.set();adapter.close();bridge.close();manager.close()
