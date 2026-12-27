"""The real server task loop routes only to the accepted device, with durable jobs."""
from dataclasses import asdict
import hashlib
import importlib.util
import json
from pathlib import Path
import threading
import time

import pytest

from agentguard.agent.budget import BudgetLedger
from agentguard.agent.contracts import HostContext,TaskSpec,ExecutionTarget,TaskBudget
from agentguard.agent.engine import AgentEngine
from agentguard.agent.targets import TargetRouter
from agentguard.agent.remote_budget import RemoteBudgetBroker
from agentguard.agent.model_calls import begin_send,finish_send
from agentguard.agent.tools import ToolCatalog
from agentguard.core.chat_stream import ChatStreamError
from agentguard.remote import RelayState
from agentguard.workspaces.projects import ProjectRegistry
from agentguard.workspaces.tasks import TaskStore
from tests.test_semantic_compact import CompactClient


def setup(tmp_path):
    assert importlib.util.find_spec('agentguard.agent.remote_host') is not None,'server remote tool host missing'
    from agentguard.agent.remote_host import RemoteToolHost
    from judge_ui.chat_remote import ProductConnectorAdapter
    root=tmp_path/'device';root.mkdir();(root/'note.txt').write_bytes(b'original\n')
    registry=ProjectRegistry(tmp_path/'registry');p=registry.get(registry.register(str(root),allow_write=True)['id'])
    approvals=[]
    adapter=ProductConnectorAdapter(project_root=Path(__file__).resolve().parents[1],reviewer=CompactClient(),
        confirm=lambda preview:(approvals.append(preview) or True))
    relay=RelayState();account=relay.provision_account('alice')
    device,_=relay.pair(relay.issue_pair(account)['code'],[p.id],['tool'],product=dict(identity='e'*64,projects=[adapter.describe(p)]))
    relay.connected(device['id'],True)
    host=HostContext('alice','session','identity')
    def directory(context):
        assert context.owner_id=='alice'
        return [dict(id=d['id'],owner_id='alice',label=d['label'],online=d['online'],revoked=d['revoked'],**d['product']) for d in relay.list_devices(account)]
    router=TargetRouter(tmp_path/'targets',devices=directory);router.select(host,device['id'],p.id)
    target=ExecutionTarget('remote_project',p.id,device['id'])
    engine=AgentEngine(TaskStore(tmp_path/'tasks',target_resolver=lambda t,h:router.resolve(h,t)),BudgetLedger(tmp_path/'budget'))
    tid=engine.start(TaskSpec('session','first','Read and correct note.',target=target,
        tool_set_id='remote-project',budget=TaskBudget(8,8,90)),host_context=host).id
    ctx=engine.context(engine.store.get_general(tid,host),host);stop=threading.Event()
    relay.bind_session(account,'session',device['id'],p.id)
    def lookup(device_id,job_id):
        with relay.lock:
            job=relay.data['jobs'][job_id]
            if job['device_id']!=device_id:raise PermissionError('Wrong peer')
            return dict(job)
    broker=RemoteBudgetBroker(tmp_path/'broker',engine,job_lookup=lookup)
    remote=RemoteToolHost(engine,host,ctx,router,relay=relay,account_token=account,broker=broker,
        definitions=adapter.definitions(p),stop=stop,report=lambda event:None)
    return root,p,adapter,relay,account,device,host,router,engine,tid,ctx,stop,broker,remote,approvals


def pending(engine,tid,name,args):
    raw=json.dumps(args,ensure_ascii=False,sort_keys=True,allow_nan=False).encode()
    return engine.store.begin_tool(tid,'call-one',name,hashlib.sha256(raw).hexdigest(),False)


def test_remote_engine_reads_and_modifies_device_and_keeps_planning_on_server(tmp_path):
    root,p,adapter,relay,account,device,host,router,engine,tid,ctx,stop,broker,remote,approvals=setup(tmp_path)
    ended=threading.Event();worker_errors=[]
    def device_worker():
        from agentguard.remote.catalog import tool_receipt
        while not ended.wait(.005):
            job=relay.next_job(device['id'])
            if not job:continue
            try:
                result=adapter.tool(p,job,threading.Event(),request=lambda m,v:broker.handle(device['id'],m,v),
                    approval_request=lambda p:dict(approved=True,digest=p['digest']))
                relay.record_result(device['id'],job['id'],'completed',tool_receipt(job,result))
            except Exception as error:
                worker_errors.append(type(error).__name__)
                relay.record_result(device['id'],job['id'],'unknown',{'error':'owned device refused'})
    thread=threading.Thread(target=device_worker);thread.start();calls=[]
    def provider(messages,event,emit,**kwargs):
        send=begin_send('c'*64);calls.append(messages)
        finish_send(send,success=True,response_seen=True,usage=None)
        if len(calls)==1:name,args='read_project_file',dict(path='note.txt',start_line=1,max_lines=20)
        elif len(calls)==2:
            read=json.loads(messages[-1]['content']);assert read['content']=='original\n'
            name,args='propose_project_changes',{'edits':[dict(path='note.txt',expected_sha256=hashlib.sha256(b'original\n').hexdigest(),new_content='corrected\n')]}
        else:emit('Actual device file corrected.');return {'finish_reason':'stop'}
        return {'finish_reason':'tool_calls','tool_calls':[dict(id='call-'+str(len(calls)),type='function',
            function=dict(name=name,arguments=json.dumps(args)))]}
    catalog=ToolCatalog(ctx)
    for definition in adapter.definitions(p):catalog.register(definition,remote)
    try:
        engine.run(tid,host_context=host,provider=provider,messages=[dict(role='system',content='Use only granted device tools.'),
            dict(role='user',content='Read and correct note.')],host=catalog,tools=catalog.schemas(ctx),stop=stop,emit=lambda t:None,report=lambda e:None)
        assert engine.store.get_general(tid,host)['state']=='complete'
        assert (root/'note.txt').read_bytes()==b'corrected\n' and len(approvals)==1
        assert len(calls)==3 and not worker_errors
        assert engine.budget.view(ctx).roles=={'planner':3}
        assert all(j['action']=='tool' and j['project_id']==p.id for j in relay.data['jobs'].values())
    finally:
        stop.set();ended.set();thread.join(10);remote.close();adapter.close()
    assert not thread.is_alive()


@pytest.mark.parametrize('change',['offline','revoke','selection','expired'])
def test_remote_unavailable_scope_never_submits_or_falls_back_to_server(tmp_path,change):
    root,p,adapter,relay,account,device,host,router,engine,tid,ctx,stop,broker,remote,approvals=setup(tmp_path)
    if change=='offline':relay.connected(device['id'],False)
    elif change=='revoke':relay.revoke(account,device['id'])
    elif change=='selection':router.clear(host)
    else:stop.set()
    args=dict(path='note.txt',start_line=1,max_lines=20);pending(engine,tid,'read_project_file',args)
    try:
        with pytest.raises((PermissionError,ConnectionError,ChatStreamError)):
            remote.call('read_project_file',args)
        assert relay.data['jobs']=={} and not approvals
        assert (root/'note.txt').read_bytes()==b'original\n'
        assert engine.budget.view(ctx).api_reserved==0
    finally:remote.close();adapter.close()


def test_remote_cancelled_inflight_job_is_unknown_and_late_success_does_not_complete_root(tmp_path):
    root,p,adapter,relay,account,device,host,router,engine,tid,ctx,stop,broker,remote,approvals=setup(tmp_path)
    args=dict(path='note.txt',start_line=1,max_lines=20);pending(engine,tid,'read_project_file',args)
    errors=[];thread=threading.Thread(target=lambda:invoke())
    def invoke():
        try:remote.call('read_project_file',args)
        except ChatStreamError as error:errors.append(error.code)
    try:
        thread.start();deadline=time.monotonic()+3;job=None
        while not job and time.monotonic()<deadline:
            job=relay.next_job(device['id']);time.sleep(.01)
        assert job is not None
        stop.set();thread.join(3)
        assert errors==['file_unknown'] and relay.status(account,job['id'])['state']=='unknown'
        relay.record_result(device['id'],job['id'],'completed',{'ok':True})
        assert relay.status(account,job['id'])['state']=='unknown'
        assert engine.store.get_general(tid,host)['state']!='complete'
    finally:stop.set();thread.join(4);remote.close();adapter.close()


def test_budget_registration_does_not_hold_relay_lock_or_dispatch_unregistered_job(tmp_path,monkeypatch):
    root,p,adapter,relay,account,device,host,router,engine,tid,ctx,stop,broker,remote,approvals=setup(tmp_path)
    args=dict(path='note.txt',start_line=1,max_lines=20);pending(engine,tid,'read_project_file',args)
    finished=threading.Event();threads=[]
    class RegistrationStopped(Exception):pass
    def register(*a,**kw):
        def inspect():
            engine.store.get_general(tid,host,validate_scope=True);finished.set()
        thread=threading.Thread(target=inspect);threads.append(thread);thread.start()
        assert finished.wait(3),'relay lock was held while the task scope needed the device catalog'
        assert relay.next_job(device['id']) is None,'unregistered device job became dispatchable'
        raise RegistrationStopped('Synthetic registration failure; no dispatch permitted.')
    monkeypatch.setattr(broker,'register',register)
    try:
        with pytest.raises(RegistrationStopped):remote.call('read_project_file',args)
        assert relay.next_job(device['id']) is None
        assert (root/'note.txt').read_bytes()==b'original\n' and not approvals
    finally:
        stop.set();remote.close();adapter.close()
        for thread in threads:thread.join(4)


def test_parent_model_failure_after_read_releases_device_guard_without_new_api(tmp_path):
    root,p,adapter,relay,account,device,host,router,engine,tid,ctx,stop,broker,remote,approvals=setup(tmp_path)
    ended=threading.Event();calls=[];worker_errors=[]
    def worker():
        from agentguard.remote.catalog import tool_receipt
        while not ended.wait(.005):
            job=relay.next_job(device['id'])
            if not job:continue
            try:
                result=adapter.tool(p,job,threading.Event(),request=lambda m,v:broker.handle(device['id'],m,v))
                relay.record_result(device['id'],job['id'],'completed',tool_receipt(job,result))
            except Exception as error:
                worker_errors.append(type(error).__name__);relay.record_result(device['id'],job['id'],'unknown',{})
    thread=threading.Thread(target=worker);thread.start()
    def provider(messages,event,emit,**kwargs):
        send=begin_send('c'*64);calls.append(1)
        finish_send(send,success=len(calls)==1,response_seen=True,usage=None)
        if len(calls)>1:raise ChatStreamError('timeout')
        return {'finish_reason':'tool_calls','tool_calls':[dict(id='read-one',type='function',function=dict(
            name='read_project_file',arguments=json.dumps(dict(path='note.txt',start_line=1,max_lines=20))))]}
    try:
        with pytest.raises(ChatStreamError) as failure:
            engine.run(tid,host_context=host,provider=provider,messages=[dict(role='system',content='Use granted device tools.'),
                dict(role='user',content='Read note.')],host=remote,tools=remote.definitions,stop=stop,emit=lambda t:None,report=lambda e:None)
        assert failure.value.code=='timeout'
        assert adapter._tasks[(p.id,ctx.task_id)]['host'].runtime is None,'interrupted parent retained device processes'
        assert not worker_errors and engine.budget.view(ctx).api_reserved==2
        assert engine.store.get_general(tid,host)['state']!='complete'
        assert (root/'note.txt').read_bytes()==b'original\n'
    finally:
        ended.set();stop.set();thread.join(6);remote.close();adapter.close()
