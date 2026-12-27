"""Real owned TLS/WSS carries only authenticated job accounting requests."""
import asyncio
import threading
import time
import pytest
from agentguard.agent.contracts import HostContext,TaskSpec,TaskBudget,ExecutionTarget
from agentguard.agent.model_calls import ModelCallScope,begin_send,finish_send
from agentguard.agent.budget import BudgetLedger
from agentguard.agent.engine import AgentEngine
from agentguard.agent.remote_budget import RemoteBudgetBroker,RemoteBudgetProxy
from agentguard.workspaces.tasks import TaskStore
from tests.test_remote_connector import tls_contexts


@pytest.mark.parametrize('mode',['normal','exhausted','unsupported'])
def test_real_wss_device_model_send_is_bound_to_original_job_and_root(tmp_path,mode):
    from agentguard.remote import RelayState,RelayServer,Connector
    from agentguard.workspaces.projects import ProjectRegistry
    async def run():
        original=tmp_path/'project';original.mkdir();(original/'a.txt').write_text('Original remains unchanged.',encoding='utf-8')
        registry=ProjectRegistry(tmp_path/'projects');registered=registry.register(str(original))
        project=registry.get(registered['id']);state=RelayState();account=state.provision_account('alice')
        host=HostContext('alice','session','identity')
        engine=AgentEngine(TaskStore(tmp_path/'tasks',target_resolver=lambda t,h:dict(identity=['remote-project'])),BudgetLedger(tmp_path/'budget'))
        def lookup(device,job_id):
            with state.lock:
                row=state.data['jobs'][job_id]
                if row['device_id']!=device:raise PermissionError('Wrong connection identity')
                return dict(row)
        broker=RemoteBudgetBroker(tmp_path/'broker',engine,job_lookup=lookup)
        identities=[]
        def handler(device,method,payload):identities.append(device);return broker.handle(device,method,payload)
        server=RelayServer(state,budget_handler=handler if mode!='unsupported' else None)
        server_tls,client_tls=tls_contexts(tmp_path)
        await server.start(ssl_context=server_tls)
        sent=[];ctx=None
        def runner(workspace,job,stop):
            from agentguard.remote.budget_rpc import current_budget_request
            request=current_budget_request()
            proxy=RemoteBudgetProxy(ctx,job['id'],request=request,stop=stop)
            with ModelCallScope(ctx,'reviewer',proxy):
                call=begin_send('a'*64);sent.append(job['id'])
                finish_send(call,success=True,response_seen=True,usage={'prompt_tokens':2,'completion_tokens':1})
            return {'ok':True,'observed':'Synthetic model transport only; no model API.'}
        connector=Connector(server.uri,tmp_path/'connector',{project.id:project},
            pair_code=state.issue_pair(account)['code'],confirmed=True,ssl_context=client_tls,runner=runner)
        worker=asyncio.create_task(connector.run())
        try:
            await asyncio.wait_for(connector.wait_ready(),10)
            target=ExecutionTarget('remote_project',project.id,connector.device_id)
            tid=engine.start(TaskSpec(host.session_id,'first','Review original.',target=target,budget=TaskBudget(1,8,60)),host_context=host).id
            ctx=engine.context(engine.store.get_general(tid,host),host)
            if mode=='exhausted':engine.budget.reserve(ctx,role='planner',request_digest='b'*64)
            state.bind_session(account,host.session_id,connector.device_id,project.id)
            job=state.submit(account,host.session_id,tid,'run',{'prompt':'Owned synthetic review only.'},ttl=30)
            broker.register(host,ctx,job['id'],connector.device_id,stop=threading.Event())
            until=time.monotonic()+15
            while time.monotonic()<until:
                result=state.status(account,job['id'])
                if result['state'] not in {'queued','running'}:break
                await asyncio.sleep(.025)
            assert result['state']==('completed' if mode=='normal' else 'unknown'),result
            assert sent==([job['id']] if mode=='normal' else [])
            view=engine.budget.view(ctx)
            assert view.api_reserved==(0 if mode=='unsupported' else 1)
            if mode=='normal':assert view.roles=={'reviewer':1} and view.input_tokens==2
            assert all(value==connector.device_id for value in identities)
            assert (original/'a.txt').read_text(encoding='utf-8')=='Original remains unchanged.'
        finally:
            connector.stop();await asyncio.wait_for(worker,10);await server.close()
        assert not connector._workers and not connector._tasks and not connector.ready.is_set()
    asyncio.run(run())


def test_budget_request_has_no_hostless_or_stale_job_scope():
    from agentguard.remote.budget_rpc import current_budget_request
    with pytest.raises(PermissionError):current_budget_request()


def test_job_budget_scope_rejects_wrong_job_and_captured_request_after_exit():
    from agentguard.remote.budget_rpc import job_budget_scope,current_budget_request
    class Channel:
        def request(self,method,payload):return {'method':method}
    stop=threading.Event()
    with job_budget_scope(Channel(),{'id':'job-one','expires_at':time.time()+10},stop):
        request=current_budget_request()
        with pytest.raises(PermissionError):request('reserve',{'job_id':'job-other'})
        stop.set()
        with pytest.raises(PermissionError):request('mark_sent',{'job_id':'job-one'})
        assert request('settle',{'job_id':'job-one'})=={'method':'settle'}
    with pytest.raises(PermissionError):request('settle',{'job_id':'job-one'})
    with pytest.raises(PermissionError):current_budget_request()


@pytest.mark.parametrize('change',[
    {'result':{'reservation_id':'root:'+'a'*32,'state':'reserved','extra':'untrusted'}},
    {'result':{'reservation_id':'root:'+'a'*32,'state':'completed'}},
    {'result':{'reservation_id':'not-a-root-reservation','state':'reserved'}},
    {'ok':False,'error':[]},
])
def test_rpc_refuses_malformed_or_wrong_phase_ack_without_resolving_waiter(change):
    from agentguard.remote.budget_rpc import BudgetRPCClient
    async def run():
        queue=asyncio.Queue()
        client=BudgetRPCClient(queue.put,timeout=1)
        task=asyncio.create_task(asyncio.to_thread(client.request,'reserve',{'job_id':'one'}))
        message=await asyncio.wait_for(queue.get(),2)
        reply={'type':'budget_response','request_id':message['request_id'],'ok':True,
               'result':{'reservation_id':'root:'+'a'*32,'state':'reserved'}}
        reply.update(change)
        if reply['ok'] is False:reply.pop('result')
        try:
            with pytest.raises(PermissionError):client.deliver(reply)
            assert not task.done()
        finally:
            client.close()
            with pytest.raises(ConnectionError):await task
    asyncio.run(run())


def test_rpc_late_duplicate_wrong_reservation_and_close_cannot_reuse_slot():
    from agentguard.remote.budget_rpc import BudgetRPCClient
    async def run():
        queue=asyncio.Queue();client=BudgetRPCClient(queue.put,timeout=.05)
        first=asyncio.create_task(asyncio.to_thread(client.request,'reserve',{'job_id':'one'}))
        sent=await queue.get()
        with pytest.raises(ConnectionError):await first
        late={'type':'budget_response','request_id':sent['request_id'],'ok':True,
              'result':{'reservation_id':'root:'+'a'*32,'state':'reserved'}}
        with pytest.raises(PermissionError):client.deliver(late)
        second=asyncio.create_task(asyncio.to_thread(client.request,'mark_sent',
            {'job_id':'one','reservation_id':'root:'+'b'*32}))
        sent=await queue.get()
        wrong={'type':'budget_response','request_id':sent['request_id'],'ok':True,
               'result':{'reservation_id':'root:'+'a'*32,'state':'sent'}}
        try:
            with pytest.raises(PermissionError):client.deliver(wrong)
        finally:
            client.close()
            with pytest.raises(ConnectionError):await second
        with pytest.raises(PermissionError):client.deliver(wrong)
        with pytest.raises(ConnectionError):await asyncio.to_thread(client.request,'reserve',{'job_id':'one'})
    asyncio.run(run())
