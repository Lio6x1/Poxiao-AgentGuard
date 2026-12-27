"""Device review sends must consume the server's original root ledger."""
import copy
import importlib
import threading
import time
from concurrent.futures import ThreadPoolExecutor
import pytest
from agentguard.agent.contracts import HostContext,TaskSpec,TaskBudget,ExecutionTarget
from agentguard.agent.model_calls import ModelCallScope,begin_send,finish_send
from agentguard.agent.budget import BudgetLedger,BudgetExceeded
from agentguard.agent.engine import AgentEngine
from agentguard.workspaces.tasks import TaskStore


DEVICE='device-'+'a'*24
PROJECT='project-'+'b'*24


@pytest.fixture
def remote(tmp_path):
    module=importlib.import_module('agentguard.agent.remote_budget')
    host=HostContext('alice','chat-test','identity')
    store=TaskStore(tmp_path/'tasks',target_resolver=lambda t,h:dict(identity=['remote-only'],permissions={'read':True}))
    engine=AgentEngine(store,BudgetLedger(tmp_path/'budget'))
    tid=engine.start(TaskSpec(host.session_id,'first','Read authorized remote source.',
        target=ExecutionTarget('remote_project',PROJECT,DEVICE),budget=TaskBudget(32,32,120)),host_context=host).id
    ctx=engine.context(store.get_general(tid,host),host)
    jobs={'job-one':dict(id='job-one',session_id=host.session_id,task_id=tid,device_id=DEVICE,project_id=PROJECT,
        state='running',expires_at=time.time()+60)}
    def job_lookup(device,identifier):
        row=jobs[identifier]
        if device!=row['device_id']:raise PermissionError('Wrong authenticated device')
        return copy.deepcopy(row)
    stop=threading.Event();broker=module.RemoteBudgetBroker(tmp_path/'broker',engine,job_lookup=job_lookup)
    broker.register(host,ctx,'job-one',DEVICE,stop=stop)
    calls=[]
    def request(method,payload):calls.append((method,copy.deepcopy(payload)));return broker.handle(DEVICE,method,payload)
    proxy=module.RemoteBudgetProxy(ctx,'job-one',request=request,stop=threading.Event())
    return module,broker,proxy,engine,host,ctx,jobs,stop,calls,job_lookup


def test_actual_device_send_seam_shares_root_planner_and_reviewer_counts(remote):
    _,broker,proxy,engine,host,ctx,*_=remote
    with ModelCallScope(ctx,'planner',engine.budget):
        send=begin_send('a'*64);finish_send(send,success=True,response_seen=True,usage=None)
    with ModelCallScope(ctx,'reviewer',proxy):
        send=begin_send('b'*64);finish_send(send,success=True,response_seen=True,usage={'prompt_tokens':3,'completion_tokens':2})
    view=engine.budget.view(ctx)
    assert view.api_reserved==2 and view.roles=={'planner':1,'reviewer':1}
    assert view.input_tokens==3 and view.output_tokens==2 and not view.usage_complete


def test_33rd_device_send_never_reaches_the_model_transport(remote):
    _,broker,proxy,engine,host,ctx,*_=remote;sent=[]
    with ModelCallScope(ctx,'reviewer',proxy):
        for _ in range(32):
            send=begin_send('a'*64);sent.append(1);finish_send(send,success=True,response_seen=True,usage=None)
        with pytest.raises(BudgetExceeded):
            begin_send('a'*64);sent.append('forbidden')
    assert len(sent)==32 and engine.budget.view(ctx).api_reserved==32


def test_remote_reviewers_race_for_the_last_original_slot(remote):
    module,broker,proxy,engine,host,ctx,*_=remote
    for _ in range(31):engine.budget.reserve(ctx,role='planner',request_digest='a'*64)
    def reserve(_):
        try:return proxy.reserve(ctx,role='reviewer',request_digest='b'*64).id
        except BudgetExceeded:return None
    with ThreadPoolExecutor(max_workers=2) as pool:values=list(pool.map(reserve,range(2)))
    assert sum(v is not None for v in values)==1 and engine.budget.view(ctx).api_reserved==32


@pytest.mark.parametrize('stage',['reserve','mark_sent','settle'])
def test_ack_loss_keeps_reserved_quota_and_never_retries_the_wire(remote,stage):
    module,broker,_,engine,host,ctx,jobs,stop,calls,_=remote;sent=[]
    def lost(method,payload):
        calls.append((method,copy.deepcopy(payload)))
        result=broker.handle(DEVICE,method,payload)
        if method==stage:raise ConnectionError('ACK lost after actual server commit')
        return result
    proxy=module.RemoteBudgetProxy(ctx,'job-one',request=lost,stop=threading.Event())
    with pytest.raises(ConnectionError):
        with ModelCallScope(ctx,'reviewer',proxy):
            send=begin_send('b'*64);sent.append(1);finish_send(send,success=True,response_seen=True,usage=None)
    assert engine.budget.view(ctx).api_reserved==1
    assert len(sent)==(1 if stage=='settle' else 0)
    assert sum(method==stage for method,_ in calls)==1
    with pytest.raises(PermissionError):proxy.reserve(ctx,role='reviewer',request_digest='c'*64)
    assert engine.budget.view(ctx).api_reserved==1


def test_duplicate_nonce_returns_the_original_reservation_without_more_quota(remote):
    _,broker,proxy,engine,host,ctx,*_=remote
    payload={'job_id':'job-one','request_nonce':'f'*32,'request_digest':'a'*64}
    first=broker.handle(DEVICE,'reserve',payload)
    assert broker.handle(DEVICE,'reserve',payload)==first
    with pytest.raises(PermissionError):broker.handle(DEVICE,'reserve',dict(payload,request_digest='b'*64))
    assert engine.budget.view(ctx).api_reserved==1


def test_mark_once_and_settlement_cannot_cross_jobs_or_change_outcome(remote):
    _,broker,proxy,engine,host,ctx,jobs,stop,*_=remote
    reservation=proxy.reserve(ctx,role='reviewer',request_digest='a'*64)
    proxy.mark_sent(reservation.id)
    with pytest.raises(PermissionError):proxy.mark_sent(reservation.id)
    with pytest.raises(PermissionError):broker.handle('device-'+'c'*24,'mark_sent',{'job_id':'job-one','reservation_id':reservation.id})
    with pytest.raises(PermissionError):broker.handle(DEVICE,'mark_sent',{'job_id':'other-job','reservation_id':reservation.id})
    proxy.settle(reservation.id,state='unknown',usage=None)
    proxy.settle(reservation.id,state='unknown',usage=None)
    with pytest.raises(ValueError):proxy.settle(reservation.id,state='completed',usage=None)
    assert engine.budget.view(ctx).api_unknown==1


@pytest.mark.parametrize('change',['role','context','wire_owner','wire_budget','stopped','expired','terminal','paused_root'])
def test_new_sends_cannot_expand_role_scope_or_closed_job(remote,change):
    _,broker,proxy,engine,host,ctx,jobs,stop,*_=remote
    from dataclasses import replace
    if change=='role':
        with pytest.raises(PermissionError):proxy.reserve(ctx,role='planner',request_digest='a'*64)
    elif change=='context':
        with pytest.raises(PermissionError):proxy.reserve(replace(ctx,owner_id='bob'),role='reviewer',request_digest='a'*64)
    else:
        payload={'job_id':'job-one','request_nonce':'f'*32,'request_digest':'a'*64}
        if change=='wire_owner':payload['owner_id']='bob'
        elif change=='wire_budget':payload['api_requests']=128
        elif change=='stopped':stop.set()
        elif change=='expired':jobs['job-one']['expires_at']=time.time()-1
        elif change=='paused_root':engine.store.pause(ctx.task_id,'human')
        else:jobs['job-one']['state']='completed'
        with pytest.raises((PermissionError,ValueError)):broker.handle(DEVICE,'reserve',payload)
    assert engine.budget.view(ctx).api_reserved==0


def test_old_private_records_cannot_recreate_a_live_job_budget_handle(remote,tmp_path):
    module,broker,proxy,engine,host,ctx,jobs,stop,calls,lookup=remote
    other=module.RemoteBudgetBroker(tmp_path/'broker',engine,job_lookup=lookup)
    with pytest.raises(PermissionError):other.register(host,ctx,'job-one',DEVICE,stop=threading.Event())
    with pytest.raises(PermissionError):other.handle(DEVICE,'reserve',{'job_id':'job-one','request_nonce':'f'*32,'request_digest':'a'*64})
    assert engine.budget.view(ctx).api_reserved==0


@pytest.mark.parametrize('error_type',[OSError,ValueError])
def test_server_reservation_commit_failure_conservatively_stops_original_job(remote,monkeypatch,error_type):
    _,broker,proxy,engine,host,ctx,jobs,stop,*_=remote
    original=broker.storage.write
    def failed(name,value):
        if value.get('calls'):raise error_type('Journal commit failed after root reservation')
        return original(name,value)
    monkeypatch.setattr(broker.storage,'write',failed)
    with pytest.raises(error_type):proxy.reserve(ctx,role='reviewer',request_digest='a'*64)
    assert stop.is_set() and engine.budget.view(ctx).api_reserved==1


def test_ambiguous_ledger_mark_failure_stops_root_even_when_error_is_a_value_error(remote,monkeypatch):
    _,broker,proxy,engine,host,ctx,jobs,stop,*_=remote
    reservation=proxy.reserve(ctx,role='reviewer',request_digest='a'*64)
    original=engine.budget.mark_sent
    def failed(identifier):original(identifier);raise ValueError('Lost acknowledgement after ledger mark')
    monkeypatch.setattr(engine.budget,'mark_sent',failed)
    with pytest.raises(ValueError):proxy.mark_sent(reservation.id)
    assert stop.is_set() and engine.budget.view(ctx).api_reserved==1


def test_invalid_request_shape_does_not_mint_a_slot_or_stop_someone_elses_task(remote):
    _,broker,proxy,engine,host,ctx,jobs,stop,*_=remote
    with pytest.raises(ValueError):broker.handle(DEVICE,'reserve',{'job_id':'job-one','request_nonce':'bad','request_digest':'a'*64})
    assert not stop.is_set() and engine.budget.view(ctx).api_reserved==0


def test_finished_original_send_can_settle_after_stop_without_authorizing_new_send(remote):
    _,broker,proxy,engine,host,ctx,jobs,stop,*_=remote
    row=proxy.reserve(ctx,role='reviewer',request_digest='a'*64);proxy.mark_sent(row.id)
    stop.set();jobs['job-one']['state']='unknown'
    proxy.settle(row.id,state='unknown',usage=None)
    with pytest.raises(PermissionError):proxy.reserve(ctx,role='reviewer',request_digest='b'*64)
    assert engine.budget.view(ctx).api_unknown==1
