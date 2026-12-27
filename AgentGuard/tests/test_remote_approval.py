"""Human approval is an original-job control channel, never accounting authority."""
import asyncio
import copy
import hashlib
import importlib.util
import json
import threading
import time

import pytest

from tests.test_remote_tool_host import setup


def api():
    assert importlib.util.find_spec('agentguard.remote.job_rpc') is not None,'bounded job control channel missing'
    assert importlib.util.find_spec('agentguard.agent.remote_approval') is not None,'original-job approval broker missing'
    from agentguard.remote.job_rpc import JobRPCClient,job_control_scope,current_job_request,job_response
    from agentguard.agent.remote_approval import RemoteApprovalBroker
    return JobRPCClient,job_control_scope,current_job_request,job_response,RemoteApprovalBroker


def proposal():
    value=dict(request_id='original-request',tool='apply_project_changes',diffs=[{'path':'note.txt','diff':'-original\n+new'}])
    value['digest']=hashlib.sha256(json.dumps(value,sort_keys=True,ensure_ascii=False,separators=(',',':')).encode()).hexdigest()
    return value


def reply_for(message,**changes):
    value=dict(type='job_response',request_id=message['request_id'],channel=message['channel'],job_id=message['job_id'],
        request_sha256=hashlib.sha256(json.dumps(message,sort_keys=True,ensure_ascii=False,separators=(',',':')).encode()).hexdigest(),
        ok=True,result={'approved':True,'digest':'a'*64})
    value.update(changes);return value


def test_job_control_scope_cannot_escape_job_stop_or_lifetime():
    _,scope,current,_,_=api()
    class Client:
        def request(self,channel,job_id,payload,*,stop,expires_at):return {'job':job_id}
    stop=threading.Event();job={'id':'job-one','expires_at':time.time()+5}
    with scope(Client(),job,stop):
        request=current();job['id']='changed'
        assert request('approval',{'proposal':proposal()})=={'job':'job-one'}
        with pytest.raises((PermissionError,ValueError)):request('budget',{})
        stop.set()
        with pytest.raises(PermissionError):request('approval',{})
    with pytest.raises(PermissionError):request('approval',{})
    with pytest.raises(PermissionError):current()


@pytest.mark.parametrize('bad',[{'job_id':'other'},{'channel':'artifact'},{'request_sha256':'0'*64},
    {'result':True},{'owner_id':'forged'}])
def test_wrong_job_channel_digest_or_shape_does_not_release_approval_waiter(bad):
    Client,*_=api()
    async def run():
        queue=asyncio.Queue();client=Client(queue.put)
        task=asyncio.create_task(asyncio.to_thread(client.request,'approval','job-one',{'proposal':proposal()},
            stop=threading.Event(),expires_at=time.time()+5))
        sent=await asyncio.wait_for(queue.get(),2)
        try:
            with pytest.raises(PermissionError):client.deliver(reply_for(sent,**bad))
            assert not task.done()
        finally:
            client.close()
            with pytest.raises(ConnectionError):await task
    asyncio.run(run())


def test_control_wait_is_cancellable_and_late_ack_cannot_authorize_next_request():
    Client,*_=api()
    async def run():
        queue=asyncio.Queue();client=Client(queue.put);stop=threading.Event()
        task=asyncio.create_task(asyncio.to_thread(client.request,'approval','job-one',{'proposal':proposal()},
            stop=stop,expires_at=time.time()+30))
        sent=await queue.get();stop.set()
        with pytest.raises(PermissionError):await asyncio.wait_for(task,1)
        await asyncio.sleep(0)
        with pytest.raises(PermissionError):client.deliver(reply_for(sent,request_sha256='0'*64))
        assert client.deliver(reply_for(sent)) is False,'exact retired response must not kill a fresh device connection'
        with pytest.raises(PermissionError):client.deliver(reply_for(sent))
        client.close()
    asyncio.run(run())


def bound(tmp_path,confirm):
    values=setup(tmp_path)
    root,p,adapter,relay,account,device,host,router,engine,tid,ctx,stop,broker,remote,approvals=values
    job=relay.submit(account,'session',tid,'tool',{},ttl=30)
    broker.register(host,ctx,job['id'],device['id'],stop=stop);relay.next_job(device['id'])
    service=api()[-1](broker,confirm=confirm)
    return values,job,service


@pytest.mark.parametrize('approved',[True,False])
def test_original_job_approval_is_exact_and_does_not_create_model_allowance(tmp_path,approved):
    seen=[]
    def confirm(host,context,view,stop):seen.append((host,context,view));return approved
    values,job,service=bound(tmp_path,confirm)
    root,p,adapter,relay,account,device,host,router,engine,tid,ctx,stop,broker,remote,_=values
    original=proposal()
    try:
        result=service.confirm(device['id'],job['id'],original)
        assert result=={'approved':approved,'digest':original['digest']}
        assert seen[0][0]==host and seen[0][1]==ctx
        assert seen[0][2]['original_digest']==original['digest'] and seen[0][2]['request_id']!=original['request_id']
        assert seen[0][2]['remote_job_id']==job['id']
        assert engine.budget.view(ctx).api_reserved==0
        assert (root/'note.txt').read_bytes()==b'original\n'
    finally:remote.close();adapter.close()


@pytest.mark.parametrize('bad',['owner','body','device','cancel','late'])
def test_foreign_changed_stopped_or_late_approval_never_returns_true(tmp_path,bad):
    def confirm(host,context,view,stop):
        if bad=='late':stop.set()
        return True
    values,job,service=bound(tmp_path,confirm)
    root,p,adapter,relay,account,device,host,router,engine,tid,ctx,stop,broker,remote,_=values
    value=proposal();device_id=device['id']
    if bad=='owner':value['owner_id']='forged'
    elif bad=='body':value['diffs'][0]['diff']='different'
    elif bad=='device':device_id='device-'+'f'*24
    elif bad=='cancel':stop.set()
    try:
        with pytest.raises((PermissionError,ValueError)):service.confirm(device_id,job['id'],value)
        assert engine.budget.view(ctx).api_reserved==0 and (root/'note.txt').read_bytes()==b'original\n'
    finally:remote.close();adapter.close()


def test_unregistered_control_handler_refuses_without_hostless_approval():
    *_,respond,_=api()
    async def run():
        message=dict(type='job_request',request_id='a'*32,channel='approval',job_id='job-one',payload={'proposal':proposal()})
        result=await respond({},'device-one',message,active_job='job-one')
        assert result['ok'] is False and result['error']=='refused'
        assert result['request_sha256']==reply_for(message)['request_sha256']
    asyncio.run(run())


def test_same_native_request_cannot_prompt_again_after_approval(tmp_path):
    seen=[]
    def confirm(*args):seen.append(1);return True
    values,job,service=bound(tmp_path,confirm)
    root,p,adapter,relay,account,device,*rest=values
    try:
        original=proposal();assert service.confirm(device['id'],job['id'],original)['approved'] is True
        with pytest.raises(PermissionError):service.confirm(device['id'],job['id'],original)
        assert len(seen)==1 and (root/'note.txt').read_bytes()==b'original\n'
    finally:values[-2].close();adapter.close()
