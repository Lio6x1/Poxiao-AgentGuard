"""A pending real WSS approval cannot block ping or cancellation reception."""
import asyncio
import threading
import time

import pytest

from agentguard.remote import RelayState,RelayServer
from agentguard.remote.protocol import encode,decode
from agentguard.remote.job_rpc import JobRPCClient
from tests.test_remote_connector import tls_contexts
from tests.test_remote_approval import proposal


@pytest.mark.parametrize('cancel',[False,True])
def test_wss_human_wait_keeps_receive_loop_live_and_is_cancelled_on_job_stop(tmp_path,cancel):
    from websockets.asyncio.client import connect
    async def run():
        state=RelayState();account=state.provision_account('alice')
        entered=threading.Event();permit=threading.Event();original_stop=threading.Event()
        def confirm(device,job_id,payload):
            entered.set()
            while not permit.wait(.02):
                if original_stop.is_set():raise PermissionError('Original job cancelled.')
            return {'approved':True,'digest':payload['proposal']['digest']}
        def cancel_job(device,job_id):original_stop.set()
        server=RelayServer(state,job_handlers={'approval':confirm},job_cancel=cancel_job)
        server_tls,client_tls=tls_contexts(tmp_path);await server.start(ssl_context=server_tls)
        try:
            async with connect(server.uri,ssl=client_tls,proxy=None) as ws:
                await ws.send(encode(dict(type='device',pair_code=state.issue_pair(account)['code'],projects=['project-one'],capabilities=['read'])))
                welcome=decode(await ws.recv())
                await ws.send(encode(dict(type='ack',token=welcome['token'])))
                assert decode(await ws.recv())=={'type':'ready'}
                state.bind_session(account,'session',welcome['device_id'],'project-one')
                job=state.submit(account,'session','task-one','read',{'path':'owned.txt'},ttl=30)
                delivered=decode(await ws.recv());assert delivered['job']['id']==job['id']
                pong=asyncio.Event();stop=threading.Event()
                async def send(value):await ws.send(encode(value))
                client=JobRPCClient(send)
                async def receive():
                    async for raw in ws:
                        message=decode(raw)
                        if message['type']=='job_response':client.deliver(message)
                        elif message['type']=='cancel':stop.set()
                        elif message['type']=='pong':pong.set()
                reader=asyncio.create_task(receive())
                request=asyncio.create_task(asyncio.to_thread(client.request,'approval',job['id'],{'proposal':proposal()},
                    stop=stop,expires_at=job['expires_at']))
                try:
                    assert await asyncio.to_thread(entered.wait,3)
                    await ws.send(encode({'type':'ping'}));await asyncio.wait_for(pong.wait(),2)
                    if cancel:
                        state.cancel(account,job['id'])
                        with pytest.raises(PermissionError):await asyncio.wait_for(request,3)
                        assert original_stop.is_set()
                    else:
                        permit.set();result=await asyncio.wait_for(request,3)
                        assert result=={'approved':True,'digest':proposal()['digest']}
                        await ws.send(encode(dict(type='result',job_id=job['id'],state='completed',result={'ok':True})))
                        until=time.monotonic()+3
                        while state.status(account,job['id'])['state']=='running' and time.monotonic()<until:await asyncio.sleep(.02)
                        assert state.status(account,job['id'])['state']=='completed'
                finally:
                    original_stop.set();permit.set();client.close();reader.cancel()
                    await asyncio.gather(reader,request,return_exceptions=True)
        finally:await server.close()
    asyncio.run(run())
