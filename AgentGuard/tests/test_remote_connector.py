"""Remote phase 5: real sockets, local projects, independent security expectations."""
import asyncio
import importlib.util
import json
import ssl
import threading
import time
from pathlib import Path

import pytest


def remote_api():
    assert importlib.util.find_spec('agentguard.remote') is not None, 'phase 5 remote connector is missing'
    from agentguard.remote import Connector, RelayServer, RelayState
    return Connector, RelayServer, RelayState


def project_fixture(tmp_path):
    from agentguard.workspaces.projects import ProjectRegistry
    root = tmp_path / 'sample'
    root.mkdir()
    (root / 'hello.txt').write_bytes(b'local sample\n')
    (root / '.env').write_text('PRIVATE', encoding='utf-8')
    registry = ProjectRegistry(tmp_path / 'registry')
    row = registry.register(str(root), allow_write=True)
    return registry.get(row['id'])


async def until(predicate, timeout=5):
    deadline = asyncio.get_running_loop().time() + timeout
    while asyncio.get_running_loop().time() < deadline:
        value = predicate()
        if value:
            return value
        await asyncio.sleep(.02)
    raise AssertionError('remote state did not settle')


def test_remote_pairing_identity_expiry_and_single_use(tmp_path):
    _, _, State = remote_api()
    now = [1000.]
    state = State(tmp_path / 'relay.json', clock=lambda: now[0])
    alice, bob = state.provision_account('alice'), state.provision_account('bob')
    with pytest.raises(PermissionError):
        state.issue_pair('alice')
    pair = state.issue_pair(alice)
    device, token = state.pair(pair['code'], ['project-one'])
    with pytest.raises(PermissionError):
        state.pair(pair['code'], ['project-one'])
    assert state.list_devices(bob) == []
    assert state.list_devices(alice)[0]['id'] == device['id']
    expired = state.issue_pair(alice, ttl=1)
    now[0] += 2
    with pytest.raises(PermissionError):
        state.pair(expired['code'], ['project-one'])
    state.revoke(alice, device['id'])
    with pytest.raises(PermissionError):
        state.authenticate_device(device['id'], token)
    assert token.encode() not in (tmp_path / 'relay.json').read_bytes()


def test_remote_jobs_bind_tenant_session_expiry_offline_and_idempotency(tmp_path):
    _, _, State = remote_api()
    now = [1000.]
    state = State(clock=lambda: now[0])
    alice, bob = state.provision_account('alice'), state.provision_account('bob')
    device, _ = state.pair(state.issue_pair(alice)['code'], ['project-one'])
    state.bind_session(alice, 'session', device['id'], 'project-one')
    with pytest.raises(PermissionError):
        state.bind_session(bob, 'session', device['id'], 'project-one')
    with pytest.raises(PermissionError):
        state.bind_session(alice, 'other', device['id'], 'other-project')
    with pytest.raises(ConnectionError):
        state.submit(alice, 'session', 'task', 'read', {'path': 'a'})
    state.connected(device['id'], True)
    job = state.submit(alice, 'session', 'task', 'read', {'path': 'a'}, job_id='job-one', ttl=1)
    assert state.submit(alice, 'session', 'task', 'read', {'path': 'a'}, job_id='job-one', ttl=1)['id'] == job['id']
    with pytest.raises(ValueError):
        state.submit(alice, 'session', 'task', 'read', {'path': 'other'}, job_id='job-one')
    with pytest.raises(PermissionError):
        state.status(bob, job['id'])
    now[0] += 2
    assert state.status(alice, job['id'])['state'] == 'expired'
    active = state.submit(alice, 'session', 'task', 'read', {'path': 'a'})
    assert state.cancel(alice, active['id'])['state'] == 'cancelled'


def tls_contexts(tmp_path):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID
    from datetime import datetime, timedelta, timezone
    import ipaddress
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'localhost')])
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
        .serial_number(x509.random_serial_number()).not_valid_before(datetime.now(timezone.utc)-timedelta(minutes=1))
        .not_valid_after(datetime.now(timezone.utc)+timedelta(days=1))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName('localhost'),x509.IPAddress(ipaddress.ip_address('127.0.0.1'))]),False)
        .sign(key, hashes.SHA256()))
    cert_path, key_path = tmp_path/'cert.pem', tmp_path/'key.pem'
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(key.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption()))
    server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server.load_cert_chain(cert_path,key_path)
    client = ssl.create_default_context(cafile=str(cert_path))
    return server,client


def test_remote_real_wss_read_local_scope_rotation_and_revoke(tmp_path):
    Connector, Server, State = remote_api()
    project = project_fixture(tmp_path)
    server_tls, client_tls = tls_contexts(tmp_path)
    async def exercise():
        state = State(tmp_path/'relay.json')
        account = state.provision_account('alice')
        server = Server(state)
        await server.start(ssl_context=server_tls)
        connector = Connector(server.uri,tmp_path/'connector',{project.id:project},pair_code=state.issue_pair(account)['code'],confirmed=True,ssl_context=client_tls)
        task = asyncio.create_task(connector.run())
        try:
            await asyncio.wait_for(connector.wait_ready(),5)
            device = state.list_devices(account)[0]
            state.bind_session(account,'session',device['id'],project.id)
            job = state.submit(account,'session','task','read',{'path':'hello.txt'})
            done = await until(lambda: (r if (r:=state.status(account,job['id']))['state']=='completed' else None))
            assert 'local sample' in json.dumps(done['result'])
            for args in ({'path':'../hello.txt'},{'path':'.env'},{'path':'hello.txt','root':str(tmp_path)}):
                denied = state.submit(account,'session','task','read',args)
                result = await until(lambda: (r if (r:=state.status(account,denied['id']))['state']=='failed' else None))
                assert 'PRIVATE' not in json.dumps(result)
            old_token = connector.device_token
            connector.stop()
            await asyncio.wait_for(task,5)
            await until(lambda:not state.list_devices(account)[0]['online'])
            restarted = Connector(server.uri,tmp_path/'connector',{project.id:project},confirmed=True,ssl_context=client_tls)
            task = asyncio.create_task(restarted.run())
            await asyncio.wait_for(restarted.wait_ready(),5)
            assert restarted.device_token != old_token
            with pytest.raises(PermissionError):
                state.authenticate_device(device['id'],old_token)
            state.revoke(account,device['id'])
            await until(lambda:not state.list_devices(account)[0]['online'])
            with pytest.raises(PermissionError):
                state.submit(account,'session','task','read',{'path':'hello.txt'})
            restarted.stop()
        finally:
            connector.stop()
            if 'restarted' in locals(): restarted.stop()
            await server.close()
            await asyncio.wait_for(task,5)
    asyncio.run(exercise())


def test_remote_tls_defaults_and_explicit_local_confirmation(tmp_path):
    Connector, Server, State = remote_api()
    project = project_fixture(tmp_path)
    with pytest.raises(PermissionError):
        Connector('ws://127.0.0.1:1',tmp_path/'c',{project.id:project},confirmed=False,allow_insecure_loopback=True)
    for url in ('ws://127.0.0.1:1','ws://example.org:1','wss://host/path?token=secret'):
        with pytest.raises(ValueError):
            Connector(url,tmp_path/'c',{project.id:project},confirmed=True)
    async def exercise():
        server_tls,_ = tls_contexts(tmp_path)
        state=State(); account=state.provision_account('alice'); server=Server(state)
        await server.start(ssl_context=server_tls)
        client=Connector(server.uri,tmp_path/'tls-client',{project.id:project},pair_code=state.issue_pair(account)['code'],confirmed=True)
        try:
            with pytest.raises(ssl.SSLCertVerificationError):
                await client.run_once()
            assert state.list_devices(account)==[]
        finally: await server.close()
    asyncio.run(exercise())


def test_remote_effect_receipt_prevents_reexecution_after_restart(tmp_path):
    Connector,_,_=remote_api()
    project=project_fixture(tmp_path)
    effect=tmp_path/'effect-count'
    def runner(workspace,job,stop):
        effect.write_text(effect.read_text()+'x' if effect.exists() else 'x')
        return {'ok':True}
    job=dict(id='job-effect',owner='alice',device_id='device-one',project_id=project.id,session_id='session',task_id='task',action='run',args={},expires_at=time.time()+60)
    connector=Connector('ws://127.0.0.1:1',tmp_path/'c',{project.id:project},confirmed=True,allow_insecure_loopback=True,runner=runner)
    first=connector.execute(job,threading.Event())
    assert first['ok'] is True and effect.read_text()=='x'
    again=Connector('ws://127.0.0.1:1',tmp_path/'c',{project.id:project},confirmed=True,allow_insecure_loopback=True,runner=runner)
    assert again.execute(job,threading.Event())==first
    assert effect.read_text()=='x'
    changed={**job,'args':{'different':True}}
    with pytest.raises(ValueError): again.execute(changed,threading.Event())
    with pytest.raises(PermissionError): again.execute({**job,'id':'new','action':'apply','args':{}},threading.Event())


def test_remote_unknown_effect_is_fenced_across_reconnect_and_restart(tmp_path):
    Connector,Server,State=remote_api()
    project=project_fixture(tmp_path)
    effect=tmp_path/'effect-count'
    started=threading.Event()
    def runner(workspace,job,stop):
        effect.write_text(effect.read_text()+'x' if effect.exists() else 'x')
        started.set()
        stop.wait(5)
        return {'ok':True}
    async def exercise():
        state=State(); account=state.provision_account('alice'); server=Server(state)
        await server.start(allow_insecure_loopback=True)
        connector=Connector(server.uri,tmp_path/'c',{project.id:project},pair_code=state.issue_pair(account)['code'],confirmed=True,allow_insecure_loopback=True,runner=runner)
        task=asyncio.create_task(connector.run())
        restarted=None
        try:
            await asyncio.wait_for(connector.wait_ready(),5)
            device=state.list_devices(account)[0]
            state.bind_session(account,'session',device['id'],project.id)
            job=state.submit(account,'session','task','run',{},job_id='effect-once')
            await until(started.is_set)
            state.cancel(account,job['id'])
            assert state.status(account,job['id'])['state']=='unknown'
            connector.stop(); await asyncio.wait_for(task,5)
            await until(lambda:not state.list_devices(account)[0]['online'])
            restarted=Connector(server.uri,tmp_path/'c',{project.id:project},confirmed=True,allow_insecure_loopback=True,runner=runner)
            task=asyncio.create_task(restarted.run())
            await asyncio.wait_for(restarted.wait_ready(),5)
            assert state.submit(account,'session','task','run',{},job_id='effect-once')['state']=='unknown'
            other=state.submit(account,'session','task-two','run',{})
            await until(lambda:state.status(account,other['id'])['state']=='unknown')
            assert effect.read_text()=='x'
        finally:
            connector.stop()
            if restarted: restarted.stop()
            await server.close()
            await asyncio.wait_for(task,5)
    asyncio.run(exercise())


def test_remote_apply_needs_exact_local_human_consent(tmp_path):
    import hashlib
    Connector,_,_=remote_api(); project=project_fixture(tmp_path)
    connector=Connector('ws://127.0.0.1:1',tmp_path/'c',{project.id:project},confirmed=True,allow_insecure_loopback=True,
        consent=lambda project,preview,job:False,writer=lambda project,job:None)
    base=dict(owner='alice',device_id='device-one',project_id=project.id,session_id='session',task_id='task',expires_at=time.time()+60)
    proposed=connector.execute(dict(base,id='proposal',action='propose',args={'edits':[dict(path='hello.txt',expected_sha256=hashlib.sha256(b'local sample\n').hexdigest(),new_content='remote edit\n')]}),threading.Event())
    with pytest.raises(PermissionError):
        connector.execute(dict(base,id='apply',action='apply',args={'change_id':proposed['change_id'],'digest':proposed['digest']}),threading.Event())
    assert (project.root/'hello.txt').read_text()=='local sample\n'


def test_remote_protocol_refuses_duplicate_unbounded_and_nonfinite_values():
    remote_api()
    from agentguard.remote.protocol import decode,encode
    for raw in ('{"type":"ping","type":"job"}','{"type":"job","x":NaN}','{"type":"job","x":'+ '['*20+'0'+']'*20+'}'):
        with pytest.raises(ValueError): decode(raw)
    with pytest.raises(ValueError): encode({'x':'a'*(800*1024)})


@pytest.mark.parametrize('product',[False,True])
def test_remote_standalone_cli_relay_and_connector_read(tmp_path,product):
    """Actual separate processes prove both entry points work without inbound local ports."""
    import subprocess
    import sys
    import select
    from agentguard.remote.protocol import PrivateJSON,decode,encode
    from websockets.asyncio.client import connect
    remote_api()
    root=tmp_path/'sample';root.mkdir();(root/'hello.txt').write_bytes(b'separate CLI proof\n')
    credential=tmp_path/'account.json'
    relay=subprocess.Popen([sys.executable,'-B','-X','utf8','-m','agentguard.remote','relay','--state',str(tmp_path/'relay.json'),
        '--port','0','--allow-insecure-loopback','--bootstrap-owner','alice','--credential-file',str(credential)],
        stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True,encoding='utf-8')
    local=None
    try:
        line=relay.stdout.readline().strip()
        assert line.startswith('Relay ready at ws://127.0.0.1:'),line
        uri=line.split(' at ',1)[1]
        token=PrivateJSON(credential,secret=True).read({})['token']
        async def account(ws,op,args):
            await ws.send(encode(dict(type='request',operation=op,args=args)))
            result=decode(await asyncio.wait_for(ws.recv(),5))
            assert result['type']=='response',result
            return result['result']
        async def exercise():
            nonlocal local
            async with connect(uri,proxy=None) as ws:
                await ws.send(encode(dict(type='account',token=token)))
                assert decode(await ws.recv())=={'type':'ready'}
                pair=await account(ws,'pair',{})
                pairfile=tmp_path/'pair.json'; PrivateJSON(pairfile,secret=True).write({'result':pair})
                local=subprocess.Popen([sys.executable,'-B','-X','utf8','-m','agentguard.remote','connector','--url',uri,'--state',str(tmp_path/'local'),
                    '--project',str(root),'--confirm-local-access','--allow-insecure-loopback','--pair-file',str(pairfile)]+(['--agent-tools'] if product else []),
                    stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True,encoding='utf-8')
                device=None
                for _ in range(100):
                    rows=await account(ws,'devices',{})
                    if rows and rows[0]['online']:
                        device=rows[0];break
                    await asyncio.sleep(.05)
                assert device is not None,'CLI connector did not come online'
                assert ('tool' in device['capabilities']) is product
                if product:assert device['product']['projects'][0]['id']==device['projects'][0]
                await account(ws,'bind',dict(session_id='s',device_id=device['id'],project_id=device['projects'][0]))
                job=await account(ws,'submit',dict(session_id='s',task_id='t',action='read',args={'path':'hello.txt'}))
                done=None
                for _ in range(100):
                    done=await account(ws,'status',dict(job_id=job['id']))
                    if done['state'] in ('completed','failed'):break
                    await asyncio.sleep(.05)
                assert done['state']=='completed'
                assert done['result']['content']=='separate CLI proof\n'
                await ws.send(encode(dict(type='request',operation='pair',args={'user_id':'bob'})))
                assert decode(await ws.recv())['type']=='error'
        asyncio.run(exercise())
    finally:
        for process in (local,relay):
            if process is not None:
                process.terminate()
                try: process.wait(timeout=5)
                except subprocess.TimeoutExpired: process.kill();process.wait(timeout=5)


def test_remote_abrupt_wss_disconnect_during_effect_never_replays_after_restart(tmp_path):
    Connector,Server,State=remote_api()
    project=project_fixture(tmp_path)
    server_tls,client_tls=tls_contexts(tmp_path)
    effect=tmp_path/'disconnect-effect'
    began=threading.Event()
    def runner(workspace,job,stop):
        effect.write_bytes(effect.read_bytes()+b'x' if effect.exists() else b'x')
        began.set()
        stop.wait(5)
        return {'ok':True}
    async def exercise():
        state=State(tmp_path/'relay.json')
        account=state.provision_account('alice');server=Server(state)
        await server.start(ssl_context=server_tls)
        connector=Connector(server.uri,tmp_path/'local',{project.id:project},
            pair_code=state.issue_pair(account)['code'],confirmed=True,ssl_context=client_tls,runner=runner)
        restarted=None
        task=asyncio.create_task(connector.run())
        try:
            await asyncio.wait_for(connector.wait_ready(),5)
            device=state.list_devices(account)[0]
            state.bind_session(account,'session',device['id'],project.id)
            job=state.submit(account,'session','effect-task','run',{},job_id='abrupt-effect')
            await until(began.is_set)
            # Abort the real TLS/TCP connection while local effect is inflight;
            # no cancel request or terminal effect receipt has been delivered.
            for connection in tuple(server.server.connections):
                connection.transport.abort()
            await until(lambda:state.status(account,job['id'])['state']=='unknown')
            connector.stop();await asyncio.wait_for(task,5)
            await until(lambda:not state.list_devices(account)[0]['online'])
            restarted=Connector(server.uri,tmp_path/'local',{project.id:project},
                confirmed=True,ssl_context=client_tls,runner=runner)
            task=asyncio.create_task(restarted.run())
            await asyncio.wait_for(restarted.wait_ready(),5)
            same=state.submit(account,'session','effect-task','run',{},job_id='abrupt-effect')
            assert same['state']=='unknown'
            next_job=state.submit(account,'session','new-task','run',{},job_id='new-effect-after-disconnect')
            await until(lambda:state.status(account,next_job['id'])['state']=='unknown')
            assert effect.read_bytes()==b'x'
        finally:
            connector.stop()
            if restarted:restarted.stop()
            await server.close()
            await asyncio.wait_for(task,5)
    asyncio.run(exercise())
