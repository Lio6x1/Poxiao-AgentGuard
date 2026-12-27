"""Host identity bridge and guarded connector adapters; no real model requests."""
import importlib.util
import hashlib
import threading
import time

import pytest


def helper_api():
    assert importlib.util.find_spec('judge_ui.chat_remote') is not None,'remote HTTP host bridge is missing'
    from judge_ui.chat_remote import RemoteBridge,GuardedConnectorAdapter
    return RemoteBridge,GuardedConnectorAdapter


def test_remote_bridge_owns_account_and_checks_chat_session_before_binding(tmp_path):
    Bridge,_=helper_api()
    from judge_ui.chat import ChatManager
    manager=ChatManager(tmp_path/'chat',provider=lambda *a,**k:None)
    bridge=Bridge(manager)
    try:
        pair=bridge.pair(label='My laptop')
        device,_=bridge.relay.pair(pair['code'],['project-example'])
        session=manager.create()['id']
        with pytest.raises(ValueError): bridge.bind('arbitrary-session',device['id'],'project-example')
        binding=bridge.bind(session,device['id'],'project-example')
        assert binding['project_id']=='project-example'
        assert 'token' not in str(bridge.devices())
        with pytest.raises(ConnectionError):bridge.submit(session,'task','read',{'path':'a.txt'})
        bridge.relay.connected(device['id'],True)
        job=bridge.submit(session,'task','read',{'path':'a.txt'})
        assert bridge.status(job['id'])['session_id']==session
        assert bridge.cancel(job['id'])['state']=='cancelled'
        bridge.revoke(device['id'])
        assert bridge.devices()[0]['revoked'] is True
        raw=(tmp_path/'chat'/'remote'/'account.json').read_bytes()
        assert bridge.account_token.encode() not in raw if __import__('os').name=='nt' else True
    finally:bridge.close();manager.close()


def test_remote_bridge_preserves_account_after_restart(tmp_path):
    Bridge,_=helper_api()
    from judge_ui.chat import ChatManager
    manager=ChatManager(tmp_path/'chat',provider=lambda *a,**k:None)
    first=Bridge(manager)
    device,_=first.relay.pair(first.pair()['code'],['project-one'])
    first.close()
    second=Bridge(manager)
    try: assert second.devices()[0]['id']==device['id']
    finally:second.close();manager.close()


def test_guarded_remote_adapter_applies_only_locally_approved_exact_diff(tmp_path):
    _,Adapter=helper_api()
    from agentguard.remote import Connector
    from agentguard.workspaces.projects import ProjectRegistry
    from test_semantic_compact import CompactClient
    root=tmp_path/'sample';root.mkdir();(root/'hello.txt').write_bytes(b'before\n')
    registry=ProjectRegistry(tmp_path/'registry'); row=registry.register(str(root),allow_write=True);project=registry.get(row['id'])
    seen=[]
    adapter=Adapter(project_root=__import__('pathlib').Path(__file__).resolve().parents[1],reviewer=CompactClient(),
        confirm=lambda preview:(seen.append(preview) or True))
    connector=Connector('ws://127.0.0.1:1',tmp_path/'c',{project.id:project},confirmed=True,allow_insecure_loopback=True,
        consent=adapter.consent,writer=adapter.writer,runner=adapter.run)
    base=dict(owner='alice',device_id='device-one',project_id=project.id,session_id='session',task_id='task',expires_at=time.time()+60)
    proposal=connector.execute(dict(base,id='propose',action='propose',args={'edits':[dict(path='hello.txt',expected_sha256=hashlib.sha256(b'before\n').hexdigest(),new_content='after\n')]}),threading.Event())
    result=connector.execute(dict(base,id='apply',action='apply',args={'change_id':proposal['change_id'],'digest':proposal['digest']}),threading.Event())
    assert result['state']=='applied'
    assert (root/'hello.txt').read_text()=='after\n'
    assert seen and seen[0]['digest']==proposal['digest']

