"""Real loopback HTTP boundary tests for the new project/general/remote routes.

Only synthetic documents, fixture accounts and host-owned tmp directories are
used. No model, parser process, external website, Docker or credentials loaded.
"""
import base64
import http.client
import json
from pathlib import Path
import threading
from types import SimpleNamespace

import pytest

ROOT=Path(__file__).resolve().parents[1]


@pytest.fixture
def http_host(tmp_path):
    from judge_ui.chat import ChatManager
    from judge_ui.server import create_server
    def no_model(*args,**kwargs):
        pytest.fail('HTTP boundary validation must not call a model')
    manager=ChatManager(tmp_path/'chats',provider=no_model,project_state_root=tmp_path/'project-state')
    server=create_server({'modes':{}},root=ROOT,output=tmp_path/'output',port=0,chat=manager)
    thread=threading.Thread(target=server.serve_forever,daemon=True)
    thread.start()
    def request(method,path,payload=None,headers=None):
        connection=http.client.HTTPConnection('127.0.0.1',server.server_port,timeout=5)
        try:
            raw=None if payload is None else json.dumps(payload)
            connection.request(method,path,body=raw,headers=headers or {})
            response=connection.getresponse()
            return response.status,response.read(),dict(response.getheaders())
        finally:connection.close()
    bootstrap=json.loads(request('GET','/api/chat/bootstrap')[1])
    headers={'X-Judge-Token':bootstrap['token'],'Content-Type':'application/json',
             'Origin':f'http://127.0.0.1:{server.server_port}'}
    first=manager.create()['id'];second=manager.create()['id']
    try:
        yield SimpleNamespace(manager=manager,request=request,headers=headers,first=first,second=second,root=tmp_path)
    finally:
        bridge=getattr(manager,'_remote_bridge',None)
        if bridge:bridge.close()
        manager.close();server.shutdown();server.server_close();thread.join(3)


def test_document_upload_accepts_full_64k_after_auth_and_download_is_session_bound(http_host,monkeypatch):
    from agentguard.core.documents import DocumentParser
    api=http_host
    parsed=[]
    def parse(self,format,raw):
        parsed.append((format,len(raw)))
        return SimpleNamespace(text='Fixture document text\n',coverage_complete=False,
            coverage_gaps=('No OCR',),receipt={'cleanup_confirmed':True})
    monkeypatch.setattr(DocumentParser,'parse',parse)
    # Use an independently bounded exactly 64KiB fixture, exceeding old 64KiB JSON body cap.
    original=(b'fixture document '*4096)[:64*1024]
    assert len(original)==64*1024
    body=dict(session_id=api.first,name='report.docx',content_base64=base64.b64encode(original).decode('ascii'))
    assert len(json.dumps(body).encode('utf-8'))>64*1024
    assert api.request('POST','/api/chat/documents/upload',body)[0]==403
    assert parsed==[]
    status,raw,_=api.request('POST','/api/chat/documents/upload',body,api.headers)
    assert status==201
    metadata=json.loads(raw)
    assert metadata['name']=='report.docx' and metadata['size']==64*1024
    assert parsed==[('docx',64*1024)]
    route='/api/chat/document?session_id='+api.first+'&id='+metadata['id']
    assert api.request('GET',route)[0]==403
    status,download,response_headers=api.request('GET',route,headers=api.headers)
    assert status==200 and download==original
    assert response_headers['Content-Type'].startswith('application/octet-stream')
    assert 'attachment' in response_headers['Content-Disposition']
    wrong='/api/chat/document?session_id='+api.second+'&id='+metadata['id']
    assert api.request('GET',wrong,headers=api.headers)[0]==404


def test_general_host_scope_http_is_authenticated_persistent_and_session_specific(http_host):
    api=http_host
    body=dict(session_id=api.first,allowed_hosts=['example.org'])
    assert api.request('POST','/api/chat/general',body)[0]==403
    assert api.request('POST','/api/chat/general',body,{**api.headers,'Origin':'https://outside.invalid'})[0]==403
    status,raw,_=api.request('POST','/api/chat/general',body,api.headers)
    assert status==200 and json.loads(raw)['allowed_hosts']==['example.org']
    first='/api/chat/general?session_id='+api.first
    assert api.request('GET',first)[0]==403
    assert json.loads(api.request('GET',first,headers=api.headers)[1])['allowed_hosts']==['example.org']
    second='/api/chat/general?session_id='+api.second
    assert json.loads(api.request('GET',second,headers=api.headers)[1])['allowed_hosts']==[]
    saved=json.loads((api.manager.directory/(api.first+'.json')).read_text(encoding='utf-8'))
    assert saved['web_allowed_hosts']==['example.org']
    assert api.request('POST','/api/chat/general',{**body,'allowed_hosts':['*.example.org']},api.headers)[0]==400


def test_tasks_http_returns_session_summary_without_private_checkpoint(http_host):
    api=http_host
    root=api.root/'sample-project';root.mkdir();(root/'code.py').write_text('x=1\n')
    project=api.manager.register_project(str(root),allow_write=False)
    api.manager.select_project(api.first,project['id'])
    store=api.manager._task_store()
    task=store.create(api.first,'Read only sample',project['id'],api.manager._task_scope(api.first),
        dict(model_requests=4,tool_calls=4,deadline_seconds=120))
    store.checkpoint(task['id'],{'private':'PRIVATE_CHECKPOINT_SENTINEL'})
    route='/api/chat/tasks?session_id='+api.first
    assert api.request('GET',route)[0]==403
    status,raw,_=api.request('GET',route,headers=api.headers)
    assert status==200
    rows=json.loads(raw)['tasks']
    assert len(rows)==1 and rows[0]['id']==task['id']
    assert rows[0]['goal']=='Read only sample'
    assert not {'checkpoint','pending','events','owner','integrity_digest'} & set(rows[0])
    assert b'PRIVATE_CHECKPOINT_SENTINEL' not in raw
    assert json.loads(api.request('GET','/api/chat/tasks?session_id='+api.second,headers=api.headers)[1])['tasks']==[]
    body=dict(session_id=api.second,task_id=task['id'])
    assert api.request('POST','/api/chat/tasks/resume',body,api.headers)[0]==400


def test_remote_http_requires_existing_host_token_and_origin_and_derives_owner(http_host):
    api=http_host
    assert api.request('GET','/api/chat/remote')[0]==403
    assert api.request('GET','/api/chat/remote/job?job_id=unknown')[0]==403
    pair=dict(label='Fixture laptop',user_id='attacker-asserted-owner')
    assert api.request('POST','/api/chat/remote/pair',pair)[0]==403
    assert api.request('POST','/api/chat/remote/pair',pair,{**api.headers,'Origin':'https://outside.invalid'})[0]==403
    assert api.request('POST','/api/chat/remote/pair',pair,{**api.headers,'X-Judge-Token':'fixture-wrong-token'})[0]==403
    status,raw,_=api.request('GET','/api/chat/remote',headers=api.headers)
    assert status==200
    state=json.loads(raw)
    assert state['devices']==[] and state['listener']['enabled'] is False
    assert 'account_token' not in state and 'token' not in state
    status,raw,_=api.request('POST','/api/chat/remote/pair',pair,api.headers)
    assert status==201
    response=json.loads(raw)
    bridge=api.manager._remote_bridge
    device,_=bridge.relay.pair(response['code'],['project-fixture'])
    assert device['owner']==bridge.relay.owner(bridge.account_token)
    assert device['owner']!='attacker-asserted-owner'
