"""Loopback attachment framing and thinking route; synthetic provider only."""
import hashlib
import http.client
import json
import threading
from urllib.parse import urlencode

import pytest


@pytest.fixture
def api(tmp_path):
    from judge_ui.chat import ChatManager
    from judge_ui.server import create_server
    from pathlib import Path
    def provider(mode,messages,stop,emit):
        emit('Synthetic response');return {'finish_reason':'stop'}
    manager=ChatManager(tmp_path/'chats',provider=provider,project_state_root=tmp_path/'state')
    server=create_server({'modes':{}},root=Path(__file__).resolve().parents[1],output=tmp_path/'ui',port=0,chat=manager)
    worker=threading.Thread(target=server.serve_forever,daemon=True);worker.start()
    origin=f'http://127.0.0.1:{server.server_port}'
    def request(method,path,body=None,headers=None):
        connection=http.client.HTTPConnection('127.0.0.1',server.server_port,timeout=30)
        try:
            connection.request(method,path,body,headers or {})
            response=connection.getresponse();return response.status,response.read(),dict(response.getheaders())
        finally:connection.close()
    _,raw,_=request('GET','/api/chat/bootstrap');token=json.loads(raw)['token']
    headers={'Origin':origin,'X-Judge-Token':token}
    _,raw,_=request('POST','/api/chat/sessions',b'{}',{**headers,'Content-Type':'application/json'})
    sid=json.loads(raw)['id']
    yield request,headers,sid,manager
    manager.close();server.shutdown();server.server_close();worker.join(5)


def test_large_binary_text_roundtrip_and_private_download(api):
    request,headers,sid,manager=api
    raw=('中文内容\n'*100000).encode()
    path='/api/chat/attachments/upload?'+urlencode(dict(session_id=sid,name='large.txt'))
    status,body,_=request('POST',path,raw,{**headers,'Content-Type':'application/octet-stream'})
    assert status==201,body
    metadata=json.loads(body);assert metadata['size']==len(raw)
    assert metadata['sha256']==hashlib.sha256(raw).hexdigest()
    download='/api/chat/attachment?'+urlencode(dict(session_id=sid,kind='text',key='inputs/large.txt'))
    assert request('GET',download)[0]==403
    status,body,response_headers=request('GET',download,headers=headers)
    assert status==200 and body==raw
    assert response_headers['X-Content-Type-Options']=='nosniff'
    assert 'attachment;' in response_headers['Content-Disposition']
    _,body,_=request('POST','/api/chat/sessions',b'{}',{**headers,'Content-Type':'application/json'})
    other=json.loads(body)['id']
    assert request('GET',download.replace(sid,other),headers=headers)[0]==404
    assert manager.list_files(sid)[0]['size']==len(raw)


def test_binary_upload_checks_origin_type_and_name_before_intake(api):
    request,headers,sid,manager=api
    path='/api/chat/attachments/upload?'+urlencode(dict(session_id=sid,name='a.txt'))
    assert request('POST',path,b'text',{'Content-Type':'application/octet-stream'})[0]==403
    assert request('POST',path,b'text',{**headers,'Content-Type':'application/json'})[0]==400
    assert request('POST',path.replace('a.txt','..%2Fescape.txt'),b'text',{**headers,'Content-Type':'application/octet-stream'})[0]==400
    assert manager.list_files(sid)==[]


def test_thinking_http_flag_reaches_accepted_turn(api):
    request,headers,sid,manager=api
    body=json.dumps(dict(session_id=sid,message='hello',request_id='thinking-route',thinking=True)).encode()
    status,raw,_=request('POST','/api/chat/send',body,{**headers,'Content-Type':'application/json'})
    assert status==202,raw
    assert json.loads(raw)['turns'][-1]['thinking'] is True
    manager.thread.join(20)
    assert manager.read(sid)['turns'][-1]['thinking'] is True


def test_task_artifact_http_download_uses_bounded_reads(api,monkeypatch):
    from contextlib import contextmanager
    request,headers,sid,manager=api
    reads=[];raw=b'example original'*10000
    class Body:
        position=0
        def read(self,size=-1):
            assert 0<size<=65536
            reads.append(size);result=raw[self.position:self.position+size];self.position+=len(result);return result
    @contextmanager
    def open_artifact(selected,identifier):
        assert selected==sid and identifier=='artifact-test'
        yield dict(name='original.txt',size=len(raw)),Body()
    monkeypatch.setattr(manager,'open_artifact',open_artifact)
    status,body,_=request('GET','/api/chat/artifact?'+urlencode(dict(session_id=sid,id='artifact-test')),headers=headers)
    assert status==200 and body==raw and len(reads)>1


def test_native_picker_uses_http_identity_and_never_registers(api,tmp_path):
    request,headers,sid,manager=api
    class Picker:
        calls=0
        def select(self):self.calls+=1;return dict(state='selected',path=str(tmp_path))
        def close(self):pass
    picker=Picker();manager._folder_picker=picker
    path='/api/chat/projects/choose-folder';body=b'{}'
    assert request('POST',path,body,{'Content-Type':'application/json'})[0]==403
    assert picker.calls==0
    status,raw,_=request('POST',path,body,{**headers,'Content-Type':'application/json'})
    assert status==200 and json.loads(raw)['path']==str(tmp_path) and picker.calls==1
    assert manager.list_projects()==[] and manager.read(sid).get('project_id') is None
    assert request('POST',path,b'{"root":"ignored"}',{**headers,'Content-Type':'application/json'})[0]==400
    assert picker.calls==1


def test_text_preview_is_bounded_pinned_and_session_scoped(api):
    request,headers,sid,manager=api
    raw=('中' * 20000).encode();meta=manager.upload_file(sid,'large.py',raw)
    query=dict(session_id=sid,path=meta['path'],sha256=meta['sha256'],start_byte=0)
    path='/api/chat/files/preview?'+urlencode(query)
    assert request('GET',path)[0]==403
    status,body,_=request('GET',path,headers=headers);assert status==200,body
    page=json.loads(body);assert len(page['content'].encode())<=16384 and page['truncated']
    query['start_byte']=page['next_byte']
    assert request('GET','/api/chat/files/preview?'+urlencode(query),headers=headers)[0]==200
    query['sha256']='a'*64
    assert request('GET','/api/chat/files/preview?'+urlencode(query),headers=headers)[0]==400
    query['path']='../foreign.py'
    assert request('GET','/api/chat/files/preview?'+urlencode(query),headers=headers)[0]==400
