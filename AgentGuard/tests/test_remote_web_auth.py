"""Explicit HTTPS single-user mode wraps every existing UI surface."""
from contextlib import contextmanager
import http.client
import importlib.util
import json
from pathlib import Path
import socket
import ssl
import threading
import time

import pytest

from judge_ui.chat import ChatManager
from judge_ui.server import create_server
from tests.test_remote_connector import tls_contexts

ROOT=Path(__file__).resolve().parents[1]


def auth_api():
    assert importlib.util.find_spec('judge_ui.auth') is not None,'explicit network identity boundary missing'
    from judge_ui.auth import WebAuth,derive_password_config
    return WebAuth,derive_password_config


def unused_port():
    with socket.socket() as sock:
        sock.bind(('127.0.0.1',0));return sock.getsockname()[1]


@contextmanager
def site(tmp_path,*,provider=None,clock=None,runner=None):
    WebAuth,derive=auth_api();tls,client=tls_contexts(tmp_path);port=unused_port()
    origin='https://127.0.0.1:'+str(port)
    config=derive('fixture-user','fixture-password',salt=b'fixture-salt-1234')
    auth=WebAuth(config,origin=origin,**({'clock':clock} if clock else {}),verifier=lambda p,c:p=='fixture-password')
    manager=ChatManager(tmp_path/'chats',provider=provider or (lambda m,msg,s,e,**kw:{'finish_reason':'stop'}))
    server=create_server({'modes':{}},root=ROOT,output=tmp_path/'ui',port=port,chat=manager,runner=runner,
        bind_host='127.0.0.1',network_mode=True,ssl_context=tls,allowed_origin=origin,web_auth=auth)
    worker=threading.Thread(target=server.serve_forever,daemon=True);worker.start()
    def request(method,path,body=None,headers=None,context=client):
        connection=http.client.HTTPSConnection('127.0.0.1',port,context=context,timeout=5)
        try:
            if body is not None and not isinstance(body,bytes):body=json.dumps(body).encode()
            connection.request(method,path,body=body,headers=dict(headers or {}))
            response=connection.getresponse();raw=response.read()
            return response.status,dict(response.getheaders()),raw
        finally:connection.close()
    def login():
        status,headers,raw=request('POST','/api/auth/login',{'username':'fixture-user','password':'fixture-password'},
            {'Origin':origin,'Content-Type':'application/json'})
        assert status==200,(status,raw)
        cookie=headers['Set-Cookie'];assert all(s in cookie for s in ('Secure','HttpOnly','SameSite=Strict','Path=/'))
        status,_,raw=request('GET','/api/chat/bootstrap',headers={'Cookie':cookie.split(';')[0]})
        assert status==200
        return cookie.split(';')[0],json.loads(raw)['token']
    try:yield server,manager,auth,origin,request,login
    finally:
        if manager.active:manager.stop(manager.active)
        server.shutdown();server.server_close();worker.join(5);manager.close()


@pytest.mark.parametrize('missing',['tls','auth','origin','optin'])
def test_network_requirements_refuse_before_binding(tmp_path,monkeypatch,missing):
    WebAuth,derive=auth_api();tls,_=tls_contexts(tmp_path);port=unused_port();origin='https://127.0.0.1:'+str(port)
    auth=WebAuth(derive('fixture','password',salt=b'0123456789abcdef'),origin=origin)
    arguments=dict(bind_host='0.0.0.0',network_mode=True,ssl_context=tls,allowed_origin=origin,web_auth=auth)
    if missing=='tls':arguments['ssl_context']=None
    elif missing=='auth':arguments['web_auth']=None
    elif missing=='origin':arguments['allowed_origin']=None
    else:arguments['network_mode']=False
    bound=[]
    from http.server import HTTPServer
    monkeypatch.setattr(HTTPServer,'server_bind',lambda self:bound.append(True))
    with pytest.raises(ValueError):create_server({'modes':{}},root=ROOT,output=tmp_path/'ui',port=port,**arguments)
    assert not bound


@pytest.mark.parametrize('path',['/api/bootstrap','/api/chat/bootstrap','/api/job','/api/runs',
    '/api/chat/sessions','/api/chat/targets?session_id=unknown','/api/chat/artifact?session_id=unknown&id=unknown',
    '/api/chat/events?session_id=unknown','/assets/chat.js'])
def test_no_host_data_or_bootstrap_token_before_login(tmp_path,path):
    with site(tmp_path) as (_,manager,auth,origin,request,login):
        status,_,raw=request('GET',path)
        assert status==401 and b'"token"' not in raw
        status,_,raw=request('GET','/login');assert status==200 and b'fixture-password' not in raw


def test_secure_cookie_and_per_login_csrf_protect_existing_routes(tmp_path):
    with site(tmp_path) as (_,manager,auth,origin,request,login):
        cookie,csrf=login()
        for extra in ({},{'Origin':origin},{'Origin':origin,'X-Judge-Token':'wrong'},
                      {'Origin':'https://invalid.test','X-Judge-Token':csrf}):
            status,_,_=request('POST','/api/chat/sessions',{},dict({'Cookie':cookie,'Content-Type':'application/json'},**extra))
            assert status==403
        headers={'Cookie':cookie,'Origin':origin,'X-Judge-Token':csrf,'Content-Type':'application/json'}
        status,_,raw=request('POST','/api/chat/sessions',{'mode':'deepseek'},headers)
        assert status==201;sid=json.loads(raw)['id'];host_owner=manager._host_owner()
        status,_,raw=request('GET','/api/chat/sessions/'+sid,headers={'Cookie':cookie,'X-Judge-Token':csrf})
        assert status==200 and json.loads(raw)['id']==sid
        assert manager._host_owner()==host_owner
        cookie2,csrf2=login();assert csrf2!=csrf and cookie2!=cookie
        assert request('GET','/api/bootstrap',headers={'Cookie':cookie})[0]==401


@pytest.mark.parametrize('path',['/api/chat/attachments/upload?session_id=unknown&name=foo.txt','/api/chat/office/upload?session_id=unknown&name=foo.pdf'])
def test_binary_upload_has_no_unauthenticated_side_entrance(tmp_path,path):
    with site(tmp_path) as (_,manager,auth,origin,request,login):
        status,_,_=request('POST',path,b'fixture body',{'Origin':origin,'Content-Type':'application/octet-stream'})
        assert status==401 and not manager.list_sessions()


def test_logout_revokes_tokens_and_stops_original_accepted_task(tmp_path):
    entered=threading.Event();observed=[]
    def provider(mode,messages,stop,emit,**kw):
        observed.append(stop);entered.set()
        while not stop.wait(.02):pass
        from agentguard.core.chat_stream import ChatStreamError
        raise ChatStreamError('cancelled')
    with site(tmp_path,provider=provider) as (_,manager,auth,origin,request,login):
        cookie,csrf=login();headers={'Cookie':cookie,'Origin':origin,'X-Judge-Token':csrf,'Content-Type':'application/json'}
        status,_,raw=request('POST','/api/chat/sessions',{},headers);assert status==201;sid=json.loads(raw)['id']
        status,_,_=request('POST','/api/chat/send',{'session_id':sid,'request_id':'owned','message':'Wait until stopped.'},headers)
        assert status==202 and entered.wait(3)
        status,response,_=request('POST','/api/auth/logout',{},headers)
        assert status==200 and 'Max-Age=0' in response['Set-Cookie']
        assert observed[0].is_set()
        assert request('GET','/api/bootstrap',headers={'Cookie':cookie})[0]==401
        assert request('POST','/api/chat/send',{'session_id':sid,'request_id':'stale','message':'must not run'},headers)[0]==401


def test_idle_expires_without_polling_and_tls_trust_is_enforced(tmp_path):
    current=[10.]
    with site(tmp_path,clock=lambda:current[0]) as (_,manager,auth,origin,request,login):
        cookie,csrf=login();current[0]+=1799
        assert request('GET','/api/bootstrap',headers={'Cookie':cookie})[0]==200
        current[0]+=1
        assert request('GET','/api/bootstrap',headers={'Cookie':cookie})[0]==401
        with pytest.raises(ssl.SSLCertVerificationError):request('GET','/login',context=ssl.create_default_context())


@pytest.mark.parametrize('method',['read','read1'])
def test_blocking_body_read_cannot_release_more_data_after_revocation(method):
    from judge_ui.web_server import _AuthenticatedInput
    active=[True]
    class Stream:
        def read(self,size):active[0]=False;return b'bytes which arrived after logout'
        read1=read
    stream=_AuthenticatedInput(Stream(),lambda:active[0])
    with pytest.raises(ConnectionError):getattr(stream,method)(64)


def test_logout_during_streaming_upload_does_not_publish_the_remaining_body(tmp_path,monkeypatch):
    from judge_ui.chat_files import Workspace
    entered=threading.Event();original=Workspace.upload_stream
    def observed(self,name,*args,**kwargs):
        if name=='mid-upload.txt':entered.set()
        return original(self,name,*args,**kwargs)
    monkeypatch.setattr(Workspace,'upload_stream',observed)
    with site(tmp_path) as (server,manager,auth,origin,request,login):
        cookie,csrf=login();headers={'Cookie':cookie,'Origin':origin,'X-Judge-Token':csrf,'Content-Type':'application/json'}
        status,_,raw=request('POST','/api/chat/sessions',{},headers);assert status==201;sid=json.loads(raw)['id']
        upload=http.client.HTTPSConnection('127.0.0.1',server.server_port,context=request.__defaults__[-1],timeout=5)
        try:
            upload.putrequest('POST','/api/chat/attachments/upload?session_id='+sid+'&name=mid-upload.txt')
            for name,value in {**headers,'Content-Type':'application/octet-stream','Content-Length':str(128*1024)}.items():upload.putheader(name,value)
            upload.endheaders();upload.send(b'a'*4096)
            assert entered.wait(3)
            started=time.monotonic();status,_,_=request('POST','/api/auth/logout',{},headers)
            assert status==200 and time.monotonic()-started<2
            try:upload.send(b'a'*(128*1024-4096));upload.getresponse().read()
            except (OSError,http.client.HTTPException):pass
        finally:upload.close()
        # Wait for this own in-flight uploader to release its normal file lock.
        assert manager.list_files(sid)==[]
