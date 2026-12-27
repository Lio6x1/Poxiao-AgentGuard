"""Revocation is rechecked after blocking I/O and at the actual dispatch."""
from io import BytesIO
from types import SimpleNamespace
import threading
import time

import pytest

from judge_ui.chat_http import ChatHTTP
from tests.test_remote_web_auth import site


class Handler:
    def __init__(self,active):
        self.wfile=BytesIO();self.connection=SimpleNamespace(settimeout=lambda value:None)
        self.close_connection=False;self.active=active
    def web_session_active(self):return self.active[0]
    def send_response(self,*args):pass
    def send_header(self,*args):pass
    def end_headers(self):pass
    def reply(self,*args):pass


@pytest.mark.parametrize('surface',['snapshot','task','download'])
def test_wait_or_read_that_outlives_login_never_writes_new_private_data(surface):
    active=[True];handler=Handler(active)
    if surface=='snapshot':
        def progress(*args):active[0]=False;return dict(sequence=1,state='completed',private='must-not-leave')
        ChatHTTP(SimpleNamespace(progress=progress),'fixture').events(handler,'session',0)
    elif surface=='task':
        count=[0]
        def events(*args):
            count[0]+=1
            if count[0]>1:active[0]=False
            return dict(events=[dict(sequence=1,private='must-not-leave')],has_more=False)
        manager=SimpleNamespace(task_events=events,task_view=lambda *a:dict(state='completed'))
        ChatHTTP(manager,'fixture').task_events(handler,'session','task',0)
    else:
        class Stream:
            def read(self,n):active[0]=False;return b'must-not-leave'
        ChatHTTP(None,'fixture').copy_download(handler,dict(size=14,name='private.txt',mime='text/plain'),Stream())
    assert b'must-not-leave' not in handler.wfile.getvalue()


def fixture_plan():
    return dict(mode='deepseek',category='sources',dataset_id='custom230',conditions=1,workers=1,groups=1,
        selection=[],scope='case',live_route='synthetic-no-api')


def test_logout_after_plan_acceptance_cannot_be_erased_before_runner_dispatch(tmp_path,monkeypatch):
    import judge_ui.server as module
    from judge_ui.run_archive import RunArchive
    import json
    monkeypatch.setattr(module,'build_plan',lambda *a,**kw:fixture_plan())
    entered=threading.Event();release=threading.Event();calls=[];responses=[]
    original=RunArchive.begin
    def begin(self,plan):
        value=original(self,plan);entered.set();assert release.wait(5);return value
    monkeypatch.setattr(RunArchive,'begin',begin)
    def runner(plan,stop):calls.append(stop);return dict(dispatched=0,stopped_reason='fixture',results={})
    with site(tmp_path,runner=runner) as (server,manager,auth,origin,request,login):
        cookie,csrf=login();headers={'Cookie':cookie,'Origin':origin,'X-Judge-Token':csrf,'Content-Type':'application/json'}
        status,_,body=request('POST','/api/plan',{'mode':'deepseek','category':'sources'},headers);assert status==200
        def start():responses.append(request('POST','/api/run',{'plan_id':json.loads(body)['plan_id']},headers))
        worker=threading.Thread(target=start);worker.start()
        try:
            assert entered.wait(3)
            assert request('POST','/api/auth/logout',{},headers)[0]==200
        finally:release.set();worker.join(5)
        if server.job_thread:server.job_thread.join(3)
        assert not calls,'revoked accepted request started the original executor'


def test_existing_case_runner_observes_idle_stop_without_another_http_request(tmp_path,monkeypatch):
    import judge_ui.server as module
    import json
    monkeypatch.setattr(module,'build_plan',lambda *a,**kw:fixture_plan())
    now=[10.];entered=threading.Event();stopped=threading.Event()
    def runner(plan,stop):
        entered.set()
        if stop.wait(3):stopped.set()
        return dict(dispatched=0,stopped_reason='fixture',results={})
    with site(tmp_path,runner=runner,clock=lambda:now[0]) as (server,manager,auth,origin,request,login):
        cookie,csrf=login();headers={'Cookie':cookie,'Origin':origin,'X-Judge-Token':csrf,'Content-Type':'application/json'}
        status,_,body=request('POST','/api/plan',{'mode':'deepseek','category':'sources'},headers);assert status==200
        try:
            assert request('POST','/api/run',{'plan_id':json.loads(body)['plan_id']},headers)[0]==202
            assert entered.wait(2);now[0]+=1800
            assert stopped.wait(1),'existing case worker ignored its original web session expiry'
        finally:
            server.stop_event.set()
            if server.job_thread:server.job_thread.join(4)


def test_old_slow_logout_cannot_cancel_the_new_login_task(tmp_path,monkeypatch):
    import json
    from judge_ui.web_server import WebBoundary
    entered=threading.Event();release=threading.Event();model_entered=threading.Event();model_stops=[];response=[]
    original=WebBoundary._small_json
    def delayed(handler):
        if handler.path=='/api/auth/logout':entered.set();assert release.wait(5)
        return original(handler)
    monkeypatch.setattr(WebBoundary,'_small_json',staticmethod(delayed))
    def provider(mode,messages,stop,emit,**kw):
        model_stops.append(stop);model_entered.set();stop.wait(4)
        return dict(finish_reason='stop')
    with site(tmp_path,provider=provider) as (server,manager,auth,origin,request,login):
        old,old_csrf=login();old_headers={'Cookie':old,'Origin':origin,'X-Judge-Token':old_csrf,'Content-Type':'application/json'}
        worker=threading.Thread(target=lambda:response.append(request('POST','/api/auth/logout',{},old_headers)));worker.start()
        try:
            assert entered.wait(2)
            new,new_csrf=login();headers={'Cookie':new,'Origin':origin,'X-Judge-Token':new_csrf,'Content-Type':'application/json'}
            status,_,body=request('POST','/api/chat/sessions',{},headers);assert status==201;sid=json.loads(body)['id']
            assert request('POST','/api/chat/send',dict(session_id=sid,request_id='new-login',message='New login task.'),headers)[0]==202
            assert model_entered.wait(2)
            release.set();worker.join(3)
            assert response and response[0][0]==403
            assert not model_stops[0].is_set(),'old logout stopped the new login task'
        finally:
            release.set();worker.join(5)
            if manager.active:manager.stop(manager.active)
