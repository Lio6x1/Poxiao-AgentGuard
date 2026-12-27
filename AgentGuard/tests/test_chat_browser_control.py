"""One live public-browser handover, owned by a human in the same chat."""
import threading
import time
from types import SimpleNamespace

import pytest

from agentguard.agent.contracts import TaskContext
from judge_ui.auth import LinkedRequestStop


SID='chat-'+'1'*24
TASK='task-'+'2'*24
PAGE='page-'+'3'*24
NODE='node-'+'4'*24
CTX=TaskContext('owner',SID,TASK,TASK,'5'*64)


class Browser:
    context=CTX
    session_id='browser-'+'6'*24

    def __init__(self,request_stop=None):
        self.stop=threading.Event() if request_stop is None else LinkedRequestStop(request_stop)
        self.base=SimpleNamespace(stop=self.stop)
        self.revision='a'*64
        self.manual_clicks=[]
        self.shared=[]

    def handover_owner(self,request_stop):
        from judge_ui.chat_browser_service import BrowserServiceHost
        return BrowserServiceHost.handover_owner(self,request_stop)

    def handover_check(self,page_id,revision):
        if (page_id,revision)!=(PAGE,self.revision):raise PermissionError('page changed')
        return 120

    def handover_view(self,page_id):
        assert page_id==PAGE
        self.revision=chr(ord(self.revision[0])+1)*64
        return dict(page_id=PAGE,revision=self.revision,url='https://example.com/',title='Public page',nodes=[
            dict(node_id=NODE,name='Continue',tag='BUTTON',input_type='button',disabled=False,secret=False)])

    def handover_click(self,page_id,revision,node_id):
        self.handover_check(page_id,revision)
        self.manual_clicks.append(node_id)
        return dict(ok=True,snapshot=self.handover_view(page_id))

    def handover_frame(self,page_id,revision):
        self.handover_check(page_id,revision)
        return b'\x89PNG\r\n\x1a\nfixture'

    def handover_share(self,page_id):
        view=self.handover_view(page_id)
        self.shared.append(view)
        return view

def wait_status(control,request_stop=None,expected=lambda row:row is not None):
    limit=time.monotonic()+3
    while time.monotonic()<limit:
        row=control.status(SID,request_stop=request_stop)
        if expected(row):return row
        time.sleep(.005)
    pytest.fail('Browser handover did not reach the expected state.')


def start(control,browser,request_stop=None):
    results=[]
    thread=threading.Thread(target=lambda:results.append(control.request(browser,PAGE,'a'*64)),daemon=True)
    thread.start()
    status=wait_status(control,request_stop)
    assert status and status['state']=='offered'
    return thread,results,dict(sid=SID,task_id=TASK,lease_id=status['id'])


def test_manual_page_keeps_worker_and_model_blocked_until_explicit_release():
    from judge_ui.chat_browser_control import BrowserControl
    browser=Browser();control=BrowserControl(lambda ctx:ctx==CTX)
    thread,results,identity=start(control,browser)
    assert thread.is_alive() and control.blocks_model(browser)
    with pytest.raises(PermissionError):control.claim(**dict(identity,sid='chat-'+'9'*24))
    claimed=control.claim(**identity)
    assert claimed['state']=='claimed' and thread.is_alive() and not browser.shared
    revision=claimed['page']['revision']
    assert control.frame(**identity,revision=revision).endswith(b'fixture')
    with pytest.raises(PermissionError):control.click(**identity,revision='a'*64,node_id=NODE)
    control.click(**identity,revision=revision,node_id=NODE)
    clicked=wait_status(control,expected=lambda row:row is not None and not row['busy'])
    assert browser.manual_clicks==[NODE] and thread.is_alive() and not browser.shared
    assert clicked['page']['revision']!=revision
    control.release(**identity)
    thread.join(3)
    assert not thread.is_alive() and not control.blocks_model(browser)
    assert results==[dict(ok=True,status='returned',snapshot=browser.shared[0])]
    assert results[0]['snapshot']['revision']!=clicked['page']['revision']
    with pytest.raises(PermissionError):control.release(**identity)


def test_stopped_or_declined_never_sends_an_unshared_snapshot_to_model():
    from judge_ui.chat_browser_control import BrowserControl
    for stop in (False,True):
        browser=Browser();control=BrowserControl(lambda ctx:ctx==CTX)
        thread,results,identity=start(control,browser)
        if stop:browser.stop.set()
        else:control.release(**identity)
        thread.join(3)
        assert not thread.is_alive() and not browser.shared
        assert results==[dict(ok=False,status='cancelled' if stop else 'declined')]


def test_browser_control_http_uses_token_and_exact_owner_fields():
    from judge_ui.chat_browser_control import BrowserControl
    from judge_ui.chat_http import ChatHTTP
    browser=Browser();control=BrowserControl(lambda ctx:ctx==CTX)
    thread,results,identity=start(control,browser)
    class Handler:
        headers={}
        def reply(self,status,body):return status,body
    handler=Handler()
    http=ChatHTTP(SimpleNamespace(condition=threading.Condition(),_browser_control=control),'human-token')
    route='/api/chat/browser/control'
    payload=dict(session_id=identity['sid'],task_id=identity['task_id'],lease_id=identity['lease_id'])
    assert http.get(handler,route,'session_id='+SID)[0]==403
    handler.headers={'X-Judge-Token':'human-token'}
    assert http.get(handler,route,'session_id='+SID)[1]['control']['state']=='offered'
    assert http.post(handler,route+'/claim',dict(payload,password='not-an-input'))[0]==400
    state,response=http.post(handler,route+'/claim',payload)
    assert state==200 and response['state']=='claimed'
    args=dict(payload,revision=response['page']['revision'],node_id=NODE)
    assert http.post(handler,route+'/click',dict(args,node_id='not-the-node'))[0]==403
    assert http.post(handler,route+'/click',args)[0]==202
    clicked=wait_status(control,expected=lambda row:row is not None and not row['busy'])
    assert ui_frame_has_only_image(http,handler,route,payload,clicked['page']['revision'])
    assert http.post(handler,route+'/release',payload)==(200,{'state':'returned'})
    thread.join(3)
    assert not thread.is_alive() and results[0]['ok']


def ui_frame_has_only_image(http,handler,route,payload,revision):
    import base64
    from urllib.parse import urlencode
    status,frame=http.get(handler,route+'/frame',urlencode(dict(payload,revision=revision)))
    return status==200 and set(frame)=={'png'} and base64.b64decode(frame['png']).endswith(b'fixture')


def test_owner_only_exact_public_lease_returns_manually_shared_text_without_snapshot():
    from judge_ui.chat_browser_control import BrowserControl
    from judge_ui.chat_http import ChatHTTP

    browser=Browser();control=BrowserControl(lambda ctx:ctx==CTX)
    thread,results,identity=start(control,browser)
    route='/api/chat/browser/control'
    manager=SimpleNamespace(condition=threading.Condition(),_browser_control=control)
    http=ChatHTTP(manager,'human-token')
    handler=SimpleNamespace(headers={'X-Judge-Token':'human-token'},reply=lambda status,value:(status,value))
    ids=dict(session_id=SID,task_id=TASK,lease_id=identity['lease_id'])
    method=route+'/share-text'
    assert http.post(handler,method,dict(ids,revision='a'*64,text='early'))[0]==403
    claimed=http.post(handler,route+'/claim',ids)[1]
    draft=dict(ids,revision=claimed['page']['revision'],text='手工摘录\n42 件')
    assert http.post(handler,method,dict(draft,session_id='chat-'+'9'*24))[0]==403
    assert http.post(handler,method,dict(draft,revision='a'*64))[0]==403
    assert http.post(handler,method,dict(draft,cookie='unexpected'))[0]==400
    assert http.post(handler,method,dict(draft,text='测'*1366))[0]==400
    assert http.post(handler,method,dict(draft,text=' \n\t'))[0]==400
    assert http.post(handler,method,dict(draft,text='bad\x00text'))[0]==400
    assert not results and not browser.shared and thread.is_alive()
    assert http.post(handler,method,draft)==(200,{'state':'shared'})
    thread.join(3)
    assert not thread.is_alive() and not browser.shared
    assert results==[{'ok':True,'status':'shared','revision':draft['revision'],'text':draft['text']}]
    assert http.post(handler,method,draft)[0]==403


def test_isolated_login_only_returns_an_owner_selected_excerpt_after_cleanup():
    from judge_ui.chat_browser_control import BrowserControl
    from judge_ui.chat_http import ChatHTTP

    original_stop=threading.Event()
    form_id='form-'+'a'*24
    field_ids=['field-'+'1'*24,'field-'+'2'*24]
    login_revision='f'*64
    feedback_revision='d'*64
    origin='https://example.com'
    private_text='Private overview\n42 confirmed shipments\nOther account details'
    effects=[]

    class PrivateBrowser(Browser):
        def handover_login_available(self):return True

        def handover_login_open(self,page_id,revision,lease_id,*,seconds):
            self.handover_check(page_id,revision)
            assert 0<seconds<=120
            effects.append('open')
            return dict(revision=login_revision,origin=origin,title='Sign in',document_text='Sign in',
                        form=dict(id=form_id,action_url=origin+'/login',fields=[dict(id=identifier,kind=kind)
                            for identifier,kind in zip(field_ids,('username','password'),strict=True)]))

        def handover_login_submit(self,lease_id,form,revision,values):
            assert (form,revision)==(form_id,login_revision)
            assert [field['text'] for field in values]==['demo-user','synthetic-password']
            effects.append('submit')
            return dict(revision=feedback_revision,origin=origin,title='Overview',document_text=private_text,form=None)

        def handover_login_close(self,lease_id):effects.append('close')

    browser=PrivateBrowser(original_stop);control=BrowserControl(lambda ctx:ctx==CTX)
    thread,results,identity=start(control,browser,original_stop)
    route='/api/chat/browser/control'
    http=ChatHTTP(SimpleNamespace(condition=threading.Condition(),_browser_control=control),'human-token')
    handler=SimpleNamespace(headers={'X-Judge-Token':'human-token'},_web_session=SimpleNamespace(stop=original_stop),
                            reply=lambda status,value:(status,value))
    ids=dict(session_id=SID,task_id=TASK,lease_id=identity['lease_id'])
    claimed=http.post(handler,route+'/claim',ids)[1]
    assert claimed['login_allowed']
    assert http.post(handler,route+'/login-start',dict(ids,revision=claimed['page']['revision']))[0]==202
    view=wait_status(control,original_stop,lambda row:row is not None and not row['busy'])
    assert view['state']=='login' and view['page'] is None and view['login']['revision']==login_revision
    assert control.status(SID,request_stop=threading.Event()) is None
    with pytest.raises(PermissionError):control.frame(**identity,revision=claimed['page']['revision'],request_stop=original_stop)
    assert http.post(handler,route+'/share-text',dict(ids,revision=login_revision,text='Sign in'))[0]==403
    values=[dict(id=identifier,text=text) for identifier,text in
            zip(field_ids,('demo-user','synthetic-password'),strict=True)]
    args=dict(ids,form_id=form_id,revision=login_revision,values=values)
    assert http.post(handler,route+'/login-submit',dict(args,form_id='form-'+'f'*24))[0]==403
    status,accepted=http.post(handler,route+'/login-submit',args)
    assert status==202 and 'synthetic-password' not in str(accepted)
    completed=wait_status(control,original_stop,lambda row:row is not None and not row['busy'])
    assert completed['login_submitted'] and completed['login']['document_text']==private_text
    assert http.post(handler,route+'/login-submit',args)[0]==403
    assert http.post(handler,route+'/share-text',dict(ids,revision=feedback_revision,text='invented'))[0]==403
    assert not results and effects==['open','submit']
    assert http.post(handler,route+'/share-text',dict(ids,revision=feedback_revision,text='42 confirmed shipments'))==(200,{'state':'shared'})
    thread.join(3)
    assert not thread.is_alive() and effects==['open','submit','close']
    assert results==[dict(ok=True,status='shared',revision=claimed['page']['revision'],text='42 confirmed shipments')]


def test_authenticated_handover_releases_dispatch_lock_for_confirmation_and_expires_with_login():
    from email.message import Message
    from io import BytesIO
    import ssl

    from judge_ui.auth import WebAuth
    from judge_ui.chat_browser_control import BrowserControl
    from judge_ui.chat_http import ChatHTTP
    from judge_ui.web_server import WebBoundary

    origin='https://localhost:9443'
    config=dict(schema='agentguard-web-auth-v1',username='fixture',algorithm='scrypt',
        n=32768,r=8,p=1,dklen=32,salt='ab'*16,verifier='cd'*32)
    auth=WebAuth(config,origin=origin,verifier=lambda *_:True)
    boundary=WebBoundary(bind_host='127.0.0.1',port=9443,network_mode=True,
        ssl_context=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER),allowed_origin=origin,auth=auth)
    server_dispatch=threading.Lock()
    original=auth.login('fixture','synthetic-password','127.0.0.1')
    browser=Browser(original.stop)
    control=BrowserControl(lambda ctx:ctx==CTX)
    started,approved=threading.Event(),threading.Event()
    original_click=browser.handover_click

    def guarded_click(page_id,revision,node_id):
        started.set()
        assert approved.wait(3)
        return original_click(page_id,revision,node_id)

    def approve(sid,request_id,digest,permit):
        assert (sid,request_id,digest,permit)==(SID,'exact-approval','7'*64,True)
        approved.set()
        return {'state':'running'}

    browser.handover_click=guarded_click
    manager=SimpleNamespace(condition=threading.Condition(),_browser_control=control,approve_file=approve)
    http=ChatHTTP(manager,'local-token-unused')
    route='/api/chat/browser/control'

    def get_handler(login):
        headers=Message()
        headers['Cookie']=auth.cookie_header(login).split(';')[0]
        headers['Origin']=origin
        headers['X-Judge-Token']=login.csrf
        return SimpleNamespace(headers=headers,rfile=BytesIO(),server=object(),
                               reply=lambda status,body:(status,body))

    def post(login,path,payload):
        handler=get_handler(login)
        session=boundary.session(handler)
        boundary.csrf(handler,session)
        with boundary.operation(handler,session),server_dispatch:
            return http.post(handler,path,payload)

    thread,results,identity=start(control,browser,original.stop)
    payload=dict(session_id=identity['sid'],task_id=identity['task_id'],lease_id=identity['lease_id'])
    assert control.status(SID) is None
    assert control.status(SID,request_stop=threading.Event()) is None
    claimed=post(original,route+'/claim',payload)[1]
    args=dict(payload,revision=claimed['page']['revision'],node_id=NODE)
    status,accepted=post(original,route+'/click',args)
    assert status==202 and accepted['busy'] and started.wait(3)
    assert browser.manual_clicks==[] and thread.is_alive()
    with pytest.raises(PermissionError):control.verify_approval(SID,request_stop=threading.Event())
    assert post(original,route+'/click',args)[0]==403
    assert post(original,route+'/release',payload)[0]==403
    assert post(original,'/api/chat/files/approve',
        dict(session_id=SID,request_id='exact-approval',digest='7'*64,approved=True))[0]==200
    clicked=wait_status(control,original.stop,lambda row:row is not None and not row['busy'])
    assert clicked['page']['revision']!=args['revision'] and browser.manual_clicks==[NODE]

    replacement=auth.login('fixture','synthetic-password','127.0.0.1')
    assert replacement.stop is not original.stop and original.stop.is_set()
    handler=get_handler(replacement)
    boundary.session(handler)
    assert http.get(handler,route,'session_id='+SID,token=replacement.csrf)==(200,{'control':None})
    assert post(replacement,route+'/release',payload)[0]==403
    thread.join(3)
    assert not thread.is_alive() and results==[{'ok':False,'status':'cancelled'}] and not browser.shared
