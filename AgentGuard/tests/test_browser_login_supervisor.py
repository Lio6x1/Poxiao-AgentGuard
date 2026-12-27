"""Private BrowserSupervisor login against only a scripted worker and HTTPS reply."""
import base64
import copy
import hashlib
from pathlib import Path
from urllib.parse import urlencode

import pytest

from agentguard.agent.browser_protocol import validate_request
from tests.test_browser_contracts import scope
from tests.test_browser_login_network import FORM, Response
from tests.test_browser_supervisor import IMAGE, setup


ORIGIN='https://example.com'
LOGIN=ORIGIN+'/account/login'
POST=ORIGIN+'/account/session'
WELCOME=ORIGIN+'/account/welcome'
LEASE='takeover-'+'a'*24
FORM_ID='form-'+'b'*24
USER_FIELD='field-'+'c'*24
PASS_FIELD='field-'+'d'*24
PUBLIC_REVISION='b'*64
PRIVATE_REVISION='c'*64
USER='synthetic-person'
PASSWORD='only-this-private-sample'
CSRF='fixed-csrf-sample'
COOKIE='fixture-session-only'


class LoginWorker:
    """Only this fake private wire and sender may see the synthetic credentials."""
    def __init__(self,stream,page,digest,redirect_status):
        self.stream=stream
        self.page=page
        self.scope_digest=digest
        self.redirect_status=redirect_status
        self.private_page=None
        self.operations=[]
        self.outgoing=[]
        self.replies=[]
        self._original=stream.request
        stream.request=self.request

    def _reply(self,callback,call_id,method,url,body=b''):
        request_id='net-'+str(len(self.outgoing)+1).rjust(24,'0')
        self.outgoing.append((method,url))
        request=dict(page_id=self.private_page,url=url,method=method,resource_type='document',
            body_base64=base64.b64encode(body).decode('ascii'),request_id=request_id,
            scope_digest=self.scope_digest,cause_call_id=call_id)
        if method=='POST':
            request.update(request_version=2,content_type=FORM)
        frame,=list(callback(request))
        assert frame['request_id']==request_id and frame['kind']=='result'
        payload=frame['payload']
        assert set(payload)=={'url','status','headers','body_base64','body_sha256'}
        decoded=base64.b64decode(payload['body_base64'],validate=True)
        assert hashlib.sha256(decoded).hexdigest()==payload['body_sha256']
        assert set(payload['headers'])<={'content-type','location'}
        self.replies.append((payload['url'],payload['status'],copy.deepcopy(payload['headers'])))
        return payload,decoded

    def request(self,operation,arguments,**options):
        self.operations.append(operation)
        if operation=='snapshot':
            assert arguments['page_id']==self.page
            return dict(page_id=self.page,url=LOGIN,revision=PUBLIC_REVISION,nodes=[],
                title='Public login page',text='Public only',truncated=False,
                network_complete=True,blocked_resources=0)
        if operation=='login_close':
            validate_request(dict(operation=operation,arguments=arguments))
            assert arguments['lease_id']==LEASE
            self.private_page=None
            return dict(closed=True)
        if operation not in ('login_open','login_submit'):
            return self._original(operation,arguments,**options)
        validate_request(dict(operation=operation,arguments=arguments))
        call_id='call-'+str(len(self.operations)).rjust(24,'0')
        options['on_dispatch'](call_id)
        callback=options['network_handler']
        if operation=='login_open':
            self.private_page=arguments['private_page_id']
            assert arguments['page_id']==self.page and self.private_page!=self.page
            _,page=self._reply(callback,call_id,'GET',arguments['url'])
            assert page==b'Original form'
            return dict(revision=PRIVATE_REVISION,title='Private form',document_text='Owner only',
                form=dict(id=FORM_ID,action_url=POST,fields=[
                    dict(id=USER_FIELD,label='Username',kind='username'),
                    dict(id=PASS_FIELD,label='Password',kind='password')]))
        values={field['id']:field['text'] for field in arguments['values']}
        body=urlencode(dict(username=values[USER_FIELD],password=values[PASS_FIELD],csrf=CSRF)).encode('ascii')
        reply,_=self._reply(callback,call_id,'POST',POST,body)
        assert reply['status']==self.redirect_status
        _,document=self._reply(callback,call_id,'GET',reply['headers']['location'])
        return dict(revision='d'*64,title='Private signed-in page',document_text=document.decode('ascii'),form=None)


@pytest.mark.parametrize('status',(302,303))
def test_supervisor_private_login_does_not_publish_session_data_or_replay(tmp_path,monkeypatch,status):
    from agentguard.tools import browser_login_network

    supervisor,ctx,_,docker,streams,capacity=setup(tmp_path)
    session=supervisor.sessions.prepare(ctx,scope(ctx,methods=('GET','HEAD','POST')))['id']
    wire=[]
    responses=[
        Response(body=b'Original form',headers=[('Content-Type','text/html'),
            ('Set-Cookie','csrf='+CSRF+'; Secure; HttpOnly; Path=/account')]),
        Response(status=status,headers=[('Location','/account/welcome'),
            ('Set-Cookie','session='+COOKIE+'; Secure; HttpOnly; Path=/account')]),
        Response(body=b'The private response',headers=[('Content-Type','text/html')]),
    ]

    def sender(url,address,**options):
        wire.append((url,address,options))
        return responses[len(wire)-1]

    monkeypatch.setattr(browser_login_network,'_resolve',lambda _:('93.184.216.34',))
    monkeypatch.setattr(browser_login_network,'_transport',sender)
    supervisor.start(ctx,session,IMAGE)
    try:
        page=supervisor.sessions.reserve_page(ctx,session,ORIGIN)['id']
        worker=LoginWorker(streams[0],page,ctx.scope_digest,status)
        observed=supervisor.snapshot(ctx,session,page)
        with pytest.raises(PermissionError):
            supervisor.login_open(ctx,session,page,'a'*64,LEASE,seconds=25)
        assert wire==[]
        opened=supervisor.login_open(ctx,session,page,observed['revision'],LEASE,seconds=25)
        assert opened['form']['action_url']==POST and len(wire)==1
        with pytest.raises(PermissionError):supervisor.snapshot(ctx,session,page)
        with pytest.raises(PermissionError):supervisor.screenshot(ctx,session,page)
        values=[dict(id=USER_FIELD,text=USER),dict(id=PASS_FIELD,text=PASSWORD)]
        with pytest.raises(PermissionError):
            supervisor.login_submit(ctx,session,LEASE,FORM_ID,PUBLIC_REVISION,values)
        assert len(wire)==1
        done=supervisor.login_submit(ctx,session,LEASE,FORM_ID,opened['revision'],values)
        assert done['document_text']=='The private response'
        assert [(row[0],row[2]['method']) for row in wire]==[(LOGIN,'GET'),(POST,'POST'),(WELCOME,'GET')]
        assert wire[1][2]['body']==urlencode(dict(username=USER,password=PASSWORD,csrf=CSRF)).encode('ascii')
        assert wire[1][2]['cookie']=='csrf='+CSRF
        assert wire[2][2]['cookie']=='csrf='+CSRF+'; session='+COOKIE
        with pytest.raises(PermissionError):
            supervisor.login_submit(ctx,session,LEASE,FORM_ID,opened['revision'],values)
        assert len(wire)==3
        assert supervisor.status(ctx,session)['state']=='running'
        supervisor.login_close(ctx,session,LEASE)
        assert supervisor.snapshot(ctx,session,page)==observed
        assert not supervisor._action_receipts and not supervisor._response_bytes
        assert worker.outgoing==[('GET',LOGIN),('POST',POST),('GET',WELCOME)]
        assert worker.operations.count('login_submit')==1
        assert worker.operations[-2:]==['login_close','snapshot']
        private=wire[1][2]['body']
        secret_values=[token.encode('ascii') for token in (USER,PASSWORD,CSRF,COOKIE,'The private response')]
        secret_values.extend((private,base64.b64encode(private),hashlib.sha256(private).hexdigest().encode('ascii')))
        for state_file in Path(tmp_path).rglob('*.json'):
            assert not any(secret in state_file.read_bytes() for secret in secret_values),state_file
    finally:
        assert supervisor.close(ctx,session)['cleanup_confirmed']
    assert not docker.exists and not capacity.active()
