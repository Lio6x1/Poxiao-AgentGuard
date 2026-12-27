"""Private first-party form flow, exercised only with synthetic HTTP responses."""
import time
from email.utils import formatdate

import pytest

from tests.test_browser_worker import PAGE, SESSION
from tests.test_project_ranges import context


SITE='https://example.org'
LOGIN=SITE+'/login'
POST=SITE+'/session'
RESULT=SITE+'/welcome'
FORM='application/x-www-form-urlencoded'
CLICK='click-'+'e'*24
BODY=b'username=synthetic&password=review-only&hidden_csrf=fixture-token'


class Response:
    def __init__(self,status=200,body=b'',headers=()):
        self.status=status
        self.body=body
        self.headers=list(headers)
        self.closed=False

    def read(self,size):
        value,self.body=self.body[:size],self.body[size:]
        return value

    def close(self):self.closed=True


def gateway(*,responses=(),addresses=('93.184.216.34',),stop=None,login=LOGIN):
    from agentguard.tools.browser_login_network import BrowserLoginNetwork, BrowserLoginScope
    ctx=context();seen=[];queue=list(responses)
    def transport(url,address,**kw):
        seen.append((url,address,kw))
        item=queue.pop(0)
        if isinstance(item,Exception):raise item
        return item
    scope=BrowserLoginScope(ctx,SESSION,PAGE,login,int(time.time())+60)
    return BrowserLoginNetwork(scope,transport=transport,resolver=lambda _:addresses,
                               stop_requested=stop),ctx,seen


def test_private_same_origin_form_with_cookie_and_single_redirect():
    initial=Response(body=b'<form></form>',headers=[
        ('Content-Type','text/html'),('Set-Cookie','csrf=private-one; Secure; HttpOnly; Path=/')])
    posted=Response(303,headers=[('Location','/welcome'),
        ('Set-Cookie','session=private-two; Secure; HttpOnly; Path=/')])
    welcome=Response(body=b'<p>Signed in</p>',headers=[('Content-Type','text/html')])
    service,ctx,seen=gateway(responses=[initial,posted,welcome])
    opened=service.open(ctx,PAGE)
    assert opened==dict(url=LOGIN,status=200,headers={'content-type':'text/html'},body=b'<form></form>')
    permit=service.allow_submit(ctx,PAGE,CLICK,post_url=POST)
    receipt=service.submit(ctx,PAGE,permit,POST,BODY,FORM)
    assert receipt==dict(url=POST,status=303,headers={'location':RESULT},body=b'')
    assert seen[1][2]['body']==BODY and seen[1][2]['cookie']=='csrf=private-one'
    with pytest.raises(PermissionError):service.follow(ctx,PAGE,SITE+'/unrelated')
    completed=service.follow(ctx,PAGE,RESULT)
    assert completed['body']==b'<p>Signed in</p>'
    assert seen[2][2]['cookie']=='csrf=private-one; session=private-two'
    assert all(response.closed for response in (initial,posted,welcome))
    with pytest.raises(PermissionError):service.submit(ctx,PAGE,permit,POST,BODY,FORM)
    with pytest.raises(PermissionError):service.follow(ctx,PAGE,RESULT)
    assert len(seen)==3
    service.close()


@pytest.mark.parametrize('body',[b'username=x&username=y',b'username=bad%0Afield',
    b'username=bad%ZZvalue',b'x='+b'a'*9000,b'password',b'%00=field',b''])
def test_refuses_invalid_form_and_forged_permit_before_any_post(body):
    service,ctx,seen=gateway(responses=[Response()])
    service.open(ctx,PAGE)
    permit=service.allow_submit(ctx,PAGE,CLICK,post_url=POST)
    with pytest.raises(PermissionError):
        service.submit(ctx,PAGE,object(),POST,BODY,FORM)
    with pytest.raises((PermissionError,ValueError)):
        service.submit(ctx,PAGE,permit,POST,body,FORM)
    assert len(seen)==1
    service.close()


@pytest.mark.parametrize('status,location',[
    (302,'https://other.example/welcome'),(302,'//other.example/welcome'),
    (307,'/welcome'),(308,'/welcome'),(303,'/welcome?token=private'),
])
def test_foreign_or_reposting_redirects_never_reach_network(status,location):
    service,ctx,seen=gateway(responses=[Response(),Response(status,headers=[('Location',location)])])
    service.open(ctx,PAGE)
    permit=service.allow_submit(ctx,PAGE,CLICK,post_url=POST)
    with pytest.raises((PermissionError,ValueError)):
        service.submit(ctx,PAGE,permit,POST,BODY,FORM)
    with pytest.raises(PermissionError):service.follow(ctx,PAGE,RESULT)
    assert len(seen)==2
    service.close()


def test_refuses_private_dns_and_does_not_forward_or_record_transport_error(monkeypatch):
    from agentguard.tools import browser_login_network as module

    service,ctx,seen=gateway(addresses=('93.184.216.34','127.0.0.1'))
    with pytest.raises(ValueError):service.open(ctx,PAGE)
    assert seen==[]
    service.close()

    service,ctx,seen=gateway(responses=[Response(),OSError('never include this synthetic password')])
    service.open(ctx,PAGE)
    permit=service.allow_submit(ctx,PAGE,CLICK,post_url=POST)
    with pytest.raises(ValueError) as error:
        service.submit(ctx,PAGE,permit,POST,BODY,FORM)
    assert 'synthetic password' not in str(error.value)
    assert error.value.__suppress_context__ is True
    with pytest.raises(PermissionError):service.submit(ctx,PAGE,permit,POST,BODY,FORM)
    assert len(seen)==2
    service.close()

    service,ctx,seen=gateway(responses=[Response()])
    expires=service.scope.expires_at
    monkeypatch.setattr(module.time,'time',lambda:expires+1)
    with pytest.raises(PermissionError):service.open(ctx,PAGE)
    assert seen==[]
    service.close()


def test_cancel_and_wrong_target_do_not_consume_or_transmit_another_login():
    cancelled=[False]
    service,ctx,seen=gateway(responses=[Response()],stop=lambda:cancelled[0])
    service.open(ctx,PAGE)
    with pytest.raises((ValueError,PermissionError)):
        service.allow_submit(ctx,PAGE,CLICK,post_url='https://other.example/session')
    permit=service.allow_submit(ctx,PAGE,CLICK,post_url=POST)
    with pytest.raises(PermissionError):service.submit(ctx,PAGE,permit,SITE+'/other',BODY,FORM)
    cancelled[0]=True
    with pytest.raises(PermissionError):service.submit(ctx,PAGE,permit,POST,BODY,FORM)
    assert len(seen)==1
    service.close()


def test_private_cookie_paths_and_expiry_remain_bounded(monkeypatch):
    from agentguard.tools import browser_login_network as module

    now=time.time()
    before=Response(headers=[
        ('Set-Cookie','default_scope=account-only; Secure'),
        ('Set-Cookie','expired=old; Secure; Path=/; Max-Age=1'),
        ('Set-Cookie','kept=current; Secure; Path=/; Expires='+formatdate(now+90,usegmt=True)),
        ('Set-Cookie','foreign=discard; Secure; Domain=example.org; Path=/'),
        ('Set-Cookie','insecure=discard; Path=/'),
    ])
    service,ctx,seen=gateway(login=SITE+'/account/login',responses=[before,Response()])
    try:
        service.open(ctx,PAGE)
        monkeypatch.setattr(module.time,'time',lambda:now+2)
        permit=service.allow_submit(ctx,PAGE,CLICK,post_url=POST)
        service.submit(ctx,PAGE,permit,POST,BODY,FORM)
        assert seen[-1][2]['cookie']=='kept=current'
    finally:service.close()


def test_login_cookie_is_not_sent_to_a_rotated_dns_address():
    addresses=['93.184.216.34']
    service,ctx,seen=gateway(addresses=addresses,responses=[Response(headers=[
        ('Set-Cookie','csrf=private-one; Secure; Path=/')])])
    try:
        service.open(ctx,PAGE)
        permit=service.allow_submit(ctx,PAGE,CLICK,post_url=POST)
        addresses[:]=['93.184.216.35']
        with pytest.raises((ValueError,PermissionError)):
            service.submit(ctx,PAGE,permit,POST,BODY,FORM)
        assert len(seen)==1
    finally:service.close()
