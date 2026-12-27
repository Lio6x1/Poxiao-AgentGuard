"""Original full-URL approval and network accounting, all offline."""
from dataclasses import replace
import base64
import hashlib
import time
import pytest
from tests.test_browser_contracts import scope
from tests.test_browser_worker import SESSION,PAGE
from tests.test_project_ranges import context
from tests.test_public_https import Response


CALL='call-'+'c'*24


def setup(*,responses=None,addresses=('93.184.216.34',),**scope_options):
    from agentguard.tools.browser_network import BrowserNetworkGateway, BrowserNetworkGrant
    from agentguard.tools.public_https import PublicHTTPSClient
    ctx=context();original=scope(ctx,**scope_options);seen=[];responses=list(responses or [Response(b'body')])
    def transport(url,address,**kw):seen.append((url,address,kw));return responses.pop(0)
    gateway=BrowserNetworkGateway(original,SESSION,client=PublicHTTPSClient(transport=transport,resolver=lambda _:addresses))
    grant=BrowserNetworkGrant(ctx,SESSION,PAGE,CALL,'https://example.com/a?exact=1','GET',original.expires_at,'d'*64)
    return gateway,ctx,grant,seen


def request(**changes):
    value=dict(page_id=PAGE,url='https://example.com/a?exact=1',method='GET',resource_type='document',
        body_base64='',request_id='net-'+'e'*24,scope_digest=context().scope_digest,cause_call_id=CALL)
    value.update(changes);return value


def test_gateway_returns_only_complete_original_response_and_charges_actual_bytes():
    gateway,ctx,grant,seen=setup();reply=gateway.fetch(ctx,request(),grant)
    assert reply['body_sha256']==hashlib.sha256(b'body').hexdigest() and reply['url']==grant.url
    assert gateway.usage=={'requests':1,'bytes':4} and len(seen)==1


@pytest.mark.parametrize('change',[{'url':'https://example.com/a?exact=private'}, {'method':'HEAD'},
    {'page_id':'page-'+'f'*24},{'scope_digest':'f'*64},{'cause_call_id':'call-'+'f'*24},
    {'body_base64':'c2VjcmV0'},{'extra':'authority'}])
def test_origin_alone_or_changed_call_does_not_authorize_full_request(change):
    gateway,ctx,grant,seen=setup()
    with pytest.raises((ValueError,PermissionError)):gateway.fetch(ctx,request(**change),grant)
    assert not seen and gateway.usage['requests']==0


def test_plain_json_grant_and_other_task_are_not_live_authority():
    gateway,ctx,grant,seen=setup()
    with pytest.raises(PermissionError):gateway.fetch(ctx,request(),vars(grant))
    with pytest.raises(PermissionError):gateway.fetch(context('other'),request(),grant)
    with pytest.raises(PermissionError):gateway.fetch(ctx,request(),replace(grant,session_id='browser-'+'f'*24))
    assert not seen


def test_reused_network_id_is_not_sent_again_and_budget_is_not_refunded_on_dns_failure():
    gateway,ctx,grant,seen=setup(addresses=('127.0.0.1',),request_limit=1)
    with pytest.raises(ValueError):gateway.fetch(ctx,request(),grant)
    assert gateway.usage['requests']==1 and not seen
    with pytest.raises(PermissionError):gateway.fetch(ctx,request(),grant)
    with pytest.raises(PermissionError):gateway.fetch(ctx,request(request_id='net-'+'f'*24),grant)


def test_actual_over_budget_bytes_and_failed_partial_response_remain_charged():
    gateway,ctx,grant,seen=setup(byte_limit=3)
    with pytest.raises(PermissionError):gateway.fetch(ctx,request(),grant)
    assert gateway.usage=={'requests':1,'bytes':4} and len(seen)==1


def test_redirect_requires_a_new_exact_original_grant_and_dns_check():
    gateway,ctx,grant,seen=setup(responses=[Response(b'',302,{'Location':'https://other.example/'})])
    result=gateway.fetch(ctx,request(),grant);assert result['status']==302 and len(seen)==1
    with pytest.raises(PermissionError):gateway.fetch(ctx,request(url='https://other.example/',request_id='net-'+'f'*24),grant)
    assert len(seen)==1


def test_cancelled_or_expired_gateway_does_not_send_and_never_reopens(monkeypatch):
    gateway,ctx,grant,seen=setup();gateway.close()
    with pytest.raises(PermissionError):gateway.fetch(ctx,request(),grant)
    assert not seen
    gateway,ctx,grant,seen=setup()
    import agentguard.tools.browser_network as module
    monkeypatch.setattr(module.time,'time',lambda:grant.expires_at+1)
    with pytest.raises(PermissionError):gateway.fetch(ctx,request(),grant)
    assert not seen


def post_setup(*,body=b'name=literal',content_type='application/x-www-form-urlencoded',**options):
    gateway,ctx,grant,seen=setup(methods=('GET','HEAD','POST'),**options)
    grant=replace(grant,method='POST',body_sha256=hashlib.sha256(body).hexdigest(),body_size=len(body),content_type=content_type)
    req=request(method='POST',body_base64=base64.b64encode(body).decode('ascii'),content_type=content_type,request_version=2)
    return gateway,ctx,grant,seen,req


def test_exact_post_body_type_and_actual_cause_consume_one_original_grant():
    gateway,ctx,grant,seen,req=post_setup()
    result=gateway.fetch(ctx,req,grant)
    assert result['body_sha256']==hashlib.sha256(b'body').hexdigest()
    assert seen[0][2]['body']==b'name=literal' and seen[0][2]['content_type']=='application/x-www-form-urlencoded'
    assert gateway.usage=={'requests':1,'bytes':len(b'name=literal')+4}
    with pytest.raises(PermissionError):gateway.fetch(ctx,request(**dict(req,request_id='net-'+'f'*24)),grant)
    assert len(seen)==1


@pytest.mark.parametrize('change',[{'body_base64':'c2VjcmV0'}, {'content_type':'text/plain'},
    {'method':'GET'}, {'cause_call_id':'call-'+'f'*24}, {'url':'https://example.com/a?exact=2'},
    {'request_version':1}, {'Cookie':'secret'}, {'body_base64':'!!!'}])
def test_post_exact_binding_changes_are_refused_before_any_network_dispatch(change):
    gateway,ctx,grant,seen,req=post_setup();req.update(change)
    with pytest.raises((ValueError,PermissionError)):gateway.fetch(ctx,req,grant)
    assert not seen and gateway.usage=={'requests':0,'bytes':0}


def test_post_request_bytes_share_session_budget_and_remain_charged_on_dns_failure():
    gateway,ctx,grant,seen,req=post_setup(body=b'1234',byte_limit=3)
    with pytest.raises(PermissionError):gateway.fetch(ctx,req,grant)
    assert not seen and gateway.usage=={'requests':1,'bytes':4}
    gateway,ctx,grant,seen,req=post_setup(body=b'1234',addresses=('127.0.0.1',))
    with pytest.raises(ValueError):gateway.fetch(ctx,req,grant)
    assert not seen and gateway.usage=={'requests':1,'bytes':4}


def test_post_outgoing_and_response_bytes_count_together_without_budget_refund():
    gateway,ctx,grant,seen,req=post_setup(body=b'1234',byte_limit=7)
    with pytest.raises(PermissionError):gateway.fetch(ctx,req,grant)
    assert len(seen)==1 and gateway.usage=={'requests':1,'bytes':8}


def test_gateway_allows_five_mib_file_with_small_exact_multipart_overhead():
    body=b'--fixed\r\n'+b'x'*(5*1024**2)+b'\r\n--fixed--\r\n'
    gateway,ctx,grant,seen,req=post_setup(body=body,content_type='multipart/form-data; boundary=fixed')
    gateway.fetch(ctx,req,grant)
    assert seen[0][2]['body']==body and gateway.usage=={'requests':1,'bytes':len(body)+4}


def test_gateway_rejects_even_multipart_grant_larger_than_file_plus_64k():
    with pytest.raises(ValueError):post_setup(body=b'x'*(5*1024**2+64*1024+1),content_type='multipart/form-data; boundary=fixed')
