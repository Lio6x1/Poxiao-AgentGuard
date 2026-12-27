"""Bounded raw HTTPS tests, without public DNS, network or credentials."""
import io
import pytest


class Response:
    def __init__(self,body=b'body',status=200,headers=None):
        self.body=io.BytesIO(body);self.status=status
        self.headers=headers or {'Content-Type':'text/plain'};self.closed=False
    def read(self,size):return self.body.read(size)
    def close(self):self.closed=True;self.body.close()


def client(response=None,addresses=('93.184.216.34',)):
    from agentguard.tools.public_https import PublicHTTPSClient
    seen=[];response=response or Response()
    def transport(url,address,**kw):seen.append((url,address,kw));return response
    return PublicHTTPSClient(transport=transport,resolver=lambda host:addresses),seen,response


@pytest.mark.parametrize('method',['GET','HEAD'])
def test_raw_client_preserves_method_and_pins_checked_address(method):
    reader,seen,response=client(Response(b'' if method=='HEAD' else b'body'))
    result=reader.fetch('https://example.com/a?q=literal',method=method)
    assert result['body']==(b'' if method=='HEAD' else b'body') and result['status']==200
    assert seen[0][1]=='93.184.216.34' and seen[0][2]['method']==method and response.closed


@pytest.mark.parametrize('address',['127.0.0.1','169.254.169.254','::1','::ffff:127.0.0.1','224.0.0.1','10.0.0.1'])
def test_every_dns_answer_must_be_public_before_any_connect(address):
    reader,seen,_=client(addresses=('93.184.216.34',address))
    with pytest.raises(ValueError):reader.fetch('https://example.com/')
    assert not seen


def test_raw_transport_does_not_follow_redirect_or_expand_scope():
    reader,seen,response=client(Response(b'',302,{'Location':'https://other.example/private'}))
    result=reader.fetch('https://example.com/')
    assert result['status']==302 and len(seen)==1 and response.closed


@pytest.mark.parametrize('url',['http://example.com','file:///private','https://u:p@example.com/',
    'https://example.com:444/','https://example.com/a\r\nX:1','https://example.com/#secret','https://example.com\\@evil.test/'])
def test_bad_url_is_refused_before_dns_or_transport(url):
    reader,seen,_=client()
    with pytest.raises(ValueError):reader.fetch(url)
    assert not seen


def test_actual_received_bytes_stay_charged_when_response_is_oversize():
    reader,seen,response=client(Response(b'123456'));charges=[]
    with pytest.raises(ValueError):reader.fetch('https://example.com/',max_bytes=5,account_bytes=charges.append)
    assert sum(charges)==6 and response.closed


def test_encoded_or_oversize_headers_are_not_silently_decoded_or_forwarded():
    for headers in ({'Content-Encoding':'gzip'},{'X-Large':'x'*17000}):
        reader,_,response=client(Response(b'body',headers=headers))
        with pytest.raises(ValueError):reader.fetch('https://example.com/')
        assert response.closed


def test_request_method_is_closed_and_response_headers_drop_ambient_credentials():
    reader,seen,_=client(Response(headers={'Content-Type':'text/plain','Set-Cookie':'secret=value','Connection':'close'}))
    for method in ('DELETE','get',None):
        with pytest.raises(ValueError):reader.fetch('https://example.com/',method=method)
    assert not seen
    result=reader.fetch('https://example.com/')
    assert result['headers']=={'content-type':'text/plain'}


def test_default_transport_preserves_head_and_only_fixed_public_headers(monkeypatch):
    import agentguard.tools.public_https as module
    from unittest.mock import MagicMock
    connection=MagicMock();connection.sock=None;connection.getresponse.return_value=MagicMock(status=200)
    monkeypatch.setattr(module,'PinnedHTTPSConnection',lambda *a,**kw:connection)
    response=module._transport('https://example.com/a?q=1','93.184.216.34',method='HEAD',timeout=2,max_bytes=10)
    try:
        args,kwargs=connection.request.call_args
        assert args==('HEAD','/a?q=1')
        assert set(kwargs['headers'])=={'Accept','Accept-Encoding','User-Agent','Connection'}
    finally:response.close()


def test_exact_post_keeps_original_body_and_content_type_on_pinned_transport():
    reader,seen,response=client()
    result=reader.fetch('https://example.com/submit?exact=1',method='POST',body=b'name=literal%26value',content_type='application/x-www-form-urlencoded')
    assert result['body']==b'body' and response.closed
    assert seen[0][1]=='93.184.216.34'
    assert seen[0][2]['body']==b'name=literal%26value'
    assert seen[0][2]['content_type']=='application/x-www-form-urlencoded'


@pytest.mark.parametrize('changes',[{'body':b'x'*(5*1024**2+1)}, {'body':'text'},
    {'content_type':''}, {'content_type':'text/plain\r\nCookie: stolen'}, {'method':'GET'}, {'method':'HEAD'}])
def test_body_or_content_type_outside_closed_request_contract_never_reaches_dns(changes):
    reader,seen,_=client();options=dict(method='POST',body=b'original',content_type='text/plain');options.update(changes)
    with pytest.raises(ValueError):reader.fetch('https://example.com/submit',**options)
    assert not seen


def test_default_post_transport_emits_only_exact_body_and_fixed_headers(monkeypatch):
    import agentguard.tools.public_https as module
    from unittest.mock import MagicMock
    monkeypatch.setenv('HTTP_PROXY','http://private.invalid');monkeypatch.setenv('HTTPS_PROXY','http://private.invalid')
    connection=MagicMock();connection.sock=None;connection.getresponse.return_value=MagicMock(status=200)
    monkeypatch.setattr(module,'PinnedHTTPSConnection',lambda *a,**kw:connection)
    response=module._transport('https://example.com/submit','93.184.216.34',method='POST',body=b'abc',content_type='text/plain',timeout=2,max_bytes=10)
    try:
        args,kwargs=connection.request.call_args
        assert args==('POST','/submit') and kwargs['body']==b'abc'
        assert kwargs['headers']=={'Accept':'*/*','Accept-Encoding':'identity','User-Agent':'AgentGuard-PublicGateway/1.0',
            'Connection':'close','Content-Type':'text/plain','Content-Length':'3'}
    finally:response.close()


def test_full_size_attachment_fits_bounded_multipart_overhead_without_expanding_response_cap():
    reader,seen,_=client();body=b'--fixed\r\n'+b'x'*(5*1024**2)+b'\r\n--fixed--\r\n'
    reader.fetch('https://example.com/upload',method='POST',body=body,content_type='multipart/form-data; boundary=fixed')
    assert seen[0][2]['body']==body and seen[0][2]['max_bytes']==5*1024**2


def test_multipart_overhead_above_64k_is_refused_before_any_transport():
    reader,seen,_=client()
    with pytest.raises(ValueError):reader.fetch('https://example.com/upload',method='POST',body=b'x'*(5*1024**2+64*1024+1),content_type='multipart/form-data; boundary=fixed')
    assert not seen


def test_remote_response_cannot_forge_trusted_agentguard_policy_headers():
    reader,_,response=client(Response(headers={'Content-Type':'text/plain','X-AgentGuard-Policy-Blocked':'1','x-agentguard-untrusted':'forged'}))
    result=reader.fetch('https://example.com/')
    assert result['headers']=={'content-type':'text/plain'} and response.closed
