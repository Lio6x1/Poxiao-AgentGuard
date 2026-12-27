"""HTTPS MCP uses fixed authorized POSTs, bounded replies and no ambient keys."""
import hashlib
import json
import pytest
from agentguard.core.transport import PROTOCOL_VERSION


class Sender:
    def __init__(self):self.calls=[];self.session='host-session-opaque';self.fail=False;self.redirect=False;self.callback=False;self.capabilities={'tools':{}}
    def __call__(self,url,body,headers,stop):
        request=json.loads(body);self.calls.append((url,request,dict(headers)))
        if self.fail:raise OSError('Lost one reply; do not reconnect.')
        if 'id' not in request:status=202;raw=b''
        else:
            result=dict(protocolVersion=PROTOCOL_VERSION,capabilities=self.capabilities,serverInfo={'name':'owned','version':'1'}) if request['method']=='initialize' else {'tools':[]}
            reply=dict(jsonrpc='2.0',id=request['id'],result=result)
            if self.callback:reply=dict(jsonrpc='2.0',id='server-request',method='sampling/createMessage',params={})
            status=200;raw=json.dumps(reply).encode()
        return dict(url=url,status=302 if self.redirect else status,headers={'content-type':'application/json','mcp-session-id':self.session},
            body=raw,sha256=hashlib.sha256(raw).hexdigest())


def test_https_initialization_session_headers_and_explicit_send_authorization():
    from agentguard.tools.mcp_https import MCPHTTPSChannel
    sender=Sender();approvals=[]
    channel=MCPHTTPSChannel('https://example.org/mcp',authorize=lambda p:approvals.append(p) or True,sender=sender)
    try:
        assert channel.request('tools/list',{})=={'tools':[]}
        assert [p['method'] for _,p,_ in sender.calls]==['initialize','notifications/initialized','tools/list']
        assert len(approvals)==3 and all(p['endpoint']=='https://example.org/mcp' for p in approvals)
        assert sender.calls[0][2]['Accept']=='application/json, text/event-stream'
        assert sender.calls[1][2]['MCP-Protocol-Version']==PROTOCOL_VERSION
        assert sender.calls[2][2]['MCP-Session-Id']=='host-session-opaque'
        assert 'host-session-opaque' not in channel.identity and len(channel.identity)==64
        assert 'Authorization' not in str(sender.calls) and 'Cookie' not in str(sender.calls)
    finally:channel.close()


def test_unapproved_connection_or_credentials_never_send():
    from agentguard.tools.mcp_https import MCPHTTPSChannel
    sender=Sender()
    with pytest.raises(PermissionError):MCPHTTPSChannel('https://example.org/mcp',authorize=lambda _:False,sender=sender)
    assert sender.calls==[]
    with pytest.raises((PermissionError,ValueError)):MCPHTTPSChannel('https://example.org/mcp',authorize=lambda _:True,sender=sender,credential_ref='missing-adapter')
    assert sender.calls==[]


@pytest.mark.parametrize('endpoint',['http://example.org/mcp','https://user:secret@example.org/mcp','https://example.org/mcp?key=secret'])
def test_endpoint_cannot_embed_credentials_or_change_transport(endpoint):
    from agentguard.tools.mcp_https import MCPHTTPSChannel
    sender=Sender()
    with pytest.raises(ValueError):MCPHTTPSChannel(endpoint,authorize=lambda _:True,sender=sender)
    assert sender.calls==[]


def test_lost_reply_and_redirect_do_not_retry_or_reconnect():
    from agentguard.tools.mcp_https import MCPHTTPSChannel
    for failure in ('fail','redirect','callback'):
        sender=Sender();channel=MCPHTTPSChannel('https://example.org/mcp',authorize=lambda _:True,sender=sender)
        setattr(sender,failure,True)
        with pytest.raises(ValueError):channel.request('tools/call',{'name':'read','arguments':{}})
        count=len(sender.calls)
        with pytest.raises(ValueError):channel.request('tools/call',{'name':'read','arguments':{}})
        assert len(sender.calls)==count
        channel.close()


def test_rotated_server_session_and_unsupported_callbacks_refuse_further_dispatch():
    from agentguard.tools.mcp_https import MCPHTTPSChannel
    sender=Sender();channel=MCPHTTPSChannel('https://example.org/mcp',authorize=lambda _:True,sender=sender)
    with pytest.raises(ValueError):channel.request('roots/list',{})
    assert len(sender.calls)==2
    sender.session='rotated-without-new-approval'
    with pytest.raises(ValueError):channel.request('tools/list',{})
    assert channel.catalog_changed
    channel.close()


def test_mcp_transport_header_allowlist_precedes_socket_creation():
    from agentguard.tools.public_https import _transport
    with pytest.raises(ValueError):_transport('https://example.org/mcp','93.184.216.34',method='POST',timeout=1,max_bytes=1024,
        body=b'{}',content_type='application/json',request_headers={'Authorization':'never-accept-arbitrary-secret'})


def test_server_without_tools_capability_is_not_silently_used_for_tools():
    from agentguard.tools.mcp_https import MCPHTTPSChannel
    sender=Sender();sender.capabilities={}
    with pytest.raises(ValueError):MCPHTTPSChannel('https://example.org/mcp',authorize=lambda _:True,sender=sender)
    assert len(sender.calls)==1
