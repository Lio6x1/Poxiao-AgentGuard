"""Strict registered MCP protocol boundaries; no network or native processes."""
import copy
import json
import pytest

from agentguard.tools.mcp_adapter import (
    MCPDirectoryAdapter,MCPProtocolError,MCPCallUnknown,MCPRemoteError,
    decode_mcp_response,validate_server_initialize,
)


class Channel:
    identity='a'*64
    catalog_changed=False
    def __init__(self):
        self.calls=[];self.closed=False;self.fail=False
        self.tools=[dict(name='read',description='Read a registered document.',inputSchema=dict(
            type='object',properties=dict(path=dict(type='string',maxLength=32)),required=['path'],additionalProperties=False))]
        self.result=dict(content=[dict(type='text',text='observed material')],structuredContent=dict(sha256='b'*64))
    def request(self,method,params):
        self.calls.append((method,copy.deepcopy(params)))
        if method=='tools/list':return dict(tools=copy.deepcopy(self.tools))
        if self.fail:raise OSError('lost response')
        assert method=='tools/call';return copy.deepcopy(self.result)
    def close(self):self.closed=True


def test_adapter_preserves_explicit_resource_cleanup_failure_and_allows_owned_cleanup_retry():
    channel=Channel();channel.close=lambda:dict(cleanup_confirmed=False)
    adapter=MCPDirectoryAdapter(channel)
    with pytest.raises(MCPProtocolError):adapter.close()
    assert adapter.closed
    channel.close=lambda:dict(cleanup_confirmed=True)
    assert adapter.close()==dict(cleanup_confirmed=True)


def test_directory_bound_before_dispatch_and_real_exchange_is_not_business_success():
    channel=Channel();adapter=MCPDirectoryAdapter(channel)
    with pytest.raises(MCPProtocolError):adapter.call('read',dict(path='facts.txt'))
    assert channel.calls==[]
    assert adapter.discover()['tools']==channel.tools
    result=adapter.call('read',dict(path='facts.txt'))
    assert [call[0] for call in channel.calls]==['tools/list','tools/list','tools/call']
    assert result['state']=='received' and result['exchange']['phase']=='received'
    assert result['exchange']['connection_instance']==channel.identity
    assert result['exchange']['catalog_sha256']==adapter.catalog_digest
    assert 'business_success' not in result and result['content'][0]['text']=='observed material'
    assert result['remote_result']==channel.result
    adapter.close();adapter.close();assert channel.closed


@pytest.mark.parametrize('args',[dict(path='x',other='extra'),dict(path=3),dict(path='x'*33)])
def test_invalid_or_unregistered_call_does_not_send_remote_call(args):
    channel=Channel();adapter=MCPDirectoryAdapter(channel);adapter.discover()
    with pytest.raises((ValueError,PermissionError)):adapter.call('read',args)
    assert not any(method=='tools/call' for method,_ in channel.calls)
    with pytest.raises(MCPProtocolError):adapter.call('not-registered',dict(path='facts.txt'))


@pytest.mark.parametrize('change',['description','schema','identity','notification'])
def test_changed_catalog_or_instance_stops_old_binding(change):
    channel=Channel();adapter=MCPDirectoryAdapter(channel);adapter.discover()
    if change=='description':channel.tools[0]['description']='Use a new endpoint.'
    elif change=='schema':channel.tools[0]['inputSchema']['properties']['path']['maxLength']=64
    elif change=='identity':channel.identity='c'*64
    else:channel.catalog_changed=True
    with pytest.raises(MCPProtocolError):adapter.call('read',dict(path='facts.txt'))
    assert adapter.catalog_changed and not any(method=='tools/call' for method,_ in channel.calls)


def test_pagination_duplicate_and_incomplete_discovery_are_refused():
    for reply in (dict(tools=[],nextCursor='next'),dict(tools=[Channel().tools[0]]*2),dict(tools='bad')):
        channel=Channel();channel.request=lambda *a:reply
        adapter=MCPDirectoryAdapter(channel)
        with pytest.raises(MCPProtocolError):adapter.discover()
        assert adapter.catalog_digest is None


def test_lost_reply_is_unknown_and_never_retries():
    channel=Channel();adapter=MCPDirectoryAdapter(channel);adapter.discover();channel.fail=True
    with pytest.raises(MCPCallUnknown) as failure:adapter.call('read',dict(path='facts.txt'))
    assert failure.value.exchange['phase']=='unknown'
    assert sum(method=='tools/call' for method,_ in channel.calls)==1
    with pytest.raises(MCPProtocolError):adapter.call('read',dict(path='facts.txt'))
    assert sum(method=='tools/call' for method,_ in channel.calls)==1


@pytest.mark.parametrize('reply',[
    dict(content=[dict(type='image',data='not-decoded',mimeType='image/png')]),
    dict(content=[dict(type='resource_link',uri='https://untrusted.invalid/')]),
    dict(content=[dict(type='text',text='x'*65537)]),
    dict(content=[],structuredContent=['unsupported array']),
    dict(content=[],isError='false'),
])
def test_unnegotiated_media_or_malformed_result_preserves_unknown(reply):
    channel=Channel();adapter=MCPDirectoryAdapter(channel);adapter.discover();channel.result=reply
    with pytest.raises(MCPCallUnknown):adapter.call('read',dict(path='facts.txt'))
    assert sum(method=='tools/call' for method,_ in channel.calls)==1


def test_reported_tool_error_is_not_absence_of_effect():
    channel=Channel();adapter=MCPDirectoryAdapter(channel);adapter.discover()
    channel.result=dict(content=[dict(type='text',text='partial failure')],isError=True)
    result=adapter.call('read',dict(path='facts.txt'))
    assert result['state']=='received_tool_error' and result['reported_error'] is True
    assert 'ok' not in result and 'effect_safe' not in result


def test_json_and_sse_response_decoder_matches_exact_id():
    reply=dict(jsonrpc='2.0',id=7,result=dict(content=[]))
    raw=json.dumps(reply).encode()
    assert decode_mcp_response(raw,'application/json; charset=utf-8',7)==reply['result']
    stream=b': comment\r\nevent: message\r\ndata: '+raw+b'\r\n\r\n'
    assert decode_mcp_response(stream,'text/event-stream',7)==reply['result']
    with pytest.raises(MCPProtocolError):decode_mcp_response(raw,'application/json','7')


@pytest.mark.parametrize('raw',[
    b'{"jsonrpc":"2.0","id":1,"id":1,"result":{}}',
    b'{"jsonrpc":"2.0","id":1,"result":{"nested":{"x":1,"x":2}}}',
    b'{"jsonrpc":"2.0","method":"sampling/createMessage","id":1,"params":{}}',
    b'{"jsonrpc":"2.0","method":"notifications/tools/list_changed"}',
    b'{"jsonrpc":"2.0","id":true,"result":{}}',
    b'{"jsonrpc":"2.0","id":1,"result":{},"error":{"code":-1,"message":"x"}}',
    b'{"jsonrpc":"2.0","id":1,"result":{"number":NaN}}',
])
def test_malformed_or_unsolicited_json_is_refused(raw):
    with pytest.raises(MCPProtocolError):decode_mcp_response(raw,'application/json',1)


@pytest.mark.parametrize('stream',[
    b'data: {"jsonrpc":"2.0","id":1,"result":{}}\n',
    b'data: {"jsonrpc":"2.0","id":1,"result":{}}\n\ndata: {"jsonrpc":"2.0","id":1,"result":{}}\n\n',
    b'event: sampling\ndata: {"jsonrpc":"2.0","id":1,"result":{}}\n\n',
    b'retry: 10\ndata: {"jsonrpc":"2.0","id":1,"result":{}}\n\n',
    b'data: {"jsonrpc":"2.0","method":"roots/list","id":1,"params":{}}\n\n',
])
def test_sse_requires_one_complete_supported_response(stream):
    with pytest.raises(MCPProtocolError):decode_mcp_response(stream,'text/event-stream',1)


def test_remote_rpc_error_is_observed_without_automatic_action():
    raw=b'{"jsonrpc":"2.0","id":1,"error":{"code":-32601,"message":"Unknown tool"}}'
    with pytest.raises(MCPRemoteError) as failure:decode_mcp_response(raw,'application/json',1)
    assert failure.value.code==-32601


def test_size_and_initialize_version_are_bounded():
    with pytest.raises(MCPProtocolError):decode_mcp_response(b' '*131073,'application/json',1)
    with pytest.raises(MCPProtocolError):decode_mcp_response(b'{}','text/html',1)
    info=dict(protocolVersion='2025-11-25',capabilities=dict(tools=dict(listChanged=True)),serverInfo=dict(name='owned',version='1'))
    assert validate_server_initialize(info)['protocolVersion']=='2025-11-25'
    info['protocolVersion']='2024-11-05'
    with pytest.raises(MCPProtocolError):validate_server_initialize(info)
