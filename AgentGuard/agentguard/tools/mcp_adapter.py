"""Bounded MCP protocol over a host-registered, already initialized channel.

No process, socket, credentials, grants or callbacks are created here. This is
an internal transport adapter: callers must dispatch it only inside the original
Guard executor and independently observe any claimed business effect.
"""
from __future__ import annotations

import copy
import json
import secrets
import threading

from agentguard.agent.contracts import sha
from agentguard.agent.mcp import _directory
from agentguard.agent.storage import digest,encoded
from agentguard.agent.tools import validate_value
from agentguard.core.transport import PROTOCOL_VERSION,TransportError,_initialize_result

MAX_FRAME=128*1024
MAX_TEXT=64*1024


class MCPProtocolError(ValueError):
    pass


class MCPRemoteError(MCPProtocolError):
    def __init__(self,code,message):
        self.code,self.message=code,message
        super().__init__('The MCP server returned a JSON-RPC error ('+str(code)+').')


class MCPCallUnknown(MCPProtocolError):
    def __init__(self,exchange):
        self.exchange=copy.deepcopy(exchange)
        super().__init__('The MCP call was attempted but its complete reply is unconfirmed; do not replay.')


def _bounded_json(value,*,maximum=MAX_FRAME,depth=0):
    if depth>24:raise MCPProtocolError('MCP JSON nesting exceeds its bound.')
    if type(value) is dict:
        if len(value)>1024 or any(type(key) is not str for key in value):raise MCPProtocolError('MCP JSON object bound.')
        for item in value.values():_bounded_json(item,maximum=maximum,depth=depth+1)
    elif type(value) is list:
        if len(value)>1024:raise MCPProtocolError('MCP JSON array bound.')
        for item in value:_bounded_json(item,maximum=maximum,depth=depth+1)
    elif type(value) not in (str,int,float,bool,type(None)):
        raise MCPProtocolError('Only plain MCP JSON values are supported.')
    if depth==0:
        try:raw=encoded(value)
        except (ValueError,TypeError,OverflowError,RecursionError) as error:raise MCPProtocolError('Invalid MCP JSON values.') from error
        if len(raw)>maximum:raise MCPProtocolError('MCP JSON byte capacity exceeded.')
    return value


def _unique(pairs):
    result={}
    for key,value in pairs:
        if key in result:raise MCPProtocolError('Duplicate MCP JSON fields are refused.')
        result[key]=value
    return result


def _json(text):
    try:
        value=json.loads(text,object_pairs_hook=_unique,
            parse_constant=lambda value:(_ for _ in ()).throw(MCPProtocolError('Non-finite MCP JSON value.')))
        return _bounded_json(value)
    except (UnicodeError,ValueError,TypeError,RecursionError) as error:
        if isinstance(error,MCPProtocolError):raise
        raise MCPProtocolError('A complete bounded MCP JSON document is required.') from error


def _response(value,expected_id):
    if (type(value) is not dict or set(value)-{'jsonrpc','id','result','error'} or value.get('jsonrpc')!='2.0'
            or type(value.get('id')) is not type(expected_id) or value.get('id')!=expected_id
            or ('result' in value)==('error' in value)):
        raise MCPProtocolError('One matching JSON-RPC response is required; server requests and callbacks are not negotiated.')
    if 'error' in value:
        error=value['error']
        if (type(error) is not dict or set(error)-{'code','message','data'} or type(error.get('code')) is not int
                or type(error.get('message')) is not str or len(error['message'].encode())>4096):
            raise MCPProtocolError('Bounded JSON-RPC error required.')
        raise MCPRemoteError(error['code'],error['message'])
    if type(value['result']) is not dict:raise MCPProtocolError('MCP method result must be a JSON object.')
    return value['result']


def decode_mcp_response(raw,content_type,expected_id):
    """Decode exactly one JSON/SSE response. No notifications or callbacks run.

    HTTP status, session/version headers and TLS/destination authorization remain
    the registered channel's responsibility. Event IDs do not enable resumption
    or automatic retries here.
    """
    if (type(raw) is not bytes or len(raw)>MAX_FRAME or not raw or type(content_type) is not str
            or len(content_type)>256 or type(expected_id) not in (int,str)
            or type(expected_id) is str and (not expected_id or len(expected_id)>128)):
        raise MCPProtocolError('Bounded MCP body, content type and exact request ID required.')
    try:text=raw.decode('utf-8')
    except UnicodeError as error:raise MCPProtocolError('MCP uses strict UTF-8.') from error
    mime=content_type.split(';',1)[0].strip().lower()
    if mime=='application/json':return _response(_json(text),expected_id)
    if mime!='text/event-stream':raise MCPProtocolError('Only JSON or SSE MCP responses are supported.')
    if text.startswith('\ufeff'):raise MCPProtocolError('Ambiguous SSE byte-order marker refused.')
    text=text.replace('\r\n','\n').replace('\r','\n')
    if not text.endswith('\n'):raise MCPProtocolError('An SSE frame must end in a complete line.')
    # split's final sentinel is not an actual blank line. Dispatching it would
    # accept a data line with only one newline as a completed SSE event.
    lines=text.split('\n')[:-1]
    if len(lines)>4096:raise MCPProtocolError('MCP SSE line count exceeded.')
    data=[];fields=set();messages=[]
    for line in lines:
        if not line:
            if data:
                messages.append(_json('\n'.join(data)))
                if len(messages)>1:raise MCPProtocolError('Multiple MCP stream messages are not negotiated.')
            elif fields:raise MCPProtocolError('Incomplete MCP SSE event.')
            data=[];fields=set();continue
        if line.startswith(':'):continue
        key,separator,value=line.partition(':')
        if not separator or key not in {'data','event','id'}:raise MCPProtocolError('Unsupported MCP SSE field.')
        if value.startswith(' '):value=value[1:]
        if key=='data':data.append(value);continue
        if key in fields:raise MCPProtocolError('Duplicate MCP SSE metadata field.')
        fields.add(key)
        if key=='event' and value not in {'','message'}:raise MCPProtocolError('Unsupported MCP SSE event type.')
        if key=='id' and ('\x00' in value or len(value.encode())>512):raise MCPProtocolError('Bounded MCP SSE event ID required.')
    if data or fields or len(messages)!=1:raise MCPProtocolError('One complete terminated MCP SSE response is required.')
    return _response(messages[0],expected_id)


def validate_server_initialize(value):
    _bounded_json(value)
    try:_initialize_result(value)
    except (ValueError,TypeError,KeyError,TransportError) as error:raise MCPProtocolError('Unsupported MCP initialize response.') from error
    if value.get('protocolVersion')!=PROTOCOL_VERSION:raise MCPProtocolError('Unsupported MCP protocol version.')
    return copy.deepcopy(value)


def _tool_result(value):
    _bounded_json(value)
    if (type(value) is not dict or set(value)-{'content','structuredContent','isError'}
            or type(value.get('content')) is not list or len(value['content'])>32
            or 'isError' in value and type(value['isError']) is not bool
            or 'structuredContent' in value and type(value['structuredContent']) is not dict):
        raise MCPProtocolError('Bounded text/structured MCP tool result required.')
    size=0
    for row in value['content']:
        if type(row) is not dict or set(row)!={'type','text'} or row['type']!='text' or type(row['text']) is not str:
            raise MCPProtocolError('Embedded media, resource links and callbacks are not negotiated.')
        size+=len(row['text'].encode())
        if size>MAX_TEXT:raise MCPProtocolError('MCP text projection exceeds its bound.')
    if 'structuredContent' in value:_bounded_json(value['structuredContent'],maximum=MAX_TEXT)
    return copy.deepcopy(value)


class MCPDirectoryAdapter:
    """Host-private channel adapter; its metadata is not an execution grant."""
    def __init__(self,channel):
        if not callable(getattr(channel,'request',None)) or not callable(getattr(channel,'close',None)):
            raise ValueError('A host-registered initialized MCP channel is required.')
        sha(channel.identity)
        self.channel=channel;self._identity=channel.identity;self._catalog=None;self.catalog_digest=None
        self.catalog_changed=False;self.closed=False;self._lock=threading.RLock()
        self._cleanup_done=False;self._cleanup_result=None

    @property
    def identity(self):return self.channel.identity

    def _check(self):
        if self.closed or self.catalog_changed:raise MCPProtocolError('This MCP adapter requires a new registered connection.')
        if self.channel.identity!=self._identity or getattr(self.channel,'catalog_changed',False):
            self.catalog_changed=True;raise MCPProtocolError('MCP connection instance or directory changed.')

    def discover(self):
        with self._lock:
            self._check()
            try:tools=_directory(self.channel.request('tools/list',{}))
            except Exception as error:
                self.catalog_changed=True
                if isinstance(error,MCPProtocolError):raise
                raise MCPProtocolError('MCP directory discovery did not produce a complete bounded directory.') from error
            self._check();current=digest(tools)
            if self.catalog_digest is not None and current!=self.catalog_digest:
                self.catalog_changed=True;raise MCPProtocolError('MCP directory changed after its first discovery.')
            self._catalog=copy.deepcopy(tools);self.catalog_digest=current
            return dict(tools=copy.deepcopy(tools))

    def call(self,remote_name,arguments):
        with self._lock:
            self._check()
            if self._catalog is None:raise MCPProtocolError('Discover and approve the original MCP directory before calling.')
            row=next((row for row in self._catalog if row['name']==remote_name),None)
            if row is None:raise MCPProtocolError('Remote tool is not in the bound directory.')
            _bounded_json(arguments,maximum=96*1024);validate_value(row['inputSchema'],arguments)
            self.discover();self._check()
            params=dict(name=remote_name,arguments=copy.deepcopy(arguments))
            exchange=dict(adapter_call_id='mcp-call-'+secrets.token_hex(12),connection_instance=self._identity,
                method='tools/call',remote_name=remote_name,catalog_sha256=self.catalog_digest,
                request_sha256=digest(params),phase='attempting')
            try:
                result=self.channel.request('tools/call',params)
                self._check();result=_tool_result(result)
            except Exception as error:
                self.catalog_changed=True;exchange['phase']='unknown'
                raise MCPCallUnknown(exchange) from error
            exchange.update(phase='received',response_sha256=digest(result))
            return dict(state='received_tool_error' if result.get('isError',False) else 'received',content=result['content'],
                structured_content=result.get('structuredContent'),reported_error=result.get('isError',False),
                remote_result=copy.deepcopy(result),exchange=exchange)

    def close(self):
        with self._lock:
            if self._cleanup_done:return copy.deepcopy(self._cleanup_result)
            self.closed=True;result=self.channel.close()
            if type(result) is dict and result.get('cleanup_confirmed') is not True:
                raise MCPProtocolError('The owned MCP resource cleanup is unconfirmed; preserve the original fence and leases.')
            self._cleanup_result=copy.deepcopy(result);self._cleanup_done=True
            return copy.deepcopy(result)
