"""Fixed authorized public HTTPS MCP subset; no ambient authentication or replay.

Every POST needs the trusted caller's exact authorization. This channel grants
no model capability; network tool mappings must also use the original Guard.
"""
import copy
import hashlib
import secrets
import threading
import time
from urllib.parse import urlsplit

from agentguard.agent.storage import digest,encoded
from agentguard.core.transport import PROTOCOL_VERSION
from .mcp_adapter import decode_mcp_response,validate_server_initialize,MCPProtocolError,MAX_FRAME
from .public_https import PublicHTTPSClient,public_url,_transport


class MCPHTTPSChannel:
    def __init__(self,endpoint,*,authorize,sender=None,stop_requested=None,credential_ref=None,
                 dispatch=None,observe=None):
        self.endpoint,_=public_url(endpoint)
        if urlsplit(self.endpoint).query or '?' in endpoint:raise ValueError('MCP endpoint cannot carry query credentials.')
        if credential_ref is not None:raise ValueError('This MCP HTTPS profile has no registered credential adapter; use an unauthenticated service.')
        if not callable(authorize) or sender is not None and not callable(sender) or stop_requested is not None and not callable(stop_requested):
            raise ValueError('Exact trusted POST authorization and bounded sender required.')
        if dispatch is not None or observe is not None:
            if not callable(dispatch) or not callable(observe):
                raise ValueError('Host dispatch and observation must be registered together.')
        self._dispatch, self._observe = dispatch, observe
        self.authorize=authorize;self._sender=sender or self._send;self._stop=stop_requested
        self._session=None;self._counter=0;self.closed=False;self.catalog_changed=False;self._attempted=False
        self._deadline=time.monotonic()+300;self._lock=threading.RLock()
        try:
            result=self._post(dict(jsonrpc='2.0',id=self._next(),method='initialize',params=dict(protocolVersion=PROTOCOL_VERSION,
                capabilities={},clientInfo=dict(name='agentguard',version='1'))))
            self.server_info=validate_server_initialize(result)
            if type(self.server_info['capabilities'].get('tools')) is not dict:
                raise MCPProtocolError('The MCP server did not negotiate tools capability.')
            self._post(dict(jsonrpc='2.0',method='notifications/initialized',params={}),notification=True)
        except Exception:
            self.close();raise
        self.identity=digest(dict(endpoint=self.endpoint,session_sha256=hashlib.sha256((self._session or '').encode()).hexdigest(),nonce=secrets.token_hex(24)))

    def _next(self):self._counter+=1;return self._counter

    def _check(self):
        if self.closed or self.catalog_changed:raise MCPProtocolError('The MCP connection ended; no automatic reconnect or replay.')
        if time.monotonic()>=self._deadline or self._stop is not None and self._stop():raise PermissionError('MCP connection was stopped or expired.')

    def _send(self,url,body,headers,stop):
        def transport(target,address,**kwargs):return _transport(target,address,request_headers=headers,**kwargs)
        return PublicHTTPSClient(transport=transport).fetch(url,method='POST',body=body,content_type='application/json',
            max_bytes=MAX_FRAME,timeout=min(15,max(.001,self._deadline-time.monotonic())),stop_requested=stop)

    def _post(self,message,*,notification=False):
        self._attempted=False;self._check();body=encoded(message)
        if len(body)>96*1024:raise MCPProtocolError('MCP request capacity exceeded.')
        proposal=dict(endpoint=self.endpoint,method='POST',rpc_method=message['method'],request=copy.deepcopy(message),request_sha256=hashlib.sha256(body).hexdigest())
        if self.authorize(copy.deepcopy(proposal)) is not True:raise PermissionError('The exact MCP POST was not authorized.')
        self._check();headers={'Accept':'application/json, text/event-stream','MCP-Protocol-Version':PROTOCOL_VERSION}
        if self._session is not None:headers['MCP-Session-Id']=self._session
        # The host can consume its exact permit around the original sender.
        # A callback cannot replace the reply, defer the send or invoke it twice.
        owner = threading.get_ident()
        active, sent, response = True, False, None

        def send_once():
            nonlocal sent, response
            if not active or sent or threading.get_ident() != owner:
                raise PermissionError('The MCP send is scoped to one synchronous dispatch.')
            self._check()
            if self.endpoint != proposal['endpoint']:
                raise PermissionError('The approved MCP endpoint changed.')
            sent = self._attempted = True
            response = self._sender(proposal['endpoint'], body, headers, self._stop)

        try:
            if self._dispatch is None:
                send_once()
            else:
                self._dispatch(copy.deepcopy(proposal), send_once)
        finally:
            active = False
        if not sent:
            raise PermissionError('The approved MCP POST did not reach its sender.')
        self._check()
        if (type(response) is not dict or set(response)!={'url','status','headers','body','sha256'} or response['url']!=self.endpoint
                or type(response['status']) is not int or type(response['headers']) is not dict or type(response['body']) is not bytes
                or len(response['body'])>MAX_FRAME or hashlib.sha256(response['body']).hexdigest()!=response['sha256']):
            raise MCPProtocolError('Complete bounded original MCP HTTP response required.')
        session=response['headers'].get('mcp-session-id')
        if session is not None:
            if type(session) is not str or not 1<=len(session)<=128 or any(not 33<=ord(c)<=126 for c in session):
                raise MCPProtocolError('Invalid bounded MCP session header.')
            if self._session is not None and self._session!=session:raise MCPProtocolError('MCP session changed without a new accepted connection.')
            self._session=session
        if notification:
            if response['status']!=202 or response['body']:raise MCPProtocolError('MCP notification requires an empty accepted response.')
            result = None
        else:
            if response['status']!=200:raise MCPProtocolError('MCP HTTP status did not provide a confirmed RPC response; no redirect or retry.')
            result = decode_mcp_response(response['body'],response['headers'].get('content-type',''),message['id'])
        if self._observe is not None:
            self._observe(copy.deepcopy(proposal), dict(status=response['status'],
                response_sha256=response['sha256'], response_bytes=len(response['body'])))
        return result

    def request(self,method,params):
        with self._lock:
            self._check()
            if method not in {'tools/list','tools/call'} or type(params) is not dict or method=='tools/list' and params:
                raise MCPProtocolError('Only the accepted unpaginated tools subset is supported.')
            try:return self._post(dict(jsonrpc='2.0',id=self._next(),method=method,params=copy.deepcopy(params)))
            except Exception as error:
                if self._attempted:self.close()
                if isinstance(error,(MCPProtocolError,PermissionError)):raise
                raise MCPProtocolError('The MCP HTTPS reply is unconfirmed; do not replay.') from error

    def close(self):
        # No unapproved DELETE is sent to the remote service. Each HTTP response
        # connection is already closed by PublicHTTPSClient; remote session TTL
        # belongs to the service and is not reported as an observed deletion.
        self.closed=True;self.catalog_changed=True
