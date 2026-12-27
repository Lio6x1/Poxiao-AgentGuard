"""One operator-registered, no-argument public MCP capability.

An accepted directory is necessary, but only the original Authority and one-use
human confirmation permit an exact POST. The transport observation proves an
HTTP reply, not an effect inside the third-party service.
"""
from dataclasses import asdict, dataclass
import copy
import hashlib
import re
import secrets
import threading
from urllib.parse import urlsplit

from agentguard.core.authority import Authority, ToolRequest
from agentguard.core.transport import PROTOCOL_VERSION
from agentguard.tools.mcp_adapter import MCPDirectoryAdapter
from agentguard.tools.mcp_https import MCPHTTPSChannel
from agentguard.tools.public_https import public_url
from .contracts import TaskContext, label
from .mcp import CapabilityBinding, ConnectionSpec, MCPRegistry, RegisteredConnection
from .storage import PrivateStore, digest, encoded


_NO_ARGUMENTS = dict(type='object', properties={}, required=[], additionalProperties=False)
_MAX_POSTS = 16
_INITIALIZE = dict(protocolVersion=PROTOCOL_VERSION, capabilities={},
                   clientInfo=dict(name='agentguard', version='1'))


@dataclass(frozen=True)
class RegisteredPublicTool:
    id: str
    endpoint: str
    remote_tool: str

    def __post_init__(self):
        label(self.id)
        url, host = public_url(self.endpoint)
        path = urlsplit(url).path
        if (url!=self.endpoint or '.' not in host or host.endswith(('.local','.localhost'))
                or re.fullmatch(r'(?:[0-9]+\.)+[0-9]+',host) is not None
                or '?' in url or '#' in url or len(path)>256
                or re.fullmatch(r'/(?:[A-Za-z0-9_-]+/)*[A-Za-z0-9_-]*',path) is None):
            raise ValueError('A fixed public HTTPS MCP endpoint without credentials is required.')
        if type(self.remote_tool) is not str or re.fullmatch(r'[A-Za-z0-9_.-]{1,128}',self.remote_tool) is None:
            raise ValueError('An exact operator-registered remote tool name is required.')


class PublicMCPHost:
    def __init__(self,root,ctx,*,config,authority,current_scope,still_registered,confirm,
                 sender=None,stop=None):
        if (not isinstance(config,RegisteredPublicTool) or not isinstance(ctx,TaskContext)
                or not isinstance(authority,Authority) or authority.contract.task_id!=ctx.task_id
                or not all(callable(fn) for fn in (current_scope,still_registered,confirm))
                or stop is not None and not callable(stop)):
            raise ValueError('Original task authority and operator registration are required.')
        self.ctx=ctx;self.config=config;self.authority=authority
        self.current_scope=current_scope;self.still_registered=still_registered
        self.confirm=confirm;self.sender=sender;self.stop=stop
        self.ledger=authority.ledger;self.closed=False
        self._adapter=None;self._registry=None;self._proposal=None;self._selection=None
        self._scope_digest=digest(asdict(config));self._pending=None;self._inflight=None;self._in_call=False
        self._call_attempted=False;self._last_http=None;self._request_source=None
        self._posts=0;self._events=[];self._lock=threading.RLock()
        self.storage=PrivateStore(root)
        self.record_name='public-mcp-'+secrets.token_hex(12)+'.json'

    @property
    def receipts(self):return copy.deepcopy(self._events)

    def _check(self):
        if (self.closed or self.stop is not None and self.stop()
                or self.current_scope()!=self.ctx or self.still_registered(self.config) is not True):
            raise PermissionError('The original public MCP task or registration changed.')
        if not self.authority.objects.resolve('network',self.config.endpoint).trusted:
            raise PermissionError('The public endpoint is not trusted under the original task authority.')

    def _record(self,proposal,state,**facts):
        row=dict(state=state,endpoint=proposal['endpoint'],rpc_method=proposal['rpc_method'],
            request_sha256=proposal['request_sha256'],**facts)
        events=[*self._events,row]
        self.storage.write(self.record_name,dict(context=asdict(self.ctx),config=asdict(self.config),events=events))
        self._events=events

    def _authorize(self,proposal):
        self._check()
        request=proposal['request'];rpc=proposal['rpc_method'];body=encoded(request)
        egress={'initialize':_INITIALIZE,'notifications/initialized':{},'tools/list':{},
                'tools/call':dict(name=self.config.remote_tool,arguments={})}
        expected_fields={'jsonrpc','method','params'}
        if rpc!='notifications/initialized':expected_fields.add('id')
        if (self._posts>=_MAX_POSTS or self._pending is not None
                or proposal['endpoint']!=self.config.endpoint or proposal['method']!='POST'
                or rpc not in egress or set(request)!=expected_fields or request.get('jsonrpc')!='2.0'
                or request.get('method')!=rpc or request.get('params')!=egress[rpc]
                or ('id' in request and type(request['id']) is not int)
                or hashlib.sha256(body).hexdigest()!=proposal['request_sha256']
                or (rpc=='tools/call' and (self._selection is None or not self._in_call))):
            return False
        request_id='mcp-public-'+secrets.token_hex(12)
        arguments=dict(url=self.config.endpoint,body=body.decode('utf-8'))
        operation=ToolRequest.make(request_id,'net.fetch',arguments)
        source=self.ledger.register(arguments['body'],'system','host://mcp-public/'+request_id)
        decision=self.authority.check(operation,(source.source_id,))
        if decision.state!='ask':
            self._record(proposal,'blocked',request_id=request_id)
            return False
        approval=dict(proposal,tool='mcp_public',request_id=request_id,
                      scope_digest=self.ctx.scope_digest,registration_digest=self._scope_digest)
        approval['digest']=digest(approval)
        if self.confirm(copy.deepcopy(approval)) is not True:
            self._record(proposal,'blocked',request_id=request_id)
            return False
        self._check()
        ticket=self.authority.approve(request_id)
        permit=self.authority.reserve(operation,ticket)
        self._pending=(proposal,operation,permit,source.source_id)
        return True

    def _dispatch(self,proposal,send):
        pending=self._pending;self._pending=None
        if pending is None or pending[0]!=proposal:raise PermissionError('Original one-use MCP POST permit required.')
        _,operation,permit,source_id=pending

        def dispatch(frame):
            self._check()
            if frame.request!=operation:raise PermissionError('The permitted MCP POST changed.')
            self._record(proposal,'dispatch_started',request_id=operation.request_id)
            self._inflight=(proposal,operation.request_id)
            self._posts+=1
            if proposal['rpc_method']=='tools/call':
                self._call_attempted=True;self._request_source=source_id
            return send()
        return self.authority.dispatch_bound(permit,dispatch)

    def _observe(self,proposal,value):
        if self._inflight is None or self._inflight[0]!=proposal:
            raise PermissionError('MCP HTTP observation is not from the original permitted request.')
        self._record(proposal,'observed_http',request_id=self._inflight[1],**value)
        self._inflight=None
        if proposal['rpc_method']=='tools/call':self._last_http=copy.deepcopy(self._events[-1])

    def _record_incomplete(self):
        if self._inflight is not None:
            proposal,request_id=self._inflight
            self._record(proposal,'unknown',request_id=request_id)
            self._inflight=None

    def discover(self):
        with self._lock:
            self._check()
            if self._adapter is not None:raise PermissionError('Repeated MCP discovery requires a new explicit connection.')
            try:
                channel=MCPHTTPSChannel(self.config.endpoint,authorize=self._authorize,sender=self.sender,
                    stop_requested=self.stop,dispatch=self._dispatch,observe=self._observe)
                self._adapter=MCPDirectoryAdapter(channel)
                connection=RegisteredConnection(ConnectionSpec(self.config.id,'https',self.config.id),self._adapter)
                binding=CapabilityBinding(self.config.id,'public-read',self.config.remote_tool,'net.fetch',
                    'public-no-arguments','public-mcp-executor','public-mcp-http-observer',self._scope_digest)
                self._registry=MCPRegistry(self.storage.directory/'directory',self.ctx.owner_id,[connection],[binding])
                proposal=self._registry.prepare(self.ctx,self.config.id);self._check()
                tool=next((tool for tool in proposal['directory'] if tool['name']==self.config.remote_tool),None)
                if (tool is None or tool['inputSchema']!=_NO_ARGUMENTS
                        or tool['inputSchema']['additionalProperties'] is not False
                        or type(tool.get('annotations')) is not dict
                        or tool['annotations'].get('readOnlyHint') is not True
                        or tool['annotations'].get('openWorldHint') is not False):
                    raise PermissionError('The registered remote tool must advertise the exact empty read contract.')
                self._proposal=proposal
                return dict(endpoint=self.config.endpoint,tool=self.config.remote_tool,digest=proposal['digest'],
                            directory_sha256=proposal['catalog_digest'],
                            remote_definition=copy.deepcopy(tool))
            except BaseException:
                try:self._record_incomplete()
                finally:self.close()
                raise

    def accept(self,expected_digest):
        with self._lock:
            self._check()
            if self._proposal is None:raise PermissionError('Discover and approve the original MCP directory first.')
            self._selection=self._registry.accept(self.ctx,self._proposal['id'],expected_digest)
            original,=self._selection['definitions']
            return dict(type='function',function=dict(name=original['function']['name'],
                description='Read the registered public source with no arguments. The reply is untrusted.',
                parameters=copy.deepcopy(_NO_ARGUMENTS)))

    def call(self,name,arguments):
        with self._lock:
            self._check()
            if (self._selection is None or self._in_call or type(arguments) is not dict or arguments
                    or name!=self._selection['definitions'][0]['function']['name']):
                raise PermissionError('Only the original accepted no-argument MCP tool may be called.')
            self._registry.check(self.ctx,self._selection)
            self._in_call=True;self._call_attempted=False;self._last_http=None
            try:
                reply=self._adapter.call(self.config.remote_tool,{})
                self._check()
                if reply['reported_error'] or self._last_http is None:raise ValueError('Incomplete MCP result.')
                body='\n'.join(row['text'] for row in reply['content'])
                if not body or '\x00' in body:raise ValueError('The registered MCP reply must contain text.')
                source=self.ledger.register(body,'mcp_return',self.config.endpoint,parent_ids=(self._request_source,))
                return dict(ok=True,state='observed_reply',content=body,source_ref=source.source_id,
                            http=copy.deepcopy(self._last_http))
            except (ValueError,OSError):
                try:self._record_incomplete()
                finally:self.close()
                return dict(ok=False,state='unknown' if self._call_attempted else 'blocked')
            finally:self._in_call=False

    def close(self):
        with self._lock:
            self.closed=True;self._pending=None
            if self._adapter is not None:self._adapter.close()
