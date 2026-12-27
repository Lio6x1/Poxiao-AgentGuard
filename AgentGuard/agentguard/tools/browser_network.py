"""Host-only full-request gate for the browser's offline IPC gateway.

The installed action adapter must mint each live grant after consuming the
original installed approval. Origin registration or a JSON digest alone is
never a grant. This module is not registered as a model tool.
"""
from __future__ import annotations
import base64
from dataclasses import dataclass
import hashlib
import re
import threading
import time
from agentguard.agent.browser_sessions import BrowserScope
from agentguard.agent.browser_protocol import result_parts
from agentguard.agent.contracts import TaskContext,sha
from .public_https import MAX_BYTES,POST_BODY_MAX,PublicHTTPSClient,public_url,validate_request_body

REQUEST_FIELDS=frozenset(('page_id','url','method','resource_type','body_base64','request_id','scope_digest','cause_call_id'))
REQUEST_FIELDS_V2=REQUEST_FIELDS|{'content_type','request_version'}
RESOURCE_TYPES=frozenset(('document','stylesheet','image','media','font','script','texttrack','xhr','fetch','eventsource','manifest','other'))


def _identifier(value,prefix):
    return type(value) is str and re.fullmatch(prefix+'-[0-9a-f]{24}',value) is not None


@dataclass(frozen=True)
class BrowserNetworkGrant:
    context:TaskContext
    session_id:str
    page_id:str
    call_id:str
    url:str
    method:str
    expires_at:int
    authorization_digest:str
    body_sha256:str=hashlib.sha256(b'').hexdigest()
    body_size:int=0
    content_type:str=''

    def __post_init__(self):
        public_url(self.url);sha(self.authorization_digest);sha(self.body_sha256)
        if (not isinstance(self.context,TaskContext) or not _identifier(self.session_id,'browser')
                or not _identifier(self.page_id,'page') or not _identifier(self.call_id,'call')
                or type(self.method) is not str or self.method not in ('GET','HEAD','POST')
                or type(self.body_size) is not int or not 0<=self.body_size<=POST_BODY_MAX
                or type(self.content_type) is not str
                or type(self.expires_at) is not int or not time.time()<self.expires_at<=time.time()+900):
            raise ValueError('Original live browser request approval required.')
        validate_request_body(self.method,b'',self.content_type)
        if self.method!='POST':
            if self.body_size or self.body_sha256!=hashlib.sha256(b'').hexdigest():raise ValueError('Read-only browser grants cannot carry request bytes.')
        elif self.body_size>(POST_BODY_MAX if self.content_type.split(';',1)[0].lower()=='multipart/form-data' else MAX_BYTES):
            raise ValueError('Browser grant request bytes exceed the bound.')


class BrowserNetworkGateway:
    def __init__(self,scope,session_id,*,client=None):
        if not isinstance(scope,BrowserScope) or not _identifier(session_id,'browser'):
            raise ValueError('Original browser scope and session required.')
        self.scope=scope;self.session_id=session_id;self.client=client or PublicHTTPSClient()
        self._lock=threading.RLock();self._closed=threading.Event()
        self._requests=0;self._bytes=0;self._seen=set();self._consumed=set()

    @property
    def usage(self):
        with self._lock:return dict(requests=self._requests,bytes=self._bytes)

    def close(self):self._closed.set()

    def _check(self,grant):
        if (self._closed.is_set() or time.time()>=self.scope.expires_at
                or time.time()>=grant.expires_at):
            raise PermissionError('Browser network scope expired or closed.')

    def fetch(self,ctx,request,grant):
        with self._lock:
            if (type(grant) is not BrowserNetworkGrant or ctx!=self.scope.context or grant.context!=ctx
                    or grant.session_id!=self.session_id or grant.expires_at>self.scope.expires_at):
                raise PermissionError('Network request lacks original live task approval.')
            self._check(grant)
            if (type(request) is not dict or set(request) not in (REQUEST_FIELDS,REQUEST_FIELDS_V2)
                    or not _identifier(request['request_id'],'net')
                    or type(request['resource_type']) is not str or request['resource_type'] not in RESOURCE_TYPES
                    or type(request['body_base64']) is not str or len(request['body_base64'])>4*((POST_BODY_MAX+2)//3)):
                raise ValueError('Invalid bounded browser network request.')
            content_type=request.get('content_type','')
            if (set(request)==REQUEST_FIELDS_V2 and (type(request['request_version']) is not int or request['request_version']!=2)
                    or request['method']=='POST' and set(request)!=REQUEST_FIELDS_V2):
                raise ValueError('Versioned exact browser POST request required.')
            body=base64.b64decode(request['body_base64'],validate=True)
            validate_request_body(request['method'],body,content_type)
            url,host=public_url(request['url']);approved_url,_=public_url(grant.url)
            if (request['scope_digest']!=ctx.scope_digest or request['page_id']!=grant.page_id
                    or request['cause_call_id']!=grant.call_id or request['method']!=grant.method
                    or len(body)!=grant.body_size or hashlib.sha256(body).hexdigest()!=grant.body_sha256 or content_type!=grant.content_type
                    or url!=approved_url or 'https://'+host not in self.scope.origins
                    or request['method'] not in self.scope.methods):
                raise PermissionError('Full URL, method or original browser binding changed.')
            if (request['request_id'] in self._seen or grant.authorization_digest in self._consumed
                    or self._requests>=self.scope.request_limit or self._bytes>=self.scope.byte_limit):
                raise PermissionError('Browser request was consumed or its budget is exhausted.')
            self._seen.add(request['request_id']);self._consumed.add(grant.authorization_digest);self._requests+=1
            self._bytes+=len(body)
            if self._bytes>self.scope.byte_limit:raise PermissionError('Browser network byte budget exceeded.')
            # Reservation precedes DNS and is never refunded after an attempted
            # dispatch. Bytes remain charged on partial or oversized responses.
            counted=0
            def account(size):
                nonlocal counted
                if type(size) is not int or size<0:raise ValueError('Invalid received-byte observation.')
                counted+=size;self._bytes+=size;self._check(grant)
                if self._bytes>self.scope.byte_limit:raise PermissionError('Browser network byte budget exceeded.')
            options=dict(body=body,content_type=content_type) if grant.method=='POST' else {}
            result=self.client.fetch(url,method=grant.method,
                timeout=min(15,self.scope.expires_at-time.time(),grant.expires_at-time.time()),
                account_bytes=account,stop_requested=self._closed.is_set,**options)
            self._check(grant)
            if (type(result) is not dict or set(result)!={'url','status','headers','body','sha256'}
                    or result['url']!=url or type(result['body']) is not bytes
                    or len(result['body'])!=counted or len(result['body'])>5*1024**2
                    or hashlib.sha256(result['body']).hexdigest()!=result['sha256']):
                raise ValueError('Host response bytes lack a complete original receipt.')
            return dict(url=request['url'],status=result['status'],headers=result['headers'],
                body_base64=base64.b64encode(result['body']).decode('ascii'),body_sha256=result['sha256'])

    def reply_parts(self,ctx,request,grant):
        result=self.fetch(ctx,request,grant)
        for kind,payload in result_parts(result):
            yield dict(request_id=request['request_id'],kind=kind,payload=payload)
