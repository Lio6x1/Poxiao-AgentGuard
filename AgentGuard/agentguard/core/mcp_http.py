"""Bounded Streamable HTTP for a host-created loopback MCP process only.

There is no remote URL, proxy, TLS trust-store, model-selected endpoint or retry.
The private dispatch bootstrap travels over stdin, never over HTTP or audit.
"""
from dataclasses import dataclass
import hashlib
import http.client
import json
import math
import os
from pathlib import Path
import queue
import secrets
import subprocess
import sys
import threading
import time
import uuid

from .audit import _freeze
from .process_tree import ProcessTree
from .transport import MAX_FRAME,PROTOCOL_VERSION,StdioClient,TransportError,_initialize_result,_unique_fields


@dataclass(frozen=True)
class SSEEvent:
    data:str
    event:str
    event_id:str
    retry_ms:int | None
    wire_text:str
    wire_sha256:str


class SSEDecoder:
    """Incremental strict UTF-8 SSE, preserving exact framed wire bytes."""
    def __init__(self):
        self._buffer=bytearray();self._frame=bytearray();self._data=[]
        self._event='message';self._id='';self._retry=None
        self._first=True;self._has_data=False;self._has_control=False
        self._total=0;self._events=0;self._closed=False

    def _line(self,line,wire):
        self._frame.extend(wire)
        if len(self._frame)>MAX_FRAME:raise TransportError('SSE frame budget exceeded')
        try:text=line.decode('utf-8')
        except UnicodeError:raise TransportError('SSE requires exact UTF-8') from None
        if self._first:text=text.removeprefix('\ufeff');self._first=False
        if not text:
            rows=[]
            if self._has_data or self._has_control:
                self._events+=1
                if self._events>64:raise TransportError('SSE event budget exceeded')
                original=bytes(self._frame)
                rows=[SSEEvent('\n'.join(self._data),self._event,self._id,self._retry,
                    original.decode('utf-8'),hashlib.sha256(original).hexdigest())]
            self._frame.clear();self._data=[];self._event='message'
            self._has_data=False;self._has_control=False
            return rows
        if text.startswith(':'):return []
        field,sep,value=text.partition(':')
        if sep and value.startswith(' '):value=value[1:]
        if field=='data':self._data.append(value);self._has_data=True
        elif field=='event':self._event=value or 'message'
        elif field=='id' and '\0' not in value:self._id=value;self._has_control=True
        elif field=='retry' and value and value.isascii() and value.isdecimal():
            if len(value)>10 or int(value)>2**31-1:raise TransportError('SSE retry budget exceeded')
            self._retry=int(value);self._has_control=True
        return []

    def _consume(self,final=False):
        rows=[]
        while self._buffer:
            cr=self._buffer.find(b'\r');lf=self._buffer.find(b'\n')
            ends=[index for index in (cr,lf) if index>=0]
            if not ends:break
            end=min(ends);width=1
            if self._buffer[end]==13:
                if end+1==len(self._buffer) and not final:break
                if self._buffer[end+1:end+2]==b'\n':width=2
            wire=bytes(self._buffer[:end+width]);line=wire[:-width]
            del self._buffer[:end+width]
            rows.extend(self._line(line,wire))
        if len(self._buffer)+len(self._frame)>MAX_FRAME:raise TransportError('SSE partial frame budget exceeded')
        return rows

    def feed(self,chunk):
        if self._closed or type(chunk) is not bytes:raise TransportError('open SSE byte stream required')
        self._total+=len(chunk)
        if self._total>4*MAX_FRAME:raise TransportError('SSE stream budget exceeded')
        self._buffer.extend(chunk)
        return self._consume()

    def finish(self):
        if self._closed:raise TransportError('SSE already closed')
        self._closed=True;rows=self._consume(final=True)
        if self._buffer or self._frame:raise TransportError('partial SSE frame; no response repair')
        return rows


class OwnedHTTPClient(StdioClient):
    """Owned native peer lifecycle plus one serial, deadline-bounded HTTP POST."""
    def __init__(self,command,*,bootstrap,timeout=2):
        if (type(command) not in {list,tuple} or not command or len(command)>32
                or any(type(arg) is not str or '\0' in arg for arg in command)
                or sum(len(arg.encode()) for arg in command)>MAX_FRAME
                or type(timeout) not in {int,float} or not math.isfinite(timeout) or not 0<timeout<=5):
            raise ValueError('bounded trusted owned HTTP process required')
        executable=Path(command[0]).resolve(strict=True)
        # On Windows the venv launcher spawns an extra process. Start our own
        # isolated, no-site Python peer directly so its descriptor still has
        # to match the exact PID owned by ProcessTree.
        if (os.name == 'nt' and sys.prefix != sys.base_prefix
                and executable == Path(sys.executable).resolve(strict=True)
                and tuple(command[1:3]) == ('-I', '-S')):
            executable = Path(sys._base_executable).resolve(strict=True)
        if not executable.is_file() or executable.suffix.lower() in {'.cmd','.bat'}:
            raise ValueError('trusted native executable required')
        self.timeout=timeout;self.process=None;self.command=(str(executable),*command[1:])
        self._process_tree=None;self._cleanup_complete=False
        self._close_lock=threading.Lock()
        self.instance_id='mcp-http-'+uuid.uuid4().hex
        self._closed=False;self._counter=0;self._threads=[]
        self._responses=queue.Queue(1);self._writes=queue.Queue(1)
        self._fatal=threading.Event();self._lock=threading.RLock();self._stderr_lock=threading.Lock()
        self._notification_lock=threading.Lock();self._notifications=[];self._notification_count=0
        self._server_capabilities={};self._ready=False;self.catalog_changed=False
        self.reason='';self._stderr=bytearray();self._session_id=None
        self._connection=None;self._auth=secrets.token_hex(32)
        environment={key:os.environ[key] for key in ('SystemRoot','WINDIR','PATH','TEMP','TMP',
            'USERPROFILE','LOCALAPPDATA') if key in os.environ}
        environment.update(PYTHONIOENCODING='utf-8',PYTHONUNBUFFERED='1')
        try:
            self._process_tree=ProcessTree(list(self.command),shell=False,stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,stderr=subprocess.PIPE,env=environment,close_fds=True,
                creationflags=getattr(subprocess,'CREATE_NO_WINDOW',0))
            self.process=self._process_tree.process
            for target in (self._descriptor,self._log,self._write):
                thread=threading.Thread(target=target,daemon=True);self._threads.append(thread);thread.start()
            deadline=time.monotonic()+timeout
            self._send(dict(_freeze(bootstrap),http_auth=self._auth),deadline)
            while True:
                if self._fatal.is_set():raise TransportError('owned HTTP startup failed')
                remaining=deadline-time.monotonic()
                if remaining<=0:raise TransportError('owned HTTP startup timeout')
                try:descriptor=self._responses.get(timeout=min(.01,remaining));break
                except queue.Empty:pass
            if (type(descriptor) is not dict or set(descriptor)!={'port','process_id','path','protocol_version'}
                    or type(descriptor['port']) is not int or not 1<=descriptor['port']<=65535
                    or type(descriptor['process_id']) is not int or descriptor['process_id']!=self.process.pid
                    or descriptor['path']!='/mcp' or descriptor['protocol_version']!=PROTOCOL_VERSION):
                raise TransportError('owned HTTP endpoint identity differs')
            self.port=descriptor['port'];self.endpoint=f'http://127.0.0.1:{self.port}/mcp'
            params=dict(protocolVersion=PROTOCOL_VERSION,capabilities={},clientInfo=dict(name='agentguard-v5',version='5'))
            self.initialize_request=dict(jsonrpc='2.0',id=1,method='initialize',params=params)
            self.server_info=_initialize_result(self.request('initialize',params))
            self._server_capabilities=self.server_info['capabilities']
            self.notify('notifications/initialized',{});self._ready=True
        except BaseException:
            self.close();raise

    def _descriptor(self):
        try:
            line=self.process.stdout.readline(MAX_FRAME+1)
            if not line.endswith(b'\n') or len(line)>MAX_FRAME:raise TransportError('invalid endpoint descriptor')
            self._responses.put_nowait(_freeze(json.loads(line.decode('utf-8'),object_pairs_hook=_unique_fields)))
            if self.process.stdout.read(1):raise TransportError('unexpected HTTP peer stdout')
            if not self._closed:raise TransportError('owned HTTP peer closed')
        except Exception:self._fail('owned HTTP endpoint descriptor unavailable')

    def _http_worker(self,message,events,deadline):
        connection=None
        try:
            body=json.dumps(message,ensure_ascii=False,separators=(',',':'),allow_nan=False).encode('utf-8')
            headers={'Content-Type':'application/json','Accept':'application/json, text/event-stream',
                'X-AgentGuard-MCP':self._auth}
            if self._session_id is not None:
                headers.update({'MCP-Session-Id':self._session_id,'MCP-Protocol-Version':PROTOCOL_VERSION})
            connection=http.client.HTTPConnection('127.0.0.1',self.port,timeout=self.timeout)
            self._connection=connection
            connection.request('POST','/mcp',body=body,headers=headers)
            events.put_nowait(('sent',dict(wire_sha256=hashlib.sha256(body).hexdigest())))
            response=connection.getresponse()
            pairs=response.getheaders();selected={}
            for name in ('Content-Type','Content-Encoding','MCP-Session-Id','Content-Length','Transfer-Encoding'):
                values=[value for key,value in pairs if key.lower()==name.lower()]
                if len(values)>1:raise TransportError('duplicate HTTP response metadata')
                selected[name]=values[0] if values else None
            media=(selected['Content-Type'] or '').split(';',1)[0].strip().lower()
            if selected['Content-Encoding'] not in {None,'identity'}:raise TransportError('encoded HTTP body unsupported')
            decoder=SSEDecoder() if media=='text/event-stream' else None
            limit=4*MAX_FRAME if decoder else MAX_FRAME
            length=selected['Content-Length'];transfer=selected['Transfer-Encoding']
            if transfer is not None and (length is not None or transfer.strip().lower()!='chunked'):
                raise TransportError('ambiguous or unsupported HTTP response framing')
            if length is not None:
                if (not length.isascii() or not length.isdecimal() or len(length)>10
                        or int(length)>limit):raise TransportError('invalid HTTP response length')
                length=int(length)
            events.put_nowait(('headers',dict(status=response.status,headers=selected)))
            raw=bytearray()
            while True:
                if self._closed or time.monotonic()>=deadline:raise TransportError('HTTP absolute deadline expired')
                chunk=response.read1(4096)
                if not chunk:break
                raw.extend(chunk)
                if len(raw)>limit:raise TransportError('HTTP response byte budget exceeded')
                if decoder:
                    for row in decoder.feed(chunk):events.put_nowait(('event',row))
            if length is not None and len(raw)!=length:raise TransportError('truncated HTTP response body')
            if decoder:
                for row in decoder.finish():events.put_nowait(('event',row))
            else:events.put_nowait(('json',bytes(raw)))
            events.put_nowait(('done',dict(response_wire_sha256=hashlib.sha256(raw).hexdigest(),response_bytes=len(raw))))
        except Exception as error:
            try:events.put_nowait(('error',type(error).__name__))
            except queue.Full:self._fail('HTTP event queue budget exhausted')
        finally:
            if connection is not None:connection.close()
            self._connection=None

    def _post(self,message,observer=None):
        if self._closed or self._fatal.is_set() or self.process.poll() is not None:
            self.close()
            raise TransportError('owned HTTP unavailable; no fallback')
        wire=json.dumps(_freeze(message),ensure_ascii=False,separators=(',',':')).encode('utf-8')
        if len(wire)>MAX_FRAME:raise ValueError('HTTP request exceeds frame budget')
        request_id=message.get('id');deadline=time.monotonic()+self.timeout
        def observe(phase,**fields):
            if observer is not None:observer(_freeze(dict(phase=phase,instance_id=self.instance_id,
                process_id=self.process.pid,protocol_version=PROTOCOL_VERSION,rpc_id=request_id,
                transport='streamable-http',**fields)))
        events=queue.Queue(64);response=None;status=None;headers=None;wire_info=None
        def accept(value):
            nonlocal response
            if (type(value) is not dict or value.get('jsonrpc')!='2.0'):
                raise TransportError('single JSON-RPC message required')
            if 'method' in value:
                method=value['method']
                if ('id' in value or 'result' in value or 'error' in value
                        or method not in {'notifications/progress','notifications/message','notifications/tools/list_changed'}
                        or type(value.get('params',{})) is not dict):
                    raise TransportError('unnegotiated HTTP server callback')
                if method=='notifications/tools/list_changed':
                    if self._server_capabilities.get('tools',{}).get('listChanged') is not True:
                        raise TransportError('unnegotiated catalog change')
                    self.catalog_changed=True
                if method=='notifications/message' and 'logging' not in self._server_capabilities:
                    raise TransportError('unnegotiated logging notification')
                self._notification_count+=1
                if self._notification_count>32:raise TransportError('HTTP notification budget exhausted')
                self._notifications.append(value)
                observe('notification',notification=value)
                self._notifications.pop(0)
            else:
                if (response is not None or request_id is None or type(value.get('id')) is not int
                        or value['id']!=request_id or ('result' in value)==('error' in value)):
                    raise TransportError('HTTP RPC correlation or response inventory invalid')
                response=value
        def decode(raw):
            try:return _freeze(json.loads(raw,object_pairs_hook=_unique_fields))
            except Exception:raise TransportError('HTTP JSON response invalid') from None
        try:
            observe('prepared',request=message)
            worker=threading.Thread(target=self._http_worker,args=(message,events,deadline),daemon=True)
            self._threads.append(worker);worker.start()
            while wire_info is None:
                if self._fatal.is_set() or self.process.poll() is not None:
                    raise TransportError('owned HTTP peer failed during exchange')
                remaining=deadline-time.monotonic()
                if remaining<=0:raise TransportError('HTTP timeout; possible effect unknown, no retry')
                try:kind,value=events.get(timeout=min(.01,remaining))
                except queue.Empty:
                    if self._fatal.is_set():raise TransportError('owned HTTP peer failed')
                    continue
                if kind=='error':raise TransportError('HTTP exchange failed: '+value)
                if kind=='sent':observe('sent',**value)
                elif kind=='headers':
                    status=value['status'];headers=value['headers']
                    if status not in {200,202}:raise TransportError('HTTP session or request rejected; no retry')
                    session_id=headers['MCP-Session-Id']
                    if message.get('method')=='initialize':
                        if (type(session_id) is not str or not 1<=len(session_id)<=256
                                or any(not 0x21<=ord(c)<=0x7e for c in session_id)):
                            raise TransportError('owned HTTP session identity required')
                        self._session_id=session_id
                    elif session_id is not None and session_id!=self._session_id:
                        raise TransportError('HTTP session identity changed')
                    media=(headers['Content-Type'] or '').split(';',1)[0].strip().lower()
                    if (request_id is not None and (status!=200 or media not in {'application/json','text/event-stream'})
                            or request_id is None and status!=202):
                        raise TransportError('HTTP response type differs from message contract')
                elif kind=='event':
                    if value.event!='message':raise TransportError('unsupported SSE event type')
                    if value.data:accept(decode(value.data))
                elif kind=='json':
                    if value:accept(decode(value.decode('utf-8')))
                elif kind=='done':wire_info=value
            worker.join(timeout=max(0,deadline-time.monotonic()))
            if worker.is_alive():raise TransportError('HTTP observation incomplete')
            if self._fatal.is_set() or self.process.poll() is not None:
                raise TransportError('owned HTTP peer failed before completion')
            if request_id is None:
                if response is not None or wire_info['response_bytes']!=0:
                    raise TransportError('notification must have an empty 202 response')
                return None
            if response is None or 'error' in response:raise TransportError('MCP response absent or protocol error')
            observe('returned',response=response,http=dict(status=status,content_type=headers['Content-Type'],**wire_info))
            if message.get('method')=='tools/call' and self.catalog_changed:
                raise TransportError('HTTP catalog changed during call; effect requires reconciliation')
            if self._fatal.is_set() or self.process.poll() is not None:
                raise TransportError('owned HTTP peer failed during completion audit')
            return response['result']
        except BaseException as error:
            try:self.close()
            finally:observe('unknown',reason=type(error).__name__)
            raise

    def request(self,method,params,*,observer=None):
        with self._lock:
            if ((method=='initialize' and self._ready) or (method!='initialize' and not self._ready)
                    or method.startswith('tools/') and 'tools' not in self._server_capabilities
                    or method=='tools/call' and self.catalog_changed):
                self.close();raise TransportError('HTTP lifecycle or catalog no longer permits send')
            self._counter+=1
            if self._counter>256:self.close();raise TransportError('HTTP session request budget exhausted')
            return self._post(dict(jsonrpc='2.0',id=self._counter,method=method,params=_freeze(params)),observer)

    def notify(self,method,params):
        with self._lock:self._post(dict(jsonrpc='2.0',method=method,params=_freeze(params)))

    def close(self):
        connection=getattr(self,'_connection',None)
        try:
            super().close()
        finally:
            if connection is not None:connection.close()
