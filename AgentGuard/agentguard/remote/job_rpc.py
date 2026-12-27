"""One bounded original-job control exchange; independent of accounting RPC."""
import asyncio
import copy
from concurrent.futures import TimeoutError as FutureTimeout
from contextlib import contextmanager
from contextvars import ContextVar
import math
import re
import secrets
import threading
import time

from .protocol import encode,digest,identifier

MAX_CONTROL=512*1024
CHANNELS=frozenset({'approval','artifact'})
_CURRENT=ContextVar('agentguard_remote_job_control',default=None)


def _message(value):
    if (type(value) is not dict or set(value)!={'type','request_id','channel','job_id','payload'}
            or value['type']!='job_request' or type(value['request_id']) is not str
            or re.fullmatch('[0-9a-f]{32}',value['request_id']) is None
            or type(value['channel']) is not str or value['channel'] not in CHANNELS or type(value['payload']) is not dict
            or len(encode(value).encode('utf-8'))>MAX_CONTROL):
        raise ValueError('Exact bounded original-job control request required.')
    identifier(value['job_id'])
    return value


async def job_response(handlers,device_id,message,*,active_job):
    _message(message)
    response=dict(type='job_response',request_id=message['request_id'],channel=message['channel'],
        job_id=message['job_id'],request_sha256=digest(message))
    try:
        handler=handlers.get(message['channel'])
        if message['job_id']!=active_job or not callable(handler):raise PermissionError('No original active job handler.')
        result=await asyncio.to_thread(handler,device_id,message['job_id'],copy.deepcopy(message['payload']))
        if type(result) is not dict:raise ValueError('Host control acknowledgement required.')
        reply=dict(response,ok=True,result=result)
        if len(encode(reply).encode('utf-8'))>MAX_CONTROL:raise ValueError('Bounded control acknowledgement required.')
        return reply
    except (PermissionError,ValueError,KeyError,TypeError):return dict(response,ok=False,error='refused')
    except Exception:return dict(response,ok=False,error='unavailable')


class JobRPCClient:
    def __init__(self,send):
        if not callable(send):raise ValueError('Authenticated original connection sender required.')
        self.loop=asyncio.get_running_loop();self.thread=threading.get_ident();self.send=send
        self._pending={};self._closed=False;self._retired={};self._late_delivered=set()

    def request(self,channel,job_id,payload,*,stop,expires_at):
        if threading.get_ident()==self.thread:raise PermissionError('A control wait cannot block the WSS receive loop.')
        if self._closed:raise ConnectionError('Original job connection closed.')
        if (not isinstance(stop,threading.Event) or type(expires_at) not in (int,float)
                or not math.isfinite(expires_at) or expires_at<=time.time() or stop.is_set()):
            raise PermissionError('Original job control scope stopped or expired.')
        message=_message(dict(type='job_request',request_id=secrets.token_hex(16),channel=channel,job_id=job_id,payload=copy.deepcopy(payload)))
        until=min(expires_at,time.time()+300)
        future=asyncio.run_coroutine_threadsafe(self._exchange(message,until),self.loop)
        try:
            while True:
                if self._closed:raise ConnectionError('Original job connection closed.')
                if stop.is_set() or time.time()>=until:raise PermissionError('Original job control wait stopped or expired.')
                try:reply=future.result(timeout=min(.1,max(.001,until-time.time())));break
                except FutureTimeout:continue
            if stop.is_set() or time.time()>=until:raise PermissionError('Late approval cannot authorize another dispatch.')
            if not reply['ok']:
                if reply['error']=='refused':raise PermissionError('Original job control request refused.')
                raise ConnectionError('Original job control request unavailable.')
            return copy.deepcopy(reply['result'])
        finally:
            if not future.done():future.cancel()

    async def _exchange(self,message,until):
        if self._closed:raise ConnectionError('Original connection closed.')
        if self._pending:raise PermissionError('Only one original-job control request may be active.')
        if len(self._retired)>=128:raise PermissionError('Unacknowledged original control evidence capacity reached.')
        key=message['request_id'];waiter=self.loop.create_future();self._pending[key]=(waiter,message)
        received=False
        try:
            await self.send(message)
            try:
                reply=await asyncio.wait_for(waiter,max(.001,until-time.time()));received=True
                return reply
            except asyncio.TimeoutError:raise PermissionError('Original job control wait expired.') from None
        finally:
            self._pending.pop(key,None)
            if not received and key not in self._late_delivered:
                self._retired[key]=dict(channel=message['channel'],job_id=message['job_id'],request_sha256=digest(message))
            self._late_delivered.discard(key)

    def deliver(self,message):
        if type(message) is not dict:raise PermissionError('Invalid original-job acknowledgement.')
        fields={'type','request_id','channel','job_id','request_sha256','ok'}
        if type(message.get('ok')) is not bool or set(message)!=fields|({'result'} if message.get('ok') else {'error'}):
            raise PermissionError('Exact original-job acknowledgement required.')
        if type(message['request_id']) is not str:raise PermissionError('Original request identifier required.')
        pending=self._pending.get(message['request_id'])
        retired=self._retired.get(message['request_id'])
        if pending is None and retired is None:raise PermissionError('Stale or foreign job acknowledgement.')
        if pending is not None:
            waiter,request=pending
            binding=dict(channel=request['channel'],job_id=request['job_id'],request_sha256=digest(request))
            if waiter.done() and not waiter.cancelled():raise PermissionError('Duplicate original job acknowledgement.')
        else:binding=retired
        if (message['type']!='job_response' or any(message[k]!=v for k,v in binding.items())
                or message['ok'] and type(message['result']) is not dict
                or not message['ok'] and message['error'] not in ('refused','unavailable')):
            raise PermissionError('Acknowledgement does not bind the original job request.')
        try:
            if len(encode(message).encode('utf-8'))>MAX_CONTROL:raise ValueError('Control response bound.')
        except (ValueError,TypeError):raise PermissionError('Invalid original-job acknowledgement.') from None
        if retired is not None:
            self._retired.pop(message['request_id']);return False
        if waiter.cancelled():
            self._late_delivered.add(message['request_id']);return False
        waiter.set_result(message)
        return True

    def close(self):
        self._closed=True
        for waiter,_ in tuple(self._pending.values()):
            if not waiter.done():waiter.set_exception(ConnectionError('Original job connection closed.'))


@contextmanager
def job_control_scope(client,job,stop):
    job_id=identifier(job['id']);expires_at=job['expires_at'];live=threading.Event();live.set()
    def request(channel,payload):
        if not live.is_set() or stop.is_set() or time.time()>=expires_at:
            raise PermissionError('Original job control scope ended.')
        if channel not in CHANNELS:raise PermissionError('Unregistered job control channel.')
        try:return client.request(channel,job_id,payload,stop=stop,expires_at=expires_at)
        except BaseException:
            stop.set();raise
    token=_CURRENT.set((live,request))
    try:yield
    finally:live.clear();_CURRENT.reset(token)


def current_job_request():
    value=_CURRENT.get()
    if value is None or not value[0].is_set():raise PermissionError('No original live job control scope.')
    return value[1]
