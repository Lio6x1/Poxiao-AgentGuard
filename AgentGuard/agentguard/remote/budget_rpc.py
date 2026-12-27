"""Bounded job-scoped accounting RPC over an already authenticated WSS peer."""
import asyncio
from concurrent.futures import TimeoutError as FutureTimeout
from contextlib import contextmanager
from contextvars import ContextVar
import re
import secrets
import threading
import time

from agentguard.agent.budget import BudgetExceeded
from .protocol import encode


_CURRENT=ContextVar('agentguard_remote_budget_request',default=None)
_METHODS=frozenset({'reserve','mark_sent','settle'})
_ERRORS=frozenset({'budget_exceeded','refused','unavailable'})


async def budget_response(handler,device_id,message,*,active_job):
    if (set(message)!={'type','request_id','method','payload'} or message['type']!='budget_request'
            or type(message['request_id']) is not str or re.fullmatch('[0-9a-f]{32}',message['request_id']) is None
            or type(message['method']) is not str or message['method'] not in _METHODS
            or type(message['payload']) is not dict or len(encode(message).encode('utf-8'))>4096):
        raise ValueError('Invalid job accounting envelope.')
    response=dict(type='budget_response',request_id=message['request_id'])
    try:
        if handler is None or message['method']!='settle' and message['payload'].get('job_id')!=active_job:
            raise PermissionError('No active original accounting job.')
        result=await asyncio.to_thread(handler,device_id,message['method'],message['payload'])
        if type(result) is not dict or set(result)!={'reservation_id','state'}:
            raise ValueError('Invalid accounting acknowledgement.')
        response.update(ok=True,result=result)
        if len(encode(response).encode('utf-8'))>4096:raise ValueError('Accounting response is too large.')
        return response
    except BudgetExceeded:return dict(response,ok=False,error='budget_exceeded')
    except (PermissionError,ValueError,KeyError,TypeError):return dict(response,ok=False,error='refused')
    except Exception:return dict(response,ok=False,error='unavailable')


class BudgetRPCClient:
    def __init__(self,send,*,timeout=5):
        if not callable(send) or type(timeout) not in (int,float) or not 0<timeout<=10:
            raise ValueError('Bounded trusted accounting sender required.')
        self.loop=asyncio.get_running_loop();self.thread=threading.get_ident();self.send=send;self.timeout=timeout
        self._pending={};self._closed=False

    def request(self,method,payload):
        if threading.get_ident()==self.thread:raise PermissionError('Accounting requests must not block the WSS receive loop.')
        if self._closed:raise ConnectionError('Original WSS accounting connection closed.')
        if method not in _METHODS or type(payload) is not dict:raise ValueError('Invalid accounting request.')
        message=dict(type='budget_request',request_id=secrets.token_hex(16),method=method,payload=payload)
        if len(encode(message).encode('utf-8'))>4096:raise ValueError('Accounting request is too large.')
        future=asyncio.run_coroutine_threadsafe(self._exchange(message),self.loop)
        try:reply=future.result(timeout=self.timeout+1)
        except FutureTimeout:
            future.cancel();raise ConnectionError('Original accounting acknowledgement unavailable.') from None
        if not reply['ok']:
            error=reply['error']
            if error=='budget_exceeded':raise BudgetExceeded('Original root model budget reached.')
            if error=='refused':raise PermissionError('Original job accounting refused.')
            raise ConnectionError('Original job accounting unavailable.')
        return reply['result']

    async def _exchange(self,message):
        if self._closed:raise ConnectionError('Original accounting connection closed.')
        if len(self._pending)>=4:raise PermissionError('Too many in-flight accounting requests.')
        key=message['request_id'];waiter=self.loop.create_future();self._pending[key]=(waiter,message)
        try:
            await self.send(message)
            try:return await asyncio.wait_for(waiter,self.timeout)
            except asyncio.TimeoutError:raise ConnectionError('Original accounting acknowledgement timed out.') from None
        finally:self._pending.pop(key,None)

    def deliver(self,message):
        if type(message) is not dict:raise PermissionError('Invalid accounting response envelope.')
        keys={'type','request_id','ok','result'} if message.get('ok') is True else {'type','request_id','ok','error'}
        if (set(message)!=keys or message['type']!='budget_response' or type(message['ok']) is not bool
                or type(message['request_id']) is not str or re.fullmatch('[0-9a-f]{32}',message['request_id']) is None
                or not message['ok'] and (type(message['error']) is not str or message['error'] not in _ERRORS)):
            raise PermissionError('Invalid accounting response envelope.')
        try:
            if len(encode(message).encode('utf-8'))>4096:raise ValueError('Response bound.')
        except (ValueError,TypeError):raise PermissionError('Invalid accounting response envelope.') from None
        pending=self._pending.get(message['request_id'])
        if pending is None or pending[0].done():raise PermissionError('Stale or foreign accounting acknowledgement.')
        waiter,request=pending
        if message['ok']:
            result=message['result'];payload=request['payload']
            expected={'reserve':'reserved','mark_sent':'sent','settle':payload.get('state')}.get(request['method'])
            if (type(result) is not dict or set(result)!={'reservation_id','state'} or result['state']!=expected
                    or type(result['reservation_id']) is not str
                    or re.fullmatch('[A-Za-z0-9_-]{1,128}:[0-9a-f]{32}',result['reservation_id']) is None
                    or request['method']!='reserve' and result['reservation_id']!=payload.get('reservation_id')):
                raise PermissionError('Accounting acknowledgement does not bind this request.')
        waiter.set_result(message)

    def close(self):
        self._closed=True
        for waiter,_ in tuple(self._pending.values()):
            if not waiter.done():waiter.set_exception(ConnectionError('Original WSS accounting connection closed.'))


@contextmanager
def job_budget_scope(client,job,stop):
    live=threading.Event();live.set()
    def request(method,payload):
        if (not live.is_set() or stop.is_set() or time.time()>=job['expires_at']
                or type(payload) is not dict or payload.get('job_id')!=job['id']):
            # Settlement of the original send is read-only accounting after stop.
            if method!='settle' or not live.is_set() or type(payload) is not dict or payload.get('job_id')!=job['id']:
                raise PermissionError('Original job accounting scope ended or changed.')
        return client.request(method,payload)
    token=_CURRENT.set((live,request))
    try:yield
    finally:live.clear();_CURRENT.reset(token)


def current_budget_request():
    value=_CURRENT.get()
    if value is None or not value[0].is_set():raise PermissionError('No original live WSS job accounting scope.')
    return value[1]
