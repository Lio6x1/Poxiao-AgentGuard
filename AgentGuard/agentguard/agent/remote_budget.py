"""Authenticated job accounting adapters for the original server root ledger.

These adapters grant no tool permission. The server registers original live
contexts; a private record cannot reconstruct them. A wire handler must supply
the device identity authenticated by its connection, never a payload field.
"""
from dataclasses import asdict
import copy
import math
import re
import secrets
import threading
import time

from .budget import Reservation,BudgetExceeded,usage_values
from .contracts import HostContext,TaskContext,label,sha
from .storage import PrivateStore,digest


def _nonce(value):
    if type(value) is not str or re.fullmatch('[0-9a-f]{32}',value) is None:
        raise ValueError('Invalid remote request nonce.')
    return value


class RemoteBudgetBroker:
    def __init__(self,state_root,engine,*,job_lookup):
        if not callable(job_lookup):raise ValueError('A trusted authenticated job lookup is required.')
        self.engine=engine;self.job_lookup=job_lookup
        self.storage=PrivateStore(state_root,max_bytes=256*1024)
        self._lock=threading.RLock();self._bindings={}

    @staticmethod
    def _job_fields(job):
        fields=('id','session_id','task_id','device_id','project_id','expires_at')
        if (type(job) is not dict or any(k not in job for k in fields)
                or type(job['expires_at']) not in (int,float) or not math.isfinite(job['expires_at'])):
            raise PermissionError('Original authenticated job is unavailable.')
        for key in fields[:-1]:label(job[key])
        return {key:job[key] for key in fields}

    def register(self,host,ctx,job_id,device_id,*,stop):
        if not isinstance(host,HostContext) or not isinstance(ctx,TaskContext) or not isinstance(stop,threading.Event):
            raise PermissionError('Original host context and stop handle required.')
        label(job_id);label(device_id)
        row=self.engine.store.get_general(ctx.task_id,host,validate_scope=True)
        target=row['spec']['target'];job=self.job_lookup(device_id,job_id);frozen=self._job_fields(job)
        if (self.engine.context(row,host)!=ctx or ctx.task_id!=ctx.root_task_id or row['state']!='running'
                or target['kind']!='remote_project' or target['device_id']!=device_id
                or (frozen['id'],frozen['task_id'],frozen['session_id'],frozen['device_id'],frozen['project_id'])
                !=(job_id,ctx.task_id,ctx.session_id,device_id,target['project_id'])
                or job.get('state') not in {'queued','running'} or frozen['expires_at']<=time.time() or stop.is_set()):
            raise PermissionError('Job does not bind the original accepted remote root.')
        key=(device_id,job_id);name='budget-job-'+digest(list(key))+'.json'
        with self._lock,self.storage.locked():
            if key in self._bindings:
                old=self._bindings[key]
                if old['ctx']!=ctx or old['host']!=host or old['stop'] is not stop:
                    raise PermissionError('Job already holds another original context.')
                return
            if self.storage.path(name).exists():raise PermissionError('Live remote budget handles cannot be restored from JSON.')
            if len(self.storage.names('budget-job-'))>=128:raise PermissionError('Remote budget evidence capacity reached.')
            value=dict(schema='remote-job-budget',host=asdict(host),context=asdict(ctx),job=frozen,calls={})
            self.storage.write(name,value)
            self._bindings[key]=dict(host=host,ctx=ctx,stop=stop,name=name,row=value,deadline=min(row['deadline'],frozen['expires_at']))

    def _bound(self,device_id,job_id,*,new_send):
        bound=self._bindings.get((device_id,job_id))
        if bound is None:raise PermissionError('No original live job budget handle.')
        if self.storage.read(bound['name'])!=bound['row']:raise PermissionError('Original remote budget record changed.')
        row=self.engine.store.get_general(bound['ctx'].task_id,bound['host'],validate_scope=new_send)
        if self.engine.context(row,bound['host'])!=bound['ctx']:raise PermissionError('Original task identity changed.')
        if new_send:
            job=self.job_lookup(device_id,job_id)
            if (row['state']!='running' or bound['stop'].is_set() or time.time()>=bound['deadline'] or job.get('state')!='running'
                    or self._job_fields(job)!=bound['row']['job']):
                raise PermissionError('Original remote job stopped, expired or changed.')
        return bound

    @staticmethod
    def _account(bound,callback,*args,allow_exhaustion=False,**kwargs):
        try:return callback(*args,**kwargs)
        except BudgetExceeded:
            if not allow_exhaustion:bound['stop'].set()
            raise
        except BaseException:
            # Exception classes do not reveal whether a private commit occurred.
            # Validate wire values first; any failure at this accounting seam
            # keeps the existing reservation and withdraws the original job.
            bound['stop'].set();raise

    def _write(self,bound):self._account(bound,self.storage.write,bound['name'],bound['row'])

    def handle(self,authenticated_device,method,payload):
        fields={'reserve':{'job_id','request_nonce','request_digest'},'mark_sent':{'job_id','reservation_id'},
                'settle':{'job_id','reservation_id','state','usage'}}
        if method not in fields or type(payload) is not dict or set(payload)!=fields[method]:
            raise ValueError('Exact remote budget message required.')
        with self._lock:
            bound=self._bound(authenticated_device,payload['job_id'],new_send=method!='settle')
            try:
                if method=='reserve':
                    nonce=_nonce(payload['request_nonce']);request_digest=sha(payload['request_digest'])
                    old=bound['row']['calls'].get(nonce)
                    if old:
                        if old['request_digest']!=request_digest:raise PermissionError('Reservation nonce already binds another request.')
                        return dict(reservation_id=old['reservation_id'],state='reserved')
                    reservation=self._account(bound,self.engine.budget.reserve,bound['ctx'],role='reviewer',
                        request_digest=request_digest,allow_exhaustion=True)
                    bound['row']['calls'][nonce]=dict(reservation_id=reservation.id,request_digest=request_digest,state='reserved',usage=None)
                    self._write(bound)
                    return dict(reservation_id=reservation.id,state='reserved')
                identifier=payload['reservation_id']
                call=next((v for v in bound['row']['calls'].values() if v['reservation_id']==identifier),None)
                if call is None:raise PermissionError('Reservation does not belong to this authenticated job.')
                if method=='mark_sent':
                    if call['state']!='reserved':raise PermissionError('Remote send slot already consumed.')
                    call['state']='sending';self._write(bound)
                    self._account(bound,self.engine.budget.mark_sent,identifier)
                    call['state']='sent';self._write(bound)
                    return dict(reservation_id=identifier,state='sent')
                state=payload['state'];usage=usage_values(payload['usage'])
                if state not in {'completed','failed','unknown'}:raise ValueError('Invalid remote send outcome.')
                if call['state'] in {'completed','failed','unknown'}:
                    if (call['state'],call['usage'])!=(state,usage):raise ValueError('Conflicting remote send settlement.')
                else:
                    if call['state']!='sent':raise PermissionError('A remote send must be marked once before settlement.')
                    call['state']='settling';self._write(bound)
                    self._account(bound,self.engine.budget.settle,identifier,state=state,usage=usage)
                    call.update(state=state,usage=usage);self._write(bound)
                return dict(reservation_id=identifier,state=state)
            except (BudgetExceeded,PermissionError,ValueError):raise
            except BaseException:
                # Never refund a root reservation after an uncertain commit.
                bound['stop'].set();raise

    def live_job(self,authenticated_device,job_id):
        """Borrow original host-only handles; never serialize them to the peer."""
        with self._lock:
            bound=self._bound(authenticated_device,job_id,new_send=True)
            return dict(host=bound['host'],context=bound['ctx'],stop=bound['stop'],deadline=bound['deadline'],
                job=copy.deepcopy(bound['row']['job']))

    def stop_job(self,authenticated_device,job_id):
        with self._lock:
            bound=self._bindings.get((authenticated_device,job_id))
            if bound is not None:bound['stop'].set()


class RemoteBudgetProxy:
    """Device-side send seam, with no retry or independent root allowance."""
    def __init__(self,ctx,job_id,*,request,stop):
        if (not isinstance(ctx,TaskContext) or ctx.task_id!=ctx.root_task_id or not callable(request)
                or not isinstance(stop,threading.Event)):
            raise PermissionError('Original remote root and authenticated request channel required.')
        label(job_id);self.context=ctx;self.job_id=job_id;self.request=request;self.stop=stop
        self._lock=threading.RLock();self._calls={}

    def _ask(self,method,payload,expected):
        try:
            result=self.request(method,dict(payload,job_id=self.job_id))
            if (type(result) is not dict or set(result)!={'reservation_id','state'} or result['state']!=expected
                    or type(result['reservation_id']) is not str
                    or re.fullmatch(re.escape(self.context.root_task_id)+':[0-9a-f]{32}',result['reservation_id']) is None):
                raise PermissionError('Remote budget acknowledgement does not bind the original root.')
            return result
        except BaseException:self.stop.set();raise

    def reserve(self,ctx,*,role,request_digest):
        if ctx!=self.context or role!='reviewer':raise PermissionError('Only the original device reviewer scope is allowed.')
        sha(request_digest)
        with self._lock:
            if self.stop.is_set():raise PermissionError('Remote job stopped before model send.')
            result=self._ask('reserve',dict(request_nonce=secrets.token_hex(16),request_digest=request_digest),'reserved')
            identifier=result['reservation_id']
            if identifier in self._calls:raise PermissionError('A prior remote reservation cannot authorize another send.')
            self._calls[identifier]=dict(state='reserved',usage=None)
            return Reservation(identifier,self.context.root_task_id,'reviewer','reserved')

    def mark_sent(self,identifier):
        with self._lock:
            call=self._calls.get(identifier)
            if self.stop.is_set() or call is None or call['state']!='reserved':raise PermissionError('Remote send slot is unavailable or consumed.')
            call['state']='marking'
            response=self._ask('mark_sent',dict(reservation_id=identifier),'sent')
            if response['reservation_id']!=identifier:self.stop.set();raise PermissionError('Remote send slot changed.')
            call['state']='sent'

    def settle(self,identifier,*,state,usage):
        if state not in {'completed','failed','unknown'}:raise ValueError('Invalid send outcome.')
        usage=usage_values(usage)
        with self._lock:
            call=self._calls.get(identifier)
            if call is None:raise PermissionError('Unknown original remote send slot.')
            if call['state'] in {'completed','failed','unknown'}:
                if (call['state'],call['usage'])!=(state,usage):raise ValueError('Conflicting send settlement.')
                return
            if call['state']!='sent':raise PermissionError('Remote send was not acknowledged.')
            response=self._ask('settle',dict(reservation_id=identifier,state=state,usage=copy.deepcopy(usage)),state)
            if response['reservation_id']!=identifier:self.stop.set();raise PermissionError('Remote settlement slot changed.')
            call.update(state=state,usage=usage)
