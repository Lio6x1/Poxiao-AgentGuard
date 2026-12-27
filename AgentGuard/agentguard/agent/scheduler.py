"""Bounded host scheduling and file-family coordination, never effect authority.

TaskContext values must already be authenticated/bound by ChildTasks. File keys
are opaque host hashes of real directory/object identities. Observations supplied
to a lease are host receipts, not evidence this module can establish itself.
"""
from concurrent.futures import Future,CancelledError
from contextlib import contextmanager
from dataclasses import asdict
import copy
import math
import os
import re
import secrets
import threading
import time

from .contracts import TaskContext,label,sha
from .storage import PrivateStore,digest


class SchedulerUnknown(RuntimeError):pass


def _deadline(value,clock):
    if type(value) not in (int,float) or not math.isfinite(value) or value<=clock():
        raise ValueError('A finite unexpired original deadline is required.')
    return value


def _stopped(stop,deadline,clock):
    return stop is not None and stop.is_set() or deadline is not None and clock()>=deadline


class Scheduler:
    """At most two lifetime callbacks, explicitly sharing one original root.

Threads are cooperative and daemon-owned. close() never claims a stuck callback
was killed: its cleanup receipt stays false until every owned thread has exited.
"""
    def __init__(self,root,context,*,deadline,stop=None,clock=time.time,on_unknown=None):
        if not isinstance(context,TaskContext) or context.task_id!=context.root_task_id:
            raise PermissionError('Only an authenticated original root may own a scheduler.')
        self.context=context;self.clock=clock;self.deadline=_deadline(deadline,clock)
        if stop is not None and not isinstance(stop,threading.Event):raise ValueError('An owned cooperative stop event is required.')
        if on_unknown is not None and not callable(on_unknown):raise ValueError('Only a host uncertainty callback is accepted.')
        self.stop=stop if stop is not None else threading.Event();self.storage=PrivateStore(root,max_bytes=64*1024)
        self._lock=threading.RLock();self._tasks={};self._nonce=secrets.token_hex(16)
        self._closed=False;self._state='running';self._monitor_stop=threading.Event()
        self._on_unknown=on_unknown;self._unknown_notified=False;self._notification_error=None
        with self.storage.locked():
            if self.storage.path('scheduler.json').exists():
                raise PermissionError('An existing scheduler cannot be reconstructed or replayed from JSON.')
            self.storage.write('scheduler.json',self._snapshot())
        self._monitor=threading.Thread(target=self._watch,name='agent-root-stop',daemon=True)
        try:self._monitor.start()
        except Exception:
            self._state='unknown';self._notify_unknown();self._persist();raise

    def _notify_unknown(self):
        # Stop first, even if the durable record or the host's fence fails.
        # The callback runs without scheduler locks and never replays a tool.
        self.stop.set()
        with self._lock:
            if self._unknown_notified:return
            self._unknown_notified=True
            for row in self._tasks.values():row['stop'].set()
        if self._on_unknown is not None:
            try:self._on_unknown(self.context)
            except BaseException as error:self._notification_error=type(error).__name__

    def _snapshot(self):
        return dict(schema='agent-scheduler',context=asdict(self.context),deadline=self.deadline,nonce=self._nonce,
            state=self._state,closed=self._closed,tasks=[dict(key=key,context=asdict(row['context']),state=row['state'],
                error_type=row.get('error_type')) for key,row in self._tasks.items()],notification_error=self._notification_error)

    def _persist(self):
        with self.storage.locked():
            previous=self.storage.read('scheduler.json')
            if (previous.get('context')!=asdict(self.context) or previous.get('nonce')!=self._nonce
                    or previous.get('deadline')!=self.deadline):
                raise PermissionError('Original scheduler identity changed.')
            self.storage.write('scheduler.json',self._snapshot())

    def _watch(self):
        while not self._monitor_stop.wait(.025):
            if _stopped(self.stop,self.deadline,self.clock):
                try:self.cancel()
                except BaseException:
                    with self._lock:
                        self._state='unknown'
                        for row in self._tasks.values():row['stop'].set()
                    self._notify_unknown()
                return

    def submit(self,key,child_ctx,callback):
        try:return self._submit(key,child_ctx,callback)
        except BaseException:
            if self._state=='unknown':self._notify_unknown()
            raise

    def _submit(self,key,child_ctx,callback):
        label(key,'child launch key')
        if (not isinstance(child_ctx,TaskContext) or (child_ctx.owner_id,child_ctx.session_id,child_ctx.root_task_id)
                !=(self.context.owner_id,self.context.session_id,self.context.task_id) or child_ctx.task_id==self.context.task_id):
            raise PermissionError('A bound direct child of this original root is required.')
        if not callable(callback):raise ValueError('Only a host callback may be scheduled.')
        with self._lock:
            if key in self._tasks:
                if self._tasks[key]['context']!=child_ctx:raise PermissionError('Launch key already names another child scope.')
                return self._tasks[key]['future']
            if self._closed or self._state!='running' or _stopped(self.stop,self.deadline,self.clock):
                raise PermissionError('The original root is stopped, expired or fenced.')
            if len(self._tasks)>=2 or any(row['context'].task_id==child_ctx.task_id for row in self._tasks.values()):
                raise PermissionError('At most two distinct lifetime child launches are permitted.')
            future=Future();row=dict(context=child_ctx,future=future,stop=threading.Event(),state='queued',error_type=None)
            thread=threading.Thread(target=self._run,args=(key,callback),name='agent-child-'+str(len(self._tasks)+1),daemon=True)
            row['thread']=thread;self._tasks[key]=row
            try:self._persist()
            except BaseException:
                row['state']='unknown';self._state='unknown';row['stop'].set()
                future.set_exception(SchedulerUnknown('Child launch state could not be durably recorded.'));raise
            try:thread.start()
            except Exception as error:
                row.update(state='unknown',error_type=type(error).__name__);self._state='unknown';self._persist()
                future.set_exception(SchedulerUnknown('Child thread did not start.'));raise
            return future

    def _run(self,key,callback):
        try:
            with self._lock:
                row=self._tasks[key];future=row['future']
                if not future.set_running_or_notify_cancel():
                    row['state']='cancelled';self._persist();return
                if row['stop'].is_set() or _stopped(self.stop,self.deadline,self.clock):
                    row['state']='cancelled';self._persist();future.set_exception(CancelledError());return
                row['state']='running';self._persist()
        except BaseException as failure:
            with self._lock:
                row.update(state='unknown',error_type=type(failure).__name__);self._state='unknown'
                for sibling in self._tasks.values():sibling['stop'].set()
            self._notify_unknown()
            if not future.done():future.set_exception(SchedulerUnknown('Child start state could not be durably recorded.'))
            return
        result=None;error=None
        try:result=callback(row['stop'])
        except BaseException as failure:error=failure
        with self._lock:
            cancelled=row['stop'].is_set() or self._state=='cancelled' or _stopped(self.stop,self.deadline,self.clock)
            if error is not None and not isinstance(error,CancelledError) or type(result) is dict and (str(result.get('state','')).lower()=='unknown' or result.get('requires_reconciliation') is True):
                row.update(state='unknown',error_type=type(error).__name__ if error is not None else 'UnconfirmedResult')
                self._state='unknown';future_error=SchedulerUnknown('Child execution is unconfirmed; preserve its original task evidence.')
                for sibling in self._tasks.values():
                    if sibling is not row:sibling['stop'].set()
            elif cancelled or isinstance(error,CancelledError):
                if self._state!='unknown':self._state='cancelled'
                row.update(state='cancelled',error_type=None);future_error=CancelledError()
            else:row.update(state='complete',error_type=None);future_error=None
            try:self._persist()
            except BaseException as failure:
                row.update(state='unknown',error_type=type(failure).__name__);self._state='unknown'
                for sibling in self._tasks.values():sibling['stop'].set()
                future_error=SchedulerUnknown('Child state could not be durably recorded.')
        if isinstance(future_error,SchedulerUnknown):self._notify_unknown()
        if future_error is not None:future.set_exception(future_error)
        else:future.set_result(result)

    def cancel(self):
        with self._lock:
            self.stop.set()
            if self._state!='unknown':self._state='cancelled'
            for row in self._tasks.values():
                row['stop'].set()
                if row['state'] in {'queued','running'}:row['state']='cancelled'
            self._persist()
            return self.status()

    def status(self,key=None):
        with self._lock:
            if key is not None and key not in self._tasks:raise ValueError('Unknown owned launch key.')
            rows=self._tasks.items() if key is None else [(key,self._tasks[key])]
            return dict(state=self._state,root_task_id=self.context.task_id,deadline=self.deadline,
                children=[dict(key=name,task_id=row['context'].task_id,state=row['state'],error_type=row.get('error_type'),
                    thread_alive=row['thread'].is_alive()) for name,row in rows])

    def close(self,timeout=12):
        if type(timeout) not in (int,float) or not math.isfinite(timeout) or not 0<=timeout<=30:
            raise ValueError('Bounded scheduler close timeout required.')
        with self._lock:
            self._closed=True
            recording_error=None
            if any(row['state'] in {'queued','running'} for row in self._tasks.values()):
                try:self.cancel()
                except BaseException as error:recording_error=type(error).__name__;self._state='unknown'
            elif self._state=='running':self._state='closed'
            self._monitor_stop.set();threads=[row['thread'] for row in self._tasks.values()]
            try:self._persist()
            except BaseException as error:recording_error=recording_error or type(error).__name__;self._state='unknown'
        if recording_error is not None:self._notify_unknown()
        until=time.monotonic()+timeout
        for thread in (*threads,self._monitor):
            if thread is not threading.current_thread() and thread.ident is not None:thread.join(max(0,until-time.monotonic()))
        with self._lock:
            alive=sum(thread.is_alive() for thread in threads);monitor_stopped=not self._monitor.is_alive()
            return dict(cleanup_confirmed=alive==0 and monitor_stopped and recording_error is None,active_workers=alive,
                monitor_stopped=monitor_stopped,state_recorded=recording_error is None,error_type=recording_error,state=self._state)


class _RWGate:
    def __init__(self):self.condition=threading.Condition();self.readers=0;self.writer=False;self.waiting_writers=0
    def acquire(self,write,stop,deadline,clock):
        with self.condition:
            if write:self.waiting_writers+=1
            try:
                while self.writer or (self.readers>0 if write else self.waiting_writers>0):
                    if _stopped(stop,deadline,clock):raise CancelledError()
                    self.condition.wait(.025)
                if _stopped(stop,deadline,clock):raise CancelledError()
                if write:self.writer=True
                else:self.readers+=1
            finally:
                if write:self.waiting_writers-=1;self.condition.notify_all()
    def release(self,write):
        with self.condition:
            if write:self.writer=False
            else:self.readers-=1
            self.condition.notify_all()


_GATES={};_GATES_LOCK=threading.Lock()


class FileCoordinator:
    """Private persistence and a family RW gate; caller retains actual Guard."""
    def __init__(self,root,*,clock=time.time):self.storage=PrivateStore(root,max_bytes=128*1024);self.clock=clock

    def _gate(self,family):
        key=(os.path.normcase(str(self.storage.directory)),family)
        with _GATES_LOCK:
            if key not in _GATES:
                if len(_GATES)>=2048:raise ValueError('Bounded file coordination family capacity reached.')
                _GATES[key]=_RWGate()
            return _GATES[key]

    def _family(self,ctx,family):
        name='family-'+family+'.json';path=self.storage.path(name)
        if path.exists():
            value=self.storage.read(name)
            if (type(value) is not dict or set(value)!={'schema','family','owner_id','roots','active','unknown'}
                    or value['schema']!='agent-file-family' or value['family']!=family or value['owner_id']!=ctx.owner_id
                    or type(value['roots']) is not dict or len(value['roots'])>512 or type(value['unknown']) is not bool
                    or value['active'] is not None and (type(value['active']) is not str or not re.fullmatch('lease-[0-9a-f]{24}',value['active']))):
                raise PermissionError('Owned file family identity or fence changed.')
            previous=value['roots'].get(ctx.root_task_id)
            if previous is not None and previous!=ctx.session_id:raise PermissionError('Original root belongs to another session.')
        else:value=dict(schema='agent-file-family',family=family,owner_id=ctx.owner_id,roots={},active=None,unknown=False)
        if ctx.root_task_id not in value['roots']:
            if len(value['roots'])>=512:raise ValueError('File family root history capacity reached.')
            value['roots'][ctx.root_task_id]=ctx.session_id
        return name,value

    def _object_name(self,family,obj):return 'object-'+digest([family,obj])+'.json'

    def _object(self,name,ctx,family,obj):
        if not self.storage.path(name).exists():return None
        value=self.storage.read(name)
        if (type(value) is not dict or set(value)!={'schema','family','object','context','id','state','before_sha256','after_sha256','receipt_ref','no_dispatch'}
                or value['schema']!='agent-file-effect' or value['family']!=family or value['object']!=obj
                or value['state'] not in {'pending','observed','unknown'}):
            raise PermissionError('Original file effect record changed.')
        previous=TaskContext(**value['context'])
        if previous.owner_id!=ctx.owner_id:raise PermissionError('File effect belongs to another owner.')
        for key in ('before_sha256','after_sha256'):
            if value[key] is not None:sha(value[key])
        if type(value['id']) is not str or not re.fullmatch('lease-[0-9a-f]{24}',value['id']) or type(value['no_dispatch']) is not bool:
            raise PermissionError('File effect receipt identity changed.')
        if value['state']=='observed' and (type(value['receipt_ref']) is not str or not value['receipt_ref']):
            raise PermissionError('Known file effect lacks an original receipt reference.')
        return value

    @contextmanager
    def operation(self,ctx,family_key,object_key,before_sha,*,write=False,stop=None,deadline=None):
        if not isinstance(ctx,TaskContext):raise PermissionError('Original authenticated file operation context required.')
        sha(family_key);sha(object_key)
        if before_sha is not None:sha(before_sha)
        if type(write) is not bool:raise ValueError('Explicit read/write coordination mode required.')
        if stop is not None and not isinstance(stop,threading.Event):raise ValueError('An owned cooperative file stop event is required.')
        if deadline is not None:_deadline(deadline,self.clock)
        gate=self._gate(family_key);gate.acquire(write,stop,deadline,self.clock);lease=None
        try:
            with self.storage.locked():
                name,family=self._family(ctx,family_key)
                if family['unknown'] or family['active'] is not None:raise PermissionError('This file family has an active or unknown effect; no replay or expiry unlock is permitted.')
                object_name=self._object_name(family_key,object_key);old=self._object(object_name,ctx,family_key,object_key)
                if old is not None and old['state']!='observed':raise PermissionError('Original file effect remains pending or unknown.')
                if write:
                    if old is not None and old['context']['root_task_id']==ctx.root_task_id and (old['context']['session_id']!=ctx.session_id or old['after_sha256']!=before_sha):
                        raise PermissionError('Same-root file destination changed after its observed write.')
                    if not self.storage.path(object_name).exists() and len(self.storage.names('object-'))>=2048:
                        raise ValueError('Bounded persistent file effect capacity reached.')
                    record=dict(schema='agent-file-effect',family=family_key,object=object_key,context=asdict(ctx),id='lease-'+secrets.token_hex(12),
                        state='pending',before_sha256=before_sha,after_sha256=None,receipt_ref=None,no_dispatch=False)
                    family['active']=record['id'];self.storage.write(name,family);self.storage.write(object_name,record)
                    lease=_Lease(self,ctx,name,object_name,record,write=True)
                else:
                    self.storage.write(name,family);lease=_Lease(self,ctx,name,object_name,None,write=False)
            try:yield lease
            except BaseException:
                if lease is not None:lease._finish(failed=True)
                raise
            else:
                known=lease._finish(failed=False)
                if write and not known:raise SchedulerUnknown('Write result lacks a confirmed host observation; preserve its original fence.')
        finally:
            if lease is not None:lease._active=False
            gate.release(write)


class _Lease:
    def __init__(self,coordinator,ctx,family_name,object_name,pending,*,write):
        self.coordinator=coordinator;self.context=ctx;self.family_name=family_name;self.object_name=object_name
        self.pending=copy.deepcopy(pending);self.write=write;self._active=True;self._owner=threading.get_ident();self._observation=None;self._unknown=False

    def _check(self):
        if not self._active or self._owner!=threading.get_ident():raise PermissionError('Only the current owned file lease may record observations.')

    def observe(self,receipt_ref,after_sha,*,confirmed=True,no_dispatch=False):
        self._check()
        if not self.write:raise PermissionError('Read coordination does not mint an effect receipt.')
        if confirmed is not True:
            self._unknown=True;return
        if self._unknown or self._observation is not None:raise PermissionError('Original file lease observation cannot be changed or replayed.')
        if (type(receipt_ref) is not str or not re.fullmatch('[A-Za-z0-9_.:/-]{1,256}',receipt_ref) or type(no_dispatch) is not bool):
            raise ValueError('A bounded original host receipt reference is required.')
        if after_sha is not None:sha(after_sha)
        if no_dispatch and after_sha!=self.pending['before_sha256']:raise PermissionError('A no-dispatch observation cannot change the file identity.')
        self._observation=dict(receipt_ref=receipt_ref,after_sha256=after_sha,no_dispatch=no_dispatch)

    def unknown(self):self._check();self._unknown=True

    def _finish(self,*,failed):
        self._check()
        if not self.write:return True
        with self.coordinator.storage.locked():
            family=self.coordinator.storage.read(self.family_name);actual=self.coordinator.storage.read(self.object_name)
            if (actual!=self.pending or family.get('active')!=self.pending['id'] or family.get('unknown') is not False
                    or family.get('owner_id')!=self.context.owner_id):
                raise PermissionError('Original pending file lease or family fence changed.')
            known=not failed and not self._unknown and self._observation is not None
            if known:
                actual.update(state='observed',**self._observation);self.coordinator.storage.write(self.object_name,actual)
                family['active']=None;self.coordinator.storage.write(self.family_name,family)
            else:
                actual.update(state='unknown');self.coordinator.storage.write(self.object_name,actual)
                family['unknown']=True;self.coordinator.storage.write(self.family_name,family)
            return known
