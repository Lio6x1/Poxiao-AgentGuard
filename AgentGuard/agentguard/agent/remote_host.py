"""A device backend for the original engine; no server filesystem fallback."""
import copy
from dataclasses import asdict
import hashlib
import json
import threading
import time

from agentguard.core.chat_stream import ChatStreamError
from agentguard.remote.catalog import receipt_outcome
from agentguard.remote.protocol import digest
from .contracts import TaskContext,HostContext,ExecutionTarget
from .tools import BoundToolSchemas


class RemoteToolHost:
    def __init__(self,engine,host_context,context,router,*,relay,account_token,broker,definitions,stop,report,history=None):
        if (not isinstance(host_context,HostContext) or not isinstance(context,TaskContext)
                or context.root_task_id!=context.task_id or not isinstance(stop,threading.Event)):
            raise PermissionError('Original authenticated remote root required.')
        self.engine,self.host,self.ctx,self.router=engine,host_context,context,router
        self.relay,self.account_token,self.broker=relay,account_token,broker
        self.definitions=BoundToolSchemas(definitions,context).verify()
        self.history=copy.deepcopy([] if history is None else history)
        self.stop,self.report=stop,report;self._closed=False;self._released=False;self._job=None;self._dispatched=False
        row=self.engine.store.get_general(context.task_id,host_context,validate_scope=True)
        if self.engine.context(row,host_context)!=context or row['spec']['target']['kind']!='remote_project':
            raise PermissionError('Original task is not a device project.')
        self.target=ExecutionTarget(**row['spec']['target'])

    def _current(self,*,cleanup=False):
        row=self.engine.store.get_general(self.ctx.task_id,self.host,validate_scope=True)
        if (self.engine.context(row,self.host)!=self.ctx or row['spec']['target']!=asdict(self.target)
                or time.time()>=row['deadline'] or not cleanup and (self.stop.is_set() or row['state']!='running')):
            raise PermissionError('Original remote task stopped, expired or changed.')
        binding=self.router.resolve(self.host,self.target,require_online=True)
        selected=self.router.list(self.host)['selected']
        if selected is None or digest(selected)!=binding['identity'][1] or selected['device']['id']!=self.target.device_id:
            raise PermissionError('Device selection changed before dispatch.')
        if selected['project']['catalog_digest']!=digest(list(self.definitions)):
            raise PermissionError('Device tool catalog does not match this host.')
        return row,selected['project']

    def _submit(self,name,args,*,cleanup=False):
        row,project=self._current(cleanup=cleanup)
        pending=row['pending']
        if cleanup:
            request_key='close-'+self.ctx.task_id
        else:
            expected=hashlib.sha256(json.dumps(args,ensure_ascii=False,sort_keys=True,allow_nan=False).encode()).hexdigest()
            if not pending or pending['kind']!='tool' or pending['tool']!=name or pending['args_digest']!=expected:
                raise PermissionError('No original engine tool dispatch owns this request.')
            request_key=pending['id']
        payload=dict(context=asdict(self.ctx),project_identity=project['identity'],catalog_digest=project['catalog_digest'],
            goal=row['goal'],history=self.history,deadline=row['deadline'],name=name,arguments=copy.deepcopy(args))
        job_id='job-'+digest([self.ctx.task_id,request_key,payload])[:24]
        with self.relay.lock:
            binding=self.relay.data['sessions'].get(self.relay.owner(self.account_token)+'/'+self.ctx.session_id)
            if (not binding or binding['device_id']!=self.target.device_id or binding['project_id']!=self.target.project_id):
                raise PermissionError('Original relay session target changed.')
            ttl=min(900,row['deadline']-time.time()-.05)
            if ttl<=0:raise PermissionError('Original task deadline reached.')
            job=self.relay.submit(self.account_token,self.ctx.session_id,self.ctx.task_id,'tool',payload,
                job_id=job_id,ttl=ttl,defer_dispatch=not cleanup)
        if not cleanup and job['state'] in {'queued','running'}:
            try:
                # Task scope validation consults the device catalog: never hold
                # the relay lock while acquiring task/budget state locks. Until
                # the original broker registration is durable, no worker sees it.
                self.broker.register(self.host,self.ctx,job_id,self.target.device_id,stop=self.stop)
                self._current()
                job=self.relay.activate_product_job(self.account_token,job_id)
            except BaseException:
                self._cancel(job);raise
        self._job=job;self._dispatched=True
        return job

    def _cancel(self,job):
        try:self.relay.cancel(self.account_token,job['id'])
        except (ValueError,PermissionError,KeyError):pass

    def _wait(self,job,*,cleanup=False,timeout=None):
        until=min(job['expires_at'],time.time()+timeout) if timeout is not None else job['expires_at']
        last=None
        while time.time()<until:
            try:self._current(cleanup=cleanup)
            except (PermissionError,ConnectionError,ValueError,OSError):
                self._cancel(job);raise ChatStreamError('file_unknown') from None
            row=self.relay.status(self.account_token,job['id'])
            if row['state']!=last:
                self.report(dict(phase='remote_tool',remote_job=job['id'],device_id=self.target.device_id,
                    project_id=self.target.project_id,state=row['state']))
                last=row['state']
            if row['state']=='completed':
                try:return receipt_outcome(job,row['result'])
                except (ValueError,PermissionError,TypeError):raise ChatStreamError('file_unknown') from None
            if row['state'] not in {'queued','running'}:raise ChatStreamError('file_unknown')
            if cleanup:time.sleep(.05)
            else:self.stop.wait(.05)
        self._cancel(job);raise ChatStreamError('file_unknown')

    def call(self,name,args):
        if self._closed or self._released:raise PermissionError('Original device host closed.')
        self.definitions.validate_call(name,args)
        return self._wait(self._submit(name,args))

    def prepare_completion(self):
        if self._released or not self._dispatched:return
        result=self._wait(self._submit('__close_task__',{},cleanup=True),cleanup=True,timeout=30)
        if result!={'ok':True,'state':'closed'}:raise ChatStreamError('file_unknown')
        self._released=True

    def close(self):
        if self._closed:return
        try:
            if self._dispatched and not self._released:
                if self._job is not None:self._cancel(self._job)
                try:
                    result=self._wait(self._submit('__close_task__',{},cleanup=True),cleanup=True,timeout=5)
                    self._released=result=={'ok':True,'state':'closed'}
                except (ValueError,OSError,ChatStreamError):pass
                self.report(dict(tool='remote_cleanup',state='allow' if self._released else 'unknown'))
        finally:self._closed=True
