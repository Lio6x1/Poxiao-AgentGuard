"""Outbound connector: explicit local grants, durable receipts, guarded callbacks."""
from __future__ import annotations

import asyncio
import copy
from pathlib import Path
import ssl
import threading
import time

from .protocol import (ACTIONS, EFFECTS, MAX_MESSAGE, WIRE_LOG, PrivateJSON, decode, digest,
                       encode, identifier, validate_uri)


class EffectUnknown(RuntimeError):
    """A dispatched local effect has no durable resolved receipt; do not repeat."""


class Connector:
    def __init__(self,uri,state_root,projects,*,pair_code=None,confirmed=False,
                 ssl_context=None,allow_insecure_loopback=False,consent=None,writer=None,runner=None,tool_adapter=None):
        if confirmed is not True:
            raise PermissionError('local user must confirm device and explicit project access')
        self.uri=validate_uri(uri,allow_insecure_loopback)
        if ssl_context is not None and (ssl_context.verify_mode!=ssl.CERT_REQUIRED or not ssl_context.check_hostname):
            raise ValueError('connector TLS must verify certificate and hostname')
        from agentguard.workspaces.projects import ProjectWorkspace, check_path
        if type(projects) is not dict or not 1 <= len(projects) <= 50:
            raise ValueError('select explicit local projects')
        for key,project in projects.items():
            identifier(key)
            if not isinstance(project,ProjectWorkspace) or key!=project.id:
                raise ValueError('project grant must be a locally registered workspace')
            project.validate()
        self.projects=dict(projects)
        self.state_root=check_path(Path(state_root).absolute())
        for project in projects.values():
            if self.state_root.is_relative_to(project.root) or project.root.is_relative_to(self.state_root):
                raise ValueError('connector state must be separate from shared project')
        self.credentials=PrivateJSON(self.state_root/'device.json',secret=True)
        self.journal_store=PrivateJSON(self.state_root/'receipts.json',secret=True)
        self.saved=self.credentials.read({})
        if self.saved and self.saved.get('uri')!=self.uri:
            raise PermissionError('saved device identity belongs to another relay')
        self.device_id=self.saved.get('device_id')
        self.device_token=self.saved.get('token')
        self.owner=self.saved.get('owner')
        self.pair_code=pair_code
        self.ssl_context=ssl_context
        self.consent,self.writer,self.runner=consent,writer,runner
        self.capabilities=['list','read','propose']
        if callable(consent) and callable(writer): self.capabilities.append('apply')
        if callable(runner): self.capabilities.append('run')
        self.tool_adapter=tool_adapter;self.product=None;self.task_owner=None
        if tool_adapter is not None:
            if not all(callable(getattr(tool_adapter,key,None)) for key in ('describe','tool','close','bind_device_state','disconnected')):
                raise ValueError('A local guarded single-tool adapter is required.')
            tool_adapter.bind_device_state(self.state_root/'product-tasks')
            from .catalog import product_catalog
            identity_store=PrivateJSON(self.state_root/'product-identity.json')
            identity=identity_store.read({})
            if not identity:
                identity={'identity':__import__('secrets').token_hex(32)};identity_store.write(identity)
            if set(identity)!={'identity'}:raise ValueError('Invalid local product identity.')
            self.product=product_catalog(dict(identity=identity['identity'],
                projects=[tool_adapter.describe(project) for project in projects.values()]),list(projects))
            self.capabilities.append('tool')
        self.receipts=self.journal_store.read({'jobs':{}})
        if set(self.receipts)!={'jobs'} or type(self.receipts['jobs']) is not dict:
            raise ValueError('invalid connector journal')
        self.lock=threading.RLock()
        self.stopped=threading.Event()
        self.ready=asyncio.Event()
        self._workers={}
        self._deadlines={}
        self._tasks=set()
        self._project_locks={key:threading.Lock() for key in projects}
        self.last_error=None
        # An unsealed started receipt fences effects after process restart.
        changed=False
        for row in self.receipts['jobs'].values():
            if row['state']=='running':
                row['state']='unknown'; changed=True
        if changed: self.journal_store.write(self.receipts)

    async def wait_ready(self):
        await self.ready.wait()

    def stop(self):
        self.stopped.set()
        for event in list(self._workers.values()): event.set()

    def _check(self,job,stop):
        if self.stopped.is_set() or stop.is_set() or job['expires_at'] <= time.time():
            raise PermissionError('job stopped or expired')
        project=self.projects.get(job['project_id'])
        if project is None:
            raise PermissionError('project was not locally authorized')
        project.validate()
        return project

    @staticmethod
    def _validate_job(job, *, arguments=True):
        required={'id','owner','device_id','project_id','session_id','task_id','action','args','expires_at'}
        if type(job) is not dict or not required <= set(job) or set(job)-required-{'state','result'}:
            raise ValueError('invalid job fields')
        for key in ('id','owner','device_id','project_id','session_id','task_id'): identifier(job[key])
        if (job['action'] not in ACTIONS or type(job['args']) is not dict
                or type(job['expires_at']) not in (float,int)):
            raise ValueError('invalid job types')
        encode(job)
        # Only scoped arguments; no model or relay can supply a host root.
        allowed={'list':{'path','cursor'},'read':{'path','start_line','max_lines'},
                 'propose':{'edits'},'apply':{'change_id','digest'},'run':{'prompt','budget'},
                 'tool':{'context','project_identity','catalog_digest','goal','history','deadline','name','arguments'}}
        if arguments and set(job['args'])-allowed[job['action']]:
            raise ValueError('unsupported local action argument')

    def execute(self,job,stop):
        """Local-only seam. Network path additionally verifies paired owner/device.

        Callback registration is an explicit local host capability. The relay
        cannot manufacture consent, a guarded writer or the task runner.
        """
        self._validate_job(job)
        project=self._check(job,stop)
        if self.owner is not None and (job['owner']!=self.owner or job['device_id']!=self.device_id):
            raise PermissionError('job does not bind paired local device')
        action,args=job['action'],job['args']
        if action=='apply' and (not callable(self.consent) or not callable(self.writer)):
            raise PermissionError('local consent and guarded writer are required')
        if action=='run' and not callable(self.runner):
            raise PermissionError('no local guarded task adapter registered')
        if action=='tool' and self.tool_adapter is None:raise PermissionError('No original-root device tool adapter registered.')
        fingerprint=digest({key:value for key,value in job.items() if key not in ('state','result')})
        with self._project_locks[project.id],self.lock:
            old=self.receipts['jobs'].get(job['id'])
            if old:
                if old['fingerprint']!=fingerprint:
                    raise ValueError('job identifier binds another request')
                if old['state']=='completed': return copy.deepcopy(old['result'])
                raise EffectUnknown('prior dispatch unresolved or refused; do not repeat')
            if action in EFFECTS and any(row['project_id']==project.id and row['state'] in ('running','unknown')
                                         for row in self.receipts['jobs'].values()):
                raise EffectUnknown('project has an unresolved remote effect')
            if len(self.receipts['jobs'])>=1000:
                raise ValueError('receipt capacity reached; replay records retained')
            receipt=dict(fingerprint=fingerprint,project_id=project.id,state='running',result=None)
            self.receipts['jobs'][job['id']]=receipt
            self.journal_store.write(self.receipts)  # Durable before any dispatch.
            try:
                result=self._dispatch(project,job,stop)
                self._check(job,stop)
                encode(result)
                receipt.update(state='completed',result=copy.deepcopy(result))
                self.journal_store.write(self.receipts)
                return result
            except BaseException:
                receipt['state']='unknown' if action in EFFECTS else 'failed'
                self.journal_store.write(self.receipts)
                raise

    def _dispatch(self,project,job,stop):
        from agentguard.workspaces.changes import ChangeStore
        from agentguard.workspaces.files import text_snippet
        args,action=job['args'],job['action']
        self._check(job,stop)
        if action=='tool':
            from .catalog import tool_receipt
            return tool_receipt(job,self.tool_adapter.tool(project,copy.deepcopy(job),stop,task_owner=self.task_owner or job['owner']))
        if action=='list':
            return project.list_files(path=args.get('path',''),cursor=args.get('cursor',0))
        if action=='read':
            # Human-facing remote file preview. Model tool calls belong in the
            # injected guarded runner, which preserves AgentGuard review.
            text=project.download(args.get('path')).decode('utf-8-sig')
            return text_snippet(text,start_line=args.get('start_line',1),max_lines=args.get('max_lines',200))
        if action=='run':
            return self.runner(project,copy.deepcopy(job),stop)
        store=ChangeStore(self.state_root,project)
        if action=='propose':
            return store.propose(args.get('edits'))
        preview=store.inspect(args.get('change_id'))
        if preview['digest']!=args.get('digest'):
            raise PermissionError('remote approval does not match the local exact preview')
        # Callback must present the full local preview to a human; a bool from
        # the remote request is never an approval and is not an allowed arg.
        if self.consent(project,copy.deepcopy(preview),copy.deepcopy(job)) is not True:
            raise PermissionError('local human declined this exact change')
        self._check(job,stop)
        guarded_writer=self.writer(project,copy.deepcopy(job),stop)
        if not callable(guarded_writer): raise PermissionError('no guarded writer')
        def write(dispatch):
            self._check(job,stop)
            return guarded_writer(dispatch)
        return store.apply(preview['change_id'],expected_digest=preview['digest'],writer=write,stop=stop)

    async def _execute_wire(self,ws,job,event,send_lock,budget_rpc=None,job_rpc=None):
        state='completed'
        try:
            if budget_rpc is None:result=await asyncio.to_thread(self.execute,job,event)
            else:
                from .budget_rpc import job_budget_scope
                from .job_rpc import job_control_scope
                with job_budget_scope(budget_rpc,job,event),job_control_scope(job_rpc,job,event):
                    result=await asyncio.to_thread(self.execute,job,event)
            if type(result) is dict and result.get('state')=='unknown': state='unknown'
        except EffectUnknown:
            state,result='unknown',{'error':'prior effect unresolved; local reconciliation required'}
        except Exception:
            state='unknown' if job['action'] in EFFECTS else 'failed'
            result={'error':'local action refused or unresolved'}
        try:
            async with send_lock:
                await ws.send(encode(dict(type='result',job_id=job['id'],state=state,result=result)))
        except Exception:
            pass  # Durable receipt, not network success, controls replay.
        finally:
            self._workers.pop(job['id'],None)

    async def run_once(self):
        from websockets.asyncio.client import connect
        context=self.ssl_context or ssl.create_default_context() if self.uri.startswith('wss:') else None
        options=dict(max_size=MAX_MESSAGE,max_queue=4,compression=None,open_timeout=5,close_timeout=1,
                     ping_interval=20,ping_timeout=20,proxy=None,logger=WIRE_LOG)
        if context is not None: options['ssl']=context
        async with connect(self.uri,**options) as ws:
            send_lock=asyncio.Lock()
            from .budget_rpc import BudgetRPCClient
            from .job_rpc import JobRPCClient
            async def send_budget(message):
                async with send_lock:await ws.send(encode(message))
            budget_rpc=BudgetRPCClient(send_budget)
            job_rpc=JobRPCClient(send_budget)
            if self.device_token:
                hello=dict(type='device',device_id=self.device_id,token=self.device_token,projects=list(self.projects),capabilities=self.capabilities)
            elif self.pair_code:
                hello=dict(type='device',pair_code=self.pair_code,projects=list(self.projects),capabilities=self.capabilities)
            else:
                raise PermissionError('pairing code or saved device credentials required')
            if self.product is not None:hello['product']=self.product
            await ws.send(encode(hello))
            welcome=decode(await asyncio.wait_for(ws.recv(),5))
            if welcome['type']!='welcome' or set(welcome)!=({'type','owner','device_id','token','task_owner'} if self.product is not None else {'type','owner','device_id','token'}):
                raise PermissionError('relay authentication refused')
            if self.product is not None:self.task_owner=identifier(welcome['task_owner'])
            identifier(welcome['device_id']); identifier(welcome['owner'])
            if self.owner is not None and (welcome['owner']!=self.owner or welcome['device_id']!=self.device_id):
                raise PermissionError('relay changed paired identity')
            self.device_id,self.device_token,self.owner=welcome['device_id'],welcome['token'],welcome['owner']
            self.saved=dict(uri=self.uri,device_id=self.device_id,token=self.device_token,owner=self.owner)
            self.credentials.write(self.saved)  # Persist before confirming rotation.
            await ws.send(encode(dict(type='ack',token=self.device_token)))
            if decode(await asyncio.wait_for(ws.recv(),5))!={'type':'ready'}:
                raise PermissionError('relay rotation refused')
            self.pair_code=None
            self.ready.set()
            try:
                while not self.stopped.is_set():
                    try: message=decode(await asyncio.wait_for(ws.recv(),.1))
                    except asyncio.TimeoutError:
                        for job_id,event in list(self._workers.items()):
                            if self._deadlines.get(job_id,0)<=time.time(): event.set()
                        continue
                    if message['type']=='job' and set(message)=={'type','job'}:
                        job=message['job']; self._validate_job(job,arguments=False)
                        if job['owner']!=self.owner or job['device_id']!=self.device_id:
                            raise PermissionError('cross device job refused')
                        if len(self._workers)>=1:
                            raise PermissionError('device already has an active job')
                        event=threading.Event(); self._workers[job['id']]=event
                        self._deadlines[job['id']]=job['expires_at']
                        task=asyncio.create_task(self._execute_wire(ws,job,event,send_lock,budget_rpc,job_rpc))
                        self._tasks.add(task); task.add_done_callback(self._tasks.discard)
                    elif message['type']=='budget_response':budget_rpc.deliver(message)
                    elif message['type']=='job_response':job_rpc.deliver(message)
                    elif message['type']=='cancel' and set(message)=={'type','job_id'}:
                        if message['job_id'] in self._workers: self._workers[message['job_id']].set()
                    elif message=={'type':'pong'}: pass
                    elif message['type']=='error': raise PermissionError('relay refused device')
                    else: raise ValueError('invalid relay message')
            finally:
                budget_rpc.close()
                job_rpc.close()
                self.ready.clear()
                for event in list(self._workers.values()): event.set()
                if self.tool_adapter is not None:await asyncio.to_thread(self.tool_adapter.disconnected)
                # Do not cancel the worker task: its thread must finish and seal
                # its durable receipt. The local adapter receives cancellation.

    async def run(self):
        from websockets.exceptions import ConnectionClosed
        self._deadlines={}
        delay=.1
        while not self.stopped.is_set():
            try:
                await self.run_once()
                delay=.1
            except (PermissionError,ssl.SSLCertVerificationError,ValueError):
                self.last_error='authentication, TLS or protocol refused'
                break
            except (ConnectionClosed,OSError,asyncio.TimeoutError):
                self.last_error='relay unavailable; reconnecting'
            deadline=time.monotonic()+delay
            while not self.stopped.is_set() and time.monotonic()<deadline:
                await asyncio.sleep(.05)
            delay=min(delay*2,5)
        for event in list(self._workers.values()): event.set()
        if self._tasks:
            await asyncio.gather(*self._tasks,return_exceptions=True)
        if self.tool_adapter is not None:await asyncio.to_thread(self.tool_adapter.close)
