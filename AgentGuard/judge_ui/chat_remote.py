"""Authenticated HTTP-host bridge and local guarded connector adapters.

The default bridge is one account per existing loopback host storage. A public
multiuser service must supply its authenticated account mapping separately;
request JSON cannot provision an owner or replace this internal bearer.
"""
from __future__ import annotations

import asyncio
import copy
import getpass
import hashlib
import json
from pathlib import Path
import secrets
import threading
import time

from agentguard.remote import RelayServer,RelayState
from agentguard.remote.protocol import PrivateJSON,encode


class RemoteBridge:
    def __init__(self,manager,*,relay=None,account_token=None):
        self.manager=manager
        with manager.condition:
            manager._claim()  # Preserve the existing single-host storage ownership.
        root=manager.directory/'remote'
        self.relay=relay if relay is not None else RelayState(root/'relay.json')
        if account_token is None:
            if relay is not None: raise ValueError('external relay requires host-authenticated account credential')
            private=PrivateJSON(root/'account.json',secret=True)
            saved=private.read({})
            if not saved:
                owner='local-'+secrets.token_hex(12)
                saved=dict(owner=owner,token=self.relay.provision_account(owner))
                private.write(saved)
            account_token=saved['token']
        self.relay.owner(account_token)
        self.account_token=account_token
        self.loop=self.server=self.thread=None
        self.listener_error=None
        self.listener_lock=threading.RLock()
        self._target_router=None;self._budget_broker=None;self._approval_broker=None;self._artifact_receiver=None

    def _directory(self,host):
        if host.owner_id!=self.manager._host_owner():raise PermissionError('Current host account required.')
        result=[]
        for d in self.devices():
            row=dict(id=d['id'],owner_id=host.owner_id,label=d['label'],online=d['online'],revoked=d['revoked'])
            if d.get('product') and 'tool' in d['capabilities']:row.update(copy.deepcopy(d['product']))
            else:row['projects']=list(d['projects'])
            result.append(row)
        return result

    @property
    def target_router(self):
        if self._target_router is not None:return self._target_router
        with self.manager.condition:
            if self._target_router is None:
                from agentguard.agent.targets import TargetRouter
                self._target_router=TargetRouter(self.manager.project_state_root/'agent'/'remote-targets',devices=self._directory)
            return self._target_router

    @property
    def budget_broker(self):
        if self._budget_broker is not None:return self._budget_broker
        with self.manager.condition:
            if self._budget_broker is None:
                from agentguard.agent.remote_budget import RemoteBudgetBroker
                def lookup(device,job_id):
                    with self.relay.lock:
                        row=self.relay.data['jobs'][job_id]
                        if row['device_id']!=device or row['owner']!=self.relay.owner(self.account_token):
                            raise PermissionError('Job does not bind this authenticated device account.')
                        return copy.deepcopy(row)
                self._budget_broker=RemoteBudgetBroker(self.manager.project_state_root/'agent'/'remote-budget',
                    self.manager._engine(),job_lookup=lookup)
            return self._budget_broker

    def targets(self,sid):
        with self.manager.condition:
            return self.target_router.list(self.manager._host_context(sid))

    @property
    def approval_broker(self):
        if self._approval_broker is not None:return self._approval_broker
        with self.manager.condition:
            if self._approval_broker is None:
                from agentguard.agent.remote_approval import RemoteApprovalBroker
                from agentguard.agent.storage import digest
                def confirm(host,ctx,proposal,stop):
                    sid=ctx.session_id
                    with self.manager.condition:
                        row=self.manager._load(sid)
                        if (host!=self.manager._host_context(sid) or self.manager.active!=sid or not row['turns']
                                or row['turns'][-1].get('task_id')!=ctx.task_id):
                            raise PermissionError('No current original remote task confirmation surface.')
                        selected=self.target_router.list(host)['selected']
                        if (selected is None or selected['device']['id']!=proposal['remote_device_id']
                                or selected['project']['id']!=proposal['remote_project_id']):
                            raise PermissionError('Current device project selection changed.')
                        proposal=dict(proposal,remote_device_name=selected['device']['label'],remote_project_name=selected['project']['label'])
                        proposal.pop('digest');proposal['digest']=digest(proposal)
                    return self.manager._await_approval(sid,proposal,stop)
                self._approval_broker=RemoteApprovalBroker(self.budget_broker,confirm=confirm)
            return self._approval_broker

    def _approval_request(self,device,job_id,payload):
        if type(payload) is not dict or set(payload)!={'proposal'}:raise ValueError('Exact native proposal required.')
        return self.approval_broker.confirm(device,job_id,payload['proposal'])

    @property
    def artifact_receiver(self):
        if self._artifact_receiver is not None:return self._artifact_receiver
        with self.manager.condition:
            if self._artifact_receiver is None:
                from agentguard.agent.artifacts import ArtifactStore
                from agentguard.agent.remote_artifacts import RemoteArtifactReceiver
                store=self.manager._artifact_store()
                # The same private catalog and original generated-session quota;
                # only the accepted single-file transport ceiling is 10 MiB.
                receiving=ArtifactStore(store.directory,profile=store.profile,max_input_bytes=10*1024**2,
                    max_read_bytes=10*1024**2,readers=store.readers)
                self._artifact_receiver=RemoteArtifactReceiver(self.manager.project_state_root/'agent'/'remote-artifacts',self.budget_broker,receiving)
            return self._artifact_receiver

    def _artifact_request(self,device,job_id,payload):
        from .chat import now
        bound=self.budget_broker.live_job(device,job_id)
        result=self.artifact_receiver.handle(device,job_id,payload)
        with self.manager.condition:
            sid=bound['context'].session_id;row=self.manager._load(sid)
            if (self.manager.active!=sid or not row['turns'] or row['turns'][-1].get('task_id')!=bound['context'].task_id):
                raise PermissionError('No original active transfer surface.')
            if payload['op']=='begin':
                progress=dict(name=payload['descriptor']['name'],received=0,total=result['size'],state='receiving')
            elif payload['op']=='chunk':
                progress=dict(row['turns'][-1].get('remote_transfer',{}),received=result['offset'],total=result['size'],state='receiving')
            else:
                meta=result['artifact'];progress=dict(name=meta['name'],received=meta['size'],total=meta['size'],state='completed',artifact_id=meta['id'])
            row['turns'][-1]['remote_transfer']=progress
            row.update(sequence=row['sequence']+1,updated=now());self.manager._save(row);self.manager.condition.notify_all()
        return result

    def select_target(self,sid,device_id,project_id):
        from .chat import ChatBusy,now
        with self.manager.condition:
            row=self.manager._load(sid)
            if self.manager.active is not None or row.get('archived'):raise ChatBusy('请先结束任务并恢复会话，再选择设备项目。')
            host=self.manager._host_context(sid)
            self.target_router.select(host,device_id,project_id)
            self.relay.bind_product_session(self.account_token,sid,device_id,project_id)
            selected=self.target_router.list(host)['selected']
            updated=copy.deepcopy(row)
            updated.update(project_id=None,project=None,remote_target=dict(kind='remote_project',device_id=device_id,project_id=project_id),
                remote_project=dict(display_name=selected['project']['label'],device_name=selected['device']['label'],
                    capabilities=selected['project']['capabilities']),sequence=row['sequence']+1,updated=now())
            self.manager._save(updated);self.manager.records[sid]=updated
            return copy.deepcopy(updated)

    def clear_target(self,sid):
        from .chat import ChatBusy,now
        with self.manager.condition:
            row=self.manager._load(sid)
            if self.manager.active is not None:raise ChatBusy('请先停止当前任务，再断开远程项目。')
            self.target_router.clear(self.manager._host_context(sid))
            updated=copy.deepcopy(row);updated.pop('remote_target',None);updated.pop('remote_project',None)
            updated.update(sequence=row['sequence']+1,updated=now())
            self.manager._save(updated);self.manager.records[sid]=updated
            return copy.deepcopy(updated)

    def tool_host(self,sid,context,*,stop,report,history):
        from agentguard.agent.remote_host import RemoteToolHost
        selected=self.target_router.list(self.manager._host_context(sid))['selected']
        if selected is None:raise PermissionError('请重新选择设备和项目。')
        return RemoteToolHost(self.manager._engine(),self.manager._host_context(sid),context,self.target_router,
            relay=self.relay,account_token=self.account_token,broker=self.budget_broker,
            definitions=remote_project_definitions(selected['project']['capabilities']),stop=stop,report=report,history=history)

    def listener_info(self):
        return dict(enabled=bool(self.thread and self.thread.is_alive() and self.server and self.server.uri),
                    url=self.server.uri if self.server else None,
                    transport='WSS outbound connector',public_deployment=False,
                    auth='existing-loopback-host-account',
                    capabilities=['pair','devices','bind','submit','status','cancel','revoke'])

    def start_listener(self,host='127.0.0.1',port=0,*,ssl_context=None,allow_insecure_loopback=False):
        with self.listener_lock:
            if self.thread and self.thread.is_alive(): return self.listener_info()
            ready=threading.Event()
            self.listener_error=None
            def serve():
                loop=asyncio.new_event_loop();self.loop=loop
                asyncio.set_event_loop(loop)
                self.server=RelayServer(self.relay,budget_handler=lambda d,m,p:self.budget_broker.handle(d,m,p),
                    task_owner=self.manager._host_owner(),job_handlers={'approval':self._approval_request,'artifact':self._artifact_request},
                    job_cancel=lambda d,j:self.budget_broker.stop_job(d,j))
                try:
                    loop.run_until_complete(self.server.start(host,port,ssl_context=ssl_context,
                        allow_insecure_loopback=allow_insecure_loopback))
                    ready.set();loop.run_forever()
                except Exception:
                    self.listener_error='listener refused; TLS certificate or explicit loopback development configuration required'
                finally:
                    ready.set()
                    if self.server and self.server.server:
                        loop.run_until_complete(self.server.close())
                    loop.close()
            self.thread=threading.Thread(target=serve,name='agentguard-wss-relay',daemon=True)
            self.thread.start()
            if not ready.wait(10) or self.listener_error:
                raise ValueError(self.listener_error or 'listener startup timed out')
            return self.listener_info()

    def pair(self,label='Local computer'):
        return dict(self.relay.issue_pair(self.account_token,label=label),listener=self.listener_info())

    def devices(self):
        return self.relay.list_devices(self.account_token)

    def revoke(self,device_id):
        return self.relay.revoke(self.account_token,device_id)

    def bind(self,session_id,device_id,project_id):
        self.manager.read(session_id)
        return self.relay.bind_session(self.account_token,session_id,device_id,project_id)

    def submit(self,session_id,task_id,action,args,*,job_id=None,ttl=120):
        self.manager.read(session_id)
        return self.relay.submit(self.account_token,session_id,task_id,action,args,job_id=job_id,ttl=ttl)

    def status(self,job_id):
        return self.relay.status(self.account_token,job_id)

    def cancel(self,job_id):
        return self.relay.cancel(self.account_token,job_id)

    def close(self):
        with self.listener_lock:
            if self.loop and self.loop.is_running():
                if self.server:
                    future=asyncio.run_coroutine_threadsafe(self.server.close(),self.loop)
                    try:future.result(timeout=5)
                    except Exception:pass
                self.loop.call_soon_threadsafe(self.loop.stop)
            if self.thread and self.thread is not threading.current_thread():self.thread.join(5)


_BRIDGE_LOCK=threading.Lock()

def get_remote_bridge(manager):
    with _BRIDGE_LOCK:
        bridge=getattr(manager,'_remote_bridge',None)
        if bridge is None:
            bridge=RemoteBridge(manager)
            manager._remote_bridge=bridge
        return bridge


class GuardedConnectorAdapter:
    """Local registration of the existing ProjectToolHost and bounded model loop.

    No public API invokes models by default. CLI must explicitly opt in and the
    existing DeepSeek configuration must exist; offline tests inject reviewers
    and providers. Human consent binds the exact local preview digest.
    """
    def __init__(self,*,project_root,confirm=None,reviewer=None,provider=None):
        self.project_root=Path(project_root)
        self.confirm=confirm or self.interactive_confirm
        self.reviewer,self.provider=reviewer,provider

    @staticmethod
    def interactive_confirm(preview):
        # This deliberate local human preview is never emitted by wire logs.
        print(json.dumps(preview,ensure_ascii=False,indent=2),flush=True)
        expected=preview.get('digest')
        if not expected:
            return False
        supplied=getpass.getpass('Local approval: type the exact displayed digest, or Enter to refuse: ')
        return secrets.compare_digest(supplied,expected)

    def consent(self,project,preview,job):
        project.validate()
        return self.confirm(copy.deepcopy(preview)) is True

    def _host(self,project,job,stop):
        from .chat_projects import ProjectToolHost
        project.prepare()
        return ProjectToolHost(project,project_root=self.project_root,
            goal=job['args'].get('prompt') or 'Apply this locally reviewed exact project change.',
            stop=stop,confirm=self.confirm,report=lambda event:None,reviewer=self.reviewer)

    def writer(self,project,job,stop):
        def write(edit):
            if stop.is_set() or job['expires_at']<=time.time():
                raise PermissionError('remote operation stopped or expired')
            host=self._host(project,job,stop)
            try:
                if project.path(edit['path'],write=True).exists():
                    host._read(edit['path'])  # Existing content enters the same guarded source ledger.
                host.batch=copy.deepcopy(edit)
                args=dict(path=edit['path'],content=edit['new_content'])
                out=host._guarded('write_project_file',args,project.path(edit['path'],write=True),
                                  operation='write',expected=edit)
                return dict(out,state='allow' if out.get('ok') else out.get('state','block'))
            finally:host.close()
        return write

    def run(self,project,job,stop):
        from .chat_tools import run_tool_loop
        from .chat_projects import PROJECT_SYSTEM,PROJECT_TOOLS
        from agentguard.core.chat_stream import TextStreamClient
        prompt=job['args'].get('prompt')
        if type(prompt) is not str or not prompt or len(prompt.encode('utf-8'))>32000:
            raise ValueError('guarded task requires bounded user prompt')
        # The remote caller can lower budgets, never create a larger authority.
        requested=job['args'].get('budget',{})
        if type(requested) is not dict or set(requested)-{'model_requests','tool_calls','deadline_seconds'}:
            raise ValueError('invalid task budget')
        budget=dict(model_requests=16,tool_calls=32,deadline_seconds=min(900,max(.01,job['expires_at']-time.time())))
        for key,value in requested.items():
            if type(value) is not int or value<1:raise ValueError('invalid task budget')
            budget[key]=min(budget[key],value)
        host=self._host(project,job,stop)
        provider=self.provider or TextStreamClient(self.project_root)
        output=[]
        def emit(text):
            output.append(text)
            if sum(len(part.encode('utf-8')) for part in output)>128*1024:
                stop.set();raise ValueError('remote output exceeds bound')
        result=run_tool_loop(provider=lambda messages,event,delta,**kw:provider('deepseek',messages,event,delta,**kw),
            messages=[dict(role='system',content=PROJECT_SYSTEM),dict(role='user',content=prompt)],
            host=host,tools=PROJECT_TOOLS,stop=stop,emit=emit,budget=budget,report=lambda event:None)
        return dict(ok=True,text=''.join(output),model_requests=result.get('model_requests'),finish_reason=result.get('finish_reason'))


def remote_project_definitions(capabilities):
    """One fixed schema catalog shared by the paired device and its UI host."""
    from .chat_projects import PATH_TOOLS,ENVIRONMENT_TOOLS
    names={'list_project_files','read_project_file','search_project','read_project_range','search_project_sources'}
    if 'apply' in capabilities:names.update({'propose_project_changes','patch_project_files','change_project_paths'})
    if 'run' in capabilities:names.update({'list_project_environments','run_project_command'})
    result=[copy.deepcopy(row) for row in ENVIRONMENT_TOOLS if row['function']['name'] in names]
    if 'artifacts' in capabilities:
        from .device_downloads import definitions
        result.extend(definitions('run' in capabilities))
    return result


class _DeviceTaskStop(threading.Event):
    def __init__(self,deadline,shutdown):
        super().__init__();self.deadline=deadline;self.current=None;self.shutdown=shutdown
    def is_set(self):
        return super().is_set() or self.shutdown.is_set() or time.time()>=self.deadline or self.current is not None and self.current.is_set()


class ProductConnectorAdapter:
    """Execute one tool in the original server task; no device planner or new budget.

    A live device host retains the original source ledger across jobs. Process
    restarts cannot reconstruct this live context from a wire request. The
    connector journal controls replay and the original Guard controls effects.
    """
    def __init__(self,*,project_root,confirm=None,reviewer=None,allow_commands=False):
        if type(allow_commands) is not bool:raise ValueError('Explicit command grant required.')
        self.project_root=Path(project_root);self.confirm=confirm
        self.reviewer=reviewer;self.allow_commands=allow_commands
        self._lock=threading.RLock();self._tasks={};self._closed=False;self._shutdown=threading.Event();self._state=None

    def bind_device_state(self,directory):
        from agentguard.agent.storage import PrivateStore
        with self._lock:
            directory=Path(directory).absolute()
            if self._state is not None:
                if self._state.directory!=directory:raise PermissionError('Original device task state cannot be replaced.')
                return
            if self._tasks:raise PermissionError('Device state must be bound before any task starts.')
            self._state=PrivateStore(directory,max_bytes=4096)

    def _retire(self,task):
        task['stop'].set();task['closed']=True
        if task.get('timer') is not None:task['timer'].cancel()
        state='closed'
        try:task['host'].close()
        except BaseException:state='unknown';raise
        finally:
            if self._state is not None:self._state.write(task['marker'],dict(schema='device-task-context',identity=task['identity'],state=state))

    def _expire(self,key):
        task=self._tasks.get(key)
        if task is None:return
        task['stop'].set()
        with self._lock:
            try:self._retire(task)
            except Exception:task['cleanup_unknown']=True

    def disconnected(self):
        # Signal first, before waiting for an active guarded call to return.
        for task in tuple(self._tasks.values()):task['stop'].set()
        with self._lock:
            first=None
            for task in self._tasks.values():
                try:self._retire(task)
                except Exception as error:first=first or error
            if first is not None:raise first

    def definitions(self,project):
        row=project.validate();capabilities=['list','read','artifacts']
        if row['allow_write']:capabilities+=['propose','apply']
        if self.allow_commands:capabilities.append('run')
        return remote_project_definitions(capabilities)

    def describe(self,project):
        from agentguard.agent.storage import digest
        row=project.validate();info=project.root.lstat()
        capabilities=['list','read','artifacts']
        if row['allow_write']:capabilities+=['propose','apply']
        if self.allow_commands:capabilities.append('run')
        return dict(id=project.id,label=row['display_name'],identity=digest(dict(project_id=project.id,
            directory=[info.st_dev,info.st_ino],allow_write=row['allow_write'])),
            catalog_digest=digest(self.definitions(project)),capabilities=sorted(capabilities))

    def tool(self,project,job,stop,*,request=None,task_owner=None,approval_request=None,control_request=None):
        from agentguard.agent.contracts import TaskContext,sha
        from agentguard.agent.storage import digest
        from agentguard.agent.tools import BoundToolSchemas
        from agentguard.agent.remote_budget import RemoteBudgetProxy
        from agentguard.agent.model_calls import ModelCallScope
        from .chat_projects import ProjectToolHost
        from agentguard.remote.budget_rpc import current_budget_request
        if (self._closed or stop.is_set() or job.get('action')!='tool'
                or job.get('expires_at',0)<=time.time() or job.get('project_id')!=project.id):
            raise PermissionError('Original device tool job is no longer active.')
        args=job.get('args')
        fields={'context','project_identity','catalog_digest','goal','history','deadline','name','arguments'}
        if type(args) is not dict or set(args)!=fields or type(args['context']) is not dict:
            raise ValueError('Exact original task tool envelope required.')
        try:ctx=TaskContext(**args['context'])
        except TypeError:raise ValueError('Original task context required.') from None
        if (ctx.owner_id!=(task_owner or job.get('owner')) or ctx.session_id!=job.get('session_id') or ctx.task_id!=job.get('task_id') or ctx.root_task_id!=ctx.task_id
                or type(args['goal']) is not str or not args['goal'].strip() or len(args['goal'].encode('utf-8'))>16384
                or type(args['deadline']) not in (int,float) or not __import__('math').isfinite(args['deadline'])
                or args['deadline']<job['expires_at'] or not time.time()<args['deadline']<=time.time()+86400):
            raise PermissionError('Job does not bind an active original task.')
        descriptor=self.describe(project)
        if (args['project_identity']!=descriptor['identity'] or args['catalog_digest']!=descriptor['catalog_digest']):
            raise PermissionError('Local project or tool identity changed.')
        history=args['history']
        if (type(history) is not list or len(history)>160 or len(encode(history).encode('utf-8'))>80*1024
                or any(type(m) is not dict or m.get('role') not in {'user','assistant','tool'} for m in history)):
            raise ValueError('Bounded original untrusted conversation required.')
        closing=args['name']=='__close_task__' and args['arguments']=={}
        schemas=BoundToolSchemas(self.definitions(project),ctx).verify()
        if not closing:
            if args['name'] not in {d['function']['name'] for d in schemas}:raise PermissionError('Tool was not locally granted.')
            schemas.validate_call(args['name'],args['arguments'])
        path=args['arguments'].get('path')
        if path not in (None,'','.') and args['name']!='prepare_remote_command_output':
            if args['name'] in {'read_project_range','search_project_sources'}:project.source_path(path)
            else:project.path(path)
        frozen=dict(context=args['context'],project_identity=descriptor['identity'],catalog_digest=descriptor['catalog_digest'],
            goal=args['goal'],history=history,deadline=args['deadline'],account=job['owner'],device=job['device_id'])
        key=(project.id,ctx.task_id);identity=digest(frozen)
        with self._lock:
            if self._closed:raise PermissionError('Device adapter closed.')
            task=self._tasks.get(key)
            if closing:
                if task is None or task['identity']!=identity:raise PermissionError('No original device task to close.')
                self._retire(task)
                return dict(ok=True,state='closed')
            if task is None:
                if len(self._tasks)>=128:raise PermissionError('Device task evidence capacity reached.')
                marker='remote-task-'+digest([project.id,ctx.owner_id,ctx.session_id,ctx.task_id])+'.json'
                if self._state is not None:
                    with self._state.locked():
                        if self._state.path(marker).exists():
                            raise PermissionError('Original device task has a durable prior context; it cannot be reconstructed after restart.')
                        self._state.write(marker,dict(schema='device-task-context',identity=identity,state='active'))
                project.prepare();project.require_resolved()
                task_stop=_DeviceTaskStop(args['deadline'],self._shutdown)
                from agentguard.remote.approval import confirm_local
                confirmation={'request':None}
                def confirm(preview):
                    if task_stop.is_set():raise PermissionError('Original device confirmation stopped.')
                    ask=confirmation['request']
                    if ask is None:
                        from agentguard.remote.job_rpc import current_job_request
                        reply=current_job_request()('approval',{'proposal':preview})
                    else:reply=ask(copy.deepcopy(preview))
                    if (type(reply) is not dict or set(reply)!={'approved','digest'} or type(reply['approved']) is not bool
                            or reply['digest']!=preview['digest'] or task_stop.is_set()):
                        raise PermissionError('Original web approval does not bind this exact live operation.')
                    if not reply['approved']:return False
                    local=self.confirm(preview) if self.confirm is not None else confirm_local(preview,task_stop,task_stop.deadline)
                    return local is True and not task_stop.is_set()
                from agentguard.workspaces.execution import WorkspaceRunner
                runner=WorkspaceRunner(project,project.registry.state_root,output_profile='download-v1') if self.allow_commands else None
                host=ProjectToolHost(project,project_root=self.project_root,goal=args['goal'],stop=task_stop,command_runner=runner,
                    confirm=confirm,
                    report=lambda event:None,reviewer=self.reviewer,task_context=ctx,history=history)
                host.deadline=time.monotonic()+max(0,args['deadline']-time.time());host.operations_left=512
                from .device_downloads import DeviceDownloads
                downloads=DeviceDownloads(host,ctx)
                task=dict(identity=identity,host=host,stop=task_stop,closed=False,marker=marker,confirmation=confirmation,downloads=downloads)
                self._tasks[key]=task
                timer=threading.Timer(max(0,args['deadline']-time.time()),lambda:self._expire(key))
                timer.daemon=True;task['timer']=timer;timer.start()
            if task['identity']!=identity or task['closed'] or task['stop'].is_set():
                raise PermissionError('Original live device task changed or stopped.')
            task['stop'].current=stop
            task['confirmation']['request']=approval_request
            proxy=RemoteBudgetProxy(ctx,job['id'],request=request or current_budget_request(),stop=task['stop'])
            try:
                with ModelCallScope(ctx,'reviewer',proxy,stop=task['stop']):
                    if args['name'] in {'prepare_remote_file','prepare_remote_command_output','publish_remote_download'}:
                        from agentguard.remote.job_rpc import current_job_request
                        result=task['downloads'].call(args['name'],copy.deepcopy(args['arguments']),control_request or (lambda c,p:current_job_request()(c,p)))
                    else:result=task['host'].call(args['name'],copy.deepcopy(args['arguments']))
                if task['stop'].is_set():raise PermissionError('Device job stopped before sealing its result.')
                return result
            except BaseException:
                if task['stop'].is_set():self._retire(task)
                raise

    def close(self):
        self._closed=True;self._shutdown.set()
        with self._lock:
            first=None
            for task in self._tasks.values():
                try:self._retire(task)
                except Exception as error:first=first or error
            if first is not None:raise first
