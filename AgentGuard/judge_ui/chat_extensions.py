"""Explicit human configuration for one fixed local original-reader MCP worker.

Saved descriptors are configuration templates, not persistent process identities
or effect grants. Each task must bind its own real instance through the Guard.
"""
from dataclasses import asdict
import copy
import hashlib
from pathlib import Path
import re
import secrets
import threading
import time

from agentguard.agent.contracts import TaskContext,TaskSpec,ExecutionTarget
from agentguard.agent.storage import PrivateStore,digest
from agentguard.agent.task_profiles import ExtensionRef,TaskProfiles
from agentguard.agent.mcp_container import BASE_IMAGE
from agentguard.workspaces.projects import _read_bytes


class ExtensionService:
    def __init__(self,manager,*,channel_factory=None,clock=time.time):
        from agentguard.agent.mcp_supervisor import MCPContainerChannel
        self.manager=manager;self.clock=clock;self.channel_factory=channel_factory or MCPContainerChannel
        self.root=manager.project_state_root/'agent'/'extensions'
        self.storage=PrivateStore(self.root/'configurations',max_bytes=256*1024)
        self.jobs={};self.proposals={};self.active=None;self.closed=False
        # These are original in-process owners, never reconstructed from JSON.
        self.task_owners={}

    @property
    def busy(self):return self.active is not None or self.has_pending_cleanup()

    def has_pending_cleanup(self):
        with self.manager.condition:
            return (any(j['state'] not in {'discovering','stopping'} and not j['cleanup_confirmed']
                        for j in self.jobs.values())
                    or any(o.closing and not o.done for o in self.task_owners.values()))

    def retry_cleanup(self):
        """Retry only retained original cleanup handles, outside the UI lock.

        A caller may retry this bounded pass after a temporary cleanup/storage
        failure. No discovery, execution, model call or instance recreation runs.
        A live task is never cleaned by this operation unless its owner already
        entered closing. close() additionally requests every original owner stop.
        """
        with self.manager.condition:
            owners=[o for o in self.task_owners.values() if o.closing and not o.done]
            jobs=[j for j in self.jobs.values() if not j['thread'].is_alive() and not j['cleanup_confirmed']]
        for owner in owners:
            try:owner.close(blocking=False)
            except Exception:pass
        for job in jobs:
            owned=job.get('adapter') or job.get('channel')
            if owned is not None:
                try:
                    receipt=owned.close();clean=type(receipt) is dict and receipt.get('cleanup_confirmed') is True
                except Exception:clean=False
                with self.manager.condition:job['cleanup_confirmed']=clean
        return dict(cleanup_confirmed=not self.has_pending_cleanup())

    def _start_channel(self,owner,*args,**kwargs):
        # Register a class instance before its constructor can create a process
        # and then raise. The production factory is MCPContainerChannel itself.
        # An injected function factory must return the actual original handle;
        # if it raises without returning one, the owner remains unresolved.
        factory=self.channel_factory
        if isinstance(factory,type):
            channel=factory.__new__(factory)
            owner.channel=channel
            factory.__init__(channel,*args,**kwargs)
        else:
            channel=factory(*args,**kwargs);owner.channel=channel
        return channel

    def _scope(self,sid):
        host=self.manager._host_context(sid);row=self.manager._load(sid)
        if row.get('archived'):raise PermissionError('请先恢复此会话。')
        target=self.manager._resolve_task_target(ExecutionTarget(
            'local_project',row['project_id']),host) if row.get('project_id') else None
        return dict(host=asdict(host),target=target)

    def _worker(self):
        return hashlib.sha256(_read_bytes(Path(__file__).resolve().parents[1]/'agentguard/agent/mcp_worker.py',65536)).hexdigest()

    def _source(self,sid,identifier):
        ctx=self.manager._intake_context(sid);store=self.manager._artifact_store();meta=store.metadata(ctx,identifier)
        paths=[v[7:] for v in meta['source_refs'] if v.startswith('upload:inputs/')]
        if len(paths)!=1 or meta['size']>65536:raise PermissionError('仅支持本会话上传的64KiB以内UTF-8原件。')
        # A derived parser output is never promoted into an original MCP source.
        from .chat_general import DocumentStore
        if paths[0] in {r['text_path'] for r in DocumentStore(self.manager.directory,sid).list()}:
            raise PermissionError('请选择人类上传原件，不能选择派生文本。')
        with store.open_read(ctx,identifier) as stream:raw=stream.read()
        text=raw.decode('utf-8')
        if '\x00' in text:raise ValueError('此连接只读取UTF-8文本原件。')
        return dict(artifact_id=identifier,path=paths[0],sha256=meta['sha256'],size=meta['size'],name=meta['name'])

    def _connections(self,sid):
        actor=self.manager._host_context(sid)
        return [r for name in self.storage.names('config-')
            if (r:=self.storage.read(name))['descriptor']['scope']['host']==asdict(actor)]

    def _view(self,row):
        value=row['descriptor'];source=value['source']
        return dict(id=row['id'],name='本地原件读取 · '+source['name'],material_name=source['name'],
            sha256=source['sha256'],enabled=row['enabled'],capabilities=['读取已选择原件'])

    def list(self,sid):
        with self.manager.condition:
            self._scope(sid);self.manager._sync_artifacts(sid,snapshot_outputs=False)
            materials=[]
            for meta in self.manager._artifact_store().list(self.manager._intake_context(sid)):
                if not any(v.startswith('upload:inputs/') for v in meta['source_refs']):continue
                try:source=self._source(sid,meta['id'])
                except (ValueError,PermissionError,UnicodeError):continue
                materials.append(dict(id=source['artifact_id'],name=source['name'],size=source['size'],sha256=source['sha256']))
            return dict(materials=materials,connections=[self._view(r) for r in self._connections(sid)])

    def preview(self,sid,artifact_id):
        with self.manager.condition:
            if self.closed or self.busy or self.manager.active:raise RuntimeError('请等待当前操作结束。')
            scope=self._scope(sid);source=self._source(sid,artifact_id)
            if len(self.proposals)>=64:raise ValueError('连接预览已达上限，请重启服务后重新预览。')
            proposal=dict(id='mcp-preview-'+secrets.token_hex(12),scope=scope,source=source,worker=self._worker(),base=BASE_IMAGE,expires=self.clock()+300)
            proposal['digest']=digest(proposal);self.proposals[proposal['id']]=dict(proposal=proposal,used=False)
            return dict(id=proposal['id'],digest=proposal['digest'],material_name=source['name'],size=source['size'],sha256=source['sha256'],
                description='启动固定本地只读MCP组件，仅接入这份原件；发现工具后还需确认目录。需要Docker及准备好的官方Python镜像。',expires=proposal['expires'])

    def _validate(self,sid,proposal):
        if (proposal['scope']!=self._scope(sid) or proposal['worker']!=self._worker() or proposal['base']!=BASE_IMAGE
                or proposal['source']!=self._source(sid,proposal['source']['artifact_id'])):
            raise PermissionError('原件、项目或组件已变化，请重新配置连接。')

    def connect(self,sid,proposal_id,expected_digest):
        with self.manager.condition:
            if self.closed or self.busy or self.manager.active:raise RuntimeError('请等待当前操作结束。')
            record=self.proposals.get(proposal_id);proposal=record['proposal'] if record else None
            if proposal is None or proposal['scope']['host']!=asdict(self.manager._host_context(sid)):
                raise PermissionError('连接预览不属于此会话。')
            if record['used'] or proposal['digest']!=expected_digest or self.clock()>=proposal['expires']:
                raise PermissionError('需要重新预览并确认当前连接。')
            self._validate(sid,proposal)
            if len(self.jobs)>=64 or len(self._connections(sid))>=32:raise ValueError('连接记录已达到上限。')
            record['used']=True;identifier='mcp-job-'+secrets.token_hex(12)
            job=dict(id=identifier,sid=sid,proposal=copy.deepcopy(proposal),state='discovering',stop=threading.Event(),
                catalog=None,cleanup_confirmed=False,error=None,expires=None)
            self.jobs[identifier]=job;self.active=identifier
            thread=threading.Thread(target=self._discover,args=(job,),name='mcp-discovery',daemon=True);job['thread']=thread
            try:thread.start()
            except Exception:self.active=None;job['state']='failed';raise
            return self._job_view(job)

    def _documents(self,source):return [{key:source[key] for key in ('path','size','sha256')}]

    def _reader(self,sid,source):
        def read(path):
            with self.manager.condition:
                if path!=source['path'] or self._source(sid,source['artifact_id'])!=source:raise PermissionError('原件范围已变化。')
                with self.manager._artifact_store().open_read(self.manager._intake_context(sid),source['artifact_id']) as stream:return stream.read()
        return read

    def _discover(self,job):
        from agentguard.tools.mcp_adapter import MCPDirectoryAdapter
        from agentguard.agent.mcp import _directory
        adapter=None;channel=None;tools=None;error=None;clean=False
        sid=job['sid'];proposal=job['proposal'];source=proposal['source']
        actor=proposal['scope']['host'];identifier='task-'+job['id'].rsplit('-',1)[1]
        ctx=TaskContext(actor['owner_id'],sid,identifier,identifier,digest(proposal))
        try:
            channel=self.channel_factory(self.root/'runtime',ctx,self._documents(source),self._reader(sid,source),stop_requested=job['stop'].is_set)
            job['channel']=channel;adapter=MCPDirectoryAdapter(channel);job['adapter']=adapter;tools=_directory(adapter.discover())
            if {t['name'] for t in tools}!={'read_document'}:raise PermissionError('仅支持固定原件读取工具。')
        except Exception as failure:error=type(failure).__name__
        finally:
            if channel is not None:
                try:
                    receipt=adapter.close() if adapter is not None else channel.close()
                    clean=type(receipt) is dict and receipt.get('cleanup_confirmed') is True
                except Exception:clean=False
            else:
                # A constructor failure owns its persistent supervisor fence;
                # without its live handle the product cannot assert cleanup.
                clean=False
            with self.manager.condition:
                job['cleanup_confirmed']=clean;job['error']=error
                try:self._validate(sid,proposal)
                except Exception:error='scope_changed'
                if not clean:job['state']='unknown'
                elif job['stop'].is_set():job['state']='cancelled'
                elif error:job['state']='failed';job['error']=error
                else:
                    job['catalog']=dict(digest=digest(tools),tools=tools);job['expires']=self.clock()+300;job['state']='awaiting_catalog'
                if self.active==job['id']:self.active=None
                self.manager.condition.notify_all()

    def _job(self,sid,identifier):
        self.manager._host_context(sid);job=self.jobs.get(identifier)
        if job is None or job['sid']!=sid:raise PermissionError('连接操作不属于此会话。')
        return job

    def _job_view(self,job):
        return dict(id=job['id'],state=job['state'],cleanup_confirmed=job['cleanup_confirmed'],expires=job['expires'],
            catalog=copy.deepcopy(job['catalog']),error=('组件运行或清理未确认。请检查Docker、镜像准备与组件日志；保留此记录后重试新连接。' if job['state'] in {'unknown','failed'} else None))

    def status(self,sid,identifier):
        with self.manager.condition:return self._job_view(self._job(sid,identifier))

    def stop(self,sid,identifier):
        with self.manager.condition:
            job=self._job(sid,identifier);job['stop'].set()
            if job['state']=='awaiting_catalog':job['state']='cancelled'
            elif job['state']=='discovering':job['state']='stopping'
            return self._job_view(job)

    def accept(self,sid,identifier,expected_digest):
        with self.manager.condition:
            job=self._job(sid,identifier)
            if (self.closed or job['state']!='awaiting_catalog' or job['stop'].is_set() or job['cleanup_confirmed'] is not True
                    or expected_digest!=job['catalog']['digest'] or self.clock()>=job['expires']):
                raise PermissionError('需要新鲜、未使用且清理已确认的工具目录。')
            self._validate(sid,job['proposal'])
            if len(self._connections(sid))>=32:raise ValueError('连接配置已达上限。')
            descriptor=dict(schema='local-mcp-document',scope=job['proposal']['scope'],source=job['proposal']['source'],
                worker=job['proposal']['worker'],base=BASE_IMAGE,catalog=copy.deepcopy(job['catalog']))
            config_id='config-'+secrets.token_hex(12);row=dict(id=config_id,descriptor=descriptor,sha256=digest(descriptor),enabled=True)
            self.storage.write(config_id+'.json',row);job['state']='accepted'
            return dict(connection=self._view(row))

    def configuration(self,sid,identifier):
        if type(identifier) is not str or not re.fullmatch('config-[0-9a-f]{24}',identifier):raise ValueError('请选择已确认的连接。')
        row=self.storage.read(identifier+'.json');descriptor=row['descriptor']
        if (row['id']!=identifier or not row['enabled'] or row['sha256']!=digest(descriptor)
                or descriptor['scope']['host']!=asdict(self.manager._host_context(sid))):raise PermissionError('连接已禁用或不属于此会话。')
        self._validate(sid,descriptor)
        return row

    def reference(self,sid,identifier):
        with self.manager.condition:
            row=self.configuration(sid,identifier);return ExtensionRef('mcp',identifier,row['sha256'])

    def verify_reference(self,actor,reference):
        with self.manager.condition:
            if reference.kind=='delegation':
                if actor!=self.manager._host_context(actor.session_id):raise PermissionError('原子任务宿主身份无效。')
                from .chat_delegation import verify_reference
                return verify_reference(actor,reference)
            if reference.kind=='skill':
                from .chat_skills import skill_service
                return skill_service(self.manager).verify_reference(actor,reference)
            if actor!=self.manager._host_context(actor.session_id) or reference.kind!='mcp':raise PermissionError('当前宿主连接身份无效。')
            row=self.configuration(actor.session_id,reference.id)
            if row['sha256']!=reference.sha256:raise PermissionError('已接受连接摘要变化。')

    def profiles(self):return TaskProfiles(self.root/'profiles',verify_reference=self.verify_reference)

    def task_profile(self,ctx,spec):
        profile=self.profiles().resolve(self.manager._host_context(ctx.session_id),ctx,spec)
        if profile is not None and any(sum(r['kind']==kind for r in profile['references'])>1 for kind in ('mcp','skill','delegation')):
            raise PermissionError('此任务扩展配置暂不支持。')
        return profile

    def task_receipt(self,sid,task_id):
        with self.manager.condition:
            row=self.manager._task_store().get_general(task_id,self.manager._host_context(sid))
            ctx=self.manager._engine().context(row,self.manager._host_context(sid))
            value=self.storage.read('instance-'+task_id[5:]+'.json')
            if value['context']!=asdict(ctx):raise PermissionError('原MCP实例任务不匹配。')
            return copy.deepcopy(value)

    def open_task(self,ctx,spec,base,*,owns_base=False):
        from agentguard.tools.mcp_adapter import MCPDirectoryAdapter
        from agentguard.agent.mcp import MCPRegistry,ConnectionSpec,RegisteredConnection,CapabilityBinding
        from agentguard.agent.mcp_host import MCPDocumentHost,document_scope
        sid=ctx.session_id
        with self.manager.condition:
            if self.closed or self.busy:raise RuntimeError('MCP原组件清理尚未确认，请先保留并核查原任务。')
            profile=self.task_profile(ctx,spec)
            if profile is None:raise PermissionError('原任务没有MCP配置。')
            references=[r for r in profile['references'] if r['kind']=='mcp']
            if len(references)!=1:raise PermissionError('原任务没有唯一MCP配置。')
            reference=ExtensionRef(**references[0]);configuration=self.configuration(sid,reference.id)
            descriptor=configuration['descriptor'];source=descriptor['source'];reader=self._reader(sid,source)
            def check():
                with self.manager.condition:
                    current=self.manager._task_store().get_general(ctx.task_id,self.manager._host_context(sid),validate_scope=True)
                    if current['spec']!=spec.as_dict() or self.manager._engine().context(current,self.manager._host_context(sid))!=ctx:
                        raise PermissionError('MCP原任务范围已变化。')
                    self.verify_reference(self.manager._host_context(sid),reference)
                    if source['artifact_id'] not in spec.artifact_ids:raise PermissionError('原件不在本任务范围。')
                    return ctx
            check();name='instance-'+ctx.task_id[5:]+'.json'
            with self.storage.locked():
                if self.storage.path(name).exists():raise PermissionError('此任务的MCP实例已关闭或中断，请新建任务；不能替换原实例。')
                self.storage.write(name,dict(context=asdict(ctx),cleanup_confirmed=False,state='starting'))
            def release_owner(completed):
                with self.manager.condition:
                    if self.task_owners.get(ctx.task_id) is completed:
                        self.task_owners.pop(ctx.task_id)
                    self.manager.condition.notify_all()
            owner=_TaskMCPOwner(base,self.storage,name,ctx,owns_base,on_done=release_owner)
            self.task_owners[ctx.task_id]=owner
        try:
            with owner.lock:
                if owner.closing:raise RuntimeError('原MCP任务已停止。')
                channel=self._start_channel(owner,self.root/'runtime',ctx,self._documents(source),reader,
                    stop_requested=base.stop.is_set,deadline=self.manager._task_store().get(ctx.task_id)['deadline'])
                adapter=MCPDirectoryAdapter(channel);owner.adapter=adapter;server=reference.id
                binding=CapabilityBinding(server,'original','read_document','document.read','exact-document',
                    'mcp-document-executor','mcp-document-observer',document_scope(source['path'],source['sha256']))
                registry=MCPRegistry(self.root/'registries',ctx.owner_id,[RegisteredConnection(ConnectionSpec(server,'container-stdio','local-original'),adapter)],[binding])
                proposal=registry.prepare(ctx,server);check()
                if proposal['catalog_digest']!=descriptor['catalog']['digest'] or proposal['directory']!=descriptor['catalog']['tools']:
                    raise PermissionError('MCP工具目录已变化，请重新配置并接受。')
                selection=registry.accept(ctx,proposal['id'],proposal['digest'])
                guarded=MCPDocumentHost(base,ctx,spec,registry=registry,selection=selection,documents={'original':{k:source[k] for k in ('path','sha256')}},reader=reader,scope_resolver=check)
                owner.guarded=guarded
                if self.closed:raise RuntimeError('MCP服务正在停止。')
                host=OwnedMCPHost(guarded,adapter,self.storage,name,ctx,owns_base,owner=owner)
                return host,selection['definitions']
        except BaseException:
            try:owner.close()
            except Exception:pass  # The service retains the original owner.
            raise

    def disable(self,sid,identifier):
        with self.manager.condition:
            row=self.configuration(sid,identifier);row['enabled']=False;self.storage.write(identifier+'.json',row)
            return dict(connection=self._view(row))

    def close(self):
        with self.manager.condition:
            self.closed=True
            for job in self.jobs.values():
                if job['state'] in {'discovering','stopping','awaiting_catalog'}:job['stop'].set()
            threads=[job['thread'] for job in self.jobs.values()]
            owners=list(self.task_owners.values())
            for owner in owners:owner.closing=True;owner.base.stop.set()
        until=time.monotonic()+12
        for thread in threads:thread.join(max(0,until-time.monotonic()))
        for owner in owners:
            try:owner.close(blocking=False)
            except Exception:pass
        self.retry_cleanup()
        with self.manager.condition:
            return dict(cleanup_confirmed=not any(t.is_alive() for t in threads)
                and all(j['cleanup_confirmed'] for j in self.jobs.values())
                and all(o.done for o in self.task_owners.values()))


def extension_service(manager):
    with manager.condition:
        if getattr(manager,'_extension_service',None) is None:manager._extension_service=ExtensionService(manager)
        return manager._extension_service


class _TaskMCPOwner:
    """Original task resources plus durable cleanup completion, service-owned.

    Completing one cleanup phase is remembered, so receipt-write retries never
    recreate a channel or replay an MCP request. Locks here are independent of
    manager.condition; service shutdown uses a nonblocking acquisition.
    """
    def __init__(self,base,storage,name,ctx,owns_base,*,on_done=None):
        self.base=base;self.storage=storage;self.name=name;self.context=ctx;self.owns_base=owns_base
        self.channel=None;self.adapter=None;self.guarded=None
        self.lock=threading.RLock();self.closing=False;self.done=False
        self._guarded_done=False;self._component_done=False;self._base_done=not owns_base
        self._receipt=None
        self._on_done=on_done

    def _release_done(self):
        if self._on_done is not None:
            self._on_done(self)
            self._on_done=None

    def close(self,*,blocking=True):
        self.closing=True
        if not self.lock.acquire(blocking=blocking):return dict(cleanup_confirmed=False)
        try:
            if self.done:
                self._release_done()
                return dict(cleanup_confirmed=True)
            first=None
            if not self._guarded_done:
                try:
                    if self.guarded is not None:self.guarded.close()
                    self._guarded_done=True
                except Exception as error:first=error
            if not self._component_done:
                owned=self.adapter if self.adapter is not None else self.channel
                if owned is not None:
                    try:
                        self._receipt=owned.close()
                        self._component_done=type(self._receipt) is dict and self._receipt.get('cleanup_confirmed') is True
                    except Exception as error:first=first or error
            if not self._base_done:
                try:self.base.close();self._base_done=True
                except Exception as error:first=first or error
            clean=self._guarded_done and self._component_done and self._base_done
            # done becomes true only after this exact task receipt is durable.
            # A successful component cleanup stays cached if writing fails.
            self.storage.write(self.name,dict(context=asdict(self.context),cleanup_confirmed=clean,
                state='closed' if clean else 'unknown',component_receipt=self._receipt))
            if not clean:raise RuntimeError('MCP清理未确认，请保留原任务与组件记录。') from first
            self.done=True
            self._release_done()
            return dict(cleanup_confirmed=True)
        finally:self.lock.release()


class OwnedMCPHost:
    """Own both Guard and component handles; cleanup is a completion gate."""
    def __init__(self,guarded,adapter,storage,name,ctx,owns_base,*,owner=None):
        self.guarded=guarded;self.adapter=adapter;self.storage=storage;self.name=name;self.context=ctx;self.owns_base=owns_base
        self.workspace=guarded.base.workspace;self.base=guarded.base;self.runtime=None
        self.ledger=guarded.ledger;self.sources=guarded.sources;self._done=False
        self._owner=owner or _TaskMCPOwner(self.base,storage,name,ctx,owns_base)
        self._owner.guarded=guarded;self._owner.adapter=adapter
        self._owner.channel=adapter.channel
    def configure_runtime(self,runtime):pass
    def call(self,name,args):
        if self._done or self._owner.closing:raise PermissionError('MCP实例已关闭或清理未确认。')
        self.guarded.configure_runtime=self.configure_runtime
        # ToolCatalog may have joined this adapter to its existing source ledger.
        self.guarded.ledger=self.ledger;self.guarded.sources=self.sources
        try:return self.guarded.call(name,args)
        finally:self.runtime=self.guarded.runtime
    def prepare_completion(self):self.close()
    def close(self):
        if self._done:return
        try:self._owner.close();self._done=True
        finally:self.runtime=None
