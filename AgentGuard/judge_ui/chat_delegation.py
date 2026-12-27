"""Explicit per-task file delegation; persisted rows never recreate live handles."""
from dataclasses import asdict
from io import BytesIO
import hashlib
import json
import os
import threading
import time

from agentguard.agent.task_profiles import ExtensionRef
from agentguard.agent.storage import PrivateStore,digest
from agentguard.agent.file_family import FileFamily
from agentguard.agent.delegation import DelegationHost,DELEGATION_TOOLS
from agentguard.core.authority import Authority,Grant,TaskContract
from agentguard.core.objects import ObjectRegistry
from agentguard.core.policy import compile_policy
from agentguard.core.chat_stream import ChatStreamError
from agentguard.workspaces.projects import check_path,pinned_file,_read_bytes


def reference(allow_write=False):
    if type(allow_write) is not bool:raise ValueError('明确选择子任务写入。')
    body=dict(schema='file-delegation',max_children=2,depth=1,shared_budget=True,allow_write=allow_write,
        tools=['list_files','read_file']+(['write_file'] if allow_write else []),templates=['summary','code_review'])
    return ExtensionRef('delegation','delegation-reports' if allow_write else 'delegation-read',digest(body))


def verify_reference(actor,ref):
    if ref not in (reference(False),reference(True)):raise PermissionError('原子任务配置已变化。')


def validate_start(manager,sid):
    if os.name!='nt':raise ValueError('当前子任务文件进程隔离仅在Windows验证；请先使用普通文件工具。')
    from .chat_general import DocumentStore
    derived={r['text_path'] for r in DocumentStore(manager.directory,sid).list()}
    if not any(r['path'].startswith('inputs/') and r['path'] not in derived for r in manager._workspace(sid).inventory()):
        raise ValueError('请先上传至少一份UTF-8文本原件，再开启资料子任务。')


def _state(manager):return PrivateStore(manager.project_state_root/'agent'/'delegation')


def receipt(manager,ctx):
    value=_state(manager).read(ctx.task_id+'.json')
    if value['context']!=asdict(ctx) or value.get('cleanup_confirmed') is not True:
        raise PermissionError('原子任务资源清理未确认；请保留记录并新建任务，不重放旧启动。')
    return value


def _confirmations(manager,ctx,stop,deadline):
    from agentguard.agent.confirmation_queue import ConfirmationQueue
    def present(owner,proposal):
        with manager.condition:
            if stop.is_set() or manager.active!=ctx.session_id:raise PermissionError('原任务已停止。')
            actor=manager._host_context(ctx.session_id)
            task=manager._task_store().get_general(owner,actor,validate_scope=True)
            actual=manager._engine().context(task,actor)
            if actual.root_task_id!=ctx.task_id:raise PermissionError('确认不属于原任务树。')
            row=manager.records[ctx.session_id];row.update(state='awaiting_approval',sequence=row['sequence']+1)
            row['turns'][-1].update(status='awaiting_approval',phase='awaiting_approval',pending_tool=dict(proposal,owner_task_id=owner))
            manager._save(row);manager.condition.notify_all()
    def clear(owner,proposal):
        with manager.condition:
            row=manager.records[ctx.session_id];turn=row['turns'][-1];pending=turn.get('pending_tool')
            if pending and pending.get('request_id')==proposal['request_id'] and pending.get('owner_task_id')==owner:
                turn['pending_tool']=None;row['sequence']+=1
                if not stop.is_set():row['state']='running';turn.update(status='running',phase='tool_review')
                manager._save(row);manager.condition.notify_all()
    queue=ConfirmationQueue(present,clear,stop=stop,deadline=deadline)
    if getattr(manager,'_delegation_confirmation',None) is not None:raise PermissionError('原确认队列尚未关闭。')
    manager._delegation_confirmation=(ctx.session_id,ctx.task_id,queue)
    return queue


def open_task(manager,ctx,spec,catalog,base,ref,*,stop):
    verify_reference(manager._host_context(ctx.session_id),ref)
    state=_state(manager)
    with state.locked():
        if state.path(ctx.task_id+'.json').exists():raise PermissionError('原子任务的实时权限句柄不可从记录重建，请新建任务。')
        saved=dict(context=asdict(ctx),state='preparing',cleanup_confirmed=False,allow_write=ref==reference(True))
        state.write(ctx.task_id+'.json',saved)
    family=None;queue=None
    try:
        from .chat_general import DocumentStore
        derived={r['text_path'] for r in DocumentStore(manager.directory,ctx.session_id).list()}
        materials={};objects=ObjectRegistry(base.workspace.root,owner='user',file_digest_reader=base.workspace.object_digest);grants=[]
        for identifier in spec.artifact_ids:
            meta=manager._artifact_store().metadata(ctx,identifier)
            paths=[s[7:] for s in meta['source_refs'] if s.startswith('upload:inputs/')]
            if len(paths)!=1 or paths[0] in derived:continue
            path=paths[0]
            with manager._artifact_store().open_read(ctx,identifier):pass
            if base.workspace.digest(path)!=meta['sha256']:raise PermissionError('接受的子任务原件已变化。')
            materials[identifier]=path
            resource=objects.register_path(path,owner='user',protected=True)
            grants.append(Grant('read',(resource.resource_id,),('chat-files',),('user',),max_uses=spec.budget.tool_calls))
        if not materials:raise ValueError('没有接受的文本原件。')
        folder=check_path(base.workspace.root/'agent-manifests');folder.mkdir(exist_ok=True);check_path(folder)
        manifests={};allow_write=ref==reference(True)
        for template in ('summary','code_review'):
            path='agent-manifests/'+template+'.json'
            raw=json.dumps(dict(template=template,depth=1,tools=['list_files','read_file','write_file'],
                write_requires_round_selection=True,report_path='outputs/'+template+'-report.md'),sort_keys=True).encode()
            target=check_path(base.workspace.root/path)
            if target.exists():
                if _read_bytes(target,65536)!=raw:raise PermissionError('宿主子任务模板已变化。')
            else:
                with pinned_file(target,create=True) as fd:
                    offset=0
                    while offset<len(raw):
                        written=os.write(fd,raw[offset:])
                        if written<=0:raise OSError('Manifest write made no progress')
                        offset+=written
                    os.fsync(fd)
            resource=objects.register_path(path,owner='user',protected=True)
            grants.append(Grant('delegate',(resource.resource_id,),('chat-files',),('user',),max_uses=1))
            manifests[template]=dict(path=path,sha256=hashlib.sha256(raw).hexdigest())
            if allow_write:
                resource=objects.register_path('outputs/'+template+'-report.md',owner='user')
                grants.append(Grant('write',(resource.resource_id,),('chat-files',),('user',),require_confirmation=True,max_uses=1))
        policy=compile_policy(dict(version=1,rules=[dict(id='workspace-task',when={'eq':{'field':'task.purpose','value':'chat-files'}},
            decision='allow',risk='low',reason='Exact workspace object grants remain required.')]),semantic_scope='global-v1',semantic_drift_action='confirm-v1')
        authority=Authority(TaskContract(ctx.task_id,'main',spec.goal,'chat-files',1,tuple(grants)),policy,objects,base.ledger)
        family=FileFamily(manager.project_state_root/'agent',ctx,base,authority=authority)
        queue=_confirmations(manager,ctx,stop,manager._task_store().get(ctx.task_id)['deadline'])
        def provider(messages,child_stop,emit,**kwargs):
            return manager.provider(manager.records[ctx.session_id]['mode'],messages,child_stop,emit,**kwargs)
        def output(child_ctx,path,result):
            raw=base.workspace.download(path)
            if hashlib.sha256(raw).hexdigest()!=result['sha256']:raise PermissionError('子报告内容变化，未登记为确认产物。')
            child=manager._task_store().get(child_ctx.task_id);pending=child['pending']
            if not pending or pending['kind']!='tool':raise PermissionError('子报告缺少原工具派发记录。')
            row=manager._artifact_store().ingest(child_ctx,BytesIO(raw),name=path.split('/')[-1],mime='text/markdown',
                source_refs=('output:'+path+'#'+result['sha256'],'tool-event:'+child_ctx.task_id+':'+pending['id'],
                    'parent-task:'+ctx.task_id),parent_ids=tuple(child['spec']['artifact_ids']))
            return row.id
        class OwnedDelegation(DelegationHost):
            def __init__(self,*args,**kwargs):
                self._cleanup_lock=threading.RLock();self._cleanup_thread=None
                super().__init__(*args,**kwargs)
            def _save_receipt(self,result):
                saved.update(state='closed' if result.get('cleanup_confirmed') is True else 'unknown',
                    cleanup_confirmed=result.get('cleanup_confirmed') is True,requires_reconciliation=self._fenced)
                with state.locked():
                    if state.read(ctx.task_id+'.json')['context']!=asdict(ctx):raise PermissionError('原子任务资源记录已变化。')
                    state.write(ctx.task_id+'.json',saved)
            def prepare_completion(self):
                with self._cleanup_lock:
                    super().prepare_completion();self._save_receipt(self.family.close())
            def _retain_cleanup(self):
                if self._cleanup_thread is not None:return
                def finish_owned():
                    # No model/tool replay: only join the original owned worker
                    # handles, then close their original shared native services.
                    until=self.row['deadline']+30
                    while time.time()<until:
                        time.sleep(.2)
                        try:
                            if self.close().get('cleanup_confirmed') is True:return
                        except Exception:continue
                self._cleanup_thread=threading.Thread(target=finish_owned,name='agent-child-cleanup',daemon=True)
                self._cleanup_thread.start()
            def close(self):
                with self._cleanup_lock:
                    result=super().close();queue.close()
                    if getattr(manager,'_delegation_confirmation',None)==(ctx.session_id,ctx.task_id,queue):manager._delegation_confirmation=None
                    try:self._save_receipt(result)
                    except BaseException:self._retain_cleanup();raise
                    if result.get('cleanup_confirmed') is True:
                        with manager.condition:
                            manager._delegation_owners.pop(ctx.task_id,None);manager.condition.notify_all()
                    else:self._retain_cleanup()
                    return result
        def unknown(root):
            with manager.condition:
                row=manager.records[ctx.session_id]
                turn=next(t for t in row['turns'] if t.get('task_id')==ctx.task_id)
                turn['delegation_unknown']=True;row['sequence']+=1
                if turn is not row['turns'][-1]:
                    from agentguard.core.chat_stream import ERRORS
                    turn.update(status='failed',phase='failed',error=ERRORS['delegation_unknown'])
                manager._save(row);manager.condition.notify_all()
        from .chat_materials import MaterialScope
        scoped=next((t for t in manager.records[ctx.session_id]['turns'] if t.get('task_id')==ctx.task_id),{}).get('attachments') is not None
        owner=OwnedDelegation(manager._engine(),manager._host_context(ctx.session_id),ctx,family,provider=provider,stop=stop,
            materials=materials,manifests=manifests,allow_write=allow_write,effects=manager._effects(),
            confirm=lambda child_ctx,proposal,child_stop:manager._await_approval(ctx.session_id,proposal,child_stop,owner_task_id=child_ctx.task_id),
            on_output=output,on_unknown=unknown,
            material_scope_factory=(lambda child:MaterialScope(manager,ctx.session_id,manager._task_store().get(child.task_id),child)) if scoped else None)
        if not hasattr(manager,'_delegation_owners'):manager._delegation_owners={}
        manager._delegation_owners[ctx.task_id]=owner
        previous=catalog.before_dispatch
        def gate(context,name,args):
            if name!='collect_task':
                try:owner._validate()
                except PermissionError:raise ChatStreamError('file_unknown' if owner._fenced else 'cancelled') from None
            if previous is not None:previous(context,name,args)
        catalog.before_dispatch=gate
        for definition in DELEGATION_TOOLS:catalog.register(definition,owner)
        return owner
    except BaseException as error:
        if queue is not None:
            queue.close()
            if getattr(manager,'_delegation_confirmation',None)==(ctx.session_id,ctx.task_id,queue):manager._delegation_confirmation=None
        if family is not None:
            result=family.close();saved.update(state='failed',cleanup_confirmed=result.get('cleanup_confirmed') is True)
        with state.locked():state.write(ctx.task_id+'.json',saved)
        if isinstance(error,Exception):raise ChatStreamError('delegation_configuration') from error
        raise
