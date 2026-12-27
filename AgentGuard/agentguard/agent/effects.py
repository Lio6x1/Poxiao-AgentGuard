"""Product-owned effect inventory. Observations never mint an execution permit."""
from dataclasses import asdict
import copy
import json
import secrets
import time

from .contracts import TaskContext
from .storage import PrivateStore,digest
from agentguard.core.reconciliation import EffectReconciler,_directory
from agentguard.workspaces.projects import _read_bytes,check_path


class EffectRegistry:
    def __init__(self,root,*,office_observer=None):
        self.storage=PrivateStore(root,max_bytes=1024*1024);self._issued={};self.office_observer=office_observer

    def _read(self,ctx):
        if not isinstance(ctx,TaskContext):raise PermissionError('Original authenticated task required.')
        path=self.storage.path(ctx.task_id+'.json')
        if not path.exists():return dict(schema='product-effects-v1',context=asdict(ctx),runtimes=[])
        row=self.storage.read(path.name)
        if row.get('schema')!='product-effects-v1' or row.get('context')!=asdict(ctx):
            raise PermissionError('Effect inventory belongs to another task scope.')
        return row

    def install(self,ctx,host,task_store):
        """Called by trusted construction code, including wrapper-only hosts."""
        if getattr(host,'_product_effect_context',None) is not None:
            if host._product_effect_context!=ctx:raise PermissionError('Effect host context changed.')
            return
        previous=host.configure_runtime
        def configure(runtime):
            previous(runtime);self._bind(ctx,host,runtime,task_store)
        host.configure_runtime=configure;host._product_effect_context=ctx
        if getattr(host,'runtime',None) is not None:self._bind(ctx,host,host.runtime,task_store)

    def _bind(self,ctx,host,runtime,task_store):
        control=_directory(runtime.control_root)[1];business=_directory(runtime.authority.objects.root)[1]
        ident='runtime-'+secrets.token_hex(12)
        entry=dict(id=ident,control=control,business=business,workspace_control=_directory(host.workspace.control)[1],
            trace_name=runtime.trace_path.name,trace_head=runtime.trace.head,effects=[])
        with self.storage.locked():
            row=self._read(ctx)
            if len(row['runtimes'])>=32:raise ValueError('Task effect runtime inventory is full.')
            row['runtimes'].append(entry);self.storage.write(ctx.task_id+'.json',row)
        original=runtime._event
        def event(kind,**values):
            result=original(kind,**values)
            with self.storage.locked():
                row=self._read(ctx);current=next(r for r in row['runtimes'] if r['id']==ident)
                if kind=='tool_dispatch' and getattr(runtime,'_effect_marker',None) is not None:
                    rec=runtime.effect_reconciler
                    # A runtime retains its last effect marker after sealing.
                    # A later read has no new marker and must not reconcile or
                    # re-register that unrelated completed operation.
                    path,marker,proof=rec._marker(runtime._effect_marker,pending=False)
                    if marker['request']['request_id']==values.get('request_id'):
                        if proof['state']!='pending':raise PermissionError('Current product dispatch effect was already sealed.')
                        task=task_store.get(ctx.task_id);pending=task['pending']
                        if not pending or pending['kind']!='tool' or pending['status']!='inflight':
                            raise PermissionError('Original product dispatch token is missing.')
                        if len(current['effects'])>=127:raise ValueError('Task effect inventory is full.')
                        current['effects'].append(dict(effect_ref='effect-'+secrets.token_hex(12),marker=path.name,
                            marker_sha256=proof['marker_sha256'],request_id=marker['request']['request_id'],
                            token=pending['token'],product_tool=pending['tool'],args_digest=pending['args_digest'],
                            core_tool=marker['request']['tool']))
                current['trace_head']=runtime.trace.head;self.storage.write(ctx.task_id+'.json',row)
            return result
        runtime._event=event

    def _open(self,entry):
        for key in ('control','business','workspace_control'):
            if _directory(entry[key]['path'])[1]!=entry[key]:raise ValueError('Original effect root identity changed.')
        return EffectReconciler(entry['control']['path'],entry['business']['path'])

    def _bound(self,ctx,effect_ref,task):
        matches=[(runtime,effect) for runtime in self._read(ctx)['runtimes'] for effect in runtime['effects']
            if effect['effect_ref']==effect_ref]
        if len(matches)!=1:raise PermissionError('No effect of this exact task matches the reference.')
        entry,effect=matches[0]
        events=[e for e in task['events'] if e['token']==effect['token']]
        if (len(events)!=1 or events[0]['kind']!='tool' or events[0]['tool']!=effect['product_tool']
                or events[0]['args_digest']!=effect['args_digest']):raise PermissionError('Product dispatch binding changed.')
        rec=self._open(entry);path,marker,proof=rec._marker(effect['marker'],pending=False)
        if proof['marker_sha256']!=effect['marker_sha256'] or marker['request']['request_id']!=effect['request_id']:
            raise ValueError('Original effect marker changed.')
        return entry,effect,events[0],rec,path,marker,proof

    @staticmethod
    def _sealed(rec,marker,proof):
        if proof['state']!='reconciled':raise PermissionError('No original manual reconciliation seal.')
        receipts=rec.require_resolved();receipt=next(r for r in receipts if r['effect_id']==marker['effect_id'])
        if receipt['past_result']!='unknown' or receipt['replay_permitted'] is not False:
            raise ValueError('Original uncertain history changed.')
        if marker['request']['tool']=='fs.write':actual=rec._current_file(marker)[1]
        elif marker['request']['tool']=='artifact.publish':actual=rec._current_artifact(marker)[1]
        else:raise PermissionError('No safe product finalizer for this effect.')
        if rec._summary(actual)!=receipt['observation']:raise ValueError('Current postcondition differs from original seal.')
        return receipt

    def inspect(self,ctx,task):
        result=[]
        for entry in self._read(ctx)['runtimes']:
            for effect in entry['effects']:
                _,_,event,rec,path,marker,proof=self._bound(ctx,effect['effect_ref'],task)
                state='unknown';disposition='unresolved';reason='缺少可独立核对的执行结果，请保留记录并核对原执行端；不会重跑。'
                if proof['state']!='pending':
                    state='recorded';reason='原安全账本已有封存回执。'
                    if event['status'] in {'inflight','unknown'} and proof['state']=='reconciled':
                        try:
                            receipt=self._sealed(rec,marker,proof);disposition=receipt['disposition']
                            state='observed' if disposition=='postcondition_present' else 'not_executed'
                            reason='原核查已经封存，可核对后完成任务记录收尾；不会重新执行。'
                        except (ValueError,RuntimeError,OSError):state='partial'
                else:
                    try:
                        inspection=rec.inspect(path,trace_path=entry['trace_name'],expected_trace_head=entry['trace_head'])
                        disposition=inspection.as_dict()['disposition']
                        state={'postcondition_present':'observed','no_effect_confirmed':'not_executed','unresolved':'partial'}[disposition]
                        reason='已读取当前对象；过去的调用回执仍未确认。' if state!='partial' else '当前对象不足以证明整项操作完成，请核对原执行端。'
                    except (ValueError,RuntimeError,OSError):pass
                office=False
                if effect['core_tool']=='artifact.publish' and state=='observed':
                    try:
                        if self.office_observer is None:raise ValueError('Original office observer unavailable.')
                        self.office_observer(ctx,marker,allow_finalized=proof['state']=='reconciled');office=True
                    except (ValueError,RuntimeError,OSError,KeyError):
                        state='partial';reason='文件与原草稿、来源或下载目录尚未完整匹配，请保留记录并核对。'
                eligible=(effect['core_tool']=='fs.write' and effect['product_tool'] in {'write_file','create_document'}
                    and task.get('project_id') is None and event['status'] in {'inflight','unknown'} and state in {'observed','not_executed'})
                eligible=eligible or (office and effect['product_tool']=='publish_document' and event['status'] in {'inflight','unknown'})
                result.append(dict(effect_ref=effect['effect_ref'],tool=effect['product_tool'],state=state,
                    disposition=disposition,past_result='unknown' if event['status']!='observed' or task.get('requires_reconciliation') else 'recorded',
                    replay_permitted=False,can_confirm=eligible,reason=reason))
        return dict(task_id=ctx.task_id,effects=result,requires_reconciliation=task['requires_reconciliation'],
            reason='' if result else '没有可证明归属的原效果记录。请核对原执行端；不会猜测完成或自动重跑。')

    def propose(self,ctx,task,effect_ref):
        entry,effect,event,rec,path,marker,proof=self._bound(ctx,effect_ref,task)
        views=self.inspect(ctx,task)['effects'];view=next(e for e in views if e['effect_ref']==effect_ref)
        if not view['can_confirm']:raise PermissionError('This effect cannot be safely reconciled here.')
        peers=[e for r in self._read(ctx)['runtimes'] for e in r['effects'] if e['token']==effect['token']]
        if len(peers)!=1:raise PermissionError('A multi-effect operation needs a complete wrapper observation.')
        sealed=self._sealed(rec,marker,proof) if proof['state']=='reconciled' else None
        inspection=None if sealed else rec.inspect(path,trace_path=entry['trace_name'],expected_trace_head=entry['trace_head'])
        observed=sealed or inspection.as_dict()
        proposal=dict(id='reconcile-'+secrets.token_hex(12),effect_ref=effect_ref,task_id=ctx.task_id,
            disposition=observed['disposition'],past_result='unknown',replay_permitted=False,
            observation=observed['observation'],expires_at=int(time.time())+300)
        proposal['digest']=digest(proposal)
        office_proof=self.office_observer(ctx,marker,allow_finalized=bool(sealed)) if effect['core_tool']=='artifact.publish' else None
        self._issued[proposal['id']]=(time.monotonic(),ctx,copy.deepcopy(proposal),rec,inspection,effect,copy.deepcopy(event),entry,marker,office_proof,sealed)
        if len(self._issued)>32:self._issued.pop(next(iter(self._issued)))
        return proposal

    def confirm(self,ctx,task,proposal_id,expected_digest,reason,task_store):
        issued=self._issued.get(proposal_id)
        if (issued is None or issued[1]!=ctx or issued[2]['digest']!=expected_digest
                or time.monotonic()-issued[0]>300):raise PermissionError('Fresh exact reconciliation proposal required.')
        _,_,proposal,rec,inspection,effect,old_event,entry,marker,office_proof,sealed=issued
        if type(reason) is not str or not reason.strip() or len(reason)>1024:raise ValueError('Bounded actual human observation required.')
        _,_,current,*_=self._bound(ctx,effect['effect_ref'],task)
        if current!=old_event or not task['requires_reconciliation']:raise PermissionError('Pending task event changed.')
        # Validate the wrapper marker before sealing anything; project wrappers are
        # deliberately unsupported until their entire publication can be checked.
        from pathlib import Path
        wrapper=None
        if office_proof is not None:self.office_observer(ctx,marker,expected=office_proof,allow_finalized=bool(sealed))
        else:
            wrapper=check_path(Path(entry['workspace_control']['path'])/'unresolved-file-operation.json')
            expected=dict(operation_id=marker['task']['task_id'],path=json.loads(marker['request']['arguments_json'])['path'],request_id=effect['request_id'])
            if wrapper.exists():
                if json.loads(_read_bytes(wrapper,4096))!=expected:raise ValueError('Original file wrapper marker differs.')
            elif not sealed:raise ValueError('Original unresolved wrapper marker is missing.')
        if sealed:
            _,_,_,_,_,_,proof=self._bound(ctx,effect['effect_ref'],task)
            receipt=self._sealed(rec,marker,proof)
            if receipt!=sealed:raise ValueError('Original reconciliation receipt changed.')
        else:receipt=rec.resolve(inspection,confirmation=inspection.confirmation,reason=reason)
        rec.require_resolved()
        if office_proof is not None:self.office_observer(ctx,marker,expected=office_proof,finalize=True,allow_finalized=bool(sealed))
        else:wrapper.unlink(missing_ok=bool(sealed))
        outcome=dict(state='OBSERVED',kind='reconciliation',past_result='unknown',replay_permitted=False,
            original_outcome=old_event['outcome'],original_event_sha256=digest(old_event),
            effect_ref=effect['effect_ref'],receipt=receipt)
        task_store.reconcile(effect['token'],outcome,human_request=True)
        self._issued.pop(proposal_id,None)
        return dict(task_id=ctx.task_id,past_result='unknown',replay_permitted=False,state='reconciled')
