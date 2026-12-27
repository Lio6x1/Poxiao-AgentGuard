"""Exact binary publication through original authority, observer and effect journal."""
from dataclasses import asdict
import hashlib
import json
import secrets
import time
import pytest

from tests.test_project_ranges import project,context
from tests.test_project_guarded_ranges import make_host


def contract(project,raw=b'Public report\n'*8000,*,output_root=None):
    parent=(output_root or project.root)/'office_outputs';parent.mkdir(exist_ok=True)
    return dict(version=1,context=asdict(context()),prepared_id='prepared-'+'a'*24,
        path='office_outputs/output-'+'b'*24+'.txt',name='report.txt',format='txt',
        sha256=hashlib.sha256(raw).hexdigest(),size=len(raw),spec_sha256='c'*64,
        preview_sha256='d'*64,generation_sha256='e'*64,
        directory_identity=[parent.stat().st_dev,parent.stat().st_ino],expires_at=int(time.time())+900),raw


def arguments(value):
    from agentguard.core.artifact_outputs import canonical
    return dict(path=value['path'],publish_contract=canonical(value))


def setup(project,*,mode='normal',register=True):
    from agentguard.core.artifact_outputs import install,observe_artifact
    from agentguard.tools.project_host import ensure_project_runtime
    host=make_host(project);output_root=project.root.parent/'private-conversation';output_root.mkdir(exist_ok=True)
    value,raw=contract(project,output_root=output_root);calls=[]
    runtime=ensure_project_runtime(host,'.')
    def execute(frame):
        calls.append(frame.request.request_id)
        path=output_root/value['path']
        if mode!='missing':path.write_bytes(raw if mode!='wrong' else b'wrong bytes')
        if mode=='lost':raise OSError('Synthetic acknowledgement loss after actual write')
        return dict(isError=False,content=[dict(type='text',text='Published original bytes.')],
            structuredContent=dict(state='completed',prepared_id=value['prepared_id'],
                sha256=value['sha256'],size=value['size'],body='Publication byte receipt; independent observation is required.'))
    def observe(frame,result):
        if mode=='observer_lost':raise OSError('Synthetic independent observer loss')
        if mode=='missing':
            return dict(exists=True,path=value['path'],size=value['size'],sha256=value['sha256'],
                inode=[0,1],request_id=frame.request.request_id,prepared_id=value['prepared_id'])
        actual=observe_artifact(output_root,value['path']);actual.pop('body')
        return dict(actual,request_id=frame.request.request_id,prepared_id=value['prepared_id'])
    install(runtime,executor=execute,observer=observe,output_root=output_root)
    from agentguard.core.authority import Grant,TaskContract
    resource=(runtime.authority.objects.register_artifact(value['path'],
        identity=hashlib.sha256(arguments(value)['publish_contract'].encode()).hexdigest(),owner='user')
        if register else None)
    old=runtime.authority.contract
    runtime.authority.update_contract(TaskContract(old.task_id,old.agent_id,old.goal,old.purpose,old.version+1,
        (() if resource is None else (Grant('write',(resource.resource_id,),(old.purpose,),('user',),require_confirmation=True,max_uses=1),))))
    source=runtime.authority.ledger.register('Create the requested public report.','user','fixture://report')
    runtime.add_source(source.source_id)
    ctx=runtime.mint_operation_context(sdk_call_id='publish-'+secrets.token_hex(12),agent_id=old.agent_id,
        origin='model_tool',parent_event_id=runtime.trace.head,source_ids=tuple(runtime.context_sources))
    return host,runtime,value,raw,calls,ctx


def call(runtime,value,ctx,approval=None):
    from agentguard.core.artifact_outputs import EXECUTOR_ID
    return runtime.call_bound_operation('artifact.publish',arguments(value),context=ctx,executor_id=EXECUTOR_ID,approval=approval)


def approve(runtime,outcome):
    return dict(request_id=outcome['request_id'],ticket=runtime.authority.approve(outcome['request_id']))


def test_binary_publication_asks_then_observes_exact_bytes_and_seals_original_journal(project):
    host,runtime,value,raw,calls,ctx=setup(project)
    try:
        outcome=call(runtime,value,ctx);assert outcome['state']=='ask' and calls==[]
        outcome=call(runtime,value,ctx,approve(runtime,outcome))
        assert outcome['state']=='allow',outcome
        output_root=project.root.parent/'private-conversation'
        assert (output_root/value['path']).read_bytes()==raw and len(raw)>65536 and len(calls)==1
        assert not (project.root/'office_outputs').exists() and list(project.root.iterdir())==[]
        with pytest.raises(ValueError):runtime.authority.objects.resolve('file',str(output_root/value['path']))
        assert runtime.executors.for_tool('artifact.publish')[0].kind=='artifact'
        runtime.effect_reconciler.require_resolved()
        assert any(row.request.tool=='artifact.publish' and row.status=='completed' for row in runtime._call_records.values())
        resource=runtime.authority.objects.resolve('artifact',value['path'])
        assert resource.locator==value['path']
        from agentguard.core.artifact_outputs import observe_artifact
        responsibility=runtime.file_responsibilities.lookup_artifact(resource,observe_artifact(output_root,value['path']))
        assert responsibility is not None and responsibility.parent_ids
        assert json.loads(responsibility.text)['sha256']==value['sha256']
        assert call(runtime,value,ctx)['state']!='allow' and len(calls)==1
    finally:host.close()


def test_artifact_snapshot_is_separate_and_missing_head_cannot_complete_reopen(project):
    from agentguard.core.reconciliation import EffectReconciler
    host,runtime,value,raw,calls,ctx=setup(project)
    try:
        original_head=runtime.file_responsibilities.head
        outcome=call(runtime,value,ctx);assert call(runtime,value,ctx,approve(runtime,outcome))['state']=='allow'
        assert runtime.file_responsibilities.head==original_head
        store=runtime.file_responsibilities.artifact_store()
        assert store.path.name=='artifact-responsibilities.json' and store.path.exists()
        EffectReconciler(runtime.control_root,project.root).require_resolved()
        # Only this fixture's private anchor is changed; original completion,
        # source bundle and raw trace remain available for diagnosis.
        (store.control/(store.STORE_NAME+'.trusted-head')).write_text('0'*64,encoding='ascii')
        with pytest.raises(ValueError):EffectReconciler(runtime.control_root,project.root).require_resolved()
        assert len(calls)==1
    finally:host.close()


@pytest.mark.parametrize('mode',['lost','observer_lost','wrong','missing'])
def test_uncertain_publication_retains_fence_and_never_replays(project,mode):
    host,runtime,value,raw,calls,ctx=setup(project,mode=mode)
    try:
        first=call(runtime,value,ctx);outcome=call(runtime,value,ctx,approve(runtime,first))
        assert outcome['state']!='allow' and len(calls)==1
        with pytest.raises(RuntimeError):runtime.effect_reconciler.require_resolved()
        with pytest.raises((RuntimeError,PermissionError,ValueError)):call(runtime,value,ctx)
        assert len(calls)==1
    finally:host.close()


def test_lost_artifact_ack_can_be_observed_and_sealed_without_replay(project):
    host,runtime,value,raw,calls,ctx=setup(project,mode='lost')
    try:
        first=call(runtime,value,ctx);assert call(runtime,value,ctx,approve(runtime,first))['state']!='allow'
        marker=runtime._effect_marker;rec=runtime.effect_reconciler
        inspection=rec.inspect(marker,trace_path=runtime.trace_path,expected_trace_head=runtime.trace.head)
        assert inspection.as_dict()['disposition']=='postcondition_present'
        receipt=rec.resolve(inspection,confirmation=inspection.confirmation,reason='Checked the original bytes.')
        assert receipt['past_result']=='unknown' and receipt['replay_permitted'] is False
        rec.require_resolved();assert len(calls)==1
        from agentguard.core.reconciliation import EffectReconciler
        EffectReconciler(runtime.control_root,project.root).require_resolved()
        actual=project.root.parent/'private-conversation'/value['path'];assert actual.read_bytes()==raw
    finally:host.close()


def test_changed_artifact_after_inspection_cannot_be_sealed(project):
    host,runtime,value,raw,calls,ctx=setup(project,mode='lost')
    try:
        first=call(runtime,value,ctx);call(runtime,value,ctx,approve(runtime,first));rec=runtime.effect_reconciler
        inspection=rec.inspect(runtime._effect_marker,trace_path=runtime.trace_path,expected_trace_head=runtime.trace.head)
        assert inspection.as_dict()['disposition']=='postcondition_present'
        (project.root.parent/'private-conversation'/value['path']).write_bytes(b'changed original')
        with pytest.raises(ValueError):rec.resolve(inspection,confirmation=inspection.confirmation,reason='checked')
        with pytest.raises(RuntimeError):rec.require_resolved()
        assert len(calls)==1
    finally:host.close()


def test_changed_content_or_preview_cannot_reuse_exact_approval_and_unbound_entry_is_denied(project):
    from agentguard.core.guarded_operations import GuardedOperationError
    host,runtime,value,raw,calls,ctx=setup(project)
    try:
        first=call(runtime,value,ctx);ticket=approve(runtime,first)
        with pytest.raises(GuardedOperationError):runtime.call('artifact.publish',arguments(value))
        changed=dict(value,preview_sha256='f'*64)
        with pytest.raises(PermissionError):call(runtime,changed,ctx,ticket)
        assert calls==[]
        assert not (project.root.parent/'private-conversation'/value['path']).exists()
    finally:host.close()


def test_unregistered_artifact_has_no_dispatch_or_grant(project):
    host,runtime,value,raw,calls,ctx=setup(project,register=False)
    try:
        with pytest.raises((ValueError,PermissionError)):call(runtime,value,ctx)
        assert calls==[] and not (project.root/'office_outputs').exists()
    finally:host.close()


@pytest.mark.parametrize('change',['identity','directory','root'])
def test_host_binding_change_cannot_reuse_approval(project,change):
    host,runtime,value,raw,calls,ctx=setup(project)
    try:
        first=call(runtime,value,ctx);ticket=approve(runtime,first)
        if change=='identity':
            runtime.authority.objects.register_artifact(value['path'],identity='f'*64,owner='user')
        else:
            parent=project.root.parent/'private-conversation'
            if change=='directory':parent=parent/'office_outputs'
            parent.rename(parent.with_name('old_outputs'));parent.mkdir()
        with pytest.raises((ValueError,PermissionError)):call(runtime,value,ctx,ticket)
        assert calls==[]
    finally:host.close()


def test_publication_contract_cannot_target_business_path_or_disable_limits(project):
    from agentguard.core.artifact_outputs import validate_arguments
    value,_=contract(project)
    for changes in ({'path':'app.py'},{'path':'../outside.txt'},{'size':10*1024**2+1},
            {'size':True},{'name':'../report.txt'},{'format':'exe'}, {'version':True}):
        with pytest.raises(ValueError):validate_arguments(arguments(dict(value,**changes)))
