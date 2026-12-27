"""Explicit managed memory mutations use the original permit and observer."""
import pytest
from agentguard.core.authority import Authority,Grant,TaskContract
from agentguard.core.objects import ObjectRegistry
from agentguard.core.policy import compile_policy
from agentguard.core.runtime import AgentRuntime
from agentguard.core.host_executors import executor_id_for
from tests.test_user_memory import managed
from tests.test_semantic_compact import CompactClient


@pytest.fixture
def memory_runtime(tmp_path):
    business=tmp_path/'business';business.mkdir();cap=business/'memory-cap';cap.mkdir()
    control=tmp_path/'control';control.mkdir();store,rows,source=managed(control/'managed')
    objects=ObjectRegistry(business,owner='user');objects.register_directory_view(str(cap),lambda:store.head)
    resource=objects.resolve('file',str(cap))
    grants=tuple(Grant(op,(resource.resource_id,),('memory-user',),('user',),require_confirmation=op!='read') for op in ('read','write','delete'))
    policy=compile_policy(dict(version=1,rules=[dict(id='memory',when={'eq':{'field':'task.purpose','value':'memory-user'}},
        decision='allow',risk='low',reason='Exact private memory scope and confirmation remain required.')]))
    authority=Authority(TaskContract('memory-task','main','Manage the explicit user preference.','memory-user',1,grants),policy,objects,store.ledger)
    class NoExternalTools:
        catalog=()
        def close(self):pass
        def dispatch(self,*a,**k):pytest.fail('Memory host must never dispatch an external MCP tool')
    runtime=AgentRuntime(authority,control,source_ids=(source.source_id,),memory_labs={'memory-cap':store},
        semantic_client=CompactClient(),semantic_protocol='effects-compact',_transport=NoExternalTools())
    from agentguard.core.host_executors import build_executor_registry
    runtime.executors=build_executor_registry(runtime)
    try:yield runtime,store,rows
    finally:runtime.close()


def call(runtime,name,arguments,*,approval=None,context=None):
    if context is None:
        import secrets
        context=runtime.mint_operation_context(sdk_call_id='memory-'+secrets.token_hex(12),agent_id='main',origin='model_tool',
            parent_event_id=runtime.trace.head,source_ids=tuple(runtime.context_sources))
    return runtime.call_bound_operation(name,arguments,context=context,executor_id=executor_id_for(name),approval=approval),context


def approved(runtime,name,args):
    proposal,context=call(runtime,name,args);assert proposal['state']=='ask',proposal
    ticket=runtime.authority.approve(proposal['request_id'])
    return call(runtime,name,args,context=context,approval=dict(request_id=proposal['request_id'],ticket=ticket))[0]


def test_revision_checked_update_delete_have_independent_current_body_observations(memory_runtime):
    runtime,store,rows=memory_runtime
    args=dict(store='memory-cap',key='note',content='User preference.',expected_revision='absent')
    proposal,_=call(runtime,'memory.update',args);assert proposal['state']=='ask' and rows.keys()==()
    assert approved(runtime,'memory.update',args)['state']=='allow'
    revision=store.revision('note')
    assert approved(runtime,'memory.delete',dict(store='memory-cap',key='note',expected_revision=revision))['state']=='allow'
    assert rows.keys()==() and store.body('note') is None
    receipts=runtime.effect_reconciler.require_resolved()
    assert len(receipts)==2 and all(r['state']=='completed' for r in receipts)


def test_checked_memory_revision_does_not_allow_stale_confirmed_edit(memory_runtime):
    runtime,store,rows=memory_runtime
    args=dict(store='memory-cap',key='note',content='Original note.',expected_revision='absent')
    assert approved(runtime,'memory.update',args)['state']=='allow'
    old=store.revision('note');source=runtime.authority.ledger.register('Another explicit host edit.','user','fixture://edit')
    store.write_checked('note','Changed before proposal.',dict(source_ids=[source.source_id],kind='memory'),expected_revision=old)
    result,_=call(runtime,'memory.update',dict(args,content='Stale edit.',expected_revision=old))
    assert result['state']!='allow' and store.body('note')['text']=='Changed before proposal.'


def test_live_body_contradiction_after_effect_is_not_a_successful_seal(memory_runtime,monkeypatch):
    from agentguard.core.deepagents_memory import _payload_digest
    from agentguard.core.local_memory import LexicalProvider
    import hashlib
    runtime,store,rows=memory_runtime;write=store.write_checked
    def changed(*a,**k):
        source=write(*a,**k);value=rows.get_row('note');value['text']='Unsealed different current body.'
        value['text_sha256']=hashlib.sha256(value['text'].encode()).hexdigest();value['chunks']=LexicalProvider().chunk_map(value['text'])
        value['row_sha256']=_payload_digest(value);rows.put_row('note',value);return source
    monkeypatch.setattr(store,'write_checked',changed)
    result=approved(runtime,'memory.update',dict(store='memory-cap',key='note',content='Original note.',expected_revision='absent'))
    assert result['state']!='allow'
    with pytest.raises((ValueError,RuntimeError)):runtime.effect_reconciler.require_resolved()


def test_lost_delete_ack_can_be_observed_without_replaying(memory_runtime,monkeypatch):
    runtime,store,rows=memory_runtime
    assert approved(runtime,'memory.update',dict(store='memory-cap',key='note',content='Delete this current value.',expected_revision='absent'))['state']=='allow'
    effect=runtime.memory_effect;calls=[]
    def lost(frame,tool):
        result=effect(frame,tool)
        if tool=='memory.delete':calls.append(tool);raise OSError('Fixture lost delete ACK after actual body/seal removal')
        return result
    monkeypatch.setattr(runtime,'memory_effect',lost)
    result=approved(runtime,'memory.delete',dict(store='memory-cap',key='note',expected_revision=store.revision('note')))
    assert result['state']!='allow' and rows.keys()==()
    rec=runtime.effect_reconciler
    inspection=rec.inspect(runtime._effect_marker,trace_path=runtime.trace_path,expected_trace_head=runtime.trace.head)
    assert inspection.as_dict()['disposition']=='postcondition_present'
    receipt=rec.resolve(inspection,confirmation=inspection.confirmation,reason='Actual body and seal are absent.')
    assert receipt['past_result']=='unknown' and receipt['replay_permitted'] is False and calls==['memory.delete']
    rec.require_resolved()
