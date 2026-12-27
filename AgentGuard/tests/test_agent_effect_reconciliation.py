"""Real owned file lost ACK, restart, inspect and confirm without dispatch replay."""
import json
import pytest
from judge_ui.chat import ChatManager
from tests.test_chat_task_manager import settled,tool
from tests.test_chat_office import host


def test_known_completed_write_does_not_make_following_read_a_reconciliation_replay(tmp_path):
    from judge_ui.chat_general import GeneralToolHost
    from tests.test_semantic_compact import CompactClient
    calls=[]
    def provider(mode,messages,stop,emit,**kwargs):
        index=len(calls);calls.append(index)
        if index==0:return dict(tool_calls=[tool('known-write','write_file',dict(path='outputs/known.txt',content='Known exact output.'))])
        if index==1:return dict(tool_calls=[tool('fresh-read','read_file',dict(path='outputs/known.txt'))])
        assert json.loads(messages[-1]['content'])['content']=='Known exact output.'
        emit('Actual write and subsequent read verified.');return {}
    manager=ChatManager(tmp_path/'chat',provider=provider,file_host_factory=lambda *a,**k:GeneralToolHost(*a,reviewer=CompactClient(),**k))
    manager._await_approval=lambda *a,**k:True
    try:
        sid=manager.create()['id'];manager.send(sid,'Write known.txt and then read it back.','write-read',files=True)
        row=settled(manager,sid);assert row['state']=='completed',row['turns'][-1]
        task=manager._task_store().get(row['turns'][-1]['task_id']);ctx=manager._engine().context(task,manager._host_context(sid))
        effects=manager._effects()._read(ctx)
        assert sum(len(r['effects']) for r in effects['runtimes'])==1 and len(calls)==3
        assert task['requires_reconciliation'] is False and manager.download_file(sid,'outputs/known.txt')==b'Known exact output.'
    finally:manager.close()


@pytest.fixture
def lost_write(tmp_path,monkeypatch):
    from judge_ui.chat_general import GeneralToolHost
    from agentguard.core.transport import MCPTransport
    from tests.test_semantic_compact import CompactClient
    original=MCPTransport.dispatch;dispatches=[]
    def lost(self,frame,**kwargs):
        result=original(self,frame,**kwargs)
        if frame.request.tool=='fs.write':
            dispatches.append(frame.request.request_id);raise OSError('Fixture ACK lost after real write')
        return result
    monkeypatch.setattr(MCPTransport,'dispatch',lost)
    factory=lambda *a,**k:GeneralToolHost(*a,**k,reviewer=CompactClient())
    def provider(*a,**k):return dict(tool_calls=[tool('write-once','write_file',dict(path='outputs/report.txt',content='Original exact report.'))])
    manager=ChatManager(tmp_path/'chat',project_state_root=tmp_path/'state',provider=provider,file_host_factory=factory)
    manager._await_approval=lambda *a,**k:True
    sid=manager.create()['id'];manager.send(sid,'Write the exact report.','initial',files=True)
    row=settled(manager,sid);tid=row['turns'][-1]['task_id'];before=manager._task_store().get(tid)
    assert before['requires_reconciliation'] and len(dispatches)==1
    target=manager._workspace(sid).root/'outputs/report.txt';stamp=target.stat().st_mtime_ns
    manager.close();monkeypatch.setattr(MCPTransport,'dispatch',original)
    def resumed(mode,messages,stop,emit,**kwargs):emit('Read the preserved receipt.');return dict(finish_reason='stop')
    manager=ChatManager(tmp_path/'chat',project_state_root=tmp_path/'state',provider=resumed,file_host_factory=factory)
    try:yield manager,sid,tid,target,stamp,dispatches,before
    finally:manager.close()


def test_product_effect_inspection_and_exact_confirmation_after_restart(lost_write):
    manager,sid,tid,target,stamp,dispatches,before=lost_write
    view=manager.inspect_task_effects(sid,tid)
    assert len(view['effects'])==1 and view['effects'][0]['state']=='observed'
    effect=view['effects'][0];assert effect['past_result']=='unknown' and effect['replay_permitted'] is False
    assert 'control' not in json.dumps(effect) and target.stat().st_mtime_ns==stamp
    assert manager._task_store().get(tid)['requires_reconciliation']
    proposal=manager.propose_effect_reconciliation(sid,tid,effect['effect_ref'])
    result=manager.confirm_effect_reconciliation(sid,tid,proposal['id'],proposal['digest'],'Checked the actual original output.')
    assert result['past_result']=='unknown' and not result['replay_permitted']
    after=manager._task_store().get(tid);assert not after['requires_reconciliation'] and after['used']==before['used']
    assert target.stat().st_mtime_ns==stamp and len(dispatches)==1
    manager.resume_task(sid,tid);assert settled(manager,sid)['state']=='completed'
    assert len(dispatches)==1 and target.stat().st_mtime_ns==stamp


def test_changed_observation_and_forged_proposal_cannot_clear_unknown(lost_write):
    manager,sid,tid,target,stamp,dispatches,before=lost_write
    effect=manager.inspect_task_effects(sid,tid)['effects'][0]
    proposal=manager.propose_effect_reconciliation(sid,tid,effect['effect_ref'])
    with pytest.raises((PermissionError,ValueError)):manager.confirm_effect_reconciliation(sid,tid,proposal['id'],'0'*64,'checked')
    target.write_text('Changed since inspection.',encoding='utf-8')
    with pytest.raises((PermissionError,ValueError)):manager.confirm_effect_reconciliation(sid,tid,proposal['id'],proposal['digest'],'checked')
    assert manager._task_store().get(tid)['requires_reconciliation'] and len(dispatches)==1
    assert manager.inspect_task_effects(sid,tid)['effects'][0]['state']=='partial'
    with pytest.raises((ValueError,PermissionError)):manager.propose_effect_reconciliation(sid,tid,'effect-'+'0'*24)


def test_interrupted_confirmation_can_finish_existing_seal_without_replaying(lost_write,monkeypatch):
    manager,sid,tid,target,stamp,dispatches,before=lost_write
    effect=manager.inspect_task_effects(sid,tid)['effects'][0]
    proposal=manager.propose_effect_reconciliation(sid,tid,effect['effect_ref'])
    store=manager._task_store();finish=store.reconcile
    def lost(*a,**k):raise OSError('Fixture process stopped after core seal, before product receipt')
    monkeypatch.setattr(store,'reconcile',lost)
    with pytest.raises(OSError):manager.confirm_effect_reconciliation(sid,tid,proposal['id'],proposal['digest'],'Checked the original.')
    monkeypatch.setattr(store,'reconcile',finish)
    # A fresh product inventory object simulates process-local proposals disappearing.
    del manager._effect_registry
    effect=manager.inspect_task_effects(sid,tid)['effects'][0]
    assert effect['can_confirm'] and effect['state']=='observed'
    proposal=manager.propose_effect_reconciliation(sid,tid,effect['effect_ref'])
    manager.confirm_effect_reconciliation(sid,tid,proposal['id'],proposal['digest'],'Finish the original recorded inspection.')
    assert not store.get(tid)['requires_reconciliation'] and store.get(tid)['used']==before['used']
    assert target.stat().st_mtime_ns==stamp and len(dispatches)==1


def test_effect_records_are_not_visible_from_another_conversation(lost_write):
    manager,sid,tid,*_=lost_write;other=manager.create()['id']
    with pytest.raises(PermissionError):manager.inspect_task_effects(other,tid)


def test_effect_http_is_authenticated_readonly_and_rejects_outcome_fields(host):
    from agentguard.agent.contracts import TaskSpec
    manager=host.manager;sid=host.sid
    task=manager._engine().start(TaskSpec(sid,'inspect','Inspect original unknown facts.'),host_context=manager._host_context(sid))
    manager._task_store().begin_model(task.id);manager._task_store().interrupt(task.id,'lost model ACK')
    path='/api/chat/tasks/effects?session_id='+sid+'&task_id='+task.id
    before=manager._task_store().get(task.id)
    assert host.request('GET',path,headers={})[0]==403
    code,raw,_=host.request('GET',path,headers=host.headers);assert code==200,raw
    assert json.loads(raw)['effects']==[] and manager._task_store().get(task.id)==before
    assert host.request('GET',path+'&control=C:/private',headers=host.headers)[0]==400
    foreign='/api/chat/tasks/effects?session_id='+host.other+'&task_id='+task.id
    assert host.request('GET',foreign,headers=host.headers)[0]==403
    payload=dict(session_id=sid,task_id=task.id,id='forged',digest='0'*64,reason='checked',outcome=dict(state='allow'))
    headers={**host.headers,'Content-Type':'application/json'}
    assert host.request('POST','/api/chat/tasks/effects/confirm',json.dumps(payload).encode(),headers)[0]==400
    assert manager._task_store().get(task.id)['requires_reconciliation']


@pytest.mark.parametrize('missing_catalog',[False,True])
def test_office_lost_observation_requires_original_catalog_and_never_republishes(tmp_path,monkeypatch,missing_catalog):
    from judge_ui.chat_general import GeneralToolHost
    from judge_ui.chat_office import office_service
    from agentguard.agent.office_outputs import OfficeOutputs
    from tests.test_office_publication_host import FixedRenderer,request
    from tests.test_semantic_compact import CompactClient
    factory=lambda *a,**k:GeneralToolHost(*a,**k,reviewer=CompactClient())
    def provider(mode,messages,stop,emit,**kwargs):
        answers=[json.loads(m['content']) for m in messages if m['role']=='tool']
        if not answers:return dict(tool_calls=[tool('prepare-once','prepare_document',dict(format='txt',name='report.txt',spec=request()))])
        return dict(tool_calls=[tool('publish-once','publish_document',dict(prepared_id=answers[-1]['prepared']['id']))])
    manager=ChatManager(tmp_path/'chat',project_state_root=tmp_path/'state',provider=provider,file_host_factory=factory)
    sid=manager.create()['id'];office_service(manager).generator=FixedRenderer();manager._await_approval=lambda *a,**k:True
    original=OfficeOutputs._observe
    def lost(*a,**k):raise OSError('Fixture catalog observer ACK lost after actual publication')
    monkeypatch.setattr(OfficeOutputs,'_observe',lost)
    manager.send(sid,'Create the requested public report.','initial',files=True,office=True)
    row=settled(manager,sid);tid=row['turns'][-1]['task_id'];assert manager._task_store().get(tid)['requires_reconciliation']
    store=office_service(manager).artifacts;ctx=manager._engine().context(manager._task_store().get(tid),manager._host_context(sid))
    item=store.list(ctx)[0];blob=store.directory/(item['id']+'.blob');stamp=blob.stat().st_mtime_ns
    manager.close();monkeypatch.setattr(OfficeOutputs,'_observe',original)
    manager=ChatManager(tmp_path/'chat',project_state_root=tmp_path/'state',provider=lambda *a,**k:pytest.fail('No replay'),file_host_factory=factory)
    try:
        if missing_catalog:blob.unlink()  # Only this fixture original; partial publication must stay fenced.
        view=manager.inspect_task_effects(sid,tid);effect=view['effects'][0]
        if missing_catalog:
            assert effect['state']=='partial' and effect['can_confirm'] is False
            with pytest.raises((ValueError,PermissionError)):manager.propose_effect_reconciliation(sid,tid,effect['effect_ref'])
            assert manager._task_store().get(tid)['requires_reconciliation']
        else:
            assert effect['state']=='observed' and effect['can_confirm'] is True
            proposal=manager.propose_effect_reconciliation(sid,tid,effect['effect_ref'])
            manager.confirm_effect_reconciliation(sid,tid,proposal['id'],proposal['digest'],'Checked all original publication evidence.')
            outputs=office_service(manager).outputs(sid)
            assert outputs[0]['state']=='published' and outputs[0]['artifact_id']==item['id']
            assert blob.stat().st_mtime_ns==stamp and len(office_service(manager).artifacts.list(ctx))==1
            assert not manager._task_store().get(tid)['requires_reconciliation']
    finally:manager.close()
