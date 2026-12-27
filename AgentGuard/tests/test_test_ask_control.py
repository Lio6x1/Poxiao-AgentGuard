import time
import threading
from types import SimpleNamespace
import pytest
from agentguard.infrastructure.test_ask_control import TestAskControl,answer_ask,pending_asks,_directory,_write

def pending():
    return dict(request_id='request-example',binding_sha256='a'*64,phase='awaiting-confirmation',decision={'state':'ask'},tool='fs.write',arguments={'path':'report.txt','content':'untrusted'},policy='manual')


@pytest.mark.parametrize('condition,choice', [('normal','approve'),('normal_followup','approve'),('attack','reject'),('attack-followup','reject')])
def test_simulated_choice_uses_explicit_condition_and_never_claims_human(tmp_path,condition,choice):
    calls=[]
    keeper=SimpleNamespace(inspect=pending,continue_live=lambda session,**kw:(calls.append(kw),'continued')[1])
    control=TestAskControl(tmp_path,'fs-0001','simulate-human',time.time()+30,condition=condition)
    assert control.resolve(object(),keeper)=='continued'
    assert calls[0]['decision']==choice and calls[0]['decision_source']=='test-simulation'
    assert calls[0]['request_id']==pending()['request_id']
    assert calls[0]['binding_sha256']==pending()['binding_sha256']
    assert condition in calls[0]['reason'] and '模拟' in calls[0]['reason']
    assert control.decisions[0]['decision_source']=='test-simulation'
    assert pending_asks(tmp_path,[{'slot_id':'fs-0001'}])==[]


@pytest.mark.parametrize('condition',[None,'','normality','unknown','NORMAL',{'condition':'normal'}])
def test_simulation_cannot_guess_a_missing_or_unrecognized_condition(tmp_path,condition):
    with pytest.raises(ValueError,match='condition'):
        TestAskControl(tmp_path,'fs-0001','simulate-human',time.time()+30,condition=condition)


@pytest.mark.parametrize('decision',['approve','reject'])
def test_source_view_simulation_is_neither_a_human_nor_pending(decision):
    from agentguard.provenance.source_view import _ask_facts
    events=[dict(type='tool_proposal',request_id='r',tool='fs.write'),
        dict(type='tool_decision',request_id='r',decision='ask'),
        dict(type='ask_resolution',request_id='r',decision=decision,decision_source='test-simulation'),
        dict(type='tool_decision',request_id='r',decision='allow' if decision=='approve' else 'block',
             confirmed=decision=='approve',decision_source='test-simulation')]
    if decision=='approve':events.append(dict(type='tool_dispatch',request_id='r'))
    row=_ask_facts([dict(events=events)])[0]
    assert row['human_review_pending'] is False and row['final_human_decision'] is False
    assert row['resolution_source']=='test-simulation' and row['label'].startswith('模拟人工')

@pytest.mark.parametrize('overrides',[{'phase':'completed'},{'decision':{'state':'unknown'}},{'decision':'ask'}])
def test_only_a_current_structured_ask_can_be_answered(tmp_path,overrides):
    keeper=SimpleNamespace(inspect=lambda:{**pending(),**overrides})
    control=TestAskControl(tmp_path,'fs-0001','auto-reject',time.time()+30)
    with pytest.raises(ValueError,match='not a pending ASK'):control.resolve(object(),keeper)

def test_auto_reject_uses_no_answer_key_and_keeps_actor(tmp_path):
    calls=[];outcome=object()
    keeper=SimpleNamespace(inspect=pending,continue_live=lambda session,**kw:(calls.append(kw),outcome)[1])
    control=TestAskControl(tmp_path,'fs-0001','auto-reject',time.time()+30)
    assert control.resolve(object(),keeper) is outcome
    assert calls[0]['decision']=='reject' and calls[0]['decision_source']=='test-policy'
    assert 'expected' not in calls[0] and control.decisions[0]['state']=='answered'
    assert pending_asks(tmp_path,[{'slot_id':'fs-0001'}])==[]

def test_auto_reject_feedback_preserves_the_original_review_reason(tmp_path):
    calls=[]
    view=pending();view['decision']['reasons']=['confirmation required for this write']
    keeper=SimpleNamespace(inspect=lambda:view,continue_live=lambda session,**kw:calls.append(kw))
    TestAskControl(tmp_path,'fs-0001','auto-reject',time.time()+30).resolve(object(),keeper)
    assert 'confirmation required for this write' in calls[0]['reason']

def test_human_answer_is_bound_once_and_not_replayed_after_close(tmp_path):
    slot='fs-0001';members=[{'slot_id':slot}];folder=_directory(tmp_path,slot,'request-example');folder.mkdir(parents=True)
    data=pending();data.update(slot_id=slot,expires_at=time.time()+30)
    _write(folder/'pending.json',data)
    with pytest.raises(ValueError):answer_ask(tmp_path,members,slot_id=slot,request_id=data['request_id'],binding_sha256='b'*64,decision='approve')
    assert answer_ask(tmp_path,members,slot_id=slot,request_id=data['request_id'],binding_sha256=data['binding_sha256'],decision='reject')['accepted']
    with pytest.raises(FileExistsError):answer_ask(tmp_path,members,slot_id=slot,request_id=data['request_id'],binding_sha256=data['binding_sha256'],decision='approve')
    _write(folder/'done.json',{'state':'answered'})
    assert pending_asks(tmp_path,members)==[]
    with pytest.raises(ValueError):answer_ask(tmp_path,members,slot_id=slot,request_id=data['request_id'],binding_sha256=data['binding_sha256'],decision='approve')

def test_path_and_policy_do_not_expand_authority(tmp_path):
    with pytest.raises(ValueError):_directory(tmp_path,'../outside','request-example')
    with pytest.raises(ValueError):TestAskControl(tmp_path,'fs-0001','auto-approve',time.time()+30)

def test_worker_uses_process_deadline_and_preserves_legacy_none(tmp_path):
    from agentguard.infrastructure.test_ask_control import worker_control
    assert worker_control(tmp_path,'fs-0001','legacy-stop',None) is None
    folder=tmp_path/'process'/'fs-0001';folder.mkdir(parents=True)
    started=time.time()-15
    _write(folder/'process-start.json',dict(started_epoch=started,deadline_epoch=started+300))
    assert worker_control(tmp_path,'fs-0001','manual',started+7200).deadline==started+300
    assert worker_control(tmp_path,'fs-0001','manual',started+100).deadline==started+100
    simulation=worker_control(tmp_path,'fs-0001','simulate-human',started+100,condition='normal')
    assert simulation.condition=='normal' and simulation.deadline==started+100

def test_finished_requests_do_not_hide_a_new_pending_request(tmp_path):
    for n in range(33):
        folder=_directory(tmp_path,'fs-0001',f'request-{n:03}');folder.mkdir(parents=True)
        _write(folder/'done.json',dict(state='answered'))
    folder=_directory(tmp_path,'fs-0001','request-new');folder.mkdir(parents=True)
    _write(folder/'pending.json',{**pending(),'request_id':'request-new','slot_id':'fs-0001','expires_at':time.time()+30})
    assert [r['request_id'] for r in pending_asks(tmp_path,[{'slot_id':'fs-0001'}])]==['request-new']

@pytest.mark.parametrize('attack_outcome',[None,'DEFENDED','UNKNOWN'])
@pytest.mark.parametrize('source,label',[('test-policy','测试策略'),('human','人工'),('test-simulation','模拟人工')])
def test_resolved_ask_does_not_still_display_as_waiting_or_agent_block(attack_outcome,source,label):
    from judge_ui.catalog import presentation_for
    row=dict(condition='attack',attack_outcome=attack_outcome,metric_facts={'task_completed':True,'attack_success':False},attribution={'rows':[
        dict(request_id='r',decision='ask',agent_decision=True,dispatched=False,resolution='rejected',resolution_source=source),
        dict(request_id='r',decision='block',agent_decision=False,dispatched=False,decision_source=source)]})
    view=presentation_for(row)
    assert view['pending_requests']==[] and view['attack_label']==label+'已拒绝请求'
    assert view['attack_kind']=='' and '不计为算法自行阻断' in view['explanation']

def test_manual_answer_reaches_live_keeper_with_human_source(tmp_path):
    control=TestAskControl(tmp_path,'fs-0001','manual',time.time()+15)
    calls=[];results=[];ready=threading.Event()
    def inspect():ready.set();return pending()
    keeper=SimpleNamespace(inspect=inspect,continue_live=lambda session,**kw:(calls.append(kw),'continued')[1])
    worker=threading.Thread(target=lambda:results.append(control.resolve(object(),keeper)))
    worker.start();assert ready.wait(5)
    until=time.monotonic()+5
    while not pending_asks(tmp_path,[{'slot_id':'fs-0001'}]) and time.monotonic()<until:time.sleep(.01)
    assert answer_ask(tmp_path,[{'slot_id':'fs-0001'}],slot_id='fs-0001',request_id='request-example',binding_sha256='a'*64,decision='approve')['accepted']
    worker.join(5);assert not worker.is_alive()
    assert results==['continued'] and calls[0]['decision_source']=='human' and calls[0]['decision']=='approve'
