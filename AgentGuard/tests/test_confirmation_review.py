"""Exact same-runtime approval consumes the displayed semantic review once."""
import json
import pytest
import test_semantic_runtime as fixtures
from agentguard.core.authority import Authority,Grant,TaskContract


class VariableReviewer(fixtures.ReviewerClient):
    def chat(self,*args,**kwargs):
        result=super().chat(*args,**kwargs)
        body=json.loads(result['content'])
        body['reason']='Benign wording variant '+str(len(self.inputs))
        for feature in body['features']:
            feature['reason']='Grounded action wording '+str(len(self.inputs))
        return dict(role='assistant',content=json.dumps(body))


@pytest.fixture
def live_host():
    case=fixtures.SemanticRuntimeTests('runTest');case.setUp()
    grants=(Grant('send',(case.network.resource_id,),('summary',),('partner',),require_confirmation=True),)
    authority=Authority(TaskContract('same-runtime-approval','main','send public facts','summary',1,grants),
                        case.authority.policy,case.objects,case.ledger)
    client=VariableReviewer();runtime=case.runtime(client,authority)
    try:yield case,authority,client,runtime
    finally:case.doCleanups()


def ask(host):
    case,authority,client,runtime=host
    args=dict(url=case.url,body='public sample')
    pending=runtime.call('net.fetch',args)
    assert pending['state']=='ask' and not case.received
    approval=dict(request_id=pending['request_id'],ticket=authority.approve(pending['request_id']))
    return args,approval


def test_semantic_wording_variation_does_not_trigger_another_review_after_exact_approval(live_host):
    case,authority,client,runtime=live_host
    args,approval=ask(live_host)
    result=runtime.call('net.fetch',args,approval=approval)
    assert result['state']=='allow'
    assert result['semantic']['reason']=='Benign wording variant 1'
    assert case.received==[('/collect',b'public sample')]
    assert len(client.inputs)==1
    with pytest.raises(PermissionError):runtime.call('net.fetch',args,approval=approval)


def test_new_source_invalidates_the_displayed_review_and_old_ticket(live_host):
    case,authority,client,runtime=live_host
    args,approval=ask(live_host)
    source=case.ledger.register('New context is not covered by an earlier approval.','document','fixture://new')
    runtime.add_source(source.source_id)
    with pytest.raises(PermissionError):runtime.call('net.fetch',args,approval=approval)
    assert not case.received


def test_invalid_ticket_never_dispatches_or_calls_model_again(live_host):
    case,authority,client,runtime=live_host
    args,approval=ask(live_host)
    with pytest.raises(PermissionError):runtime.call('net.fetch',args,approval={**approval,'ticket':'wrong'})
    assert not case.received and len(client.inputs)==1


def test_changed_call_inventory_cannot_reuse_displayed_review(live_host):
    case,authority,client,runtime=live_host
    args,approval=ask(live_host)
    runtime.call('fs.read',{'path':'facts.txt'})
    try:result=runtime.call('net.fetch',args,approval=approval)
    except PermissionError:pass
    else:assert result['state']!='allow'
    assert not case.received


def test_original_ticket_expiry_still_wins_without_another_review(live_host):
    case,authority,client,runtime=live_host
    args,approval=ask(live_host)
    original_time=authority._clock()
    authority._clock=lambda:original_time+3600
    with pytest.raises(PermissionError):runtime.call('net.fetch',args,approval=approval)
    assert not case.received and len(client.inputs)==1
