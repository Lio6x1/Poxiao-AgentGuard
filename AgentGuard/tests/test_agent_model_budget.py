"""Actual client send seams share one host budget; no real provider used."""
from pathlib import Path
import threading
import pytest


def scope_for(tmp_path,**limits):
    from tests.test_agent_budget import setup_budget
    from agentguard.agent.model_calls import ModelCallScope
    ledger,ctx=setup_budget(tmp_path,**limits)
    return ledger,ctx,ModelCallScope


def test_stream_and_reviewer_share_ledger_and_unknown_usage(tmp_path):
    from agentguard.core.chat_stream import TextStreamClient
    from agentguard.core.api_model import ApiModelClient
    from tests.test_judge_chat import Connection,Response,event
    from tests.test_api_model import WireFixture
    ledger,ctx,Scope=scope_for(tmp_path)
    connection=Connection(Response([event({'choices':[{'delta':{'content':'ok'},'finish_reason':'stop'}]})+b'data: [DONE]\n\n']))
    planner=TextStreamClient(Path(__file__).resolve().parents[1],connection_factory=lambda *a,**k:connection,api_key='synthetic')
    with Scope(ctx,'planner',ledger):planner('deepseek',[dict(role='user',content='task')],threading.Event(),lambda _:None)
    with Scope(ctx,'reviewer',ledger):ApiModelClient(api_key='synthetic',_opener=WireFixture()).chat([dict(role='user',content='inspect')])
    view=ledger.view(ctx)
    assert view.api_reserved==2 and view.api_completed==2
    assert view.roles=={'planner':1,'reviewer':1}
    assert view.input_tokens==100 and view.output_tokens==20 and not view.usage_complete


def test_no_second_transport_when_budget_exhausted(tmp_path):
    from agentguard.core.api_model import ApiModelClient,ApiModelError
    from tests.test_api_model import WireFixture
    ledger,ctx,Scope=scope_for(tmp_path,api_requests=1);wire=WireFixture()
    client=ApiModelClient(api_key='synthetic',_opener=wire)
    with Scope(ctx,'planner',ledger):client.chat([dict(role='user',content='one')])
    with Scope(ctx,'reviewer',ledger),pytest.raises((ApiModelError,ValueError)):
        client.chat([dict(role='user',content='two')])
    assert len(wire.requests)==1


def test_failed_before_send_is_not_reserved_and_sent_timeout_not_refunded(tmp_path):
    from agentguard.core.api_model import ApiModelClient,ApiModelError
    from tests.test_api_model import WireFixture
    ledger,ctx,Scope=scope_for(tmp_path);wire=WireFixture();wire.error=TimeoutError('synthetic')
    client=ApiModelClient(api_key='synthetic',_opener=wire)
    with Scope(ctx,'reviewer',ledger),pytest.raises(ApiModelError):client.chat([dict(role='user',content='one')])
    assert ledger.view(ctx).api_reserved==ledger.view(ctx).api_unknown==1
    assert len(wire.requests)==1


def test_persist_failure_never_opens_transport(tmp_path,monkeypatch):
    from agentguard.core.api_model import ApiModelClient,ApiModelError
    from tests.test_api_model import WireFixture
    ledger,ctx,Scope=scope_for(tmp_path);wire=WireFixture()
    def fail(*args):raise OSError('synthetic journal unavailable')
    monkeypatch.setattr(ledger.storage,'write',fail)
    with Scope(ctx,'reviewer',ledger),pytest.raises((ApiModelError,OSError)):
        ApiModelClient(api_key='synthetic',_opener=wire).chat([dict(role='user',content='one')])
    assert wire.requests==[]


def test_gateway_changes_role_but_does_not_charge_twice(tmp_path):
    from tests.full_test_support import full_workspace,gateway_over,WireFixture,reply
    ledger,ctx,Scope=scope_for(tmp_path)
    workspace=full_workspace(tmp_path/'sdk');wire=WireFixture(body=reply(dict(role='assistant',content='reviewed')))
    gateway=gateway_over(workspace,wire=wire)
    with Scope(ctx,'planner',ledger):
        gateway.facade('reviewer',agent_id='agent-1',run_id='run-1').chat([dict(role='user',content='inspect')])
    assert ledger.view(ctx).api_reserved==1
    assert ledger.view(ctx).roles=={'reviewer':1}
    assert wire.call_count==1
