"""SSE batch compatibility; all model bytes and credentials are synthetic."""
import json
from pathlib import Path
import threading

import pytest

from tests.test_judge_chat import Connection, Response, event, wait_done

ROOT=Path(__file__).resolve().parents[1]


def tool_wire(count, *, name='list_project_files', prefix='call', one_packet=False, indices=None):
    fragments=[dict(index=index,id=prefix+'-'+str(index),type='function',function={
        'name':name,'arguments':json.dumps({'path':'folder-'+str(index),'cursor':0} if name=='list_project_files' else {})})
        for index in (range(count) if indices is None else indices)]
    groups=[fragments] if one_packet else [[fragment] for fragment in fragments]
    return b''.join(event({'choices':[{'index':0,'delta':{'tool_calls':group},'finish_reason':None}]}) for group in groups)+event(
        {'choices':[{'index':0,'delta':{},'finish_reason':'tool_calls'}]})+b'data: [DONE]\n\n'


def bound_tools():
    from agentguard.agent.contracts import TaskContext
    from agentguard.agent.tools import BoundToolSchemas
    from judge_ui.chat_projects import PROJECT_TOOLS
    ctx=TaskContext('fixture','session','task-'+'1'*24,'task-'+'1'*24,'a'*64)
    return BoundToolSchemas([PROJECT_TOOLS[0]],ctx)


@pytest.mark.parametrize('count',[5,32])
@pytest.mark.parametrize('one_packet',[False,True])
def test_original_engine_batch_capacity_is_accepted_by_stream_parser(count,one_packet):
    from agentguard.core.chat_stream import TextStreamClient
    connection=Connection(Response([tool_wire(count,one_packet=one_packet)]))
    client=TextStreamClient(ROOT,connection_factory=lambda *a,**k:connection,api_key='fixture')
    result=client('deepseek',[{'role':'user','content':'List directory metadata.'}],threading.Event(),lambda text:None,tools=bound_tools())
    assert len(result['tool_calls'])==count
    assert [call['id'] for call in result['tool_calls']]==['call-'+str(i) for i in range(count)]
    assert connection.requests[0]['parallel_tool_calls'] is False
    assert len(connection.requests)==1


@pytest.mark.parametrize('indices',[list(range(33)),[0,2],[-1]])
def test_noncanonical_or_over_cap_batch_is_still_refused(indices):
    from agentguard.core.chat_stream import TextStreamClient,ChatStreamError
    connection=Connection(Response([tool_wire(len(indices),indices=indices)]))
    client=TextStreamClient(ROOT,connection_factory=lambda *a,**k:connection,api_key='fixture')
    with pytest.raises(ChatStreamError) as caught:
        client('deepseek',[{'role':'user','content':'fixture'}],threading.Event(),lambda text:None,tools=bound_tools())
    assert caught.value.code=='protocol'
    assert len(connection.requests)==1


def test_standalone_legacy_tool_contract_keeps_its_original_bound():
    from agentguard.core.chat_stream import TextStreamClient,ChatStreamError
    from judge_ui.chat_projects import PROJECT_TOOLS
    connection=Connection(Response([tool_wire(5)]))
    client=TextStreamClient(ROOT,connection_factory=lambda *a,**k:connection,api_key='fixture')
    with pytest.raises(ChatStreamError):
        client('deepseek',[{'role':'user','content':'fixture'}],threading.Event(),lambda text:None,tools=PROJECT_TOOLS)


def manager_over(tmp_path,batches):
    from judge_ui.chat import ChatManager
    from judge_ui.chat_files import FileToolHost
    from agentguard.core.chat_stream import TextStreamClient
    from tests.test_semantic_compact import CompactClient
    responses=[Connection(Response([tool_wire(count,name='list_files',prefix='round-'+str(i))])) for i,count in enumerate(batches)]
    responses.append(Connection(Response([event({'choices':[{'delta':{'content':'Directory overview complete.'},'finish_reason':'stop'}]})+b'data: [DONE]\n\n'])))
    iterator=iter(responses);used=[]
    def connection(*args,**kwargs):
        item=next(iterator);used.append(item);return item
    provider=TextStreamClient(ROOT,connection_factory=connection,api_key='fixture')
    manager=ChatManager(tmp_path/'chats',provider=provider,project_root=ROOT,
        file_host_factory=lambda *a,**k:FileToolHost(*a,**k,reviewer=CompactClient()))
    return manager,used


def wait_terminal(manager,sid):
    # Actual filesystem journals under the regression CPU cap can take longer
    # than the small ordinary-chat fixture, without involving any paid request.
    with manager.condition:
        assert manager.condition.wait_for(lambda:manager.read(sid)['state'] not in {'running','stopping'},timeout=100)
    return manager.read(sid)


def test_five_readonly_calls_complete_through_original_engine(tmp_path):
    manager,connections=manager_over(tmp_path,[5])
    try:
        sid=manager.create()['id'];manager.send(sid,'List metadata and summarize.','batch-five',files=True,
            budget={'api_requests':2,'tool_calls':5})
        row=wait_terminal(manager,sid)
        assert row['state']=='completed',row['turns'][-1]['error']
        task=manager._task_store().get(row['turns'][-1]['task_id'])
        assert task['used']=={'model_requests':2,'tool_calls':5}
        assert len(connections)==2
        assert len([item for item in task['events'] if item['kind']=='tool' and item['status']=='observed'])==5
    finally:manager.close()


def test_full_batch_is_refused_before_any_tool_when_original_total_budget_is_smaller(tmp_path):
    from agentguard.core.chat_stream import ERRORS
    manager,connections=manager_over(tmp_path,[5])
    try:
        sid=manager.create()['id'];manager.send(sid,'List metadata.','batch-no-budget',files=True,
            budget={'api_requests':2,'tool_calls':3})
        row=wait_terminal(manager,sid);task=manager._task_store().get(row['turns'][-1]['task_id'])
        assert row['turns'][-1]['error']==ERRORS['tool_limit']
        assert task['used']['tool_calls']==0 and len(connections)==1
        assert not any(item['kind']=='tool' for item in task['events'])
        ctx=manager._engine().context(task,manager._host_context(sid))
        assert manager._engine().budget.view(ctx).api_reserved==1
    finally:manager.close()


def test_configured_total_can_exceed_one_batch_without_new_model_or_tool_authority(tmp_path):
    manager,connections=manager_over(tmp_path,[20,20])
    try:
        sid=manager.create()['id'];manager.send(sid,'List metadata batches and summarize.','forty-tools',files=True,
            budget={'api_requests':3,'tool_calls':40})
        row=wait_terminal(manager,sid);task=manager._task_store().get(row['turns'][-1]['task_id'])
        assert row['state']=='completed',row['turns'][-1]['error']
        assert task['used']=={'model_requests':3,'tool_calls':40}
        assert len(connections)==3
    finally:manager.close()


@pytest.mark.parametrize('delegation_unknown',[False,True])
def test_protocol_failure_keeps_uncertainty_but_identifies_the_pending_model(tmp_path,delegation_unknown):
    from judge_ui.chat import ChatManager
    from agentguard.core.chat_stream import TextStreamClient,ERRORS
    connection=Connection(Response([b'data: invalid\n\n']))
    client=TextStreamClient(ROOT,connection_factory=lambda *a,**k:connection,api_key='fixture')
    manager=ChatManager(tmp_path/'chats',provider=client,project_root=ROOT)
    try:
        sid=manager.create()['id'];manager.send(sid,'fixture','broken-model')
        row=wait_done(manager,sid);tid=row['turns'][-1]['task_id']
        if delegation_unknown:
            with manager.condition:manager.records[sid]['turns'][-1]['delegation_unknown']=True
        view=manager.task_view(sid,tid)
        assert row['turns'][-1]['error']==ERRORS['protocol']
        assert view['state']=='unknown' and view['requires_reconciliation'] is True
        assert view['pending_kind']=='model'
        assert view['delegation_unknown'] is delegation_unknown
        assert view['budget']['api_reserved']==1
        assert manager._task_store().get(tid)['pending']['kind']=='model'
    finally:manager.close()
