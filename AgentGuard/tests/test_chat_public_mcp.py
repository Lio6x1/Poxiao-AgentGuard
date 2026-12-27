"""Only explicit chat selection authorizes the operator-pinned HTTPS MCP flow."""
import json
import time

import pytest

from tests.test_agent_mcp_public_host import ENDPOINT, REMOTE_TOOL, Sender
from tests.test_chat_extensions import setup_service
from tests.test_judge_chat import wait_done


CONFIG = 'AGENTGUARD_PUBLIC_MCP'
OPERATOR = dict(id='public-catalog',endpoint=ENDPOINT,remote_tool=REMOTE_TOOL)


def wait_for_proposal(manager,sid,seen=()):
    until=time.monotonic()+10
    while time.monotonic()<until:
        row=manager.read(sid)
        proposal=row['turns'][-1].get('pending_tool')
        if proposal and proposal['request_id'] not in seen:return proposal
        if row['state'] not in {'running','awaiting_approval'}:pytest.fail(str(row['turns'][-1]))
        time.sleep(.02)
    pytest.fail('Expected human confirmation was not presented.')


def test_chat_mcp_pinned_public_tool_needs_separate_rpc_and_directory_approvals(tmp_path,monkeypatch):
    monkeypatch.setenv(CONFIG,json.dumps(OPERATOR))
    manager,sid,service,_=setup_service(tmp_path)
    sender=Sender();service.public_sender=sender
    rounds=[]

    def provider(mode,messages,stop,emit,**kwargs):
        rounds.append(messages)
        if len(rounds)==1:
            [tool]=[d['function'] for d in kwargs['tools'] if d['function']['name'].startswith('mcp_')]
            assert tool['parameters']['properties']=={}
            return dict(tool_calls=[dict(id='read-catalog',type='function',function=dict(
                name=tool['name'],arguments='{}'))])
        assert any('North catalogue: 17' in row['content'] for row in messages if row['role']=='tool')
        emit('Catalogue was read.');return {}

    manager.provider=provider
    try:
        [option]=service.list(sid)['connections']
        assert option['operator_managed'] is True and option['endpoint']==ENDPOINT
        assert service.material_id(sid,option['id']) is None
        assert not sender.calls and not rounds
        manager.send(sid,'Read the public catalogue.','public-mcp',mcp_config_ids=[option['id']])
        seen=set()
        for index,expected in enumerate(('initialize','notifications/initialized','tools/list',
                                         'directory','tools/list','tools/call')):
            proposal=wait_for_proposal(manager,sid,seen);seen.add(proposal['request_id'])
            assert all(wire['method']!='tools/call' for _,_,wire in sender.calls)
            assert proposal['endpoint']==ENDPOINT
            if expected=='directory':
                assert proposal['tool']=='mcp_public_directory'
                assert proposal['remote_tool']==REMOTE_TOOL
                assert len(proposal['directory_sha256'])==64 and not rounds
            else:
                assert proposal['tool']=='mcp_public'
                assert proposal['request']['method']==proposal['rpc_method']==expected
                if expected=='tools/call':
                    assert proposal['request']['params']==dict(name=REMOTE_TOOL,arguments={})
            manager.approve_file(sid,proposal['request_id'],proposal['digest'],True)
        row=wait_done(manager,sid)
        assert row['state']=='completed',row['turns'][-1]
        assert len(rounds)==2
        assert sum(wire['method']=='tools/call' for _,_,wire in sender.calls)==1
        task_id=row['turns'][-1]['task_id']
        assert service.task_receipt(sid,task_id)['cleanup_confirmed'] is True
    finally:manager.close()


def test_public_config_change_while_initial_rpc_waits_does_not_send(tmp_path,monkeypatch):
    monkeypatch.setenv(CONFIG,json.dumps(OPERATOR))
    manager,sid,service,_=setup_service(tmp_path)
    sender=Sender();service.public_sender=sender
    try:
        [option]=service.list(sid)['connections']
        manager.send(sid,'Read the public catalogue.','public-mcp-change',mcp_config_ids=[option['id']])
        proposal=wait_for_proposal(manager,sid)
        monkeypatch.setenv(CONFIG,json.dumps(dict(OPERATOR,endpoint='https://example.net/mcp')))
        manager.approve_file(sid,proposal['request_id'],proposal['digest'],True)
        row=wait_done(manager,sid)
        assert row['state']!='completed'
        assert sender.calls==[]
        assert service.task_receipt(sid,row['turns'][-1]['task_id'])['cleanup_confirmed'] is True
    finally:manager.close()


@pytest.mark.parametrize('value',[
    '',
    '{"id":"public","id":"other","endpoint":"https://example.org/mcp","remote_tool":"tool"}',
    '{"id":"public","endpoint":"https://example.org/mcp","remote_tool":"tool","key":"forbidden"}',
])
def test_missing_invalid_or_ambiguous_operator_config_does_not_enable_tool(tmp_path,monkeypatch,value):
    monkeypatch.setenv(CONFIG,value)
    manager,sid,service,_=setup_service(tmp_path)
    sender=Sender();service.public_sender=sender
    try:
        assert service.list(sid)['connections']==[]
        assert sender.calls==[]
    finally:manager.close()
