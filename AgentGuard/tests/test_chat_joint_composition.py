"""One normal chat task with two local MCP originals and a two-level file branch."""
import json
import os

import pytest

from tests.test_chat_delegation import files
from tests.test_chat_extensions import accepted, setup_service
from tests.test_chat_task_manager import tool
from tests.test_semantic_compact import CompactClient


@pytest.mark.skipif(os.name!='nt', reason='Native child file family currently Windows only')
def test_chat_same_turn_collects_both_mcp_nodes_and_a_two_level_file_branch(tmp_path):
    from agentguard.agent.contracts import TaskSpec
    from agentguard.agent.model_calls import begin_send, finish_send
    from agentguard.workspaces.execution import ExecutionCapacity
    from judge_ui.chat_delegation import receipt as delegation_receipt

    manager, sid, service, channels = setup_service(tmp_path)
    manager.file_host_factory = files
    manager.mcp_reviewer_factory = CompactClient
    branches = []
    child_path = 'inputs/branch-note.txt'

    def provider(mode, messages, stop, emit, *, tools=None):
        started = begin_send('f'*64)
        finish_send(started, success=True, response_seen=True, usage=None)
        definitions = {row['function']['name']:row['function'] for row in tools}
        results = [json.loads(message['content']) for message in messages if message['role']=='tool']
        is_child = messages[0]['content'].startswith('Follow the accepted host task')
        if is_child and 'delegate_task' not in definitions:
            branches.append('leaf')
            assert set(definitions)=={'list_files','read_file'}
            if not results:
                return dict(tool_calls=[tool('leaf-read','read_file',{'path':child_path})])
            assert results[-1]['content']=='Verified branch note.'
            emit('Leaf read the branch note.')
            return {}

        if is_child:
            branches.append('child')
            assert set(definitions)=={'list_files','read_file','delegate_task','collect_task'}
        else:
            branches.append('root')
            if not results:
                aliases={item['parameters']['properties']['path']['enum'][0]:name
                    for name,item in definitions.items() if name.startswith('mcp_')}
                assert set(aliases)=={'inputs/note.txt','inputs/second.txt'}
                return dict(tool_calls=[tool('read-'+str(index),aliases[path],{'path':path})
                    for index,path in enumerate(sorted(aliases))])
            assert [item['content'] for item in results[:2]]==['An original fact.','Another ordinary fact.']

        branch_results = results if is_child else results[2:]
        if not branch_results:
            return dict(tool_calls=[tool('launch','delegate_task',dict(
                template='summary',handoff='Read the accepted branch note.',paths=[child_path]))])
        if branch_results[-1]['state']=='queued':
            return dict(tool_calls=[tool('collect','collect_task',
                {'launch_id':branch_results[-1]['launch_id']})])
        assert branch_results[-1]['state']=='completed'
        assert branch_results[-1]['depth']==(2 if is_child else 1)
        assert branch_results[-1]['trace_head']
        emit('Child collected the leaf.' if is_child else 'Both originals and branch verified.')
        return {}

    manager.provider = provider
    try:
        manager.upload_file(sid,'second.txt',b'Another ordinary fact.')
        attachment = manager.upload_file(sid,'branch-note.txt',b'Verified branch note.')
        first, first_source = accepted(service,sid,name='note.txt')
        second, second_source = accepted(service,sid,name='second.txt')
        manager.send(sid,'Read both records and delegate review of the branch note.','joint-chat',
            files=True,delegation=True,delegation_depth=2,delegation_templates=['summary'],
            mcp_config_ids=[first,second],attachments=[dict(kind='text',path=child_path,sha256=attachment['sha256'])])

        approvals = []
        previous = set()
        for expected in (first,second,None):
            def pending_new():
                turn = manager.records[sid]['turns'][-1]
                pending = turn.get('pending_tool')
                return (pending and pending['request_id'] not in previous
                    or turn['status'] not in {'running','awaiting_approval'})

            with manager.condition:
                assert manager.condition.wait_for(pending_new,timeout=20),manager.read(sid)['turns'][-1]
                turn = manager.read(sid)['turns'][-1]
                proposal = turn.get('pending_tool')
                assert proposal and proposal['request_id'] not in previous,turn
            assert proposal.get('connection')==expected
            assert sum(len(channel.reads) for channel in channels)==min(len(approvals),2)
            if expected is None:
                assert proposal['depth']==2 and proposal['paths']==[child_path]
                assert proposal['owner_task_id']==proposal['parent_task_id'] and 'leaf' not in branches
            else:
                assert proposal['owner_task_id']==turn['task_id']
            previous.add(proposal['request_id'])
            approvals.append(proposal)
            manager.approve_file(sid,proposal['request_id'],proposal['digest'],True)

        manager.thread.join(25)
        assert not manager.thread.is_alive()
        row = manager.read(sid)
        final = row['turns'][-1]
        assert row['state']=='completed' and final['assistant'].endswith('Both originals and branch verified.'),final
        task_id = final['task_id']
        view = manager.task_view(sid,task_id)
        direct, leaf = view['children']
        assert (direct['depth'],direct['parent_task_id'])==(1,task_id)
        assert (leaf['depth'],leaf['parent_task_id'])==(2,direct['id'])
        assert approvals[-1]['parent_task_id']==direct['id']
        assert direct['state']==leaf['state']=='completed'
        assert branches.count('root')==4 and branches.count('child')==3 and branches.count('leaf')==2

        task = manager._task_store().get(task_id)
        owner = manager._host_context(sid)
        context = manager._engine().context(task,owner)
        profile = service.task_profile(context,TaskSpec.from_dict(task['spec']))
        assert {(ref['kind'],ref['id']) for ref in profile['references'] if ref['kind']=='mcp'}=={
            ('mcp',first),('mcp',second)}
        assert [ref['kind'] for ref in profile['references']].count('delegation')==1
        assert {first_source['id'],second_source['id']}<=set(task['spec']['artifact_ids'])
        assert manager._engine().budget.view(context).roles=={'planner':4,'child':5}
        mcp_cleanup = service.task_receipt(sid,task_id)
        assert mcp_cleanup['state']=='closed' and mcp_cleanup['cleanup_confirmed'] is True
        assert set(mcp_cleanup['component_receipts'])=={first,second}
        assert all(item['attempted'] and item['cleanup_confirmed'] for item in mcp_cleanup['component_receipts'].values())
        assert len(channels)==4 and all(channel.closed for channel in channels)
        assert {channel.documents[0]['path'] for channel in channels[-2:] if len(channel.reads)==1}=={
            'inputs/note.txt','inputs/second.txt'}
        assert delegation_receipt(manager,context)['cleanup_confirmed'] is True
        assert not ExecutionCapacity(manager.project_state_root/'agent'/'execution-capacity').active()
        from judge_ui.chat_provenance import task_provenance
        evidence=task_provenance(manager,sid,task_id)
        nodes={node['id']:node for node in evidence['nodes']}
        mcp_nodes={node['id'] for node in nodes.values() if node['kind']=='mcp'}
        assert len(mcp_nodes)==2
        assert sum(node['kind']=='child' for node in nodes.values())==2
        assert {item['from'] for item in evidence['edges'] if item['kind']=='exchange'}&mcp_nodes==mcp_nodes
        assert any(item['kind']=='delegated' and item['label']=='已登记子任务'
            and nodes[item['to']].get('task_id')==leaf['id'] for item in evidence['edges'])
        assert any(item['kind']=='returned' and nodes[item['from']].get('task_id')==leaf['id'] for item in evidence['edges']),(
            len(nodes),len(evidence['edges']),evidence['gaps'],
            [(item['task_id'],item['kind']) for item in evidence['events'] if item['kind']=='subagent_return'])
        assert any(item['kind']=='target' and nodes[item['to']]['kind']=='effect' for item in evidence['edges'])
        assert 'mcp_child_source_unavailable' in {gap['code'] for gap in evidence['gaps']}
        assert {first_source['id'],second_source['id']}<={
            nodes[item['from']]['artifact_id'] for item in evidence['edges'] if item['kind']=='original'}
        assert sum(event['kind']=='mcp_exchange' for event in evidence['events'])==2
        raw=json.dumps(evidence)
        assert all(text not in raw for text in ('An original fact.','Another ordinary fact.','Verified branch note.','inputs/'))
        from pathlib import Path
        leaf_context=manager._engine().context(manager._task_store().get(leaf['id']),owner)
        native=manager._effects()._read(leaf_context)['runtimes'][0]
        with (Path(native['control']['path'])/native['trace_name']).open('ab') as stream:
            stream.write(b'\n')
        partial=task_provenance(manager,sid,task_id)
        assert {'native_trace_invalid','return_link_unavailable'}<={gap['code'] for gap in partial['gaps']}
        assert not any(item['kind']=='returned' and nodes[item['from']].get('task_id')==leaf['id'] for item in partial['edges'])
    finally:
        manager.close()
