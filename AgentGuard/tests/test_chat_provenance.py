"""Private task evidence projection, without reconnecting execution adapters."""
import json
import os

import pytest

from judge_ui.chat import ChatManager
from judge_ui.chat_http import ChatHTTP
from tests.test_chat_task_manager import settled


class Handler:
    def __init__(self, token='local-token'):
        self.headers={'X-Judge-Token':token}

    def reply(self, status, value):
        return status,value


def test_chat_provenance_is_per_task_read_only_and_does_not_expose_text(tmp_path):
    calls=[]
    def provider(mode,messages,stop,emit):
        calls.append(1)
        emit('Reserved synthetic reply.')
        return {}

    manager=ChatManager(tmp_path/'chat',provider=provider)
    try:
        sid=manager.create()['id']
        foreign=manager.create()['id']
        manager.send(sid,'Reserved synthetic goal.','first')
        task=settled(manager,sid)['turns'][-1]['task_id']
        before=manager._task_store().get(task)
        http=ChatHTTP(manager,'local-token')
        route='/api/chat/tasks/provenance'
        query=f'session_id={sid}&task_id={task}'
        assert http.get(Handler('invalid'),route,query)[0]==403
        assert http.get(Handler(),route,f'session_id={foreign}&task_id={task}')[0]==403
        assert http.get(Handler(),route,query+'&task_id=duplicate')[0]==400
        status,view=http.get(Handler(),route,query)
        assert status==200 and view['schema']=='agentguard-chat-provenance-v1'
        assert (view['session_id'],view['task_id'],view['state'])==(sid,task,'complete')
        assert view['nodes'][0]['kind']=='task' and view['events'][0]['kind']=='model'
        assert 'Reserved synthetic' not in json.dumps(view)
        assert calls==[1] and manager._task_store().get(task)==before
    finally:manager.close()


@pytest.mark.skipif(os.name!='nt', reason='Native file reader evidence is verified on Windows')
def test_typed_export_links_guarded_range_to_verified_original(tmp_path):
    from judge_ui.chat_provenance import task_provenance
    from tests.test_chat_delegation import files
    from tests.test_chat_task_manager import tool

    path='inputs/incident.issue.json'
    marker='Private synthetic issue content.'

    def provider(mode,messages,stop,emit,*,tools=None):
        observations=[json.loads(message['content']) for message in messages if message['role']=='tool']
        if not observations:return dict(tool_calls=[tool('issue-read','read_file',{'path':path})])
        assert observations[-1]['imported_source']['kind']=='issue'
        emit('Reviewed registered input.')
        return {}

    manager=ChatManager(tmp_path/'chat',provider=provider,file_host_factory=files)
    try:
        sid=manager.create()['id']
        row=manager.upload_file(sid,'incident.issue.json',json.dumps({'description':marker}).encode())
        manager.send(sid,'Review the accepted issue export.','typed',files=True,
            attachments=[dict(kind='text',path=path,sha256=row['sha256'])])
        turn=settled(manager,sid)['turns'][-1]
        assert turn['status']=='completed',turn['error']
        view=task_provenance(manager,sid,turn['task_id'])
        nodes={node['id']:node for node in view['nodes']}
        sources={item['to'] for item in view['edges'] if item['kind']=='original' and nodes[item['from']].get('artifact_id')}
        typed={node['id'] for node in nodes.values() if node['label']=='Issue 来源'}
        assert sources and typed
        assert any(item['kind']=='recorded_dependency' and item['from'] in sources and item['to'] in typed
            for item in view['edges'])
        assert marker not in json.dumps(view) and path not in json.dumps(view)
    finally:manager.close()
