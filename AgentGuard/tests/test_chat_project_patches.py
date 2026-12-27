"""Full chat-engine patch, approval, history and inverse workflow."""
import hashlib
import json
from tests.test_chat_project_tasks import wait_state
from tests.test_semantic_compact import CompactClient


def test_chat_patch_is_visible_as_artifact_and_can_be_reverted(tmp_path):
    from judge_ui.chat import ChatManager
    from judge_ui.chat_projects import ProjectToolHost
    root=tmp_path/'project';root.mkdir();raw=b'line\n'*16000+b'answer=1\n';(root/'large.py').write_bytes(raw)
    called=[]
    def provider(mode,messages,stop,emit,*,tools=None):
        if not called:
            assert 'patch_project_files' in {t['function']['name'] for t in tools};called.append(True)
            edit=dict(path='large.py',base_sha256=hashlib.sha256(raw).hexdigest(),start_byte=len(raw)-2,end_byte=len(raw)-1,replacement_utf8='2')
            return dict(tool_calls=[dict(id='patch',type='function',function=dict(name='patch_project_files',arguments=json.dumps(dict(edits=[edit]))))])
        emit('已应用补丁，未运行测试。');return {}
    manager=ChatManager(tmp_path/'chats',provider=provider,project_host_factory=lambda *a,**k:ProjectToolHost(*a,**k,reviewer=CompactClient()))
    try:
        sid=manager.create()['id'];project=manager.register_project(str(root),allow_write=True);manager.select_project(sid,project['id'])
        manager.send(sid,'Change answer to 2','first')
        waiting=wait_state(manager,sid,{'awaiting_approval','failed'})
        assert waiting['state']=='awaiting_approval';pending=waiting['turns'][-1]['pending_tool']
        assert pending['tool']=='apply_project_changes' and '-answer=1' in pending['diffs'][0]['diff']
        manager.approve_file(sid,pending['request_id'],pending['digest'],True)
        row=wait_state(manager,sid,{'completed','failed'});assert row['state']=='completed'
        changes=manager.project_changes(sid);assert len(changes)==1
        detail=manager.project_change(sid,changes[0]['change_id']);assert detail['change_kind']=='patch' and detail['state']=='applied'
        artifacts=manager.list_artifacts(sid)
        assert any(a['name'].endswith('.json') and a['source_refs'] for a in artifacts)
        manager.revert_project(sid,changes[0]['change_id'])
        waiting=wait_state(manager,sid,{'awaiting_approval','failed'});assert waiting['state']=='awaiting_approval'
        pending=waiting['turns'][-1]['pending_tool'];manager.approve_file(sid,pending['request_id'],pending['digest'],True)
        assert wait_state(manager,sid,{'completed','failed'})['state']=='completed'
        assert (root/'large.py').read_bytes()==raw
    finally:manager.close()
