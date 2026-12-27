"""Path changes are discoverable, confirmed, listed and reversible in chat."""
from tests.test_chat_project_tasks import wait_state
from tests.test_semantic_compact import CompactClient
import json


def test_path_task_shows_explicit_preview_and_uses_same_history_revert(tmp_path):
    from judge_ui.chat import ChatManager
    from judge_ui.chat_projects import ProjectToolHost
    root=tmp_path/'project';root.mkdir();calls=[]
    def provider(mode,messages,stop,emit,*,tools=None):
        if not calls:
            assert 'change_project_paths' in {t['function']['name'] for t in tools};calls.append(True)
            action=dict(kind='mkdir',source=None,destination='new-folder',expected_sha256=None)
            return dict(tool_calls=[dict(id='path',type='function',function=dict(name='change_project_paths',arguments=json.dumps(dict(actions=[action]))))])
        emit('已创建所选目录。');return {}
    manager=ChatManager(tmp_path/'chats',provider=provider,project_host_factory=lambda *a,**k:ProjectToolHost(*a,**k,reviewer=CompactClient()))
    try:
        sid=manager.create()['id'];project=manager.register_project(str(root),allow_write=True);manager.select_project(sid,project['id'])
        manager.send(sid,'Create new-folder','first')
        row=wait_state(manager,sid,{'awaiting_approval','failed'});assert row['state']=='awaiting_approval'
        pending=row['turns'][-1]['pending_tool'];assert pending['change_kind']=='paths' and '创建空目录' in pending['diffs'][0]['diff']
        manager.approve_file(sid,pending['request_id'],pending['digest'],True)
        assert wait_state(manager,sid,{'completed','failed'})['state']=='completed' and (root/'new-folder').is_dir()
        changes=manager.project_changes(sid);assert len(changes)==1
        assert manager.project_change(sid,changes[0]['change_id'])['change_kind']=='paths'
        manager.revert_project(sid,changes[0]['change_id'])
        row=wait_state(manager,sid,{'awaiting_approval','failed'});assert row['state']=='awaiting_approval'
        pending=row['turns'][-1]['pending_tool'];manager.approve_file(sid,pending['request_id'],pending['digest'],True)
        assert wait_state(manager,sid,{'completed','failed'})['state']=='completed' and not (root/'new-folder').exists()
    finally:manager.close()
