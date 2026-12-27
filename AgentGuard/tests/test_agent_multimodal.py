"""Image inputs remain private references in checkpoints, with scoped tools."""
import json
from tests.test_chat_images import picture
from tests.test_judge_chat import wait_done


def test_image_plus_project_uses_only_host_grants(tmp_path):
    from judge_ui.chat import ChatManager
    captured=[]
    def provider(mode,messages,stop,emit,*,tools=None):
        assert messages[-1]['content'][1]['type']=='image_url'
        captured.append({item['function']['name'] for item in tools})
        emit('Screenshot explanation');return {'finish_reason':'stop'}
    manager=ChatManager(tmp_path/'chats',provider=provider)
    try:
        sid=manager.create()['id'];image=manager.upload_image(sid,'clip.png',picture())
        root=tmp_path/'project';root.mkdir();(root/'one.py').write_text('x=1')
        project=manager.register_project(str(root),allow_write=False)
        manager.select_project(sid,project['id'])
        manager.send(sid,'Explain only, no new permissions','first',images=[image['id']])
        row=wait_done(manager,sid);assert row['state']=='completed'
        assert 'read_project_file' in captured[0] and 'read_webpage' not in captured[0]
        task=manager._task_store().get(row['turns'][-1]['task_id'])
        assert 'base64' not in json.dumps(task) and image['sha256'] in json.dumps(task)
        assert manager._selected_project(sid).metadata()['allow_write'] is False
    finally:manager.close()


def test_image_and_uploaded_files_can_share_one_task(tmp_path):
    from judge_ui.chat import ChatManager
    def provider(mode,messages,stop,emit,*,tools=None):
        assert isinstance(messages[-1]['content'],list)
        assert 'read_file' in {tool['function']['name'] for tool in tools}
        emit('Input explanation');return {'finish_reason':'stop'}
    manager=ChatManager(tmp_path/'chats',provider=provider)
    try:
        sid=manager.create()['id'];image=manager.upload_image(sid,'clip.png',picture())
        manager.upload_file(sid,'code.py',b'x=1\n')
        manager.send(sid,'Explain both materials','first',files=True,images=[image['id']])
        assert wait_done(manager,sid)['state']=='completed'
    finally:manager.close()


def test_composite_prompt_distinguishes_upload_tools_from_project_tools(tmp_path):
    from judge_ui.chat import ChatManager
    captured=[]
    def provider(mode,messages,stop,emit,**kwargs):captured.append(messages[0]['content']);emit('answer');return {}
    manager=ChatManager(tmp_path/'chats',provider=provider)
    try:
        sid=manager.create()['id'];root=tmp_path/'project';root.mkdir()
        project=manager.register_project(str(root));manager.select_project(sid,project['id'])
        manager.upload_file(sid,'facts.txt',b'facts');manager.send(sid,'Read upload and project','first',files=True)
        assert wait_done(manager,sid)['state']=='completed'
        assert '只使用用户已绑定项目的工具' not in captured[0]
        assert 'list_files/read_file' in captured[0] and 'list_project_files/read_project_file' in captured[0]
    finally:manager.close()
