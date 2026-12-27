"""Recovery and immutable output versions cannot depend on UI polling timing."""
import json
import time
from tests.test_chat_images import picture
from tests.test_judge_chat import wait_done
from tests.test_semantic_compact import CompactClient


def call(identifier,name,arguments):
    return {'tool_calls':[dict(id=identifier,type='function',function=dict(name=name,arguments=json.dumps(arguments)))]}


def approve_until_done(manager,sid):
    # Two writes include separate approval and persisted version events.
    # Wait on the same change signal as the UI instead of polling every 20 ms.
    deadline=time.monotonic()+45
    while time.monotonic()<deadline:
        row=manager.read(sid)
        if row['state']=='awaiting_approval':
            pending=row['turns'][-1]['pending_tool']
            manager.approve_file(sid,pending['request_id'],pending['digest'],True)
        elif row['state'] not in {'running','stopping'}:return row
        manager.progress(sid, after=row['sequence'], timeout=max(0, min(1, deadline-time.monotonic())))
    raise AssertionError('Fixture task did not finish.')


def test_every_approved_output_version_belongs_to_actual_task_before_next_send(tmp_path):
    from judge_ui.chat import ChatManager
    from judge_ui.chat_files import FileToolHost
    requests=[]
    def provider(mode,messages,stop,emit,**kwargs):
        requests.append(messages)
        if len(requests)==1:return call('save-a','write_file',dict(path='outputs/report.txt',content='VERSION_A'))
        artifacts=manager.list_artifacts(sid)  # Same GET used by the live task panel.
        tid=manager.read(sid)['turns'][-1]['task_id']
        produced=[r for r in artifacts if any(s.startswith('output:') for s in r['source_refs'])]
        assert all(r['task_id']==tid for r in produced)
        assert {manager.download_artifact(sid,r['id'])[1] for r in produced}==({b'VERSION_A'} if len(requests)==2 else {b'VERSION_A',b'VERSION_B'})
        assert all(any(s.startswith('tool-event:') for s in r['source_refs']) for r in produced)
        if len(requests)==2:return call('save-b','write_file',dict(path='outputs/report.txt',content='VERSION_B'))
        emit('Both observed versions saved.');return {}
    manager=ChatManager(tmp_path/'chats',provider=provider,
        file_host_factory=lambda *a,**k:FileToolHost(*a,**k,reviewer=CompactClient()))
    try:
        sid=manager.create()['id'];manager.send(sid,'Save version A then B.','first',files=True)
        assert approve_until_done(manager,sid)['state']=='completed'
        assert len(manager.task_view(sid,manager.read(sid)['turns'][-1]['task_id'])['artifact_ids'])==2
    finally:manager.close()


def test_resume_uses_accepted_five_image_context_without_new_attachment_limits(tmp_path):
    from judge_ui.chat import ChatManager
    from judge_ui.chat_files import FileToolHost
    stopped=[];requests=[]
    class StopAfterRead(FileToolHost):
        def call(self,name,args):
            result=super().call(name,args)
            if not stopped:stopped.append(1);self.stop.set()
            return result
    def provider(mode,messages,stop,emit,**kwargs):
        requests.append(messages)
        if len(requests)==2:return call('list-once','list_files',{})
        if len(requests)==3:
            assert sum(part.get('type')=='image_url' for m in messages if type(m.get('content')) is list for part in m['content'])==5
        emit('Image context observed.');return {}
    manager=ChatManager(tmp_path/'chats',provider=provider,
        file_host_factory=lambda *a,**k:StopAfterRead(*a,**k,reviewer=CompactClient()))
    try:
        sid=manager.create()['id']
        images=[manager.upload_image(sid,'image'+str(n)+'.png',picture())['id'] for n in range(5)]
        manager.send(sid,'first four','first',images=images[:4]);assert wait_done(manager,sid)['state']=='completed'
        manager.send(sid,'one more and list','second',files=True,images=images[4:]);row=wait_done(manager,sid)
        assert row['state']=='cancelled';tid=row['turns'][-1]['task_id']
        assert len(row['turns'][-1]['context_images'])==5
        manager.resume_task(sid,tid);assert wait_done(manager,sid)['state']=='completed'
        assert len(requests)==3
    finally:manager.close()


def test_web_host_settings_allow_idle_mixed_project_image_session(tmp_path):
    from judge_ui.chat import ChatManager
    from judge_ui.chat_general import configure_general
    manager=ChatManager(tmp_path/'chats',provider=lambda mode,messages,stop,emit:emit('done') or {})
    try:
        sid=manager.create()['id'];image=manager.upload_image(sid,'image.png',picture())
        manager.send(sid,'read image','first',images=[image['id']]);wait_done(manager,sid)
        root=tmp_path/'project';root.mkdir();project=manager.register_project(str(root));manager.select_project(sid,project['id'])
        assert configure_general(manager,sid,['example.org'])=={'allowed_hosts':['example.org']}
    finally:manager.close()


def test_read_only_tasks_do_not_copy_or_claim_previous_output_artifacts(tmp_path):
    from judge_ui.chat import ChatManager
    from judge_ui.chat_files import FileToolHost
    def provider(mode,messages,stop,emit,**kwargs):emit('Read-only answer.');return {}
    manager=ChatManager(tmp_path/'chats',provider=provider,
        file_host_factory=lambda *a,**k:FileToolHost(*a,**k,reviewer=CompactClient()))
    try:
        sid=manager.create()['id'];workspace=manager._workspace(sid)
        workspace.prepare()
        for n in range(3):workspace.path('outputs/old'+str(n)+'.txt',write=True).write_text('existing fixture')
        originals=manager.list_artifacts(sid);assert len(originals)==3
        for n in range(2):
            manager.send(sid,'No writes needed.','round-'+str(n),files=True)
            row=wait_done(manager,sid);assert row['state']=='completed'
            task=manager._task_store().get(row['turns'][-1]['task_id'])
            assert len(task['spec']['artifact_ids'])==3
            assert len(manager.list_artifacts(sid))==3
            assert all(a['task_id'] is None for a in manager.list_artifacts(sid))
    finally:manager.close()


def test_model_project_listing_dot_means_only_registered_project_root(tmp_path):
    from judge_ui.chat import ChatManager
    from judge_ui.chat_projects import ProjectToolHost
    import threading
    manager=ChatManager(tmp_path/'chats',provider=lambda *a,**k:None)
    root=tmp_path/'project';root.mkdir();(root/'sample.py').write_bytes(b'VALUE = 7\n')
    host=None
    try:
        sid=manager.create()['id'];project=manager.register_project(str(root));manager.select_project(sid,project['id'])
        host=ProjectToolHost(manager._selected_project(sid),project_root=manager.project_root,goal='List files',
            history=[],stop=threading.Event(),confirm=lambda p:False,report=lambda p:None,reviewer=CompactClient())
        result=host.call('list_project_files',dict(path='.',cursor=0))
        assert result['ok'] and any(row['path']=='sample.py' for row in result['files'])
        assert host.call('list_project_files',dict(path='..',cursor=0))['ok'] is False
    finally:
        if host:host.close()
        manager.close()
