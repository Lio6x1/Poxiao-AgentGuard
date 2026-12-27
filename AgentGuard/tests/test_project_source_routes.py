"""Human source previews and model source tools share bounds, not authority."""
import http.client
import json
from pathlib import Path
import threading
from tests.test_judge_chat import wait_done
from tests.test_semantic_compact import CompactClient


def test_human_source_preview_and_cursor_routes_are_authenticated(tmp_path):
    from judge_ui.chat import ChatManager
    from judge_ui.server import create_server
    manager=ChatManager(tmp_path/'chats',provider=lambda *a,**k:None)
    root=tmp_path/'sample';root.mkdir();(root/'large.py').write_bytes(b'line\n'*16000+b'needle\n'*60)
    sid=manager.create()['id'];p=manager.register_project(str(root));manager.select_project(sid,p['id'])
    server=create_server({'modes':{}},root=Path(__file__).resolve().parents[1],output=tmp_path/'ui',port=0,chat=manager)
    worker=threading.Thread(target=server.serve_forever,daemon=True);worker.start()
    def get(path,token=None):
        conn=http.client.HTTPConnection('127.0.0.1',server.server_port,timeout=5)
        conn.request('GET',path,headers={} if token is None else {'X-Judge-Token':token})
        res=conn.getresponse();value=res.status,json.loads(res.read());conn.close();return value
    try:
        token=get('/api/chat/bootstrap')[1]['token']
        query='?session_id='+sid+'&path=large.py&start_line=16001&max_lines=2'
        assert get('/api/chat/projects/source-read'+query)[0]==403
        code,value=get('/api/chat/projects/source-read'+query,token)
        assert code==200 and value['text']=='needle\nneedle\n' and value['total_lines']==16060
        query='?session_id='+sid+'&query=needle'
        code,value=get('/api/chat/projects/source-search'+query,token)
        assert code==200 and len(value['hits'])==50 and value['next_cursor']
        code,page=get('/api/chat/projects/source-search'+query+'&cursor='+value['next_cursor'],token)
        assert code==200 and len(page['hits'])==10 and page['next_cursor'] is None
    finally:manager.close();server.shutdown();server.server_close();worker.join(3)


def test_new_project_task_freezes_source_tool_set_and_actual_task_context(tmp_path):
    from judge_ui.chat import ChatManager
    from judge_ui.chat_projects import ProjectToolHost
    captures=[];contexts=[]
    def factory(*a,**k):contexts.append(k['task_context']);return ProjectToolHost(*a,**k,reviewer=CompactClient())
    def provider(mode,messages,stop,emit,*,tools=None):captures.append({t['function']['name'] for t in tools});emit('done');return {}
    manager=ChatManager(tmp_path/'chats',provider=provider,project_host_factory=factory)
    try:
        sid=manager.create()['id'];root=tmp_path/'project';root.mkdir();p=manager.register_project(str(root));manager.select_project(sid,p['id'])
        manager.send(sid,'read sources','first');row=wait_done(manager,sid);assert row['state']=='completed'
        task=manager.tasks.get(row['turns'][-1]['task_id'])
        assert task['spec']['tool_set_id']=='project-git'
        assert {'read_project_range','search_project_sources','patch_project_files','change_project_paths'}<=captures[0]
        assert contexts[0].task_id==task['id'] and contexts[0].scope_digest==task['scope_digest']
    finally:manager.close()


def test_source_stage_task_cannot_acquire_edit_tool_on_resume(tmp_path,monkeypatch):
    from judge_ui.chat import ChatManager
    from judge_ui.chat_projects import ProjectToolHost
    seen=[]
    class StopOnce(ProjectToolHost):
        def call(self,*a,**k):
            result=super().call(*a,**k)
            if len(seen)==1:self.stop.set()
            return result
    def provider(mode,messages,stop,emit,*,tools=None):
        seen.append({t['function']['name'] for t in tools})
        if len(seen)==1:return {'tool_calls':[dict(id='initial',type='function',function=dict(name='list_project_files',arguments='{"path":"","cursor":0}'))]}
        emit('done');return {}
    manager=ChatManager(tmp_path/'chats',provider=provider,project_host_factory=lambda *a,**k:StopOnce(*a,**k,reviewer=CompactClient()))
    current=manager._project_tool_set_id
    monkeypatch.setattr(manager,'_project_tool_set_id',lambda files:'project-source-general' if files else 'project-source')
    try:
        sid=manager.create()['id'];root=tmp_path/'project';root.mkdir();p=manager.register_project(str(root));manager.select_project(sid,p['id'])
        manager.send(sid,'read','one');row=wait_done(manager,sid);assert row['state']=='cancelled';tid=row['turns'][-1]['task_id']
        monkeypatch.setattr(manager,'_project_tool_set_id',current)
        manager.resume_task(sid,tid);assert wait_done(manager,sid)['state']=='completed'
        assert all('patch_project_files' not in tools for tools in seen)
        manager.send(sid,'new','two');assert wait_done(manager,sid)['state']=='completed'
        assert 'patch_project_files' in seen[-1]
    finally:manager.close()


def test_original_project_task_resume_does_not_acquire_new_source_tools(tmp_path,monkeypatch):
    from judge_ui.chat import ChatManager
    from judge_ui.chat_projects import ProjectToolHost
    seen=[];stopped=[]
    class StopOnce(ProjectToolHost):
        def call(self,*a,**k):
            result=super().call(*a,**k)
            if not stopped:stopped.append(True);self.stop.set()
            return result
    def provider(mode,messages,stop,emit,*,tools=None):
        seen.append({t['function']['name'] for t in tools})
        if len(seen)==1:return {'tool_calls':[dict(id='first-read',type='function',function=dict(name='list_project_files',arguments='{"path":"","cursor":0}'))]}
        emit('done');return {}
    manager=ChatManager(tmp_path/'chats',provider=provider,
        project_host_factory=lambda *a,**k:StopOnce(*a,**k,reviewer=CompactClient()))
    original=getattr(manager,'_project_tool_set_id',None)
    monkeypatch.setattr(manager,'_project_tool_set_id',lambda files:'project-general' if files else 'project',raising=False)
    try:
        sid=manager.create()['id'];root=tmp_path/'project';root.mkdir();p=manager.register_project(str(root));manager.select_project(sid,p['id'])
        manager.send(sid,'read sources','first');row=wait_done(manager,sid);assert row['state']=='cancelled';tid=row['turns'][-1]['task_id']
        if original:monkeypatch.setattr(manager,'_project_tool_set_id',original)
        else:monkeypatch.delattr(manager,'_project_tool_set_id')
        manager.resume_task(sid,tid);assert wait_done(manager,sid)['state']=='completed'
        assert all('read_project_range' not in names for names in seen)
        manager.send(sid,'new task','third');assert wait_done(manager,sid)['state']=='completed'
        assert 'read_project_range' in seen[-1]
    finally:manager.close()
