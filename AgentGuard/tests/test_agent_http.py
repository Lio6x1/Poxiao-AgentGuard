"""Unified task and artifact HTTP surfaces preserve host/session boundaries."""
import http.client
import json
from pathlib import Path
import threading
import pytest
from tests.test_judge_chat import wait_done


def test_persistent_task_progress_artifact_download_and_auth(tmp_path):
    from judge_ui.chat import ChatManager
    from judge_ui.server import create_server
    def provider(mode,messages,stop,emit,**kwargs):emit('actual reply');return {'finish_reason':'stop'}
    manager=ChatManager(tmp_path/'chats',provider=provider)
    server=create_server({'modes':{}},root=Path(__file__).resolve().parents[1],output=tmp_path/'ui',port=0,chat=manager)
    worker=threading.Thread(target=server.serve_forever,daemon=True);worker.start()
    def get(path,headers=None):
        conn=http.client.HTTPConnection('127.0.0.1',server.server_port,timeout=8)
        conn.request('GET',path,headers=headers or {});res=conn.getresponse();result=res.status,res.read(),dict(res.getheaders());conn.close();return result
    try:
        boot=json.loads(get('/api/chat/bootstrap')[1]);headers={'X-Judge-Token':boot['token']}
        sid=manager.create()['id'];manager.upload_file(sid,'facts.txt',b'original facts')
        manager.send(sid,'explain','first');row=wait_done(manager,sid);tid=row['turns'][-1]['task_id']
        query='?session_id='+sid+'&task_id='+tid
        assert get('/api/chat/task'+query)[0]==403
        status,body,_=get('/api/chat/task'+query,headers);view=json.loads(body)
        assert status==200 and view['id']==tid and view['state']=='completed'
        assert view['budget']['limits']['api_requests']==32
        status,body,info=get('/api/chat/tasks/events'+query+'&after=0',headers)
        assert status==200 and info['Content-Type'].startswith('text/event-stream')
        assert b'actual reply' in body and b'event: task' in body
        status,body,_=get('/api/chat/artifacts?session_id='+sid,headers)
        items=json.loads(body)['artifacts'];assert status==200 and len(items)==1
        identifier=items[0]['id']
        assert get('/api/chat/artifact?session_id='+sid+'&id='+identifier,headers)[1]==b'original facts'
        other=manager.create()['id']
        assert get('/api/chat/artifact?session_id='+other+'&id='+identifier,headers)[0]==403
        after=view['event_sequence']
        status,body,_=get('/api/chat/tasks/events'+query+'&after='+str(after),headers)
        assert status==200 and b'actual reply' not in body
    finally:
        manager.close();server.shutdown();server.server_close();worker.join(3)


def test_detached_project_task_history_viewable_but_not_resumable(tmp_path):
    from judge_ui.chat import ChatManager
    manager=ChatManager(tmp_path/'chats',provider=lambda *a,**k:None)
    try:
        from agentguard.agent.contracts import TaskSpec,ExecutionTarget
        project=tmp_path/'project';project.mkdir();sid=manager.create()['id']
        registered=manager.register_project(str(project));manager.select_project(sid,registered['id'])
        view=manager._engine().start(TaskSpec(sid,'manual','read',ExecutionTarget('local_project',registered['id']),tool_set_id='project'),host_context=manager._host_context(sid))
        manager._task_store().pause(view.id,'human')
        manager.select_project(sid,None)
        assert manager.task_view(sid,view.id)['id']==view.id
        import pytest
        with pytest.raises((PermissionError,ValueError)):manager.resume_task(sid,view.id)
    finally:manager.close()


def test_plain_chat_does_not_validate_unselected_broken_upload(tmp_path):
    from judge_ui.chat import ChatManager
    def provider(mode,messages,stop,emit):emit('ordinary answer');return {}
    manager=ChatManager(tmp_path/'chats',provider=provider)
    try:
        sid=manager.create()['id'];manager.upload_file(sid,'facts.txt',b'original')
        manager._workspace(sid).path('inputs/facts.txt').write_bytes(b'\xff\x00')
        manager.send(sid,'ordinary question','first')
        assert wait_done(manager,sid)['state']=='completed'
    finally:manager.close()


def test_finished_task_elapsed_time_does_not_grow_when_reopened(tmp_path,monkeypatch):
    from judge_ui.chat import ChatManager
    from judge_ui import chat
    def provider(mode,messages,stop,emit):emit('answer');return {}
    manager=ChatManager(tmp_path/'chats',provider=provider)
    try:
        sid=manager.create()['id'];manager.send(sid,'task','first')
        row=wait_done(manager,sid);tid=row['turns'][-1]['task_id']
        before=manager.task_view(sid,tid)['elapsed_seconds']
        clock=chat.time.time()
        monkeypatch.setattr(chat.time,'time',lambda:clock+86400)
        assert manager.task_view(sid,tid)['elapsed_seconds']==before
    finally:manager.close()


@pytest.mark.parametrize('filename',['facts.txt','document-facts.txt'])
def test_changed_original_not_delivered_to_model_after_task_acceptance(tmp_path,filename):
    from judge_ui.chat import ChatManager
    from judge_ui.chat_files import FileToolHost
    from tests.test_semantic_compact import CompactClient
    delivered=[]
    def provider(mode,messages,stop,emit,**kwargs):
        delivered.append(messages)
        if len(delivered)==1:
            manager._workspace(sid).path('inputs/'+filename).write_bytes(b'CHANGED_AFTER_ACCEPTANCE')
            return {'tool_calls':[dict(id='read-one',type='function',function=dict(name='read_file',arguments=json.dumps({'path':'inputs/'+filename})))]}
        emit('finished');return {}
    manager=ChatManager(tmp_path/'chats',provider=provider,
        file_host_factory=lambda *a,**k:FileToolHost(*a,**k,reviewer=CompactClient()))
    try:
        sid=manager.create()['id'];manager.upload_file(sid,filename,b'original')
        manager.send(sid,'read the uploaded original','first',files=True)
        assert wait_done(manager,sid)['state']=='failed'
        assert 'CHANGED_AFTER_ACCEPTANCE' not in json.dumps(delivered)
    finally:manager.close()


def test_slow_sse_reader_does_not_hold_task_manager_or_progress_writer(tmp_path,monkeypatch):
    from judge_ui.chat import ChatManager
    from judge_ui.server import create_server
    import socket
    manager=ChatManager(tmp_path/'chats',provider=lambda mode,messages,stop,emit:emit('reply') or {})
    server=create_server({'modes':{}},root=Path(__file__).resolve().parents[1],output=tmp_path/'ui',port=0,chat=manager)
    setup=server.RequestHandlerClass.setup
    def small_buffers(handler):
        setup(handler);handler.connection.setsockopt(socket.SOL_SOCKET,socket.SO_SNDBUF,1024)
    monkeypatch.setattr(server.RequestHandlerClass,'setup',small_buffers)
    server_thread=threading.Thread(target=server.serve_forever,daemon=True);server_thread.start()
    slow=None;response=None;writer=None;done=threading.Event();errors=[]
    try:
        sid=manager.create()['id'];manager.send(sid,'task','first');row=wait_done(manager,sid)
        tid=row['turns'][-1]['task_id'];task=manager.tasks.get(tid);ctx=manager.agent.context(task,manager._host_context(sid))
        for n in range(20):manager.agent.event_store.append(ctx,'fixture',dict(number=n,text='x'*24000))
        bootstrap=http.client.HTTPConnection('127.0.0.1',server.server_port,timeout=4)
        bootstrap.request('GET','/api/chat/bootstrap');token=json.loads(bootstrap.getresponse().read())['token'];bootstrap.close()
        slow=http.client.HTTPConnection('127.0.0.1',server.server_port,timeout=4);slow.connect()
        slow.sock.setsockopt(socket.SOL_SOCKET,socket.SO_RCVBUF,1024)
        slow.request('GET','/api/chat/tasks/events?session_id='+sid+'&task_id='+tid+'&after=0',headers={'X-Judge-Token':token})
        response=slow.getresponse();assert response.status==200  # Deliberately never consume its body.
        def write_progress():
            try:
                manager.task_view(sid,tid)
                manager.agent.event_store.append(ctx,'fixture',dict(number='concurrent writer'))
                done.set()
            except Exception as error:errors.append(type(error).__name__)
        writer=threading.Thread(target=write_progress,daemon=True);writer.start()
        assert done.wait(3),'Slow network flush must not hold the manager or event-store lock.'
        assert not errors
    finally:
        if response:response.close()
        if slow:slow.close()
        if writer:writer.join(4)
        manager.close();server.shutdown();server.server_close();server_thread.join(4)
