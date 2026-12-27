"""Memory jobs, human confirmation and opt-in task catalog, without paid API."""
import json
import time
import pytest
from judge_ui.chat import ChatManager
from tests.test_chat_task_manager import tool,settled
from tests.test_agent_office_recovery import settled_or_approval
from tests.test_semantic_compact import CompactClient
from tests.test_chat_office import host


def manager_at(root,provider=None):
    manager=ChatManager(root/'chat',project_state_root=root/'state',provider=provider or (lambda *a,**k:pytest.fail('No planner for direct human memory jobs')))
    manager.memory_reviewer_factory=lambda:CompactClient()
    return manager


def wait_memory(service,sid,job,*,approval=False):
    deadline=time.monotonic()+12
    while time.monotonic()<deadline:
        view=service.status(sid,job['id'])
        if view['state'] in ({'awaiting_approval'} if approval else {'completed','rejected','failed','unknown','cancelled'}):return view
        time.sleep(.02)
    pytest.fail('Owned memory operation did not reach the expected state: '+str(view))


def test_human_memory_job_requires_exact_approval_and_survives_restart_then_delete(tmp_path):
    manager=manager_at(tmp_path);sid=manager.create()['id']
    try:
        service=manager._memories()
        job=service.prepare(sid,'user','set','preference','Keep original citations.','absent')
        pending=wait_memory(service,sid,job,approval=True);assert service.list(sid,'user')['entries']==[]
        with pytest.raises((PermissionError,ValueError)):service.approve(sid,job['id'],'0'*64,True)
        other=manager.create()['id']
        with pytest.raises(PermissionError):service.status(other,job['id'])
        service.approve(sid,job['id'],pending['proposal']['digest'],True)
        result=wait_memory(service,sid,job);assert result['state']=='completed',result
        entry=service.list(sid,'user')['entries'][0];revision=entry['revision']
    finally:manager.close()
    restored=manager_at(tmp_path);other=restored.create()['id'];service=restored._memories()
    try:
        assert service.list(other,'user')['entries'][0]['content']=='Keep original citations.'
        with pytest.raises((PermissionError,ValueError)):service.prepare(other,'project','set','note','No project accepted.','absent')
        job=service.prepare(other,'user','delete','preference','',revision);pending=wait_memory(service,other,job,approval=True)
        assert pending['proposal']['tool']=='memory.delete' and pending['proposal']['previous_content']=='Keep original citations.'
        service.approve(other,job['id'],pending['proposal']['digest'],True)
        assert wait_memory(service,other,job)['state']=='completed'
        assert service.list(other,'user')['entries']==[]
    finally:restored.close()


def test_rejected_and_changed_project_memory_proposals_do_not_write(tmp_path):
    manager=manager_at(tmp_path);sid=manager.create()['id']
    try:
        service=manager._memories();job=service.prepare(sid,'user','set','note','Must be rejected.','absent')
        pending=wait_memory(service,sid,job,approval=True);service.approve(sid,job['id'],pending['proposal']['digest'],False)
        assert wait_memory(service,sid,job)['state']=='rejected' and service.list(sid,'user')['entries']==[]
        roots=[]
        for name in ('first','second'):
            root=tmp_path/name;root.mkdir();(root/'facts.py').write_text('public',encoding='utf-8');roots.append(manager.register_project(str(root)))
        manager.select_project(sid,roots[0]['id'])
        job=service.prepare(sid,'project','set','note','First project only.','absent');pending=wait_memory(service,sid,job,approval=True)
        manager.select_project(sid,roots[1]['id'])
        with pytest.raises((ValueError,PermissionError)):service.approve(sid,job['id'],pending['proposal']['digest'],True)
        service.stop(sid,job['id'])
        assert wait_memory(service,sid,job)['state'] in {'rejected','cancelled'}
        assert service.list(sid,'project')['entries']==[]
    finally:manager.close()


def test_chat_memory_scope_is_explicit_and_original_scope_restores_without_second_write(tmp_path,monkeypatch):
    from agentguard.agent.memory import MemoryToolHost
    writes=[];original=MemoryToolHost.call
    def observed(host,name,args):
        result=original(host,name,args)
        if name=='remember_memory' and result.get('ok'):writes.append(name);manager.stop(sid)
        return result
    monkeypatch.setattr(MemoryToolHost,'call',observed)
    def first(mode,messages,stop,emit,*,tools=None):
        assert 'remember_memory' in {t['function']['name'] for t in tools}
        return dict(tool_calls=[tool('remember-once','remember_memory',dict(key='preference',content='Keep original citations.',expected_revision='absent'))])
    manager=manager_at(tmp_path,first);sid=manager.create()['id']
    try:
        manager.send(sid,'Remember this explicit preference.','initial',memory='user')
        row=settled_or_approval(manager,sid);assert row['state']=='awaiting_approval'
        proposal=row['turns'][-1]['pending_tool'];assert proposal['tool']=='remember_memory'
        manager.approve_file(sid,proposal['request_id'],proposal['digest'],True)
        row=settled(manager,sid);assert row['state']=='cancelled' and writes==['remember_memory']
        tid=row['turns'][-1]['task_id'];before=manager._task_store().get(tid)
    finally:manager.close()
    monkeypatch.setattr(MemoryToolHost,'call',original)
    def resumed(mode,messages,stop,emit,*,tools=None):
        assert 'remember_memory' in {t['function']['name'] for t in tools};emit('Use original observed memory receipt.');return dict(finish_reason='stop')
    restored=manager_at(tmp_path,resumed)
    try:
        restored.resume_task(sid,tid);row=settled(restored,sid);assert row['state']=='completed',row
        assert row['turns'][-1]['memory_mode']=='user' and restored._task_store().get(tid)['deadline']==before['deadline']
        assert len(restored._memories().list(sid,'user')['entries'])==1 and writes==['remember_memory']
    finally:restored.close()


def test_memory_http_auth_exact_fields_and_explicit_rejection(host):
    host.manager.memory_reviewer_factory=lambda:CompactClient();sid=host.sid
    path='/api/chat/memory?session_id='+sid+'&scope=user'
    assert host.request('GET',path,headers={})[0]==403
    code,raw,_=host.request('GET',path,headers=host.headers);assert code==200,raw
    assert json.loads(raw)['entries']==[]
    assert host.request('GET',path+'&owner=other',headers=host.headers)[0]==400
    payload=dict(session_id=sid,scope='user',action='set',key='note',content='<script>literal preference</script>',expected_revision='absent')
    headers={**host.headers,'Content-Type':'application/json'}
    assert host.request('POST','/api/chat/memory/prepare',json.dumps(dict(payload,owner_id='forged')).encode(),headers)[0]==400
    code,raw,_=host.request('POST','/api/chat/memory/prepare',json.dumps(payload).encode(),headers);assert code==202,raw
    job=json.loads(raw);service=host.manager._memories();pending=wait_memory(service,sid,job,approval=True)
    assert host.request('GET','/api/chat/memory/job?session_id='+host.other+'&id='+job['id'],headers=host.headers)[0]==403
    decision=dict(session_id=sid,id=job['id'],digest=pending['proposal']['digest'],approved=False)
    code,raw,_=host.request('POST','/api/chat/memory/approve',json.dumps(decision).encode(),headers);assert code==200,raw
    assert wait_memory(service,sid,job)['state']=='rejected'
    assert json.loads(host.request('GET',path,headers=host.headers)[1])['entries']==[]


def test_material_and_memory_scripts_are_actually_served_to_the_chat_page(host):
    for name in ('chat_index.js','chat_memory.js'):
        code,raw,headers=host.request('GET','/assets/'+name)
        assert code==200 and b'AgentGuardChat' in raw,(name,code)


def test_deleted_memory_is_not_re_echoed_from_terminal_management_jobs(tmp_path):
    manager=manager_at(tmp_path);sid=manager.create()['id'];service=manager._memories();jobs=[]
    try:
        for action,value,revision in [('set','Old preference should disappear.','absent'),('set','New current preference.',None),('delete','',None)]:
            if revision is None:revision=service.list(sid,'user')['entries'][0]['revision']
            job=service.prepare(sid,'user',action,'preference',value,revision);jobs.append(job)
            pending=wait_memory(service,sid,job,approval=True)
            service.approve(sid,job['id'],pending['proposal']['digest'],True)
            assert wait_memory(service,sid,job)['state']=='completed'
        assert service.list(sid,'user')['entries']==[]
        for job in jobs:
            view=service.status(sid,job['id'])
            assert view['proposal'] is None
            assert 'preference.' not in json.dumps(view) and 'should disappear' not in json.dumps(view)
            assert service.jobs[job['id']]['content']==''
    finally:manager.close()


def test_stopping_memory_job_immediately_rejects_old_approval(tmp_path):
    manager=manager_at(tmp_path);sid=manager.create()['id'];service=manager._memories()
    try:
        job=service.prepare(sid,'user','set','preference','Must not be saved.','absent')
        pending=wait_memory(service,sid,job,approval=True)
        with service.lock:
            stopped=service.stop(sid,job['id'])
            assert stopped['state']=='stopping'
            with pytest.raises(PermissionError):service.approve(sid,job['id'],pending['proposal']['digest'],True)
        assert wait_memory(service,sid,job)['state']=='cancelled'
        assert service.list(sid,'user')['entries']==[]
    finally:manager.close()
