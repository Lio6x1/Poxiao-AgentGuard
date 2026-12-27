"""Material index is a cache; model hits must traverse the original live reader."""
import json
import time
import pytest
from judge_ui.chat import ChatManager
from tests.test_chat_task_manager import settled,tool
from tests.test_chat_office import host


def wait_index(manager,sid,job):
    deadline=time.monotonic()+12
    while time.monotonic()<deadline:
        view=manager.material_index_status(sid,job['id'])
        if view['state'] not in {'running','stopping'}:return view
        time.sleep(.02)
    pytest.fail('Owned material index job did not stop')


@pytest.mark.parametrize('changed',[False,True])
def test_project_index_reads_fresh_guarded_sources_and_rejects_stale_cache(tmp_path,changed):
    from judge_ui.chat_projects import ProjectToolHost
    from tests.test_semantic_compact import CompactClient
    hosts=[]
    def factory(*a,**k):
        host=ProjectToolHost(*a,**k,reviewer=CompactClient());hosts.append(host);return host
    observed=[]
    def provider(mode,messages,stop,emit,**kwargs):
        answers=[json.loads(m['content']) for m in messages if m['role']=='tool']
        if not answers:return dict(tool_calls=[tool('search-once','search_materials',dict(query='needle'))])
        assert hosts[-1].runtime is not None  # Actual guarded read happened before the host closes.
        observed.append(answers[-1]);emit('Original current source read.');return dict(finish_reason='stop')
    manager=ChatManager(tmp_path/'chat',project_state_root=tmp_path/'state',provider=provider,project_host_factory=factory)
    root=tmp_path/'business';root.mkdir();(root/'facts.py').write_text('needle original\n',encoding='utf-8');(root/'.env').write_text('needle private',encoding='utf-8')
    sid=manager.create()['id'];project=manager.register_project(str(root),allow_write=False);manager.select_project(sid,project['id'])
    try:
        job=manager.refresh_material_index(sid);status=wait_index(manager,sid,job)
        assert status['state']=='completed' and status['report']['indexed_files']==1,status
        assert status['processed_files']==1
        other=manager.create()['id']
        with pytest.raises(PermissionError):manager.material_index_status(other,job['id'])
        if changed:(root/'facts.py').write_text('needle changed after index\n',encoding='utf-8')
        manager.send(sid,'Locate needle in the accepted project.','search')
        assert settled(manager,sid)['state']=='completed'
        result=observed[0];assert result['ok'] and '.env' not in json.dumps(result)
        if changed:assert result['hits']==[] and result['stale_files']==1
        else:
            hit=result['hits'][0];assert hit['path']=='facts.py' and 'needle original' in hit['text']
            assert hit['location']['line']==1
            assert hit['source_refs'] and all(hosts[-1].ledger.get(s).text for s in hit['source_refs'])
    finally:manager.close()


def test_office_index_hits_are_bound_to_accepted_original_chunk_and_position(tmp_path):
    from io import BytesIO
    from judge_ui.chat_office import office_service
    from tests.test_document_chunks import FixtureParser,docx
    manager=ChatManager(tmp_path/'chat',project_state_root=tmp_path/'state');manager.office_parser_factory=lambda:FixtureParser()
    sid=manager.create()['id'];service=office_service(manager);raw=docx('Office needle facts.')
    document=service.upload(sid,'facts.docx',BytesIO(raw),expected_size=len(raw));deadline=time.monotonic()+5
    while time.monotonic()<deadline and service.metadata(sid,document['id'])['state']!='ready':time.sleep(.02)
    observed=[]
    def provider(mode,messages,stop,emit,**kwargs):
        answers=[json.loads(m['content']) for m in messages if m['role']=='tool']
        if not answers:return dict(tool_calls=[tool('office-search','search_materials',dict(query='needle'))])
        observed.append(answers[-1]);emit('Original office chunk located.');return dict(finish_reason='stop')
    manager.provider=provider
    try:
        assert wait_index(manager,sid,manager.refresh_material_index(sid))['state']=='completed'
        manager.send(sid,'Find needle in the accepted office document.','search',office=True)
        assert settled(manager,sid)['state']=='completed'
        hit=observed[0]['hits'][0];assert hit['path']=='facts.docx' and 'needle' in hit['text']
        assert hit['location']['paragraph']==1 and hit['location']['artifact_id']==document['id']
        assert hit['source_refs']
    finally:manager.close()


def test_material_index_http_has_strict_identity_and_live_source_read(host,tmp_path):
    manager=host.manager;root=tmp_path/'project';root.mkdir();(root/'facts.py').write_text('needle evidence',encoding='utf-8')
    project=manager.register_project(str(root));manager.select_project(host.sid,project['id'])
    headers={**host.headers,'Content-Type':'application/json'}
    code,raw,_=host.request('POST','/api/chat/index/refresh',json.dumps(dict(session_id=host.sid)).encode(),headers)
    assert code==202,raw
    job=json.loads(raw);assert wait_index(manager,host.sid,job)['state']=='completed'
    path='/api/chat/index/search?session_id='+host.sid+'&query=needle'
    assert host.request('GET',path,headers={})[0]==403
    code,raw,_=host.request('GET',path,headers=host.headers);assert code==200,raw
    hit=json.loads(raw)['hits'][0];assert hit['path']=='facts.py' and hit['location']['line']==1
    assert host.request('GET',path+'&root=C:/private',headers=host.headers)[0]==400
    foreign='/api/chat/index/status?session_id='+host.other+'&id='+job['id']
    assert host.request('GET',foreign,headers=host.headers)[0]==403
    (root/'facts.py').write_text('Changed actual evidence',encoding='utf-8')
    assert json.loads(host.request('GET',path,headers=host.headers)[1])['hits']==[]


def test_index_preserves_upstream_partial_inventory_coverage(tmp_path,monkeypatch):
    from agentguard.workspaces.projects import ProjectWorkspace
    manager=ChatManager(tmp_path/'chat',project_state_root=tmp_path/'state',provider=lambda *a,**k:pytest.fail('No model'))
    root=tmp_path/'business';root.mkdir();(root/'visible.py').write_text('needle visible',encoding='utf-8')
    sid=manager.create()['id'];project=manager.register_project(str(root));manager.select_project(sid,project['id'])
    monkeypatch.setattr(ProjectWorkspace,'candidate_paths',lambda *a,**k:dict(paths=['visible.py'],truncated=True))
    try:
        view=wait_index(manager,sid,manager.refresh_material_index(sid))
        assert view['state']=='completed' and view['report']['indexed_files']==1
        assert view['report']['complete'] is False and view['report']['inventory_truncated'] is True
    finally:manager.close()
