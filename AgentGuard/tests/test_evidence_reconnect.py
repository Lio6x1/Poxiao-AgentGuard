from agentguard.infrastructure.resources import resource_path
import copy
import hashlib
import http.client
import json
from pathlib import Path
import threading
from tests.ui_wait_diagnostic import isolated_catalog

ROOT=Path(__file__).resolve().parents[1]


def test_default_startup_connects_packaged_verified_evidence(tmp_path, isolated_catalog):
    from tests.test_evidence_binding import fixture
    from judge_ui.server import create_server
    folder=tmp_path/'data/current/evidence/one';folder.parent.mkdir(parents=True)
    row=fixture(folder);row.update(condition='attack',arm='native')
    catalog=dict(modes={'deepseek':dict(cases=[dict(id='one',rows={'native':{'attack':row}})])})
    server=create_server(catalog,root=tmp_path,output=tmp_path/'out',port=0)
    thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
    client=http.client.HTTPConnection('127.0.0.1',server.server_port)
    try:
        client.request('GET','/api/bootstrap');r=client.getresponse();v=json.loads(r.read())
        shown=v['catalog']['modes']['deepseek']['cases'][0]['rows']['native']['attack']
        assert shown['evidence_url']=='/evidence/one/index.html'
    finally:
        client.close();server.shutdown();server.server_close();thread.join(3)


def test_current_evidence_is_scoped_by_run_and_reconnects_without_changing_saved_facts(tmp_path, isolated_catalog):
    from judge_ui.current_evidence import cache_views, enrich_saved
    from judge_ui.run_archive import RunArchive
    from agentguard.core.audit import TraceLog
    source=tmp_path/'.agentguard-tmp/cases/one';source.mkdir(parents=True)
    trace=TraceLog(source/'trace.jsonl');trace.append(dict(type='source_input',agent_id='main',source_id='src-one',uri='synthetic://one',parents=[]))
    path=source/'run.json';path.write_text(json.dumps(dict(slot_id='one', trace=dict(path=str(source/'trace.jsonl'),expected_head=trace.head),sources=[],session=dict(state='completed'),sdk_components=dict(run_id='one'))))
    archive=RunArchive(tmp_path/'out/runs');opened=archive.begin(dict(mode='deepseek',conditions=1))
    saved=archive.finish(opened['run_id'],dict(state='FINISHED',summary={'rows':{'one':dict(slot_id='one',condition='attack',arm='native',case_status='UNKNOWN')}}))
    receipt=resource_path(archive.root, saved['run_id'], 'result.json');original=receipt.read_bytes()
    rows=copy.deepcopy(saved['summary']['rows'])
    cache_views(tmp_path,archive.root,saved['run_id'],{'one':str(path)},rows,archive_sha256=hashlib.sha256(original).hexdigest())
    shown=enrich_saved(archive,archive.read(saved['run_id']))
    assert shown['summary']['rows']['one']['evidence_url'].startswith('/run-evidence/'+saved['run_id']+'/one/')
    assert shown['summary']['rows']['one']['case_status']=='UNKNOWN'
    assert receipt.read_bytes()==original
    from judge_ui.server import create_server
    server=create_server({'modes':{}},root=tmp_path,output=tmp_path/'out',port=0)
    thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
    client=http.client.HTTPConnection('127.0.0.1',server.server_port)
    try:
        client.request('GET',shown['summary']['rows']['one']['evidence_url']);response=client.getresponse()
        assert response.status==200
        assert 'aria-label="返回验证台" href="/review?dataset_id=custom230' in response.read().decode('utf-8')
        client.request('GET','/run-evidence/'+saved['run_id']+'/other/view.html');response=client.getresponse()
        assert response.status==422;response.read()
    finally:
        client.close();server.shutdown();server.server_close();thread.join(3)
    # A different record/run cannot borrow that graph.
    other=archive.begin(dict(mode='deepseek',conditions=1));other=archive.finish(other['run_id'],dict(state='FINISHED',summary=saved['summary']))
    assert 'evidence_url' not in enrich_saved(archive,other)['summary']['rows']['one']


def test_large_run_registers_views_without_rendering_until_requested(tmp_path,monkeypatch):
    from judge_ui.current_evidence import cache_views, ensure_cached
    from judge_ui.run_archive import RunArchive
    from agentguard.provenance import source_view
    root=tmp_path/'.agentguard-tmp/cases/one';root.mkdir(parents=True)
    from agentguard.core.audit import TraceLog
    trace=TraceLog(resource_path(root, 'trace.jsonl'));trace.append(dict(type='source_input',agent_id='main',source_id='src-one',uri='synthetic://one',parents=[]))
    path=resource_path(root, 'run.json');path.write_text(json.dumps(dict(slot_id='one',trace=dict(path=str(resource_path(root, 'trace.jsonl')),expected_head=trace.head),sources=[],session=dict(state='completed'))))
    archive=RunArchive(tmp_path/'out/runs');opened=archive.begin(dict(mode='deepseek',conditions=1));rows={'one':dict(slot_id='one',condition='attack',case_status='UNKNOWN')}
    original=source_view.export_source_view
    monkeypatch.setattr(source_view,'export_source_view',lambda *a,**k:__import__('pytest').fail('eager render'))
    cache_views(tmp_path,archive.root,opened['run_id'],{'one':str(path)},rows,lazy=True)
    assert rows['one']['evidence_state']=='on-demand'
    assert not list(archive.root.rglob('graph.html'))
    monkeypatch.setattr(source_view,'export_source_view',original)
    ensure_cached(tmp_path,archive.root,opened['run_id'],'one',rows['one'])
    assert list(archive.root.rglob('graph.html'))
