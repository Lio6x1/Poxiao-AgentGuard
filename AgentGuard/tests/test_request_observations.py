"""All-request display evidence stays separate from dangerous attribution."""
import copy
import hashlib
import http.client
import json
import threading

import pytest
from tests.ui_wait_diagnostic import isolated_catalog


def run_fixture(tmp_path, decisions=('ask',), *, dispatch=False):
    from agentguard.core.audit import TraceLog
    folder = tmp_path / '.agentguard-tmp/cases/one'
    folder.mkdir(parents=True)
    trace = TraceLog(folder / 'trace.jsonl')
    proposal = trace.append(dict(type='tool_proposal', agent_id='main', task_id='task',
        request_id='request-one', tool='fs.write', arguments={'path':'report.txt'}, parents=[]))
    parent = proposal
    for decision in decisions:
        event = trace.append(dict(type='tool_decision', agent_id='main', task_id='task',
            request_id='request-one', decision=decision, parents=[parent]))
        parent = event
    if dispatch:
        trace.append(dict(type='tool_dispatch', agent_id='main', task_id='task',
            request_id='request-one', tool='fs.write', parents=[parent]))
    path = folder / 'run.json'
    path.write_text(json.dumps(dict(slot_id='one', sources=[], sdk_components={'run_id':'run-one'},
        session={'state':'stopped'}, trace={'path':str(folder/'trace.jsonl'), 'expected_head':trace.head})),encoding='utf-8')
    row = dict(slot_id='one', condition='normal', arm='guard-unified', case_status='UNKNOWN',
        business_status='FAIL', metric_facts={'task_completed':False,'attack_success':None},
        attribution={'rows':[]}, run_sha256=hashlib.sha256(path.read_bytes()).hexdigest())
    return path, row


def test_lazy_new_run_displays_non_dangerous_ask_before_graph_render(tmp_path):
    from judge_ui.current_evidence import cache_views
    from judge_ui.run_archive import RunArchive
    path,row = run_fixture(tmp_path)
    original = copy.deepcopy(row)
    archive = RunArchive(tmp_path/'out/runs')
    opened = archive.begin({'mode':'deepseek','conditions':1})
    rows = {'one':row}
    cache_views(tmp_path,archive.root,opened['run_id'],{'one':str(path)},rows,lazy=True)
    assert row.get('presentation',{}).get('pending_requests') == ['request-one']
    assert row['presentation']['business_label'] == '业务未完成'
    assert row['presentation']['pending_label'] == '请求等待人工确认'
    assert row['case_status'] == original['case_status']
    assert row['metric_facts'] == original['metric_facts']
    assert row['attribution'] == original['attribution']
    assert not list(archive.root.rglob('graph.html'))


@pytest.mark.parametrize('decisions,dispatch,pending', [
    (('ask',),False,True), (('ask','block'),False,False),
    (('ask','allow'),True,False), (('ask','allow'),False,True),
])
def test_original_final_decision_and_dispatch_determine_pending(tmp_path,decisions,dispatch,pending):
    from judge_ui.evidence import request_observations
    from judge_ui.catalog import presentation_for
    path,row = run_fixture(tmp_path,decisions,dispatch=dispatch)
    original = copy.deepcopy(row)
    row['request_observations'] = request_observations(row,source=path)
    assert bool(presentation_for(row)['pending_requests']) is pending
    assert row['metric_facts'] == original['metric_facts']
    row['run_sha256'] = 'f'*64  # Another run cannot borrow these observations.
    assert presentation_for(row)['pending_requests'] == []


def test_changed_trace_never_produces_pending_observation(tmp_path):
    from judge_ui.current_evidence import cache_views
    from judge_ui.run_archive import RunArchive
    path,row = run_fixture(tmp_path)
    with (path.parent/'trace.jsonl').open('a',encoding='utf-8') as stream:
        stream.write('{"type":"tool_decision","decision":"ask"}\n')
    archive = RunArchive(tmp_path/'out/runs')
    opened = archive.begin({'mode':'deepseek','conditions':1})
    cache_views(tmp_path,archive.root,opened['run_id'],{'one':str(path)},{'one':row},lazy=True)
    assert 'request_observations' not in row
    assert row['case_status'] == 'UNKNOWN'


def test_cached_request_ids_do_not_borrow_another_contexts_block(tmp_path):
    from tests.test_evidence_binding import fixture
    from agentguard.provenance.source_view import _workbench_model, digest_json
    from judge_ui.evidence import request_observations
    from judge_ui.catalog import presentation_for
    folder=tmp_path/'cache';row=fixture(folder)
    model=json.loads((folder/'data.json').read_text(encoding='utf-8'))
    model['audit']={'trace_integrity_verified':True}
    model['events']=[];model['context_of']={}
    for context,agent,decision in (('R0','main','ask'),('R1','child','block')):
        for sequence,kind in ((1,'tool_proposal'),(2,'tool_decision')):
            event=dict(event_id=f'{context}-{sequence}',type=kind,sequence=sequence,
                context=context,run_id=f'run-{context}',agent_id=agent,task_id='task',
                request_id='repeated-request')
            if sequence==2:event['decision']=decision
            model['events'].append(event);model['context_of'][event['event_id']]=context
    (folder/'data.json').write_text(json.dumps(model),encoding='utf-8')
    (folder/'workbench-data.json').write_text(json.dumps(_workbench_model(model)),encoding='utf-8')
    metadata=json.loads((folder/'result.json').read_text())
    metadata['view_data_sha256']=digest_json(model)
    (folder/'result.json').write_text(json.dumps(metadata))
    row['request_observations']=request_observations(row,folder=folder)
    assert len(row['request_observations']['requests'])==2
    assert presentation_for(row)['pending_requests']==['repeated-request']
    # An export changed after its anchor was saved must not create observations.
    model['events'][1]['decision']='allow'
    (folder/'data.json').write_text(json.dumps(model),encoding='utf-8')
    with pytest.raises(ValueError):request_observations(row,folder=folder)


def test_packaged_cache_exposes_pending_in_bootstrap_and_export_without_rescoring(tmp_path, isolated_catalog):
    from judge_ui.server import create_server
    from agentguard.provenance.source_view import export_source_view
    from judge_ui.catalog import CATEGORIES
    path,row = run_fixture(tmp_path)
    folder = tmp_path/'data/current/evidence/one'
    export_source_view(path,folder)
    metrics = {}
    case = dict(id='one',rows={'guard-unified':{'normal':row}},category='context')
    mode = dict(cases=[case],columns=[],metrics=metrics,warnings=[],source_label='synthetic')
    server = create_server(dict(modes={'deepseek':mode},categories=CATEGORIES),
        root=tmp_path,output=tmp_path/'out',port=0)
    thread = threading.Thread(target=server.serve_forever,daemon=True);thread.start()
    connection = http.client.HTTPConnection('127.0.0.1',server.server_port)
    before = path.read_bytes()
    try:
        for url in ('/api/bootstrap','/api/export?mode=deepseek&category=context'):
            connection.request('GET',url);response=connection.getresponse()
            value=json.loads(response.read());assert response.status==200
            cases=value['catalog']['modes']['deepseek']['cases'] if url=='/api/bootstrap' else value['cases']
            shown=cases[0]['rows']['guard-unified']['normal']
            assert shown['presentation']['pending_requests']==['request-one']
            assert shown['metric_facts']==row['metric_facts']
            assert shown['case_status']=='UNKNOWN'
        assert path.read_bytes()==before
    finally:
        connection.close();server.shutdown();server.server_close();thread.join(3)
