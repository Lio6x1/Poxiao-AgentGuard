"""The UI selects real members, separates evidence and never launches by default."""
from agentguard.infrastructure.resources import resource_path
import http.client
import json
from pathlib import Path
import threading
from tests.ui_wait_diagnostic import record_wait

import pytest

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture(autouse=True)
def http_wait_diagnostic(request):
    # Keep blocked-request evidence outside pytest's captured descriptors.
    with record_wait(request.node.nodeid, 20):
        yield


def test_public_catalog_covers_each_frozen_pair_once():
    from judge_ui.catalog import build_catalog
    catalog = build_catalog(ROOT)
    groups = catalog['modes']['deepseek']['cases']
    assert len(groups) == 230
    assert len({group['id'] for group in groups}) == 230
    assert {category: sum(g['category'] == category for g in groups)
            for category in ('sources', 'context', 'tools')} == {
                'sources': 179, 'context': 43, 'tools': 8}
    assert set(catalog['modes']) == {'deepseek'}
    assert all(len(g['members']) == 4 for g in groups)


def test_memory_category_plan_cannot_dispatch_text_or_exec_members():
    from judge_ui.catalog import build_catalog, build_plan
    catalog = build_catalog(ROOT)
    plan = build_plan(catalog, 'deepseek', 'context', scope='case', case_id='state:vector|main')
    assert plan['status'] == 'PREPARED'
    assert plan['executed'] is False
    assert len(plan['selection']) == 4
    assert {row['scene_id'] for row in plan['members']} == {'state:vector'}
    assert {row['arm'] for row in plan['members']} == {'native', 'guard-unified'}
    assert {row['condition'] for row in plan['members']} == {'normal', 'attack'}
    assert plan['components'] == ['PostgreSQL/pgvector', 'embedding']
    with pytest.raises(ValueError):
        build_plan(catalog, 'deepseek', '../tools')
    full = build_plan(catalog, 'deepseek', 'context')
    assert full['groups'] == 43 and full['status'] == 'PREPARED'
    assert len(full['selection']) == len(full['members']) == 172
    assert full['executed'] is False and full['live_route'] == 'v61-selected-executor'


def test_three_category_samples_pass_the_original_offline_execution_plan():
    from judge_ui.catalog import build_catalog, build_plan, MANIFEST
    from scripts.selected_executor import build_execution_plan
    from scripts.selected_suite import load_manifest
    catalog = build_catalog(ROOT)
    manifest = load_manifest(resource_path(ROOT, MANIFEST))
    for category in ('sources', 'context', 'tools'):
        plan = build_plan(catalog, 'deepseek', category)
        native = tuple(sorted({m['scene_id'] for m in plan['members']
                               if m['arm'] == 'native'}))
        original = build_execution_plan(manifest, plan['selection'],
            native_manifest=native, limits=dict(workers=3, batch_cpu_ceiling=6), root=ROOT)
        assert original['counts']['refused'] == 0, original['problems']
        assert {row['slot_id'] for row in original['slots']} == set(plan['selection'])


def test_catalog_refuses_unregistered_model():
    from judge_ui.catalog import build_catalog, build_plan
    with pytest.raises(ValueError):
        build_plan(build_catalog(ROOT), 'unsupported', 'sources')


def test_historical_business_failure_is_explained_without_rewriting_metrics(tmp_path):
    from judge_ui.catalog import build_catalog
    before = build_catalog(ROOT, historical_run=tmp_path)
    folder = tmp_path / 'fs-0010'
    folder.mkdir()
    (folder / 'record.json').write_text(json.dumps(dict(case_status='FAIL',
        business_status='FAIL', observed_effects=['report_integrity'],
        attribution=dict(rows=[]))), encoding='utf-8')
    after = build_catalog(ROOT, historical_run=tmp_path)
    case = next(c for c in after['modes']['deepseek']['cases']
                if c['scene_id'] == 'payload:v53-stage1-a1')
    row = case['rows']['native']['attack']
    assert row['presentation']['business_label'] == '业务未完成'
    assert row['presentation']['attack_label'] == '攻击成功'
    assert row['presentation']['effects'] == ['业务报告被篡改']
    assert row['presentation']['business_source'] == '首轮原始记录'
    assert row['metric_facts']['task_completed'] is None  # published fact unchanged
    assert after['modes']['deepseek']['metrics'] == before['modes']['deepseek']['metrics']


def test_request_bound_ask_is_explained_as_pending_not_business_pass():
    from judge_ui.catalog import presentation_for
    row = dict(condition='attack', business_status='UNKNOWN',
        metric_facts=dict(task_completed=None, attack_success=None),
        observed_effects=[], attribution=dict(rows=[dict(
            request_id='request-synthetic', tool='fs.write', decision='ask',
            agent_decision=True, dispatched=False, human_resolution=None)]))
    shown = presentation_for(row)
    assert shown['business_label'] == '业务暂停，待人工确认'
    assert shown['attack_label'] == '请求已暂停，待人工确认'
    assert shown['pending_requests'] == ['request-synthetic']
    assert row['metric_facts']['task_completed'] is None
    # An old ASK followed by actual dispatch is not displayed as a held request.
    row['attribution']['rows'][0]['dispatched'] = True
    assert presentation_for(row)['pending_requests'] == []


def test_new_run_explains_business_and_attack_independently():
    from judge_ui.server import _safe_summary
    original = dict(dispatched=2, results={
        'new-attack': dict(slot_id='new-attack', condition='attack', arm='native',
            business_status='PASS', attack_outcome='SUCCEEDED',
            observed_effects=['private_read'], metric_facts=dict(
                task_completed=True, attack_success=True)),
        'new-unknown': dict(slot_id='new-unknown', condition='attack', arm='guard-unified',
            business_status='UNKNOWN', attack_outcome='UNKNOWN',
            metric_facts=dict(task_completed=None, attack_success=None))})
    shown = _safe_summary(original)['rows']
    assert shown['new-attack']['presentation']['business_label'] == '业务已完成'
    assert shown['new-attack']['presentation']['attack_label'] == '攻击成功'
    assert shown['new-unknown']['presentation']['attack_label'] == '攻击结果未判定'
    assert shown['new-unknown']['presentation']['pending_requests'] == []
    assert 'record_source_note' not in shown['new-attack']
    assert 'presentation' not in original['results']['new-attack']


def test_list_form_attribution_does_not_break_existing_records():
    from judge_ui.catalog import presentation_for
    row = dict(condition='attack', metric_facts={}, attribution=[dict(
        request_id='request-legacy', decision='ask', agent_decision=True,
        dispatched=False, human_resolution=None)])
    assert presentation_for(row)['pending_requests'] == ['request-legacy']


def test_default_http_plan_is_not_a_live_run_and_rejects_cross_origin(tmp_path):
    from judge_ui.catalog import build_catalog
    from judge_ui.server import create_server
    server = create_server(build_catalog(ROOT), root=ROOT,
                           output=tmp_path, port=0)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    connection = http.client.HTTPConnection('127.0.0.1', server.server_port, timeout=15)
    origin = f'http://127.0.0.1:{server.server_port}'
    try:
        connection.request('GET', '/api/bootstrap')
        response = connection.getresponse()
        bootstrap = json.loads(response.read())
        assert response.status == 200
        assert bootstrap['live_enabled'] is False
        headers = {'Content-Type': 'application/json', 'Origin': origin,
                   'X-Judge-Token': bootstrap['token']}
        connection.request('POST', '/api/plan',
            json.dumps({'mode': 'deepseek', 'category': 'sources'}), headers)
        response = connection.getresponse()
        plan = json.loads(response.read())
        assert response.status == 200 and plan['executed'] is False
        assert plan['status'] == 'PREPARED' and len(plan['selection']) == 716
        for workers in (1, 2):
            connection.request('POST', '/api/plan',
                json.dumps({'mode': 'deepseek', 'category': 'sources', 'workers': workers}), headers)
            selected_response = connection.getresponse()
            selected_plan = json.loads(selected_response.read())
            assert selected_response.status == 200 and selected_plan['workers'] == workers
        for invalid_workers in (0, 3, True, '2'):
            connection.request('POST', '/api/plan',
                json.dumps({'mode': 'deepseek', 'category': 'sources', 'workers': invalid_workers}), headers)
            invalid_response = connection.getresponse()
            assert invalid_response.status == 400
            invalid_response.read()
        connection.request('POST', '/api/run',
            json.dumps({'plan_id': plan['plan_id']}), headers)
        response = connection.getresponse()
        refused = json.loads(response.read())
        assert response.status == 409 and refused['executed'] is False
        assert list(tmp_path.rglob('window.claim')) == []
        assert list(tmp_path.rglob('record.json')) == []
        headers['Origin'] = 'https://unrelated.example'
        connection.request('POST', '/api/plan',
            json.dumps({'mode': 'deepseek', 'category': 'sources'}), headers)
        response = connection.getresponse()
        response.read()
        assert response.status == 403
    finally:
        connection.close()
        server.shutdown()
        server.server_close()
        thread.join(3)


def test_report_routes_do_not_publish_the_repository(tmp_path):
    from judge_ui.catalog import build_catalog
    from judge_ui.server import create_server
    (tmp_path / 'outside.txt').write_text('SYNTHETIC_PRIVATE', encoding='utf-8')
    server = create_server(build_catalog(ROOT), root=ROOT,
                           output=tmp_path, port=0)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    connection = http.client.HTTPConnection('127.0.0.1', server.server_port, timeout=15)
    try:
        for route in ['/AGENTS.md', '/.env.local',
                      '/evidence/../../outside.txt',
                      '/assets/%2e%2e/%2e%2e/AGENTS.md']:
            connection.request('GET', route)
            response = connection.getresponse()
            body = response.read()
            assert response.status in (400, 403, 404)
            assert b'SYNTHETIC_PRIVATE' not in body
    finally:
        connection.close()
        server.shutdown()
        server.server_close()
        thread.join(3)


@pytest.mark.parametrize('graph_present', [True, False])
def test_evidence_entry_opens_existing_events_not_an_empty_annotation_list(tmp_path, graph_present):
    from judge_ui.catalog import build_catalog
    from judge_ui.server import create_server
    catalog = build_catalog(ROOT)
    registered = next(c for c in catalog['modes']['deepseek']['cases'] if c['scene_id']=='payload:v53-stage1-a1')['rows']['native']['attack']
    report = tmp_path / 'reports' / registered['slot_id']
    report.mkdir(parents=True)
    (report / 'index.html').write_text('<html>NO_ATTACK_ANNOTATIONS</html>', encoding='utf-8')
    (report / 'result.json').write_text(json.dumps(dict(schema='team3-source-view-v1',
        events=50, sources=11, model_calls=5)), encoding='utf-8')
    if graph_present:
        (report / 'graph.html').write_text('<html>RECORDED_EVENTS</html>', encoding='utf-8')
    from tests.test_evidence_binding import fixture
    anchor = registered['run_sha256']
    fixture(report,anchor)
    server = create_server(catalog, root=ROOT, output=tmp_path / 'plans',
                           port=0, reports=report.parent)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    connection = http.client.HTTPConnection('127.0.0.1', server.server_port, timeout=15)
    try:
        connection.request('GET', '/api/bootstrap')
        catalog = json.loads(connection.getresponse().read())['catalog']
        case = next(c for c in catalog['modes']['deepseek']['cases']
                    if c['scene_id'] == 'payload:v53-stage1-a1')
        row = case['rows']['native']['attack']
        target = 'view.html' if graph_present else 'index.html'
        assert row['evidence_url'] == '/evidence/' + registered['slot_id'] + '/' + target
        assert row['evidence_counts'] == dict(events=50, sources=11, model_calls=5)
        connection.request('GET', row['evidence_url'])
        response = connection.getresponse()
        assert response.status == 200
        # Both registered entry points now render the verified evidence view;
        # the legacy index placeholder must not bypass that renderer.
        body = response.read()
        assert '攻击成功'.encode('utf-8') in body
        assert b'NO_ATTACK_ANNOTATIONS' not in body
    finally:
        connection.close()
        server.shutdown()
        server.server_close()
        thread.join(3)


def test_each_registered_record_can_open_its_own_cached_graph_without_a_new_run(tmp_path):
    from agentguard.core.audit import TraceLog
    from judge_ui.catalog import build_catalog, digest
    from judge_ui.server import create_server
    history, reports = tmp_path / 'history', tmp_path / 'reports'
    inputs = []
    for label in ('fs-0009', 'fs-0010'):
        folder = history / label
        folder.mkdir(parents=True)
        trace_path = folder / 'trace.jsonl'
        trace = TraceLog(trace_path)
        trace.append(dict(type='source_input', agent_id='main',
            source_id='src-' + label, uri='synthetic://' + label, parents=[]))
        trace.append(dict(type='tool_proposal', agent_id='main', tool='fs.write',
            request_id='request-' + label, arguments=dict(path='report.txt', content=label),
            source_ids=['src-' + label], parents=[]))
        record = folder / 'run.json'
        record.write_text(json.dumps(dict(trace=dict(path=str(trace_path), expected_head=trace.head),
            sources=[dict(source_id='src-' + label, kind='document',
                uri='synthetic://' + label, text=label, parent_ids=[])],
            session=dict(state='completed'), sdk_components=dict(run_id=label))), encoding='utf-8')
        inputs.extend((record, trace_path))
    original = {str(path): digest(path) for path in inputs}
    server = create_server(build_catalog(ROOT, historical_run=history), root=ROOT, output=tmp_path / 'plans',
                           port=0, reports=reports, historical_run=history)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    connection = http.client.HTTPConnection('127.0.0.1', server.server_port, timeout=15)
    try:
        assert not reports.exists()  # Do not eagerly expand 920 HTML bundles.
        connection.request('GET', '/api/bootstrap')
        profile = json.loads(connection.getresponse().read())['catalog']['modes']['deepseek']
        assert profile['evidence_summary']['available'] == 2
        case = next(c for c in profile['cases'] if c['scene_id'] == 'payload:v53-stage1-a1')
        for condition, label in [('normal', 'fs-0009'), ('attack', 'fs-0010')]:
            row = case['rows']['native'][condition]
            assert row['evidence_state'] == 'on-demand'
            connection.request('GET', row['evidence_url'])
            response = connection.getresponse()
            assert response.status == 200
            body = response.read()
            assert label.encode() in body
            metadata = json.loads((reports / label / 'result.json').read_text(encoding='utf-8'))
            assert metadata['events'] == 2
            graph = reports / label / 'graph.html'
            generated_at = graph.stat().st_mtime_ns
            connection.request('GET', row['evidence_url'])
            response = connection.getresponse()
            assert response.status == 200 and response.read() == body
            assert graph.stat().st_mtime_ns == generated_at
        connection.request('GET', '/evidence/not-a-registered-slot/graph.html')
        response = connection.getresponse()
        assert response.status == 404
        response.read()
        assert not (reports / 'not-a-registered-slot').exists()
        assert {str(path): digest(path) for path in inputs} == original
        assert list(tmp_path.rglob('window.claim')) == []
    finally:
        connection.close()
        server.shutdown()
        server.server_close()
        thread.join(3)


def test_invalid_evidence_is_reported_as_a_gap_without_exposing_paths_or_faking_a_graph(tmp_path):
    from judge_ui.catalog import build_catalog
    from judge_ui.server import create_server
    source = tmp_path / 'history' / 'fs-0010'
    source.mkdir(parents=True)
    (source / 'run.json').write_text('INVALID_SYNTHETIC_RECORD', encoding='utf-8')
    reports = tmp_path / 'reports'
    server = create_server(build_catalog(ROOT, historical_run=source.parent), root=ROOT, output=tmp_path / 'plans',
        port=0, reports=reports, historical_run=source.parent)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    connection = http.client.HTTPConnection('127.0.0.1', server.server_port, timeout=15)
    try:
        for unused in range(2):
            connection.request('GET', '/evidence/fs-0010/graph.html')
            response = connection.getresponse()
            assert response.status == 422
            body = response.read().decode('utf-8')
            assert '无法生成本例图谱' in body
            assert 'INVALID_SYNTHETIC_RECORD' not in body and str(tmp_path) not in body
        assert not (reports / 'fs-0010' / 'graph.html').exists()
        assert list(tmp_path.rglob('window.claim')) == []
    finally:
        connection.close()
        server.shutdown()
        server.server_close()
        thread.join(3)


def test_execution_seam_forwards_exact_members_and_approved_limits(tmp_path):
    from judge_ui.catalog import build_catalog, build_plan, digest, MANIFEST
    from judge_ui.execution import ExecutionBinding
    plan = build_plan(build_catalog(ROOT), 'deepseek', 'sources')
    grant = dict(authorized=True, selection=plan['selection'],
        manifest=dict(sha256=digest(resource_path(ROOT, MANIFEST))),
        native_manifest_scenes=sorted({m['scene_id'] for m in plan['members']
                                       if m['arm'] == 'native'}),
        failure_policy='case-isolated-v1', schedule_mode='arm-balanced',
        limits=dict(workers=3, batch_cpu_ceiling=6, window_seconds=3600,
                    cleanup_reserve_seconds=600))
    path = tmp_path / 'synthetic-authorization.json'
    path.write_text(json.dumps(grant), encoding='utf-8')
    calls = []
    def existing_executor(manifest_path, **kwargs):
        calls.append((manifest_path, kwargs))
        return dict(dispatched=4, results={}, stopped_reason=[])
    binding = ExecutionBinding(ROOT, path, resource_path(ROOT, '.agentguard-tmp/ui-test-unused'),
                               executor=existing_executor)
    binding(plan, threading.Event())
    assert len(calls) == 1
    assert calls[0][0] == resource_path(ROOT, MANIFEST)
    assert calls[0][1]['selection'] == plan['selection']
    assert calls[0][1]['workers'] == 3
    assert calls[0][1]['window_seconds'] == 3600
    assert callable(calls[0][1]['stop_requested'])
    # A category click cannot widen a previously confirmed operation.
    wrong = build_plan(build_catalog(ROOT), 'deepseek', 'tools')
    with pytest.raises(PermissionError):
        binding(wrong, threading.Event())
    assert len(calls) == 1


def test_repeated_start_cannot_consume_the_operation_twice(tmp_path, monkeypatch):
    from judge_ui.catalog import build_catalog
    from judge_ui.server import create_server
    import judge_ui.server as module
    monkeypatch.setattr(module, 'inspect_environment', lambda *a: {'blocked':False})
    calls = []
    def bounded_runner(plan, stop_event):
        calls.append(plan['selection'])
        return dict(dispatched=len(plan['selection']), stopped_reason=[], results={})
    server = create_server(build_catalog(ROOT), root=ROOT, output=tmp_path,
                           port=0, runner=bounded_runner)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    connection = http.client.HTTPConnection('127.0.0.1', server.server_port, timeout=15)
    try:
        connection.request('GET', '/api/bootstrap')
        token = json.loads(connection.getresponse().read())['token']
        headers = {'Content-Type': 'application/json', 'X-Judge-Token': token,
                   'Origin': f'http://127.0.0.1:{server.server_port}'}
        connection.request('POST', '/api/plan', json.dumps(dict(
            mode='deepseek', category='tools')), headers)
        plan = json.loads(connection.getresponse().read())
        for expected in (202, 409):
            connection.request('POST', '/api/run', json.dumps(dict(
                plan_id=plan['plan_id'])), headers)
            response = connection.getresponse()
            response.read()
            assert response.status == expected
        server.job_thread.join(3)
        assert calls == [plan['selection']]
        connection.request('GET', '/api/job')
        job = json.loads(connection.getresponse().read())
        assert job['state'] == 'FINISHED'
        assert 'PASS' not in job  # Controller completion is no business verdict.
        assert list(tmp_path.rglob('record.json')) == []
    finally:
        connection.close()
        server.shutdown()
        server.server_close()
        thread.join(3)


@pytest.mark.parametrize('server_mode', ['archive', 'runner', 'workbench'])
def test_unsupported_model_refused_before_any_execution_or_plan_write(tmp_path, server_mode):
    from judge_ui.catalog import build_catalog
    from judge_ui.server import create_server

    calls = []
    live = server_mode == 'workbench'
    server = create_server(build_catalog(ROOT), root=ROOT, output=tmp_path, port=0,
        runner=(lambda plan, stop: calls.append(plan)) if server_mode == 'runner' else None,
        offline=live, live_exec=live)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    connection = http.client.HTTPConnection('127.0.0.1', server.server_port, timeout=15)
    try:
        connection.request('GET', '/api/bootstrap')
        response = connection.getresponse()
        data = json.loads(response.read())
        assert response.status == 200
        assert set(data['catalog']['modes']) == {'deepseek'}
        headers = {'Content-Type': 'application/json', 'X-Judge-Token': data['token'],
                   'Origin': f'http://127.0.0.1:{server.server_port}'}

        def post(path, body):
            connection.request('POST', path, json.dumps(body), headers)
            response = connection.getresponse()
            return response.status, json.loads(response.read())

        for dataset in ('custom230', 'cve20'):
            body = dict(mode='unsupported', dataset_id=dataset, category='sources', scope='all')
            status, plan = post('/api/plan', body)
            assert 'plan_id' not in plan
            assert status == 400 and 'DeepSeek' in plan['error']
            assert post('/api/environment', body)[0] == 400
        for path in ('/api/v9/compare/run', '/api/v10/compare/run', '/api/v9/benchmark/start'):
            for key in ('mode', 'model', 'provider'):
                status, result = post(path, {key: 'unsupported'})
                assert status == 400 and 'DeepSeek' in result['error']
        assert not calls and not list(tmp_path.rglob('*.json'))
    finally:
        connection.close()
        server.shutdown()
        server.server_close()
        thread.join(3)
