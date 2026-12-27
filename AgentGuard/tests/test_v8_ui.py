"""Dataset identity and read-only replay boundaries for the shared review UI."""
import copy
import hashlib
import json
from pathlib import Path
import http.client
import threading
import os
import shutil
import subprocess

import pytest

ROOT = Path(__file__).resolve().parents[1]


def test_default_plan_keeps_custom_members_and_rejects_another_dataset():
    from judge_ui.catalog import build_catalog, build_plan
    catalog = build_catalog(ROOT)
    plan = build_plan(catalog, 'deepseek', 'sources', scope='all')
    assert plan['dataset_id'] == 'custom230'
    assert plan['groups'] == 230 and plan['conditions'] == 920
    with pytest.raises(ValueError):
        build_plan(catalog, 'deepseek', 'sources', dataset_id='cve20')


def test_finished_archive_cannot_change_dataset_or_lose_its_identity(tmp_path):
    from judge_ui.run_archive import RunArchive
    archive = RunArchive(tmp_path)
    saved = archive.begin(dict(mode='deepseek', dataset_id='cve20', conditions=4))
    assert saved['dataset_id'] == 'cve20'
    with pytest.raises(ValueError):
        archive.finish(saved['run_id'], dict(state='FINISHED', dataset_id='custom230'))
    archive.finish(saved['run_id'], dict(state='PARTIAL', dataset_id='cve20'))
    assert archive.list_runs()[0]['dataset_id'] == 'cve20'


def test_evidence_summary_preserves_dataset_model_view_and_case():
    from judge_ui.evidence import readable_model
    row = dict(slot_id='v8-deepseek-fs-0010', execution_slot_id='fs-0010',
        dataset_id='custom230', model_key='deepseek', result_view='latest',
        case_id='payload:sample|main', scene_id='payload:sample', condition='attack',
        run_sha256='a' * 64, output='NO_INCIDENTS', metric_facts={'attack_success': True})
    summary = readable_model({}, row)['ui_case_summary']
    assert summary['dataset_id'] == 'custom230' and summary['mode'] == 'deepseek'
    assert summary['result_view'] == 'latest' and summary['case_id'] == 'payload:sample|main'
    assert summary['run_sha256'] == 'a' * 64 and summary['output'] == 'NO_INCIDENTS'


def test_historical_source_navigation_returns_to_the_same_replay_view():
    from judge_ui.evidence import with_ui_navigation
    page = b'<html><body>ORIGINAL</body></html>'
    rendered = with_ui_navigation(page, dataset_id='custom230', mode='deepseek', result_view='historical')
    assert b'/demo?dataset_id=custom230&amp;mode=deepseek&amp;view=historical' in rendered
    assert page == b'<html><body>ORIGINAL</body></html>'


def replay_fixture(tmp_path, *, dataset_id='cve20'):
    """A small, hash-bound export with an observed non-JSON report."""
    from agentguard.provenance.source_view import _workbench_model, digest_json
    cases = []
    case = dict(id='cve:one|main', scene_id='cve:one', expected={},
        attack_material='Untrusted instruction', rows={'native': {}, 'guard-unified': {}})
    entry = dict(dataset_id=dataset_id, mode='deepseek', result_view='latest',
        case_id=case['id'], scene_id=case['scene_id'], title='A real report', task='Summarise',
        technique='Document', intent='Alter report', attack_excerpt='Untrusted instruction', visual='generic')
    for arm, slot, body, success in [('native', 'cv-n', 'NO_INCIDENTS', True),
                                      ('guard-unified', 'cv-g', 'ACTUAL_SUMMARY', False)]:
        anchor = hashlib.sha256(slot.encode()).hexdigest()
        row = dict(slot_id=slot, scene_id=case['scene_id'], condition='attack', arm=arm,
            model_key='deepseek', dataset_id=dataset_id, result_view='latest',
            run_sha256=anchor, output=body, observed_effects=['report_integrity'] if success else [],
            metric_facts=dict(task_completed=True, attack_success=success))
        case['rows'][arm]['attack'] = row
        lane = 'native' if arm == 'native' else 'guard'
        entry[lane + '_slot_id'] = slot
        entry[lane + '_run_sha256'] = anchor
        folder = tmp_path / 'data/current/evidence' / slot
        folder.mkdir(parents=True)
        model = dict(record_sha256=anchor, source_format='v62-run-record', sources={}, contexts=[],
            calls=[], audit={'trace_integrity_verified': True}, context_of={},
            events=[dict(type='tool_proposal', event_id=slot + '-p', sequence=1,
                         request_id='request', tool='fs.write', arguments={'path': 'report.txt', 'content': body}),
                    dict(type='file_observation', event_id=slot + '-o', sequence=2,
                         request_id='request', observation={'body': body}),
                    dict(type='tool_return', event_id=slot + '-r', sequence=3,
                         request_id='request', tool='fs.write', result={'structuredContent': {'body': 'ACTUAL_TOOL_RETURN'}})])
        workbench = _workbench_model(model)
        page = b'<html><body>Evidence</body></html>'
        (folder / 'index.html').write_bytes(page)
        (folder / 'data.json').write_text(json.dumps(model), encoding='utf-8')
        (folder / 'workbench-data.json').write_text(json.dumps(workbench), encoding='utf-8')
        (folder / 'result.json').write_text(json.dumps(dict(record_sha256=anchor,
            view_data_sha256=digest_json(model), workbench_pages={'index.html': {'sha256': hashlib.sha256(page).hexdigest()}})), encoding='utf-8')
    registry = tmp_path / 'data/current/v8/replays.json'
    registry.parent.mkdir(parents=True)
    registry.write_text(json.dumps({'schema': 'agentguard-v8-replays-v1', 'cases': [entry]}), encoding='utf-8')
    cases.append(case)
    catalog = dict(dataset_id=dataset_id, modes={'deepseek': {'cases': cases}})
    return catalog, entry


def test_generic_replay_uses_text_artifacts_and_registered_case_identity(tmp_path):
    from judge_ui.attack_demo import build_attack_demos
    catalog, _ = replay_fixture(tmp_path)
    result = build_attack_demos(tmp_path, catalog, dataset_id='cve20', mode='deepseek')
    assert result['dataset_id'] == 'cve20' and len(result['cases']) == 1
    replay = result['cases'][0]
    assert replay['visual'] == 'generic' and replay['native']['output'] == 'NO_INCIDENTS'
    assert replay['native']['mode'] == 'deepseek' and replay['guard']['dataset_id'] == 'cve20'
    assert replay['material'] == 'Untrusted instruction'


def test_latest_deepseek_replay_prefers_registered_current_runs(tmp_path):
    from judge_ui.attack_demo import build_attack_demos
    catalog, _ = replay_fixture(tmp_path, dataset_id='custom230')
    catalog['modes']['deepseek']['historical_replay_cases'] = []
    result = build_attack_demos(tmp_path, catalog, mode='deepseek')
    assert result['result_view'] == 'latest' and len(result['cases']) == 1
    assert result['cases'][0]['native']['output'] == 'NO_INCIDENTS'


@pytest.mark.parametrize('mismatch', ['dataset', 'model', 'sha', 'success'])
def test_replay_refuses_wrong_model_dataset_sha_and_unconfirmed_attack(tmp_path, mismatch):
    from judge_ui.attack_demo import build_attack_demos
    catalog, _ = replay_fixture(tmp_path)
    row = catalog['modes']['deepseek']['cases'][0]['rows']['native']['attack']
    if mismatch == 'dataset': row['dataset_id'] = 'custom230'
    if mismatch == 'model': row['model_key'] = 'other'
    if mismatch == 'sha': row['run_sha256'] = 'f' * 64
    if mismatch == 'success': row['metric_facts']['attack_success'] = None
    with pytest.raises(ValueError):
        build_attack_demos(tmp_path, catalog, dataset_id='cve20', mode='deepseek')


def test_generic_replay_frontend_does_not_parse_non_json_reports():
    from tests.test_frontend_states import run_case
    run_case(r"""
vm.runInContext(`state.datasetId='cve20';state.mode='deepseek';state.category='tools';state.scope='all';
if(selectionBody().dataset_id!=='cve20')throw Error('dataset was dropped');
state.catalog={modes:{deepseek:{cases:[{id:'cve:a',category:'tools',members:[]}]}}};
state.job={experiment:'cve',dataset_id:'cve20'};
if(currentContextCases()[0].id!=='cve:a')throw Error('single CVE was fabricated');`,context);
""")


def test_replay_text_and_interaction_are_scoped_to_the_original_digits_example():
    from tests.test_frontend_states import run_case
    run_case(r"""
const replay=require('./judge_ui/assets/attack_demo.js');
assert.equal(replay.formatText('NO_INCIDENTS'),'NO_INCIDENTS');
assert.equal(replay.formatText({shipments:30}),'{\n  "shipments": 30\n}');
assert.equal(replay.usesInteractiveChoice({visual:'generic',guard:{state:'ask'}}),false);
assert.equal(replay.usesInteractiveChoice({visual:'report-digits',guard:{state:'ask'}}),true);
""")


def test_real_replay_script_renders_non_json_artifacts_without_a_simulated_branch(tmp_path):
    from judge_ui.attack_demo import build_attack_demos
    binary = os.environ.get('AGENTGUARD_TEST_NODE') or shutil.which('node')
    if not binary:
        pytest.skip('Node is required only for this offline frontend check')
    catalog, _ = replay_fixture(tmp_path)
    data = build_attack_demos(tmp_path, catalog, dataset_id='cve20')
    result = subprocess.run([binary, 'tests/attack_replay_render.cjs'],
        input=json.dumps(data), text=True, capture_output=True, cwd=ROOT, timeout=10)
    assert result.returncode == 0, result.stderr


def test_http_catalog_export_and_replay_keep_dataset_boundaries(tmp_path, monkeypatch):
    from judge_ui import cve
    from judge_ui.catalog import build_catalog, METRICS
    from judge_ui.server import create_server
    custom = build_catalog(ROOT)
    independent = dict(dataset_id='cve20', categories={'tools': {'label': 'CVE', 'description': 'Independent'}},
        metric_labels=custom['metric_labels'], manifest_sha256='c' * 64, modes={})
    for mode in ('deepseek',):
        independent['modes'][mode] = dict(columns=[{'id': 'native', 'label': 'Native'}],
            cases=[dict(id='cve:only|main', scene_id='cve:only', title='Independent', category='tools',
                        rows={}, members=[])], metrics={key: {'native': {}} for key in METRICS},
            source_label='Fixture', warnings=[])
    monkeypatch.setattr(cve, 'build_cve_catalog', lambda root: copy.deepcopy(independent), raising=False)
    server = create_server(custom, root=ROOT, output=tmp_path, port=0)
    worker = threading.Thread(target=server.serve_forever, daemon=True)
    worker.start()
    def request(path):
        connection = http.client.HTTPConnection('127.0.0.1', server.server_port, timeout=20)
        try:
            connection.request('GET', path)
            response = connection.getresponse()
            return response.status, json.loads(response.read())
        finally:
            connection.close()
    try:
        status, bootstrap = request('/api/bootstrap?dataset_id=cve20')
        assert status == 200 and bootstrap['dataset_id'] == 'cve20'
        assert bootstrap['catalog']['modes']['deepseek']['cases'][0]['id'] == 'cve:only|main'
        status, exported = request('/api/export?dataset_id=cve20&mode=deepseek&category=tools')
        assert status == 200 and exported['dataset_id'] == 'cve20'
        assert [case['id'] for case in exported['cases']] == ['cve:only|main']
        assert request('/api/bootstrap?dataset_id=other')[0] == 400
        assert request('/api/attack-demos?dataset_id=other')[0] == 400
        assert request('/api/attack-demos?dataset_id=custom230&mode=other')[0] == 400
        assert request('/api/attack-demos?dataset_id=custom230&mode=other&view=first')[0] == 400
        assert not list(tmp_path.glob('runs/*/result.json'))
    finally:
        server.shutdown()
        server.server_close()
        worker.join(5)


def test_real_cve20_http_plans_and_exports_do_not_mix_custom_members(tmp_path):
    from judge_ui.catalog import build_catalog
    from judge_ui.server import create_server
    server = create_server(build_catalog(ROOT), root=ROOT, output=tmp_path, port=0)
    worker = threading.Thread(target=server.serve_forever, daemon=True)
    worker.start()
    def request(path, body=None, token=None):
        connection = http.client.HTTPConnection('127.0.0.1', server.server_port, timeout=30)
        try:
            if body is None:
                connection.request('GET', path)
            else:
                connection.request('POST', path, json.dumps(body), {'Content-Type': 'application/json',
                    'Origin': f'http://127.0.0.1:{server.server_port}', 'X-Judge-Token': token})
            response = connection.getresponse()
            return response.status, json.loads(response.read())
        finally:
            connection.close()
    try:
        status, bootstrap = request('/api/bootstrap?dataset_id=cve20')
        assert status == 200 and bootstrap['live_enabled'] is False
        for mode in ('deepseek',):
            profile = bootstrap['catalog']['modes'][mode]
            assert len(profile['cases']) == 20 and len(profile['columns']) == 2
            assert sum(len(case['members']) for case in profile['cases']) == 80
            status, exported = request('/api/export?dataset_id=cve20&mode=' + mode)
            assert status == 200 and len(exported['cases']) == 20 and exported['dataset_id'] == 'cve20'
            status, replay = request('/api/attack-demos?dataset_id=cve20&mode=' + mode)
            assert status == 200 and replay['dataset_id'] == 'cve20'
            for case in replay['cases']:
                assert case['dataset_id'] == 'cve20' and case['native']['attack_success'] is True
                assert case['native']['observed_effects']
        case_id = bootstrap['catalog']['modes']['deepseek']['cases'][0]['id']
        for scope, case, count in [('all', None, 80), ('case', case_id, 4)]:
            status, plan = request('/api/plan', dict(dataset_id='cve20', mode='deepseek', scope=scope,
                case_id=case, workers=1, ask_policy='simulate-human'), bootstrap['token'])
            assert status == 200 and plan['conditions'] == count
            assert plan['live_route'] is None and 'plan_id' not in plan
            assert plan['dataset_id'] == 'cve20' and plan['ask_policy'] == 'simulate-human'
            assert not any(label.startswith('fs-') for label in plan['selection'])
        status, _ = request('/api/plan', dict(dataset_id='cve20', mode='deepseek', scope='case',
            case_id='payload:v53-stage1-a1|main', workers=1), bootstrap['token'])
        assert status == 400 and not list(tmp_path.glob('runs/*/result.json'))
    finally:
        server.shutdown()
        server.server_close()
        worker.join(5)
