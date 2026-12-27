"""Read-only readiness checks must not confuse configuration with real success."""
from agentguard.infrastructure.resources import resource_path
import json
from pathlib import Path
import subprocess


def plan(kind='payload', mode='deepseek'):
    return dict(mode=mode, category='context' if kind == 'memory' else 'sources',
                members=[dict(kind=kind, slot_id='synthetic')], components=
                ['PostgreSQL/pgvector', 'embedding'] if kind == 'memory' else [])


def test_ordinary_case_never_contacts_docker_or_reads_credentials(tmp_path, monkeypatch):
    from judge_ui.environment import inspect_environment
    monkeypatch.setattr(subprocess, 'run', lambda *a, **k: (_ for _ in ()).throw(
        AssertionError('ordinary cases must not contact Docker')))
    result = inspect_environment(tmp_path, plan(), environ={'DEEPSEEK_API_KEY': 'SYNTHETIC_SECRET'})
    rows = {r['id']: r for r in result['checks']}
    assert rows['api-deepseek']['status'] == 'configured'
    assert rows['api-deepseek']['verified'] is False
    assert rows['docker']['status'] == rows['pg']['status'] == rows['embedding']['status'] == 'not_needed'
    assert 'SYNTHETIC_SECRET' not in json.dumps(result)
    assert not list(tmp_path.iterdir())


def test_missing_memory_components_are_specific_blockers_without_starting_resources(tmp_path, monkeypatch):
    from judge_ui.environment import inspect_environment
    def absent(*args, **kwargs):
        raise FileNotFoundError('SYNTHETIC_PRIVATE_PATH')
    monkeypatch.setattr(subprocess, 'run', absent)
    result = inspect_environment(tmp_path, plan('memory'), environ={})
    rows = {r['id']: r for r in result['checks']}
    assert result['blocked']
    assert rows['docker']['status'] == 'missing'
    assert rows['embedding']['status'] == 'missing'
    assert rows['pg']['verified'] is False
    assert all(r['guide'].startswith('/setup#') for r in rows.values())
    assert 'SYNTHETIC_PRIVATE_PATH' not in json.dumps(result)
    assert not list(tmp_path.iterdir())


def test_legacy_awaiting_sync_is_interface_only_and_does_not_probe_components(tmp_path, monkeypatch):
    from judge_ui.environment import inspect_environment
    chosen = plan('memory', mode='legacy')
    chosen['status'] = 'AWAITING_SYNC'
    monkeypatch.setattr(subprocess, 'run', lambda *a, **k: (_ for _ in ()).throw(
        AssertionError('an unsynchronized UI plan must not probe Docker')))
    result = inspect_environment(tmp_path, chosen, environ={})
    assert result['blocked']
    assert [row['id'] for row in result['checks']] == ['runtime-sync']
    assert result['model_calls'] == result['resources_started'] == 0
    assert not list(tmp_path.iterdir())


def test_running_pg_only_proves_container_state_not_database_identity(tmp_path, monkeypatch):
    from judge_ui.environment import inspect_environment
    commands = []
    def docker(argv, **kwargs):
        commands.append(argv)
        if argv[1] == 'version':
            return subprocess.CompletedProcess(argv, 0, '27.0', '')
        assert argv[1] == 'inspect' and 'SYNTHETIC_PG' == argv[-1]
        assert 'Config.Env' not in ' '.join(argv)
        return subprocess.CompletedProcess(argv, 0, '{"running":true,"status":"running"}', '')
    monkeypatch.setattr(subprocess, 'run', docker)
    result = inspect_environment(tmp_path, plan('memory'), environ={
        'AGENTGUARD_PROBE_CONTAINER_ID': 'SYNTHETIC_PG'})
    rows = {r['id']: r for r in result['checks']}
    assert rows['docker']['status'] == 'checked'
    assert rows['pg']['status'] == 'unverified' and rows['pg']['verified'] is False
    assert len(commands) == 2
    assert not any(word in cmd for cmd in commands for word in ('start', 'stop', 'run', 'pull', 'build'))


def test_docker_timeout_is_not_treated_as_ready(tmp_path, monkeypatch):
    from judge_ui.environment import inspect_environment
    def timed_out(argv, **kwargs):
        assert 0 < kwargs['timeout'] <= 5
        raise subprocess.TimeoutExpired(argv, kwargs['timeout'])
    monkeypatch.setattr(subprocess, 'run', timed_out)
    result = inspect_environment(tmp_path, plan('memory'), environ={})
    row = next(r for r in result['checks'] if r['id'] == 'docker')
    assert row['status'] == 'unverified' and row['blocking']


def test_docker_access_denied_is_reported_as_permission_not_a_stopped_service(tmp_path, monkeypatch):
    from judge_ui.environment import inspect_environment
    monkeypatch.setattr(subprocess, 'run', lambda argv, **kwargs:
        subprocess.CompletedProcess(argv, 1, '', 'access is denied: SYNTHETIC_PRIVATE_PIPE'))
    report = inspect_environment(tmp_path, plan('memory'), environ={})
    row = next(r for r in report['checks'] if r['id'] == 'docker')
    assert row['status'] == 'unverified' and row['blocking']
    assert '权限' in row['detail']
    assert 'SYNTHETIC_PRIVATE_PIPE' not in json.dumps(report)


def test_relative_embedding_directory_uses_project_root_not_the_launch_directory(tmp_path, monkeypatch):
    from judge_ui.environment import inspect_environment
    root = tmp_path / 'project'
    model = resource_path(root, 'models')
    model.mkdir(parents=True)
    (model / 'weights.bin').write_bytes(b'abc')
    (model / 'model-manifest.json').write_text(json.dumps({'files': [
        {'path': 'weights.bin', 'size': 3}]}), encoding='utf-8')
    other = tmp_path / 'elsewhere'
    other.mkdir()
    monkeypatch.chdir(other)
    monkeypatch.setattr(subprocess, 'run', lambda *a, **k: (_ for _ in ()).throw(FileNotFoundError()))
    report = inspect_environment(root, plan('memory'), environ={
        'AGENTGUARD_EMBEDDING_MODEL_DIR': 'models'})
    row = next(r for r in report['checks'] if r['id'] == 'embedding')
    assert row['status'] == 'configured' and row['verified'] is False
    assert not list(other.iterdir())


def test_environment_route_only_lists_requirements_and_confirm_uses_executor(tmp_path, monkeypatch):
    import http.client
    import threading
    from judge_ui.catalog import build_catalog
    import judge_ui.server as module
    calls = []
    def forbidden_probe(*args, **kwargs):
        raise AssertionError('The page must not probe local resources')
    monkeypatch.setattr(module, 'inspect_environment', forbidden_probe)
    def fake_executor(chosen, stop):
        calls.append(chosen['selection'])
        return dict(dispatched=0, results={}, stopped_reason=['synthetic executor refusal'])
    root = Path(__file__).resolve().parents[1]
    server = module.create_server(build_catalog(root), root=root, output=tmp_path,
        port=0, runner=fake_executor)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    connection = http.client.HTTPConnection('127.0.0.1', server.server_port)
    try:
        connection.request('GET', '/api/bootstrap')
        token = json.loads(connection.getresponse().read())['token']
        headers = {'Origin': f'http://127.0.0.1:{server.server_port}',
                   'X-Judge-Token': token, 'Content-Type': 'application/json'}
        payload = json.dumps(dict(mode='deepseek', category='sources'))
        connection.request('POST', '/api/environment', payload, headers)
        response = connection.getresponse()
        report = json.loads(response.read())
        assert response.status == 200 and report['blocked'] is False
        assert report['scope'] == 'requirements-only'
        assert list(tmp_path.iterdir()) == []
        connection.request('POST', '/api/plan', payload, headers)
        chosen = json.loads(connection.getresponse().read())
        connection.request('POST', '/api/run', json.dumps({'plan_id': chosen['plan_id']}), headers)
        response = connection.getresponse()
        assert response.status == 202
        response.read()
        server.job_thread.join(3)
        assert calls == [chosen['selection']]
        assert not list(tmp_path.rglob('window.claim'))
    finally:
        connection.close()
        server.shutdown()
        server.server_close()
        thread.join(3)


def test_requirements_are_static_and_specific_to_selected_components(monkeypatch):
    from judge_ui.environment import environment_requirements
    def forbidden(*args, **kwargs):
        raise AssertionError('No resource inspection allowed')
    monkeypatch.setattr(subprocess, 'run', forbidden)
    ordinary = environment_requirements(plan())
    assert ordinary['blocked'] is False
    assert {row['id'] for row in ordinary['checks']} == {'python', 'api-deepseek'}
    memory = environment_requirements(plan('memory'))
    assert {'docker', 'pg', 'embedding'} <= {row['id'] for row in memory['checks']}
    chosen = plan()
    chosen.update(components=['Docker finite-exec'])
    execution = environment_requirements(chosen)
    assert {'api-deepseek', 'docker', 'exec'} <= {row['id'] for row in execution['checks']}
    offline = environment_requirements(dict(chosen, dataset_id='cve20'))
    assert offline['blocked'] and not offline['checks'] and 'CVE20' in offline['message']
    historical = environment_requirements(dict(chosen, mode='legacy'))
    assert historical['blocked'] and historical['checks'] == []
    assert historical['model_calls'] == historical['resources_started'] == 0
    assert 'pg' not in {row['id'] for row in execution['checks']}
    assert all(not row['blocking'] and not row['verified'] for row in execution['checks'])
