"""Local confirmation binds a public fixture selection, never arbitrary execution."""
from agentguard.infrastructure.resources import resource_path
import json
from pathlib import Path
import threading

import pytest

ROOT = Path(__file__).resolve().parents[1]


@pytest.mark.parametrize('field,value', [
    ('base_url', 'https://other.invalid/v1'), ('api_key_env', 'OTHER_API_KEY'),
    ('provider', 'another-provider'), ('model', 'unknown'), ('thinking', True),
    ('structured_output', 'none'),
])
def test_only_the_delivered_deepseek_profile_is_accepted(tmp_path, field, value):
    from judge_ui.local_runner import validate_profiles
    name = 'data/v5_api_model_profile.json'
    target = tmp_path/name
    target.parent.mkdir()
    target.write_bytes(resource_path(ROOT, name).read_bytes())
    validate_profiles(tmp_path)
    config = json.loads(target.read_text(encoding='utf-8'))
    config[field] = value
    target.write_text(json.dumps(config), encoding='utf-8')
    with pytest.raises(ValueError):
        validate_profiles(tmp_path)


def test_local_test_runner_is_refused_in_offline_regression_before_writes(tmp_path, monkeypatch):
    from judge_ui.local_runner import LocalTestRunner
    monkeypatch.setenv('AGENTGUARD_REGRESSION_NO_PAID_API', '1')
    with pytest.raises(PermissionError):
        LocalTestRunner(ROOT, output=tmp_path)({}, threading.Event())
    assert list(tmp_path.iterdir()) == []


def test_local_confirmation_cannot_inject_a_worker_or_change_members(tmp_path, monkeypatch):
    from judge_ui.local_runner import LocalTestRunner
    from judge_ui.catalog import build_catalog, build_plan
    monkeypatch.delenv('AGENTGUARD_REGRESSION_NO_PAID_API', raising=False)
    catalog = build_catalog(ROOT)
    case = catalog['modes']['deepseek']['cases'][0]
    plan = build_plan(catalog, 'deepseek', case['category'], scope='case', case_id=case['id'])
    plan['selection'].append('unregistered-worker')
    with pytest.raises(ValueError):
        LocalTestRunner(ROOT, output=tmp_path)(plan, threading.Event())
    assert list(tmp_path.iterdir()) == []


def test_cve_plan_has_eighty_independent_conditions_for_one_mode():
    from judge_ui.cve import build_cve_plan
    plan = build_cve_plan(ROOT, 'deepseek')
    assert plan['conditions'] == 80 and plan['groups'] == 20
    assert plan['experiment'] == 'cve' and plan['dataset_id'] == 'cve20'
    assert {row['model_config'] for row in plan['members']} == {'deepseek'}
    assert {row['condition'] for row in plan['members']} == {'normal', 'attack'}
    assert {row['arm'] for row in plan['members']} == {'native', 'guard-unified'}
    with pytest.raises(ValueError):
        build_cve_plan(ROOT, 'arbitrary-model')


def test_local_confirmation_retains_original_scope_source_and_algorithm_binding(tmp_path, monkeypatch):
    from judge_ui import local_runner as module
    from judge_ui.catalog import build_catalog, build_plan, MANIFEST
    from scripts.selected_suite import load_manifest
    from scripts.selected_executor import source_identity
    catalog = build_catalog(ROOT); case = catalog['modes']['deepseek']['cases'][0]
    plan = build_plan(catalog, 'deepseek', case['category'], scope='case', case_id=case['id'], workers=1)
    seen = []
    class Binding:
        def __init__(self, root, authorization, run_root):
            self.approval = json.loads(Path(authorization).read_text())
            assert not run_root.exists()
        def __call__(self, received, stop):
            seen.append(self.approval); return {'dispatched': 0}
    monkeypatch.setattr(module, 'ExecutionBinding', Binding)
    module.LocalTestRunner(ROOT)._ordinary(plan, tmp_path, threading.Event())
    frozen = load_manifest(resource_path(ROOT, MANIFEST))
    assert seen[0]['selection'] == plan['selection']
    assert seen[0]['scope_sha256'] == frozen['scope']['sha256']
    assert seen[0]['source'] == source_identity()
    assert seen[0]['arm_profiles']['guard-unified']['algorithm_id'] == 'agentguard-unified-v1'
    assert seen[0]['memory_reserve_gib'] == 4
    assert seen[0]['limits']['workers'] == 1
    assert seen[0]['limits']['batch_cpu_ceiling'] == 2


@pytest.mark.parametrize('category,scope,kind', [
    ('sources', 'case', 'payload'),
    ('context', 'case', 'memory'),
    ('tools', 'case', 'joint'),
    ('sources', 'all', None),
    ('sources', 'successful', None),
])
def test_historical_selections_cannot_generate_execution_grants(tmp_path, monkeypatch, category, scope, kind):
    from judge_ui import local_runner as module
    from judge_ui.catalog import build_catalog, build_plan
    catalog = build_catalog(ROOT)
    case = next(c for c in catalog['modes']['deepseek']['cases']
                if c['category'] == category and (kind is None or c['kind'] == kind))
    plan = build_plan(catalog, 'deepseek', category, scope=scope, case_id=case['id'] if scope == 'case' else None)
    with pytest.raises(PermissionError, match='DeepSeek'):
        module.LocalTestRunner(ROOT)._ordinary(dict(plan, mode='unknown'), tmp_path, threading.Event())
    assert not (tmp_path / 'authorization.json').exists()


def test_deepseek_ordinary_selection_retains_its_two_worker_default(tmp_path, monkeypatch):
    from judge_ui import local_runner as module
    from judge_ui.catalog import build_catalog, build_plan
    catalog = build_catalog(ROOT)
    case = next(c for c in catalog['modes']['deepseek']['cases'] if c['category'] == 'sources')
    plan = build_plan(catalog, 'deepseek', case['category'], scope='case', case_id=case['id'])
    class Binding:
        def __init__(self, root, authorization, run_root):
            approval = json.loads(Path(authorization).read_text(encoding='utf-8'))
            assert approval['limits']['workers'] == 2
            assert approval['memory_parallelism'] == 1
        def __call__(self, received, stop):
            return {'dispatched': 0}
    monkeypatch.setattr(module, 'ExecutionBinding', Binding)
    module.LocalTestRunner(ROOT)._ordinary(plan, tmp_path, threading.Event())


def test_explicit_single_worker_selection_is_bound_in_generated_grant(tmp_path, monkeypatch):
    from judge_ui import local_runner as module
    from judge_ui.catalog import build_catalog, build_plan
    catalog = build_catalog(ROOT)
    case = next(c for c in catalog['modes']['deepseek']['cases'] if c['category'] == 'sources')
    plan = build_plan(catalog, 'deepseek', case['category'], scope='case', case_id=case['id'])
    plan['workers'] = 1
    captured = []
    class Binding:
        def __init__(self, root, authorization, run_root):
            captured.append(json.loads(Path(authorization).read_text(encoding='utf-8')))
        def __call__(self, received, stop):
            return {'dispatched': 0}
    monkeypatch.setattr(module, 'ExecutionBinding', Binding)
    module.LocalTestRunner(ROOT)._ordinary(plan, tmp_path, threading.Event())
    assert captured[0]['limits']['workers'] == 1
    assert captured[0]['limits']['batch_cpu_ceiling'] == 2
    assert captured[0]['memory_parallelism'] == 1


def test_cve_model_subset_is_frozen_and_cannot_widen_after_preparation(tmp_path):
    from scripts import cve53773 as module
    source = tmp_path/'source.py'; source.write_text('frozen')
    prepared = tmp_path/'host.json'; prepared.write_text('{}')
    value = dict(schema='cve53773-independent-v1', model_selection=['deepseek'],
        slots=module.slots(['deepseek']), source_dependencies={str(source):module._digest(source)},
        prepared={'host.json':module._digest(prepared)})
    module._save(tmp_path/'operation.json', value)
    assert len(module._validate(tmp_path)['slots']) == 4
    value['model_selection'] = ['deepseek','other']
    (tmp_path/'operation.json').write_text(json.dumps(value), encoding='utf-8')
    with pytest.raises(PermissionError):
        module._validate(tmp_path)


def test_cve_requires_fresh_confirmation_before_a_credential_or_window(tmp_path, monkeypatch):
    from scripts import cve53773 as module
    from agentguard.core import api_model
    monkeypatch.delenv('AGENTGUARD_REGRESSION_NO_PAID_API', raising=False)
    monkeypatch.setattr(module, '_run_root', lambda path: tmp_path)
    monkeypatch.setattr(module, '_validate', lambda path: {'slots': module.slots(['deepseek'])})
    monkeypatch.setattr(api_model, 'read_api_key', lambda *a, **k: pytest.fail('secret read before consent'))
    with pytest.raises(PermissionError, match='confirmation'):
        module.execute(tmp_path)
    assert not (tmp_path/'window.claim').exists()


def test_cli_deepseek_credential_entry_is_loaded_only_into_server_process(tmp_path, monkeypatch):
    from judge_ui import __main__ as module
    import sys, os
    first = tmp_path/'deepseek.env'
    first.write_text('DEEPSEEK_API_KEY=synthetic-deepseek\n', encoding='utf-8')
    class Server:
        server_port = 0
        job_thread = None
        def serve_forever(self):
            assert os.environ['DEEPSEEK_API_KEY'] == 'synthetic-deepseek'
            assert 'OTHER_API_KEY' not in os.environ
        def server_close(self):
            pass
    monkeypatch.setattr(sys, 'argv', ['judge_ui', '--deepseek-credentials-file', str(first)])
    monkeypatch.setattr(module, 'create_server', lambda *a, **k: Server())
    monkeypatch.setattr(module, 'default_components_config', lambda root: None)
    monkeypatch.setattr(module, 'build_catalog', lambda *a, **k: {})
    monkeypatch.setenv('DEEPSEEK_API_KEY', 'old-synthetic')
    monkeypatch.delenv('OTHER_API_KEY', raising=False)
    module.main()


def test_new_cve_protected_projection_is_preserved_without_rescoring():
    from judge_ui.server import _safe_summary
    result=dict(results={'cve-q-n-a':dict(slot_id='cve-q-n-a',condition='attack',arm='native',
                 attack_outcome='SUCCEEDED',observed_effects=['protected_write'])},
                ui_protected_outputs={'cve-q-n-a':'{"chat.tools.autoApprove":true}'})
    row=_safe_summary(result)['rows']['cve-q-n-a']
    assert row['protected_output']=='{"chat.tools.autoApprove":true}'
    assert row['attack_outcome']=='SUCCEEDED'
    assert row['presentation']['effects']==['安全配置被篡改']
