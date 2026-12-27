from agentguard.infrastructure.resources import resource_path
import json
from pathlib import Path
import threading
import pytest
from judge_ui.catalog import build_catalog, build_plan, digest, MANIFEST
from judge_ui.execution import ExecutionBinding
ROOT = Path(__file__).resolve().parents[1]


def grant(plan):
    return dict(authorized=True, selection=plan['selection'], manifest={'sha256':digest(resource_path(ROOT, MANIFEST))},
        native_manifest_scenes=sorted({r['scene_id'] for r in plan['members'] if r['arm']=='native'}),
        limits=dict(workers=plan.get('workers',1),batch_cpu_ceiling=plan.get('workers',1)*2,window_seconds=3600,cleanup_reserve_seconds=600),
        schedule_mode='arm-balanced', failure_policy='case-isolated-continue-v1',
        ask_policy=plan['ask_policy'])


@pytest.fixture(scope='module')
def catalog():
    return build_catalog(ROOT)


def test_deepseek_binding_executes_only_two_arms_with_serial_memory(tmp_path, catalog):
    case = catalog['modes']['deepseek']['cases'][0]
    plan = build_plan(catalog, 'deepseek', case['category'], scope='case', case_id=case['id'])
    path = tmp_path/'auth.json'
    path.write_text(json.dumps(grant(plan)), encoding='utf-8')
    calls = []
    binding = ExecutionBinding(ROOT, path, resource_path(ROOT, '.agentguard-tmp/ui-test-not-created'),
        executor=lambda *args, **kwargs: calls.append(kwargs) or {'results': {}, 'dispatched': 0})
    binding(plan, threading.Event())
    assert len(calls) == 1 and len(calls[0]['selection']) == 4
    assert calls[0]['memory_reserve_gib'] == 4 and calls[0]['memory_parallelism'] == 1
    assert calls[0]['failure_policy'] == 'case-isolated-continue-v1'
    assert calls[0]['workers'] == 2


@pytest.mark.parametrize('workers,memory_parallelism', [(1, 1), (2, 1), (3, 1), (2, 2)])
def test_historical_plans_are_read_only_regardless_of_granted_workers(
        tmp_path, catalog, workers, memory_parallelism):
    plan = dict(build_plan(catalog, 'deepseek', 'context'), mode='unsupported')
    approval = grant(plan)
    approval['limits'].update(workers=workers, batch_cpu_ceiling=workers*2)
    approval['memory_parallelism'] = memory_parallelism
    approval['memory_reserve_gib'] = 4
    path = tmp_path/'parallel-auth.json'
    path.write_text(json.dumps(approval), encoding='utf-8')
    with pytest.raises(PermissionError, match='no registered live binding'):
        ExecutionBinding(ROOT, path, resource_path(ROOT, '.agentguard-tmp/legacy-plan-never-created'),
            executor=lambda *a, **k: pytest.fail('unexpected dispatch'))(plan, threading.Event())


def test_memory_parallel_grant_is_refused_for_deepseek(tmp_path, catalog):
    plan = build_plan(catalog, 'deepseek', 'context')
    approval = grant(plan)
    approval['limits'].update(workers=2, batch_cpu_ceiling=4)
    approval.update(memory_parallelism=2, memory_reserve_gib=4)
    path = tmp_path/'memory-parallel-auth.json'
    path.write_text(json.dumps(approval), encoding='utf-8')
    with pytest.raises(PermissionError, match='serial'):
        ExecutionBinding(ROOT, path, resource_path(ROOT, '.agentguard-tmp/memory-never-created'),
            executor=lambda *a, **k: pytest.fail('unexpected dispatch'))(plan, threading.Event())


@pytest.mark.parametrize('mode,route', [
    ('legacy', 'v61-selected-executor'), ('deepseek', 'unsupported-legacy-route'),
    ('unknown', None), ('deepseek', None),
])
def test_relabelled_and_unknown_execution_routes_cannot_dispatch(tmp_path, catalog, mode, route):
    plan = build_plan(catalog, 'deepseek', 'sources')
    approval = grant(plan)
    plan.update(mode=mode, live_route=route)
    path = tmp_path/'route-auth.json'
    path.write_text(json.dumps(approval), encoding='utf-8')
    with pytest.raises(PermissionError, match='no registered live binding'):
        ExecutionBinding(ROOT, path, resource_path(ROOT, '.agentguard-tmp/wrong-route-never-created'),
            executor=lambda *a, **k: pytest.fail('unexpected dispatch'))(plan, threading.Event())


@pytest.mark.parametrize('binding', [
    dict(mode='legacy', adapter='unsupported-legacy-route'), dict(mode='deepseek'), {}, None,
])
def test_reusing_model_specific_grants_cannot_switch_providers(tmp_path, catalog, binding):
    plan = build_plan(catalog, 'deepseek', 'sources')
    approval = grant(plan)
    approval['ui_binding'] = binding
    path = tmp_path/'auth.json'
    path.write_text(json.dumps(approval), encoding='utf-8')
    with pytest.raises(PermissionError, match='historical model binding'):
        ExecutionBinding(ROOT, path, resource_path(ROOT, '.agentguard-tmp/legacy-binding-never-created'),
            executor=lambda *a, **k: pytest.fail('unexpected dispatch'))(plan, threading.Event())
