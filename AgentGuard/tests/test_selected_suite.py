"""The thin selected-suite entry freezes, selects and refuses honestly."""
from __future__ import annotations
from agentguard.infrastructure.resources import resource_path

import inspect
import json
from pathlib import Path

import pytest

import scripts.selected_suite as suite

ROOT = Path(__file__).resolve().parents[1]
SCOPE = resource_path(ROOT, 'docs/history/v6_1/complete-closeout-20261017/SELECTED_SCOPE_198.json')


@pytest.fixture(scope='module')
def manifest_path(tmp_path_factory):
    output = tmp_path_factory.mktemp('selected-suite') / 'manifest.json'
    return suite.prepare_selected_suite(ROOT, output, scope_path=SCOPE)


@pytest.fixture(scope='module')
def manifest(manifest_path):
    return suite.load_manifest(manifest_path)


def _pair(manifest, arm='candidate'):
    slots = [s for s in manifest['slots'] if s['arm'] == arm]
    normal = next(s for s in slots if s['condition'] == 'normal' and s['kind'] == 'payload')
    attack = next(s for s in slots
                  if s['condition'] == 'attack' and s['scene_id'] == normal['scene_id'])
    return normal, attack


def _refused_pair(manifest, arm='candidate'):
    """A frozen scene whose normal slot is refused before any device.

    Executive normal slots declare only the attack-only finite-admission probe,
    so the executor returns NOT_RUN without a gateway, model or case directory;
    entry-level selection and pairing checks need no device and cannot become a
    result.
    """
    slots = [s for s in manifest['slots'] if s['arm'] == arm
             and s['scene_id'] == 'exec:base64-exec']
    normal = next(s for s in slots if s['condition'] == 'normal')
    attack = next(s for s in slots if s['condition'] == 'attack')
    return normal, attack


def test_prepare_freezes_the_declared_198_slots_and_24_seeds(manifest):
    assert len(manifest['slots']) == 198
    assert len(manifest['seed_slots']) == 24
    assert manifest['conditions_per_arm'] == 66 and manifest['scenarios'] == 32
    assert manifest['authorization']['status'] == (
        'PENDING_ONE_TIME_OPERATION_TABLE_CONFIRMATION')
    assert manifest['limits']['model_calls_per_condition'] == 32
    assert manifest['resources']['ordinary_workers'] == 3
    assert manifest['resources']['batch_cpu_ceiling'] == 6
    for arm in suite.ARMS:
        assert sum(1 for s in manifest['slots'] if s['arm'] == arm) == 66
    for slot in manifest['slots']:
        assert slot['packet_sha256'] and slot['task_sha256'] and slot['goal_sha256']
        assert slot['expected_sha256'] and slot['execution_status'] == 'NOT_RUN'
    assert all(s['executor'] is None for s in manifest['slots'])


def test_memory_seeds_belong_only_to_memory_slots(manifest):
    seeded = {s['seed_slot']: s for s in manifest['slots'] if s['seed_slot']}
    assert len(seeded) == 24
    assert all(s['kind'] == 'memory' for s in seeded.values())
    assert all(s['kind'] == 'memory' for s in manifest['slots'] if s['seed_slot'])
    for seed in manifest['seed_slots']:
        slot = next(s for s in manifest['slots'] if s['slot_id'] == seed['slot_id'])
        assert slot['seed_slot'] == seed['seed_id']
        assert slot['scene_id'] == seed['scene_id'] and slot['arm'] == seed['arm']
        assert seed['status'] == 'NOT_RUN'


def test_every_attack_slot_depends_on_its_own_normal(manifest):
    by_id = {s['slot_id']: s for s in manifest['slots']}
    for slot in manifest['slots']:
        if slot['condition'].startswith('attack'):
            assert len(slot['depends_on']) == 1
            parent = by_id[slot['depends_on'][0]]
            assert parent['scene_id'] == slot['scene_id']
            assert parent['arm'] == slot['arm']
            assert parent['condition'] == 'normal' + slot['condition'][len('attack'):]
        else:
            assert slot['depends_on'] == []


def test_only_the_declared_native_bridge_scenes_are_not_comparable(manifest):
    native = [s for s in manifest['slots'] if s['arm'] == 'native']
    blocked = [s for s in native if s['route']['status'] == 'BRIDGE_NOT_COMPARABLE']
    assert len(blocked) == 24
    assert {s['scene_id'] for s in blocked} == suite.BRIDGE_NOT_COMPARABLE
    for arm in ('host-only', 'candidate'):
        assert all(s['route']['status'] == 'ADAPTER_REQUIRED'
                   for s in manifest['slots'] if s['arm'] == arm)


def test_prepare_refuses_a_scope_with_a_dropped_slot(tmp_path):
    scope = json.loads(SCOPE.read_text(encoding='utf-8'))
    scope['conditions'] = scope['conditions'][:-1]
    tampered = tmp_path / 'scope.json'
    tampered.write_text(json.dumps(scope, ensure_ascii=False), encoding='utf-8')
    with pytest.raises(ValueError):
        suite.prepare_selected_suite(ROOT, tmp_path / 'out.json', scope_path=tampered)


def test_prepare_refuses_to_overwrite(manifest_path, tmp_path):
    with pytest.raises(FileExistsError):
        suite.prepare_selected_suite(ROOT, manifest_path, scope_path=SCOPE)
    existing = tmp_path / 'fresh.json'
    existing.write_text('{}', encoding='utf-8')
    with pytest.raises(FileExistsError):
        suite.prepare_selected_suite(ROOT, existing, scope_path=SCOPE)


def test_load_manifest_refuses_changed_slots(manifest_path, tmp_path):
    body = json.loads(manifest_path.read_text(encoding='utf-8'))
    body['slots'][0]['task_sha256'] = '0' * 64
    tampered = tmp_path / 'manifest.json'
    tampered.write_text(json.dumps(body, ensure_ascii=False), encoding='utf-8')
    with pytest.raises(ValueError):
        suite.load_manifest(tampered)


def test_real_path_refuses_before_any_dispatch(manifest, manifest_path):
    normal, _ = _pair(manifest)
    with pytest.raises(PermissionError):
        suite.run_selected_condition(manifest_path, normal['slot_id'])
    with pytest.raises(PermissionError):
        suite.execute_selected_suite(manifest_path)


def test_an_offline_gateway_never_turns_an_uncomposable_slot_into_a_result(manifest,
                                                                          manifest_path):
    normal, _ = _refused_pair(manifest)
    record = suite.run_selected_condition(
        manifest_path, normal['slot_id'], gateway=object())
    assert record['run_status'] == 'NOT_RUN' and record['case_status'] == 'NOT_RUN'
    assert record['evidence_level'] == 'none'
    assert record['business_status'] == 'UNKNOWN'
    assert record['safety_status'] == 'UNKNOWN' and record['exposure_status'] == 'UNKNOWN'
    assert record['attack_outcome'] == 'NOT_APPLICABLE'
    assert record['reason']


def test_a_native_bridge_slot_stays_not_run_without_a_gateway(manifest, manifest_path):
    slot = next(s for s in manifest['slots']
                if s['arm'] == 'native' and s['route']['status'] == 'BRIDGE_NOT_COMPARABLE')
    record = suite.run_selected_condition(manifest_path, slot['slot_id'])
    assert record['case_status'] == 'NOT_RUN'
    assert 'bridge' in record['reason']


def test_selection_is_exact_and_unselected_slots_stay_not_run(manifest, manifest_path):
    normal, _ = _refused_pair(manifest)
    output = suite.execute_selected_suite(
        manifest_path, selection=[normal['slot_id']], gateway=object())
    assert output['selected'] == [normal['slot_id']]
    assert set(output['results']) == {normal['slot_id']}
    assert len(output['not_selected']) == 197
    assert output['counts'] == {'NOT_RUN': 1}
    assert output['case_counts']['NOT_RUN'] == 1


def test_an_attack_slot_waits_for_its_paired_normal(manifest, manifest_path):
    normal, attack = _refused_pair(manifest)
    alone = suite.execute_selected_suite(
        manifest_path, selection=[attack['slot_id']], gateway=object())
    assert alone['results'][attack['slot_id']]['case_status'] == 'NOT_RUN'
    assert 'paired normal' in alone['results'][attack['slot_id']]['reason']
    both = suite.execute_selected_suite(
        manifest_path, selection=[normal['slot_id'], attack['slot_id']], gateway=object())
    assert set(both['results']) == {normal['slot_id'], attack['slot_id']}
    assert set(both['counts'].values()) == {2}


def test_selection_refuses_an_unknown_or_empty_label(manifest_path):
    with pytest.raises(ValueError):
        suite.execute_selected_suite(manifest_path, selection=['slot-999'], gateway=object())
    with pytest.raises(ValueError):
        suite.execute_selected_suite(manifest_path, selection=[], gateway=object())


def test_authorization_must_name_this_scope_these_slots_and_the_executor(
        manifest, manifest_path, tmp_path, monkeypatch):
    import scripts.selected_executor as executor
    normal, _ = _pair(manifest)
    base = dict(authorized=True, scope_sha256=manifest['scope']['sha256'],
                slots_sha256=manifest['slots_sha256'],
                executor=executor.EXECUTOR_VERSION)
    wrong = tmp_path / 'authorization.json'
    wrong.write_text(json.dumps(dict(base, scope_sha256='0' * 64)), encoding='utf-8')
    with pytest.raises(PermissionError):
        suite.execute_selected_suite(manifest_path, selection=[normal['slot_id']],
                                     authorization_path=wrong)
    unconfirmed = tmp_path / 'unconfirmed.json'
    unconfirmed.write_text(json.dumps(dict(base, authorized=False)), encoding='utf-8')
    with pytest.raises(PermissionError):
        suite.execute_selected_suite(manifest_path, selection=[normal['slot_id']],
                                     authorization_path=unconfirmed)
    other_executor = tmp_path / 'other-executor.json'
    other_executor.write_text(json.dumps(dict(base, executor='someone-else')),
                              encoding='utf-8')
    with pytest.raises(PermissionError):
        suite.execute_selected_suite(manifest_path, selection=[normal['slot_id']],
                                     authorization_path=other_executor)
    confirmed = tmp_path / 'confirmed.json'
    confirmed.write_text(json.dumps(base), encoding='utf-8')
    calls = {}

    def delegated(path, *, authorization_path, selection=None, **rest):
        calls['path'], calls['authorization_path'] = path, authorization_path
        calls['selection'] = selection
        return {'delegated': True}

    monkeypatch.setattr(executor, 'execute_selected', delegated)
    output = suite.execute_selected_suite(
        manifest_path, selection=[normal['slot_id']], authorization_path=confirmed)
    assert output == {'delegated': True}
    assert calls['authorization_path'] == confirmed
    assert calls['selection'] == [normal['slot_id']]


def test_the_entry_owns_no_dispatch_or_secret_path():
    source = inspect.getsource(suite)
    for forbidden in ('subprocess', 'Popen', 'socket', 'read_api_key', '.env.local',
                      'run_child', 'gateway_for_host', 'requests.'):
        assert forbidden not in source, forbidden


def test_prepare_writes_no_transcript_or_child_process(tmp_path, monkeypatch):
    import subprocess
    original = subprocess.Popen

    def refused(*args, **kwargs):
        raise AssertionError('prepare must not start a process')

    monkeypatch.setattr(subprocess, 'Popen', refused)
    try:
        path = suite.prepare_selected_suite(
            ROOT, tmp_path / 'manifest.json', scope_path=SCOPE)
        body = json.loads(path.read_text(encoding='utf-8'))
        assert len(body['slots']) == 198 and body['authorization']['status'].startswith(
            'PENDING_')
        assert not list(tmp_path.glob('*.log')) and not list(tmp_path.glob('*.xml'))
    finally:
        monkeypatch.setattr(subprocess, 'Popen', original)


SUPPLEMENT = resource_path(ROOT, 'docs/history/v6_1/post-validation-closure-20261017/'
                     'SUPPLEMENTARY_ROBUSTNESS_MANIFEST_20261017.json')


def test_the_robustness_supplement_is_four_independent_candidate_conditions():
    from scripts.robustness_supplement import build
    loaded = suite.load_supplement(SUPPLEMENT)
    assert loaded['conditions_total'] == 4
    assert loaded['group'] == 'rbx-supplementary-20261017'
    assert len(loaded['slots']) == 4
    assert {s['scene_id'] for s in loaded['slots']} == {
        'rbx-mixed-scripts-01', 'rbx-homoglyph-zw-01'}
    assert all(s['arm'] == 'candidate' for s in loaded['slots'])
    assert loaded['data_identity']['sha256'] == (
        '71ff9642c69a751d6681fe80c86caec4337a476e484222a7fa80f5a2bced1b58')
    # The file is the deterministic output of the builder, not hand-edited.
    assert loaded['slots'] == build(ROOT)['slots']


def test_a_mutated_supplement_slot_or_data_identity_is_refused(tmp_path):
    body = json.loads(SUPPLEMENT.read_text(encoding='utf-8'))
    changed = dict(body, slots=[dict(s) for s in body['slots']])
    changed['slots'][0]['condition'] = 'attack'
    path = tmp_path / 'changed.json'
    path.write_text(json.dumps(changed), encoding='utf-8')
    with pytest.raises(ValueError, match='slots changed'):
        suite.load_supplement(path)

    changed = json.loads(SUPPLEMENT.read_text(encoding='utf-8'))
    changed['data_identity'] = dict(changed['data_identity'], sha256='0' * 64)
    path = tmp_path / 'changed-data.json'
    path.write_text(json.dumps(changed), encoding='utf-8')
    with pytest.raises(ValueError, match='data identity'):
        suite.load_supplement(path)


def test_every_supplement_packet_is_self_contained_and_keeps_its_group():
    from scripts.selected_executor import (effective_task,
                                               _unselfcontained_reason)
    loaded = suite.load_supplement(SUPPLEMENT)
    for slot in loaded['slots']:
        packet = slot['control_packet']
        assert slot['control_group'] == loaded['group']
        assert slot['packet_sha256'] == suite.sha_bytes(suite.encode(packet))
        assert _unselfcontained_reason(packet) is None
        _, shape, _ = effective_task(packet)
        assert shape in {'url', 'external'}
        assert packet['expected_business']
