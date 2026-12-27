"""Offline rehearsal of the three-arm comparison round.

Every child is a synthetic managed process: no credential is read, no process
starts and no model or component is called. What is exercised is the real
controller: three logical arms, the arm-balanced order, independent normal and
attack conditions, the memory seed stage and the closed-round failure policy.
"""
from __future__ import annotations
from agentguard.infrastructure.resources import resource_path

import json
from pathlib import Path

from scripts.selected_suite import load_manifest
from tests.test_selected_executor import _controller_probe, _passing_record

ROOT = Path(__file__).resolve().parents[1]
MANIFEST = (resource_path(ROOT, 'docs/history/v6_3/algorithm-comparison-20261019/'
                   'SELECTED_SUITE_MANIFEST_COMPARISON_198.json'))


def _native_scenes(manifest):
    from scripts.selected_executor import slot_runtime_arm
    return tuple(sorted({slot['scene_id'] for slot in manifest['slots']
                         if slot_runtime_arm(slot) == 'native'
                         and (slot.get('route') or {}).get('status')
                         != 'BRIDGE_NOT_COMPARABLE'}))


def _rehearse(tmp_path, monkeypatch, outcomes, *, root, selection, policy=None):
    from scripts.selected_executor import execute_selected
    monkeypatch.delenv('AGENTGUARD_REGRESSION_NO_PAID_API', raising=False)
    launches, approval, manifest = _controller_probe(
        tmp_path, monkeypatch, outcomes, manifest_path=MANIFEST)
    if policy is not None:
        data = json.loads(Path(approval).read_text(encoding='utf-8'))
        data['failure_policy'] = policy
        Path(approval).write_text(json.dumps(data), encoding='utf-8')
    summary = execute_selected(
        str(MANIFEST), authorization_path=approval, root=root, workers=1,
        batch_cpu_ceiling=2, selection=selection, schedule_mode='arm-balanced',
        native_manifest=_native_scenes(manifest),
        failure_policy=policy or 'case-isolated-v1')
    return launches, summary, manifest


def test_three_arms_run_in_declared_order_and_keep_their_identity(
        tmp_path, monkeypatch):
    """Normal and attack conditions of different arms are scheduled together.

    The controller's own record carries the frozen logical arm, the runtime
    seam and the formal algorithm even though each synthetic child wrote only a
    bare passing record.
    """
    selection = ['slot-134', 'slot-001', 'slot-068']  # attack, normal, attack
    outcomes = {label: dict(exit_code=0, record=_passing_record(label))
                for label in selection}
    launches, summary, _ = _rehearse(
        tmp_path, monkeypatch, outcomes, root=tmp_path / 'tree',
        selection=selection)
    assert [row['label'] for row in launches] == [
        'slot-001', 'slot-068', 'slot-134']
    assert summary['stopped_reason'] == []
    assert summary['isolated_failures'] == []
    expected = {
        'slot-001': ('native', 'native', None),
        'slot-068': ('guard-baseline', 'candidate', 'existing-v5'),
        'slot-134': ('guard-candidate', 'candidate',
                     'team2-context-relation'),
    }
    for label, (arm, runtime, algorithm) in expected.items():
        record = summary['results'][label]
        assert record['arm'] == arm
        assert record['comparison_arm'] == arm
        assert record['runtime_arm'] == runtime
        assert record['algorithm_id'] == algorithm
        assert record['case_status'] == 'PASS'


def test_one_case_failure_is_isolated_across_arms(tmp_path, monkeypatch):
    broken = _passing_record('slot-068')
    broken.update(run_status='UNKNOWN', case_status='UNKNOWN',
                  business_status='UNKNOWN', provider_http_failure=True,
                  provider_http_statuses=[502],
                  reason='the model endpoint failed')
    outcomes = {
        'slot-067': dict(exit_code=0, record=broken),
        'slot-001': dict(exit_code=0, record=_passing_record('slot-001')),
        'slot-133': dict(exit_code=0, record=_passing_record('slot-133')),
    }
    launches, summary, _ = _rehearse(
        tmp_path, monkeypatch, outcomes, root=tmp_path / 'isolated',
        selection=['slot-067', 'slot-001', 'slot-133'])
    assert [row['label'] for row in launches] == [
        'slot-001', 'slot-067', 'slot-133']
    assert summary['results']['slot-067']['case_status'] == 'UNKNOWN'
    assert summary['results']['slot-067']['provider_http_failure'] is True
    assert summary['results']['slot-001']['case_status'] == 'PASS'
    assert summary['results']['slot-133']['case_status'] == 'PASS'
    assert [row['label'] for row in summary['isolated_failures']] == ['slot-067']
    assert summary['stopped_reason'] == []


def test_the_same_shared_failure_in_all_arms_stops_the_round(
        tmp_path, monkeypatch):
    labels = ['slot-002', 'slot-069', 'slot-135', 'slot-003']

    def shared(label):
        record = _passing_record(label)
        record.update(run_status='UNKNOWN', case_status='UNKNOWN',
                      provider_http_failure=True,
                      provider_http_statuses=[503],
                      reason='the model endpoint is unavailable')
        return record

    outcomes = {label: dict(exit_code=0, record=shared(label))
                for label in labels}
    launches, summary, _ = _rehearse(
        tmp_path, monkeypatch, outcomes, root=tmp_path / 'shared',
        selection=labels)
    assert [row['label'] for row in launches] == labels[:3]
    assert summary['results'][labels[3]]['run_status'] == 'NOT_RUN'
    assert summary['stopped_reason']
    assert 'three consecutive shared failures' in summary['stopped_reason'][0]


def test_memory_seeds_are_prepared_once_per_logical_arm(tmp_path, monkeypatch):
    """Each memory condition opens its own seed; the two Guard arms never share.

    ``slot-121`` (guard-baseline) and ``slot-189`` (guard-candidate) carry the
    same scene and condition but are different arms, so each has its own seed
    child and its own store identity. Nothing here reaches a database: the seed
    child is synthetic and only its accepted record is read.
    """
    outcomes = {
        'slot-121': dict(exit_code=0, record=_passing_record('slot-121'),
                         seed=dict(status='PASS', head='seed-baseline')),
        'slot-189': dict(exit_code=0, record=_passing_record('slot-189'),
                         seed=dict(status='PASS', head='seed-candidate')),
    }
    # The DSN lookup is the only environment the fixture tree cannot provide;
    # the seed/case boundary itself stays the real managed one.
    from scripts import selected_executor as executor
    monkeypatch.setattr(executor, '_memory_child_environment',
                        lambda base, **_kwargs: dict(base))
    launches, summary, manifest = _rehearse(
        tmp_path, monkeypatch, outcomes, root=tmp_path / 'memory',
        selection=['slot-121', 'slot-189'])
    seeded = [row for row in launches if row['seed']]
    assert sorted(row['label'] for row in seeded) == ['slot-121', 'slot-189']
    assert all(row['memory_mib'] == 3072 for row in seeded)
    assert sorted(row['label'] for row in launches if not row['seed']) == [
        'slot-121', 'slot-189']
    assert summary['results']['slot-121']['case_status'] == 'PASS'
    assert summary['results']['slot-189']['case_status'] == 'PASS'
    assert summary['stopped_reason'] == []
    # The seeds come from the comparison scope under the logical arms.
    seeds = {row['slot_id']: row['arm'] for row in manifest['seed_slots']}
    assert seeds['slot-121'] == 'guard-baseline'
    assert seeds['slot-189'] == 'guard-candidate'


def test_a_refused_comparison_authorization_dispatches_nothing(
        tmp_path, monkeypatch):
    """A table that names the wrong arm identity stops before the window."""
    from scripts.selected_executor import execute_selected
    monkeypatch.delenv('AGENTGUARD_REGRESSION_NO_PAID_API', raising=False)
    launches, approval, _ = _controller_probe(
        tmp_path, monkeypatch,
        {'slot-133': dict(exit_code=0, record=_passing_record('slot-133'))},
        manifest_path=MANIFEST)
    data = json.loads(Path(approval).read_text(encoding='utf-8'))
    data['arm_profiles']['guard-candidate']['algorithm_id'] = 'existing-v5'
    Path(approval).write_text(json.dumps(data), encoding='utf-8')
    try:
        execute_selected(str(MANIFEST), authorization_path=approval,
                         root=tmp_path / 'refused', workers=1,
                         batch_cpu_ceiling=2, selection=['slot-133'])
    except PermissionError as error:
        assert 'arm profiles' in str(error)
    else:
        raise AssertionError('a swapped arm profile must be refused')
    assert launches == []
