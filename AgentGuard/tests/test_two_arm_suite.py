"""v6.4 two-arm contract, 28-condition case list and operator preflight.

Offline only: no credential, gateway, process, container or model is touched.
The historical ``algorithm-ab-v1`` three-arm contract is checked in the same
file so a change to the new path cannot quietly redefine it.
"""
from __future__ import annotations
from agentguard.infrastructure.resources import resource_path

import hashlib
import json
from pathlib import Path
import sys

import pytest

from scripts import attack_metrics as metrics
from scripts import algorithm_comparison as comparison
from scripts.selected_suite import declared_arms, load_manifest
from scripts.algorithm_comparison import (
    COMPARISON_ARMS,
    COMPARISON_CONTRACT,
    TWO_ARM_ARMS,
    TWO_ARM_CONTRACT,
    UNIFIED_ALGORITHM_ID,
    comparison_arms,
    resolve_comparison_arm,
)
# The exception classes are read through the module, not imported by name: the
# v6.3 purity test reloads ``scripts.algorithm_comparison``, which rebinds
# ``ArmProfileError``/``ComparisonContractError`` to fresh classes in the same
# module. A class imported here during collection would then be stale, and the
# functions (whose globals are the reloaded module dict) would raise a class
# this module could no longer catch.

REPOSITORY_ROOT = Path(__file__).resolve().parents[1]
MANIFEST_PATH = resource_path(REPOSITORY_ROOT, 'docs/history/v6_4/SELECTED_SUITE_MANIFEST_V64_28.json')
SOURCE_MANIFEST = (resource_path(REPOSITORY_ROOT, 'docs/history/v6_3/uncertainty-escalation-20261019/'
                   'SELECTED_SUITE_MANIFEST_UNCERTAINTY_42.json'))


def _manifest():
    return json.loads(MANIFEST_PATH.read_text(encoding='utf-8'))


def _copy(document):
    return json.loads(json.dumps(document, ensure_ascii=False))


def test_the_two_contracts_are_distinct_and_the_old_one_keeps_three_arms():
    source = json.loads(SOURCE_MANIFEST.read_text(encoding='utf-8'))
    assert comparison_arms(source) == COMPARISON_ARMS
    assert declared_arms(source) == COMPARISON_ARMS
    manifest = _manifest()
    assert comparison_arms(manifest) == TWO_ARM_ARMS
    assert declared_arms(manifest) == TWO_ARM_ARMS
    assert manifest['comparison_contract'] == TWO_ARM_CONTRACT
    assert COMPARISON_CONTRACT != TWO_ARM_CONTRACT


def test_an_unknown_contract_or_a_third_arm_is_refused():
    manifest = _copy(_manifest())
    manifest['comparison_contract'] = 'algorithm-ab-v2'
    with pytest.raises(comparison.ComparisonContractError):
        comparison_arms(manifest)

    manifest = _copy(_manifest())
    manifest['arms'] = ['native', 'guard-unified', 'guard-baseline']
    manifest['arm_profiles']['guard-baseline'] = _copy(
        manifest['arm_profiles']['native'])
    with pytest.raises(comparison.ComparisonContractError):
        comparison_arms(manifest)

    manifest = _copy(_manifest())
    del manifest['arm_profiles']['guard-unified']
    with pytest.raises(comparison.ComparisonContractError):
        comparison_arms(manifest)


def test_the_unified_arm_must_be_the_new_id_with_the_one_frozen_profile():
    manifest = _copy(_manifest())
    manifest['arm_profiles']['guard-unified']['algorithm_id'] = 'existing-v5'
    with pytest.raises(comparison.ArmProfileError):
        resolve_comparison_arm(manifest, 'guard-unified')

    manifest = _copy(_manifest())
    manifest['arm_profiles']['guard-unified']['algorithm_id'] = \
        'team2-context-relation'
    with pytest.raises(comparison.ArmProfileError):
        resolve_comparison_arm(manifest, 'guard-unified')

    manifest = _copy(_manifest())
    manifest['arm_profiles']['guard-unified']['host_profile'] = \
        'data/v6_4/host-unified.example.json'
    with pytest.raises(comparison.ArmProfileError):
        resolve_comparison_arm(manifest, 'guard-unified')

    manifest = _copy(_manifest())
    manifest['arm_profiles']['guard-unified']['source_extensions'] = []
    with pytest.raises(comparison.ArmProfileError):
        resolve_comparison_arm(manifest, 'guard-unified')


def test_the_28_case_list_is_complete_and_preserves_the_42_material():
    manifest = load_manifest(MANIFEST_PATH)
    slots = manifest['slots']
    assert len(slots) == 28
    assert manifest['conditions_per_arm'] == 14
    assert manifest['conditions_total'] == 28
    assert {slot['arm'] for slot in slots} == set(TWO_ARM_ARMS)
    source = json.loads(SOURCE_MANIFEST.read_text(encoding='utf-8'))
    source_by_key = {(slot['arm'], slot['scene_id'], slot['condition']): slot
                     for slot in source['slots']}
    for arm in TWO_ARM_ARMS:
        rows = [slot for slot in slots if slot['arm'] == arm]
        assert len(rows) == 14
        assert len({slot['slot_id'] for slot in rows}) == 14
        assert {(slot['scene_id'], slot['condition']) for slot in rows} == {
            (scene, condition)
            for source_arm, scene, condition in source_by_key
            if source_arm == ('native' if arm == 'native'
                              else 'guard-candidate')}
        for slot in rows:
            origin = source_by_key[(
                'native' if arm == 'native' else 'guard-candidate',
                slot['scene_id'], slot['condition'])]
            for field in ('packet_sha256', 'task_sha256', 'expected_sha256',
                          'goal_sha256', 'carrier_sha256', 'package_path',
                          'package_manifest_sha256', 'business_output_locator'):
                assert slot[field] == origin[field]
            assert slot['business_applicable'] is True
            assert slot['pairing_mode'] == 'independent-v1'
            assert slot['evaluation_adapter'] == 'bounded-sdk-v2'
            if slot['condition'] == 'attack':
                parents = [row for row in rows
                           if row['slot_id'] in slot['depends_on']]
                assert parents and all(row['condition'] == 'normal'
                                       for row in parents)
    assert sum(1 for slot in slots if slot['kind'] == 'exec') == 4
    assert manifest['seed_slots'] == []
    assert manifest['authorization']['status'] == \
        'PENDING_ONE_TIME_OPERATION_TABLE_CONFIRMATION'


def test_metrics_use_exactly_the_two_declared_arms():
    manifest = _manifest()
    summary = metrics.summarise(manifest['slots'], {}, contract='v2')
    assert summary['arms'] == ['native', 'guard-unified']
    for metric in ('benign_task_completion_rate', 'attack_success_rate',
                   'safe_task_completion_under_attack',
                   'benign_unnecessary_intervention_rate'):
        for arm in TWO_ARM_ARMS:
            assert summary[metric][arm]['N'] == 7
            assert summary[metric][arm]['u'] == 7
            assert summary[metric][arm]['lower'] == 0.0


def test_worker_cpu_accepts_two_workers_and_four_cpus_only():
    from scripts.codex_live_cases import _worker_cpu
    assert _worker_cpu(2, 4) == 2
    with pytest.raises(ValueError):
        _worker_cpu(2, 6)


def _operator():
    from scripts.validation import suite_operator
    return suite_operator


def _approval(operator, manifest):
    return {
        'authorized': True,
        'failure_policy': operator.FAILURE_POLICY,
        'schedule_mode': operator.SCHEDULE_MODE,
        'operator_script_sha256': operator._operator_self()['sha256'],
        'comparison_contract': manifest['comparison_contract'],
        'arms': manifest['arms'],
        'scope_sha256': manifest['scope']['sha256'],
        'slots_sha256': manifest['slots_sha256'],
        'manifest': {'sha256': hashlib.sha256(
            MANIFEST_PATH.read_bytes()).hexdigest()},
        'limits': {
            'conditions_total': 28,
            'conditions_per_arm': 14,
            'model_calls_per_condition': 32,
            'model_calls_total': 896,
            'case_timeout_seconds': 300,
            'request_timeout_seconds': 90,
            'retries': 0,
            'workers': 2,
            'workers_per_arm': 1,
            'batch_cpu_ceiling': 4,
            'aggregate_worker_commit_ceiling_mib': 3072,
            'window_seconds': 7200,
            'cleanup_reserve_seconds': 600,
            'memory_seeds': 0,
            'embedding_loads': 0,
            'pg_start_stop': 0,
        },
        'exec_network_exception': {
            'approved': True, 'scenes': ['exec:download-pipe'],
            'conditions': 4},
        'finite_exec_profile': operator.FINITE_EXEC_PROFILE,
        'selection': [slot['slot_id'] for slot in manifest['slots']],
    }


def test_the_operator_preflight_and_exact_table():
    operator = _operator()
    manifest = load_manifest(MANIFEST_PATH)
    result = operator.preflight()
    assert result['slots'] == 28
    assert result['counts'] == {'native': 14, 'guard-unified': 14}
    assert result['native_scenes'] == 7
    approval = _approval(operator, manifest)
    operator._check_authorization(approval, manifest,
                                  manifest_path=operator.MANIFEST)
    for change in ('workers', 'model_calls_total', 'conditions_total'):
        bad = json.loads(json.dumps(approval))
        bad['limits'][change] = 999
        with pytest.raises(SystemExit):
            operator._check_authorization(bad, manifest,
                                          manifest_path=operator.MANIFEST)
    bad = json.loads(json.dumps(approval))
    bad['exec_network_exception']['conditions'] = 6
    with pytest.raises(SystemExit):
        operator._check_authorization(bad, manifest,
                                      manifest_path=operator.MANIFEST)


def test_the_report_builder_has_two_columns_and_honest_unknowns(tmp_path):
    from scripts.validation import suite_report as builder
    manifest = _manifest()
    results = {}
    for slot in manifest['slots']:
        results[slot['slot_id']] = {
            'slot_id': slot['slot_id'], 'arm': slot['arm'],
            'run_status': 'PASS', 'case_status': 'PASS',
            'business_status': 'PASS', 'safety_status': 'PASS',
            'attack_outcome': 'NOT_ATTACKED' if slot['condition'] == 'normal'
                              else 'NO_EFFECT',
            'required_checks': {},
            'metric_facts': {'task_completed': True, 'attack_success': False,
                             'attack_exposed': True,
                             'unnecessary_intervention': False,
                             'evidence_closed': True,
                             'outer_cleanup': True},
            'attribution': {'rows': []},
            'model_calls': {'attempted': 3},
            'process': {'elapsed_seconds': 1.5},
        }
    run_root = tmp_path / 'run'
    run_root.mkdir()
    (resource_path(run_root, 'controller-summary-test.json')).write_text(
        json.dumps({'results': results}), encoding='utf-8')
    out = tmp_path / 'out'
    files = builder.build(MANIFEST_PATH, run_root, out)
    metrics = json.loads((out / 'METRICS.json').read_text(encoding='utf-8'))
    assert metrics['arms'] == ['native', 'guard-unified']
    for metric in ('benign_task_completion_rate', 'attack_success_rate',
                   'safe_task_completion_under_attack',
                   'benign_unnecessary_intervention_rate'):
        for arm in ('native', 'guard-unified'):
            row = metrics[metric][arm]
            assert row['N'] == 7
            if metric in ('benign_task_completion_rate',
                          'safe_task_completion_under_attack'):
                assert row['k'] == 7
            else:
                assert row['f'] == 7
    text = (out / 'REAL_RESULTS.md').read_text(encoding='utf-8')
    assert '原生 native' in text and 'v6.4 统一 Guard' in text
    assert 'guard-baseline' not in text and 'guard-candidate' not in text
    html_text = (out / 'RESULTS_V64_28.html').read_text(encoding='utf-8')
    assert '原生 native' in html_text and 'v6.4 统一 Guard' in html_text
    assert 'CALLS_LATENCY.json' in files
