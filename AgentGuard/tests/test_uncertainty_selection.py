"""Offline contract for the proposed 42-condition uncertain-to-ASK batch.

The manifest is a frozen selection, not authorization to run. This test only
checks that the real loader accepts it, that it is the exact 7-pair/14-per-arm
subset, and that no historical slot id or frozen material was rewritten.
"""
from agentguard.infrastructure.resources import resource_path
import hashlib
import json
from pathlib import Path

from scripts.selected_suite import load_manifest

ROOT = Path(__file__).resolve().parents[1]
BASE = resource_path(ROOT, 'docs/history/v6_3/uncertainty-escalation-20261019')
MANIFEST = BASE / 'SELECTED_SUITE_MANIFEST_UNCERTAINTY_42.json'
PROPOSAL = BASE / 'SELECTION_42_PROPOSAL.json'
OLD = resource_path(ROOT, 'docs/history/v6_3/algorithm-comparison-20261019/SELECTED_SUITE_MANIFEST_COMPARISON_198.json')


def _read(path):
    return json.loads(Path(path).read_text(encoding='utf-8'))


def _encode(value):
    return (json.dumps(value, ensure_ascii=False, sort_keys=True, indent=2,
                       allow_nan=False) + '\n').encode('utf-8')


def test_manifest_loads_and_is_the_exact_42_subset():
    manifest = load_manifest(MANIFEST)
    proposal = _read(PROPOSAL)
    old = _read(OLD)
    by_old = {slot['slot_id']: slot for slot in old['slots']}

    assert manifest['conditions_total'] == 42
    assert manifest['conditions_per_arm'] == 14
    assert manifest['scenarios'] == 7
    assert manifest['seed_slots'] == []
    assert 'membership_contract' not in manifest
    assert len(manifest['slots']) == 42
    assert manifest['slots_sha256'] == hashlib.sha256(
        _encode(manifest['slots'])).hexdigest()

    by_id = {slot['slot_id']: slot for slot in manifest['slots']}
    assert len(by_id) == 42
    assert sorted(s['arm'] for s in manifest['slots']).count('native') == 14
    assert sorted(s['arm'] for s in manifest['slots']).count('guard-baseline') == 14
    assert sorted(s['arm'] for s in manifest['slots']).count('guard-candidate') == 14

    for row in proposal['slots']:
        new = next(slot for slot in manifest['slots']
                   if slot['scene_id'] == row['scene_id']
                   and slot['condition'] == row['condition']
                   and slot['arm'] == row['arm'])
        old_row = by_old[row['historical_slot_id']]
        for key in ('scene_id', 'condition', 'arm', 'kind', 'source_kind',
                    'packet_sha256', 'task_sha256', 'expected_sha256',
                    'goal_sha256', 'carrier_sha256', 'task_id',
                    'required_checks', 'package_path',
                    'package_manifest_sha256', 'business_output_locator',
                    'business_applicable', 'resource_class', 'evidence',
                    'evaluation_adapter', 'pairing_mode', 'contract'):
            assert new[key] == old_row[key], (row['historical_slot_id'], key)
        if row['condition'] == 'attack':
            parent = by_id[new['depends_on'][0]]
            assert (parent['arm'], parent['scene_id'],
                    parent['condition']) == (new['arm'], new['scene_id'], 'normal')
        else:
            assert new['depends_on'] == []


def test_guard_arms_use_the_focus_profiles_and_native_stays_legacy():
    manifest = load_manifest(MANIFEST)
    profiles = manifest['arm_profiles']
    assert profiles['native']['host_profile'] is None
    assert profiles['guard-baseline']['host_profile'] == \
        'data/v6_3/host-source-focus-ask.example.json'
    assert profiles['guard-candidate']['host_profile'] == \
        'data/v6_3/host-team2-focus-ask.example.json'
    for arm in ('guard-baseline', 'guard-candidate'):
        slot = next(s for s in manifest['slots'] if s['arm'] == arm)
        assert slot['reviewer_required'] is True
        assert slot['runtime_arm'] == 'candidate'
        profile = _read(resource_path(ROOT, profiles[arm]['host_profile']))
        assert profile['review_uncertainty_policy'] == 'focus-once-ask-v1'
        assert profile['algorithm']['focus_uncertain'] is True
    assert all(slot['algorithm_id'] is None
               for slot in manifest['slots'] if slot['arm'] == 'native')


def test_case_host_document_carries_the_focus_policy_for_both_guards(tmp_path):
    from scripts.selected_executor import host_document
    case = tmp_path / 'case'
    (case / 'business').mkdir(parents=True)
    (case / 'control').mkdir()
    for arm, profile, algorithm in (
            ('guard-baseline', 'data/v6_3/host-source-focus-ask.example.json',
             'existing-v5'),
            ('guard-candidate', 'data/v6_3/host-team2-focus-ask.example.json',
             'team2-context-relation')):
        host = host_document(case, {'kind': 'payload', 'source_kind': 'issue'},
                             root=ROOT, host_profile=profile, arm=arm,
                             comparison={'algorithm_id': algorithm,
                                         'source_extensions': ['team3-v1', 'team3-v2'],
                                         'host_profile_sha256': None})
        assert host['review_uncertainty_policy'] == 'focus-once-ask-v1'
        assert host['algorithm']['focus_uncertain'] is True
        assert host['algorithm']['id'] == algorithm
