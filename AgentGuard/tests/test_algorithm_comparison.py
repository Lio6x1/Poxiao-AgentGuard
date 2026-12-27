"""Offline contracts for the pure v6.3 algorithm-comparison arm parser.

No model, gateway, credential, Docker, PostgreSQL, embedding or file read is
involved.  These tests pin the three-arm matrix, legacy separation and every
negative case that must not silently degrade to ``existing-v5``.
"""
from __future__ import annotations

import builtins
import copy
import hashlib
import importlib
import inspect
from pathlib import Path

import pytest

from scripts import algorithm_comparison as comp

SHA = 'a' * 64
BASELINE_HOST = 'data/v6_3/host-source.example.json'
CANDIDATE_HOST = 'data/v6_3/host-team2.example.json'


def _native(**overrides):
    profile = {
        'runtime_arm': 'native',
        'reviewer_required': False,
        'algorithm_id': None,
        'host_profile': None,
        'host_profile_sha256': None,
        'source_extensions': [],
    }
    profile.update(overrides)
    return profile


def _guard(algorithm_id, host_profile, **overrides):
    profile = {
        'runtime_arm': 'candidate',
        'reviewer_required': True,
        'algorithm_id': algorithm_id,
        'host_profile': host_profile,
        'host_profile_sha256': SHA,
        'source_extensions': ['team3-v1', 'team3-v2'],
    }
    profile.update(overrides)
    return profile


def _document(**overrides):
    document = {
        'comparison_contract': comp.COMPARISON_CONTRACT,
        'arm_profiles': {
            'native': _native(),
            'guard-baseline': _guard('existing-v5', BASELINE_HOST),
            'guard-candidate': _guard('team2-context-relation', CANDIDATE_HOST),
        },
    }
    document.update(overrides)
    return document


def _bad(document, arm, field, value):
    document['arm_profiles'][arm][field] = value
    return document


# ---------------------------------------------------------------------------
# Positive matrix and stable ordering
# ---------------------------------------------------------------------------

def test_the_exact_three_arm_matrix_and_stable_order():
    document = _document()
    assert comp.COMPARISON_ARMS == ('native', 'guard-baseline', 'guard-candidate')
    assert comp.comparison_arms(document) == comp.COMPARISON_ARMS
    assert comp.comparison_arms(document) == (
        'native', 'guard-baseline', 'guard-candidate')

    # Mapping insertion order is irrelevant; the returned order is stable.
    reordered = dict(document, arm_profiles=dict(
        reversed(list(document['arm_profiles'].items()))))
    assert tuple(reordered['arm_profiles']) != comp.COMPARISON_ARMS
    assert comp.comparison_arms(reordered) == comp.COMPARISON_ARMS


def test_native_resolves_without_an_active_algorithm_or_reviewer():
    resolved = comp.resolve_comparison_arm(_document(), 'native')
    assert resolved['comparison_arm'] == 'native'
    assert resolved['comparison_contract'] == comp.COMPARISON_CONTRACT
    assert resolved['runtime_arm'] == 'native'
    assert resolved['reviewer_required'] is False
    assert resolved['algorithm_id'] is None
    assert resolved['algorithm_active'] is False
    assert resolved['host_profile'] is None
    assert resolved['host_profile_sha256'] is None
    assert resolved['source_extensions'] == []


def test_both_guard_arms_resolve_with_reviewer_and_distinct_algorithms():
    baseline = comp.resolve_comparison_arm(_document(), 'guard-baseline')
    candidate = comp.resolve_comparison_arm(_document(), 'guard-candidate')
    for resolved in (baseline, candidate):
        assert resolved['runtime_arm'] == 'candidate'
        assert resolved['reviewer_required'] is True
        assert resolved['algorithm_active'] is True
        assert resolved['source_extensions'] == ['team3-v1', 'team3-v2']
        assert len(resolved['host_profile_sha256']) == 64
    assert baseline['algorithm_id'] == 'existing-v5'
    assert candidate['algorithm_id'] == 'team2-context-relation'
    assert baseline['algorithm_id'] != candidate['algorithm_id']
    assert baseline['host_profile'] == BASELINE_HOST
    assert candidate['host_profile'] == CANDIDATE_HOST

    # The result owns a fresh list; mutating it cannot affect later resolves.
    baseline['source_extensions'].append('mutated')
    assert comp.resolve_comparison_arm(_document(), 'guard-baseline')[
        'source_extensions'] == ['team3-v1', 'team3-v2']


def test_a_documented_native_placeholder_is_never_an_active_algorithm():
    resolved = comp.resolve_comparison_arm(
        _bad(_document(), 'native', 'algorithm_id', 'none'), 'native')
    assert resolved['algorithm_id'] is None
    assert resolved['algorithm_active'] is False


def test_native_may_bind_the_existing_host_config_with_a_sha():
    document = _bad(_document(), 'native', 'host_profile',
                    'data/v5_agent_host.codex.json')
    document['arm_profiles']['native']['host_profile_sha256'] = SHA
    resolved = comp.resolve_comparison_arm(document, 'native')
    assert resolved['host_profile'] == 'data/v5_agent_host.codex.json'
    assert resolved['host_profile_sha256'] == SHA


def test_unknown_keys_that_are_equal_do_not_break_guard_parity():
    document = _document()
    for arm in comp.GUARD_ARMS:
        document['arm_profiles'][arm]['capacity_profile'] = 'provider-v1'
        document['arm_profiles'][arm]['context'] = {'trigger_tokens': 80000}
    assert comp.resolve_comparison_arm(document, 'guard-baseline')
    assert comp.resolve_comparison_arm(document, 'guard-candidate')


def test_non_behavioural_identity_may_differ_between_guard_arms():
    document = _document()
    document['arm_profiles']['guard-baseline'].update(
        host_id='v63-source', display_name='v6.2 baseline')
    document['arm_profiles']['guard-candidate'].update(
        host_id='v63-team2', display_name='team2 candidate')
    baseline = comp.resolve_comparison_arm(document, 'guard-baseline')
    candidate = comp.resolve_comparison_arm(document, 'guard-candidate')
    assert baseline['host_id'] == 'v63-source'
    assert candidate['host_id'] == 'v63-team2'
    assert baseline['display_name'] == 'v6.2 baseline'
    assert candidate['display_name'] == 'team2 candidate'


# ---------------------------------------------------------------------------
# Legacy documents are never silently upgraded
# ---------------------------------------------------------------------------

def test_a_legacy_document_keeps_the_legacy_arms_and_refuses_resolution():
    legacy = {'arms': list(comp.LEGACY_ARMS), 'slots': []}
    assert comp.LEGACY_ARMS == ('native', 'host-only', 'candidate')
    assert comp.comparison_arms(legacy) == comp.LEGACY_ARMS
    for arm in comp.LEGACY_ARMS:
        with pytest.raises(comp.LegacyComparisonContractError):
            comp.resolve_comparison_arm(legacy, arm)
    # Even a guard arm name must not make a legacy document look like v1.
    with pytest.raises(comp.LegacyComparisonContractError):
        comp.resolve_comparison_arm(legacy, 'guard-baseline')


def test_an_explicit_null_contract_is_rejected_not_treated_as_legacy():
    document = {'comparison_contract': None, 'arm_profiles': {}}
    with pytest.raises(comp.ComparisonContractError) as excinfo:
        comp.comparison_arms(document)
    assert not isinstance(excinfo.value, comp.LegacyComparisonContractError)


def test_an_unknown_contract_is_rejected_by_both_entry_points():
    document = _document(comparison_contract='algorithm-ab-v2')
    with pytest.raises(comp.ComparisonContractError):
        comp.comparison_arms(document)
    with pytest.raises(comp.ComparisonContractError):
        comp.resolve_comparison_arm(document, 'native')


# ---------------------------------------------------------------------------
# Arm-set negatives
# ---------------------------------------------------------------------------

def test_host_only_cannot_enter_the_new_contract_as_an_extra_arm():
    document = _document()
    document['arm_profiles']['host-only'] = _guard('existing-v5', BASELINE_HOST)
    with pytest.raises(comp.UnknownComparisonArmError, match='host-only'):
        comp.comparison_arms(document)
    with pytest.raises(comp.UnknownComparisonArmError):
        comp.resolve_comparison_arm(document, 'native')


@pytest.mark.parametrize('arm', ['host-only', 'candidate', 'guard-candidate ',
                                 'Native', '', None, 1])
def test_unknown_arm_is_rejected(arm):
    with pytest.raises(comp.UnknownComparisonArmError):
        comp.resolve_comparison_arm(_document(), arm)


@pytest.mark.parametrize('arm', ['native', 'guard-baseline', 'guard-candidate'])
def test_a_missing_arm_is_rejected(arm):
    document = _document()
    del document['arm_profiles'][arm]
    with pytest.raises(comp.UnknownComparisonArmError):
        comp.comparison_arms(document)


def test_a_missing_or_non_mapping_arm_profiles_is_rejected():
    with pytest.raises(comp.ComparisonContractError):
        comp.comparison_arms({'comparison_contract': comp.COMPARISON_CONTRACT})
    with pytest.raises(comp.ComparisonContractError):
        comp.comparison_arms(_document(arm_profiles=['native']))


def test_a_top_level_arms_list_must_match_the_three_arm_set():
    bad = _document(arms=['native', 'host-only', 'candidate'])
    with pytest.raises(comp.ComparisonContractError):
        comp.comparison_arms(bad)
    good = _document(arms=list(comp.COMPARISON_ARMS))
    assert comp.comparison_arms(good) == comp.COMPARISON_ARMS


# ---------------------------------------------------------------------------
# Guard runtime / reviewer negatives
# ---------------------------------------------------------------------------

@pytest.mark.parametrize('arm', ['guard-baseline', 'guard-candidate'])
def test_a_guard_arm_cannot_resolve_to_host_only(arm):
    document = _bad(_document(), arm, 'runtime_arm', 'host-only')
    with pytest.raises(comp.ArmProfileError, match='host-only'):
        comp.resolve_comparison_arm(document, arm)


@pytest.mark.parametrize('arm', ['guard-baseline', 'guard-candidate'])
@pytest.mark.parametrize('value', [False, 0, 1, 'true', None])
def test_a_guard_arm_cannot_disable_or_typo_the_reviewer(arm, value):
    document = _bad(_document(), arm, 'reviewer_required', value)
    with pytest.raises(comp.ArmProfileError, match='reviewer'):
        comp.resolve_comparison_arm(document, arm)


def test_native_cannot_switch_to_candidate_and_enable_the_reviewer():
    candidate_runtime = _bad(_document(), 'native', 'runtime_arm', 'candidate')
    with pytest.raises(comp.ArmProfileError):
        comp.resolve_comparison_arm(candidate_runtime, 'native')
    host_only_runtime = _bad(_document(), 'native', 'runtime_arm', 'host-only')
    with pytest.raises(comp.ArmProfileError):
        comp.resolve_comparison_arm(host_only_runtime, 'native')
    reviewer = _bad(_document(), 'native', 'reviewer_required', True)
    with pytest.raises(comp.ArmProfileError):
        comp.resolve_comparison_arm(reviewer, 'native')


# ---------------------------------------------------------------------------
# Algorithm identity negatives: no fallback
# ---------------------------------------------------------------------------

@pytest.mark.parametrize('arm,algorithm', [
    ('guard-baseline', 'team2-context-relation'),
    ('guard-baseline', 'unknown-v9'),
    ('guard-baseline', 'Existing-V5'),
    ('guard-baseline', None),
    ('guard-baseline', ''),
    ('guard-candidate', 'existing-v5'),
    ('guard-candidate', 'unknown-v9'),
    ('guard-candidate', None),
    ('guard-candidate', ''),
])
def test_an_unknown_guard_algorithm_never_falls_back_to_registered_algorithm(arm, algorithm):
    document = _bad(_document(), arm, 'algorithm_id', algorithm)
    with pytest.raises(comp.ArmProfileError, match='algorithm_id'):
        comp.resolve_comparison_arm(document, arm)


@pytest.mark.parametrize('algorithm',
                         ['existing-v5', 'team2-context-relation', 'native'])
def test_native_cannot_claim_a_guard_or_undocumented_algorithm(algorithm):
    document = _bad(_document(), 'native', 'algorithm_id', algorithm)
    with pytest.raises(comp.ArmProfileError):
        comp.resolve_comparison_arm(document, 'native')


# ---------------------------------------------------------------------------
# Host profile identity and sha shape
# ---------------------------------------------------------------------------

@pytest.mark.parametrize('arm,host', [
    ('guard-baseline', CANDIDATE_HOST),
    ('guard-candidate', BASELINE_HOST),
    ('guard-baseline', 'data/v6_3/other.json'),
    ('guard-candidate', 'data/v6_3/other.json'),
    ('guard-baseline', ''),
    ('guard-baseline', None),
])
def test_a_guard_arm_must_name_its_exact_host_profile(arm, host):
    document = _bad(_document(), arm, 'host_profile', host)
    with pytest.raises(comp.ArmProfileError, match='host_profile'):
        comp.resolve_comparison_arm(document, arm)


@pytest.mark.parametrize('digest', [
    None, '', 'a' * 63, 'a' * 65, 'A' * 64, 'g' * 64, '0x' + 'a' * 62, 123,
])
def test_a_guard_sha256_must_be_64_lowercase_hex(digest):
    for arm in comp.GUARD_ARMS:
        document = _bad(_document(), arm, 'host_profile_sha256', digest)
        with pytest.raises(comp.ArmProfileError, match='host_profile_sha256'):
            comp.resolve_comparison_arm(document, arm)


def test_native_host_binding_and_sha_shape_are_consistent():
    document = _bad(_document(), 'native', 'host_profile', 'data/v5_agent_host.codex.json')
    with pytest.raises(comp.ArmProfileError, match='host_profile_sha256'):
        comp.resolve_comparison_arm(document, 'native')

    document = _bad(_document(), 'native', 'host_profile_sha256', SHA)
    with pytest.raises(comp.ArmProfileError, match='host_profile_sha256'):
        comp.resolve_comparison_arm(document, 'native')

    document = _bad(_document(), 'native', 'host_profile', 'data/other.json')
    document['arm_profiles']['native']['host_profile_sha256'] = SHA
    with pytest.raises(comp.ArmProfileError, match='host_profile'):
        comp.resolve_comparison_arm(document, 'native')


# ---------------------------------------------------------------------------
# Guard parity: behavioural drift is rejected
# ---------------------------------------------------------------------------

@pytest.mark.parametrize('field,value', [
    ('capacity_profile', 'provider-v2'),
    ('context', {'trigger_tokens': 40000}),
    ('policy_path', 'data/other-policy.json'),
    ('security_resources_path', 'data/other-resources.json'),
    ('business_root', 'outside/business'),
    ('a_new_undocumented_knob', True),
])
def test_guard_arms_must_not_differ_in_behavioural_fields(field, value):
    document = _document()
    document['arm_profiles']['guard-baseline'][field] = 'baseline-value'
    document['arm_profiles']['guard-candidate'][field] = value
    with pytest.raises(comp.ArmProfileError, match=field):
        comp.resolve_comparison_arm(document, 'guard-baseline')


def test_a_field_present_on_only_one_guard_arm_is_a_difference():
    document = _document()
    document['arm_profiles']['guard-candidate']['notes'] = 'allowed identity'
    document['arm_profiles']['guard-candidate']['capacity_profile'] = 'provider-v1'
    with pytest.raises(comp.ArmProfileError, match='capacity_profile'):
        comp.resolve_comparison_arm(document, 'guard-candidate')


def test_the_parity_validator_is_exposed_and_matches_resolve():
    document = _document()
    assert comp.validate_guard_parity(document['arm_profiles']) is True
    document['arm_profiles']['guard-candidate']['capacity_profile'] = 'provider-v2'
    with pytest.raises(comp.ArmProfileError):
        comp.validate_guard_parity(document['arm_profiles'])


# ---------------------------------------------------------------------------
# Source extensions
# ---------------------------------------------------------------------------

@pytest.mark.parametrize('arm', ['guard-baseline', 'guard-candidate'])
@pytest.mark.parametrize('extensions', [
    [], ['team3-v1'], ['team3-v2', 'team3-v1'],
    ['team3-v1', 'team3-v2', 'team3-v3'], 'team3-v1', None,
])
def test_both_guard_arms_require_both_declared_source_extensions(arm, extensions):
    document = _bad(_document(), arm, 'source_extensions', extensions)
    with pytest.raises(comp.ArmProfileError, match='source_extensions'):
        comp.resolve_comparison_arm(document, arm)


def test_native_keeps_both_source_extensions_off():
    document = _bad(_document(), 'native', 'source_extensions', ['team3-v1'])
    with pytest.raises(comp.ArmProfileError, match='source_extensions'):
        comp.resolve_comparison_arm(document, 'native')


# ---------------------------------------------------------------------------
# Exceptions and the byte helper
# ---------------------------------------------------------------------------

def test_every_documented_error_is_a_value_error():
    for error in (comp.ComparisonContractError,
                  comp.LegacyComparisonContractError,
                  comp.UnknownComparisonArmError,
                  comp.ArmProfileError):
        assert issubclass(error, ValueError)


def test_profile_sha256_helper_hashes_bytes_and_never_reads_a_file():
    assert comp.profile_sha256(b'abc') == hashlib.sha256(b'abc').hexdigest()
    assert comp.profile_sha256(bytearray(b'abc')) == hashlib.sha256(b'abc').hexdigest()
    with pytest.raises(TypeError):
        comp.profile_sha256('abc')


def test_matches_host_profile_sha256_requires_a_valid_declared_shape():
    digest = hashlib.sha256(b'abc').hexdigest()
    assert comp.matches_host_profile_sha256(digest, b'abc') is True
    assert comp.matches_host_profile_sha256(digest, b'abd') is False
    with pytest.raises(comp.ArmProfileError):
        comp.matches_host_profile_sha256('not-a-digest', b'abc')


# ---------------------------------------------------------------------------
# Purity
# ---------------------------------------------------------------------------

def _refuse_io(*args, **kwargs):
    raise AssertionError('the pure comparison module must not read a file')


def test_importing_the_module_does_not_read_files(monkeypatch):
    monkeypatch.setattr(builtins, 'open', _refuse_io)
    monkeypatch.setattr(Path, 'read_bytes', _refuse_io)
    monkeypatch.setattr(Path, 'read_text', _refuse_io)
    reloaded = importlib.reload(comp)
    assert reloaded.COMPARISON_ARMS == (
        'native', 'guard-baseline', 'guard-candidate')
    # Calls are pure too: the manifest mapping is already parsed by the caller.
    document = _document()
    assert reloaded.comparison_arms(document) == reloaded.COMPARISON_ARMS
    for arm in reloaded.COMPARISON_ARMS:
        assert reloaded.resolve_comparison_arm(document, arm)['comparison_arm'] == arm
    assert reloaded.profile_sha256(b'abc') == hashlib.sha256(b'abc').hexdigest()


def test_the_module_source_has_no_io_or_network_imports():
    source = inspect.getsource(comp)
    for forbidden in ('import os', 'import json', 'import socket',
                      'import subprocess', 'import requests', 'import urllib',
                      'import pathlib', 'from pathlib', '.read_bytes(',
                      '.read_text(', 'builtins.open', 'os.environ'):
        assert forbidden not in source, forbidden
    # Validate that the runtime import graph is standard-library only.
    assert comp.COMPARISON_CONTRACT == 'algorithm-ab-v1'
