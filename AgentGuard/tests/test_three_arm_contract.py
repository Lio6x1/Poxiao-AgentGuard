"""v6.4 ``algorithm-three-arm-v1`` contract: native / host-only / guard-unified.

The pure comparison module is exercised offline: no file is read by the module,
no model, gateway, credential, PG, Docker or embedding is touched.  The tests
pin the one thing the new contract must guarantee: ``host-only`` is the same
Host configuration as ``guard-unified`` with the Reviewer switched off, and no
other combination is accepted.  The v6.3 ``algorithm-ab-v1`` and the v6.4
``algorithm-two-arm-v1`` arm sets are asserted unchanged so a change to the new
path cannot silently redefine them.
"""
from __future__ import annotations
from agentguard.infrastructure.resources import resource_path

import copy
from pathlib import Path

import pytest

from scripts import algorithm_comparison as comparison

REPO_ROOT = Path(__file__).resolve().parents[1]
UNIFIED_PROFILE = 'data/v6_4/host-unified-focus-ask.example.json'
# A real digest of the one reviewed profile, so the positive fixture names the
# same bytes the executor later binds.  The comparison module only checks the
# 64-hex shape; the file read here belongs to the test, not to the module.
SHA = comparison.profile_sha256((resource_path(REPO_ROOT, UNIFIED_PROFILE)).read_bytes())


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


def _host_only(**overrides):
    profile = {
        'runtime_arm': 'host-only',
        'reviewer_required': False,
        'algorithm_id': comparison.UNIFIED_ALGORITHM_ID,
        'host_profile': UNIFIED_PROFILE,
        'host_profile_sha256': SHA,
        'source_extensions': ['team3-v1', 'team3-v2'],
    }
    profile.update(overrides)
    return profile


def _unified(**overrides):
    profile = {
        'runtime_arm': 'candidate',
        'reviewer_required': True,
        'algorithm_id': comparison.UNIFIED_ALGORITHM_ID,
        'host_profile': UNIFIED_PROFILE,
        'host_profile_sha256': SHA,
        'source_extensions': ['team3-v1', 'team3-v2'],
    }
    profile.update(overrides)
    return profile


def _document(**overrides):
    document = {
        'comparison_contract': comparison.THREE_ARM_CONTRACT,
        'arm_profiles': {
            'native': _native(),
            'host-only': _host_only(),
            'guard-unified': _unified(),
        },
    }
    document.update(overrides)
    return document


def _two_arm_document(**overrides):
    document = {
        'comparison_contract': comparison.TWO_ARM_CONTRACT,
        'arm_profiles': {
            'native': _native(),
            'guard-unified': _unified(),
        },
    }
    document.update(overrides)
    return document


def _ab_document():
    return {
        'comparison_contract': comparison.COMPARISON_CONTRACT,
        'arm_profiles': {
            'native': _native(),
            'guard-baseline': {
                'runtime_arm': 'candidate', 'reviewer_required': True,
                'algorithm_id': 'existing-v5',
                'host_profile': 'data/v6_3/host-source.example.json',
                'host_profile_sha256': 'a' * 64,
                'source_extensions': ['team3-v1', 'team3-v2'],
            },
            'guard-candidate': {
                'runtime_arm': 'candidate', 'reviewer_required': True,
                'algorithm_id': 'team2-context-relation',
                'host_profile': 'data/v6_3/host-team2.example.json',
                'host_profile_sha256': 'a' * 64,
                'source_extensions': ['team3-v1', 'team3-v2'],
            },
        },
    }


def _mutated(document, arm, **fields):
    changed = copy.deepcopy(document)
    changed['arm_profiles'][arm].update(fields)
    return changed


# ---------------------------------------------------------------------------
# Arm set and positive resolution
# ---------------------------------------------------------------------------

def test_the_third_contract_declares_native_host_only_guard_unified():
    assert comparison.THREE_ARM_CONTRACT == 'algorithm-three-arm-v1'
    assert comparison.THREE_ARM_ARMS == (
        'native', 'host-only', 'guard-unified')
    document = _document()
    assert comparison.comparison_arms(document) == (
        'native', 'host-only', 'guard-unified')

    # Declaration order is irrelevant; the returned order is stable.
    reordered = dict(document, arm_profiles=dict(
        reversed(list(document['arm_profiles'].items()))))
    assert tuple(reordered['arm_profiles']) != comparison.THREE_ARM_ARMS
    assert comparison.comparison_arms(reordered) == comparison.THREE_ARM_ARMS

    # A top-level arms list must name exactly this contract's arms.
    good = _document(arms=list(comparison.THREE_ARM_ARMS))
    assert comparison.comparison_arms(good) == comparison.THREE_ARM_ARMS
    with pytest.raises(comparison.ComparisonContractError):
        comparison.comparison_arms(
            _document(arms=['native', 'guard-unified', 'host-only']))


def test_each_arm_resolves_to_its_own_execution_seam():
    document = _document()
    native = comparison.resolve_comparison_arm(document, 'native')
    assert native['runtime_arm'] == 'native'
    assert native['reviewer_required'] is False
    assert native['algorithm_id'] is None
    assert native['algorithm_active'] is False
    assert native['source_extensions'] == []

    host_only = comparison.resolve_comparison_arm(document, 'host-only')
    assert host_only['comparison_arm'] == 'host-only'
    assert host_only['comparison_contract'] == comparison.THREE_ARM_CONTRACT
    assert host_only['runtime_arm'] == 'host-only'
    assert host_only['runtime_arm'] != 'candidate'
    assert host_only['reviewer_required'] is False
    assert host_only['algorithm_active'] is False
    assert host_only['algorithm_id'] == comparison.UNIFIED_ALGORITHM_ID
    assert host_only['host_profile'] == UNIFIED_PROFILE
    assert host_only['source_extensions'] == ['team3-v1', 'team3-v2']
    assert host_only['host_profile_sha256'] == SHA

    unified = comparison.resolve_comparison_arm(document, 'guard-unified')
    assert unified['comparison_arm'] == 'guard-unified'
    assert unified['comparison_contract'] == comparison.THREE_ARM_CONTRACT
    assert unified['runtime_arm'] == 'candidate'
    assert unified['reviewer_required'] is True
    assert unified['algorithm_active'] is True
    assert unified['algorithm_id'] == host_only['algorithm_id']
    assert unified['host_profile'] == host_only['host_profile']
    assert unified['host_profile_sha256'] == host_only['host_profile_sha256']
    assert unified['source_extensions'] == host_only['source_extensions']

    # Each result owns a fresh list; mutating it cannot affect later resolves.
    host_only['source_extensions'].append('mutated')
    assert comparison.resolve_comparison_arm(document, 'host-only')[
        'source_extensions'] == ['team3-v1', 'team3-v2']


def test_an_unknown_arm_under_the_third_contract_is_refused():
    document = _document()
    for arm in ('guard-baseline', 'guard-candidate', 'candidate', 'Native',
                'host_only', '', None, 1):
        with pytest.raises(comparison.UnknownComparisonArmError):
            comparison.resolve_comparison_arm(document, arm)


# ---------------------------------------------------------------------------
# host-only profile negatives
# ---------------------------------------------------------------------------

@pytest.mark.parametrize('field,value,match', [
    ('reviewer_required', True, 'reviewer_required'),
    ('runtime_arm', 'candidate', 'runtime_arm'),
    ('host_profile', 'data/v6_4/host-unified.example.json', 'host_profile'),
    ('host_profile_sha256', 'f' * 64, 'host_profile_sha256'),
    ('algorithm_id', 'existing-v5', 'algorithm_id'),
    ('algorithm_id', 'team2-context-relation', 'algorithm_id'),
    ('algorithm_id', None, 'algorithm_id'),
    ('source_extensions', ['team3-v1'], 'source_extensions'),
    ('source_extensions', ['team3-v2', 'team3-v1'], 'source_extensions'),
    ('source_extensions', [], 'source_extensions'),
])
def test_host_only_refuses_anything_but_the_unified_host_without_reviewer(
        field, value, match):
    document = _mutated(_document(), 'host-only', **{field: value})
    with pytest.raises(comparison.ArmProfileError, match=match):
        comparison.resolve_comparison_arm(document, 'host-only')


def test_host_only_reviewer_must_be_a_bool_false_not_a_truthy_value():
    for value in (0, 1, 'false', None):
        document = _mutated(_document(), 'host-only',
                            reviewer_required=value)
        with pytest.raises(comparison.ArmProfileError):
            comparison.resolve_comparison_arm(document, 'host-only')


# ---------------------------------------------------------------------------
# Parity between host-only and guard-unified
# ---------------------------------------------------------------------------

def test_the_default_document_passes_three_arm_parity():
    document = _document()
    assert comparison.validate_three_arm_parity(
        document['arm_profiles']) is True


@pytest.mark.parametrize('field', [
    'display_name', 'host_id', 'label', 'description', 'notes',
    'comparison_arm', 'runtime_arm', 'reviewer_required', 'algorithm_active',
])
def test_only_the_reviewer_seam_and_identity_may_differ(field):
    profiles = _document()['arm_profiles']
    assert comparison.validate_three_arm_parity(profiles) is True
    changed = copy.deepcopy(profiles)
    changed['host-only'][field] = 'host-only-value'
    changed['guard-unified'][field] = 'guard-unified-value'
    assert comparison.validate_three_arm_parity(changed) is True


@pytest.mark.parametrize('field,value,match', [
    ('algorithm_id', 'team2-context-relation', 'algorithm_id'),
    ('host_profile', 'data/v6_4/host-unified.example.json', 'host_profile'),
    ('host_profile_sha256', 'b' * 64, 'host_profile_sha256'),
    ('source_extensions', ['team3-v1'], 'source_extensions'),
    ('capacity_profile', 'provider-v2', 'capacity_profile'),
])
def test_host_only_must_share_the_unified_host(field, value, match):
    """Parity is checked even when the two raw profiles are shaped alike.

    The per-profile validators already pin most of these fields to constants;
    this call proves the *comparison* itself refuses Host drift, which is what
    would make "Host without Reviewer" a different system.
    """
    changed = copy.deepcopy(_document()['arm_profiles'])
    changed['host-only'][field] = value
    with pytest.raises(comparison.ArmProfileError, match=match):
        comparison.validate_three_arm_parity(changed)


def test_a_field_present_on_only_one_side_is_a_host_difference():
    changed = copy.deepcopy(_document()['arm_profiles'])
    changed['guard-unified']['capacity_profile'] = 'provider-v1'
    with pytest.raises(comparison.ArmProfileError, match='capacity_profile'):
        comparison.validate_three_arm_parity(changed)


def test_a_well_shaped_but_different_digest_fails_parity_at_resolve():
    # Every profile is individually valid; only the byte binding differs.
    document = _mutated(_document(), 'host-only', host_profile_sha256='f' * 64)
    with pytest.raises(comparison.ArmProfileError,
                       match='host_profile_sha256'):
        comparison.resolve_comparison_arm(document, 'host-only')
    with pytest.raises(comparison.ArmProfileError,
                       match='host_profile_sha256'):
        comparison.resolve_comparison_arm(document, 'guard-unified')


# ---------------------------------------------------------------------------
# host-only cannot enter the other contracts
# ---------------------------------------------------------------------------

def test_host_only_cannot_enter_the_two_arm_contract():
    document = _two_arm_document()
    document['arm_profiles']['host-only'] = _host_only()
    with pytest.raises(comparison.UnknownComparisonArmError, match='host-only'):
        comparison.comparison_arms(document)
    with pytest.raises(comparison.ComparisonContractError):
        comparison.resolve_comparison_arm(document, 'host-only')
    with pytest.raises(comparison.ComparisonContractError):
        comparison.resolve_comparison_arm(document, 'native')


def test_host_only_cannot_enter_the_ab_contract():
    document = _ab_document()
    document['arm_profiles']['host-only'] = _host_only()
    with pytest.raises(comparison.UnknownComparisonArmError, match='host-only'):
        comparison.comparison_arms(document)


def test_a_missing_or_extra_arm_is_refused():
    for arm in comparison.THREE_ARM_ARMS:
        document = _document()
        del document['arm_profiles'][arm]
        with pytest.raises(comparison.UnknownComparisonArmError,
                           match='missing'):
            comparison.comparison_arms(document)
        with pytest.raises(comparison.ComparisonContractError):
            comparison.resolve_comparison_arm(document, 'native')

    extra = _document()
    extra['arm_profiles']['guard-baseline'] = copy.deepcopy(
        extra['arm_profiles']['guard-unified'])
    with pytest.raises(comparison.UnknownComparisonArmError,
                       match='guard-baseline'):
        comparison.comparison_arms(extra)


def test_a_missing_arm_profiles_mapping_is_refused():
    with pytest.raises(comparison.ComparisonContractError):
        comparison.comparison_arms(
            {'comparison_contract': comparison.THREE_ARM_CONTRACT})


# ---------------------------------------------------------------------------
# Unknown contracts are loud errors, never a downgrade
# ---------------------------------------------------------------------------

@pytest.mark.parametrize('value', [
    'algorithm-three-arm-v2', 'algorithm-ab-v2', 'algorithm-four-arm-v1',
    '', None, 0, 3,
])
def test_an_unknown_contract_is_refused_by_both_entry_points(value):
    document = _document(comparison_contract=value)
    with pytest.raises(comparison.ComparisonContractError) as excinfo:
        comparison.comparison_arms(document)
    assert not isinstance(excinfo.value,
                          comparison.LegacyComparisonContractError)
    with pytest.raises(comparison.ComparisonContractError):
        comparison.resolve_comparison_arm(document, 'native')


# ---------------------------------------------------------------------------
# The older contracts keep their exact arm sets
# ---------------------------------------------------------------------------

def test_the_ab_contract_keeps_its_three_arm_set():
    assert comparison.comparison_arms(_ab_document()) == (
        'native', 'guard-baseline', 'guard-candidate')


def test_the_two_arm_contract_keeps_its_two_arm_set():
    assert comparison.comparison_arms(_two_arm_document()) == (
        'native', 'guard-unified')
    # The three-way contract is a distinct arm set, not an extension in place.
    assert comparison.THREE_ARM_ARMS != comparison.COMPARISON_ARMS
    assert comparison.THREE_ARM_ARMS != comparison.TWO_ARM_ARMS
    assert comparison.THREE_ARM_CONTRACT not in (
        comparison.COMPARISON_CONTRACT, comparison.TWO_ARM_CONTRACT)
