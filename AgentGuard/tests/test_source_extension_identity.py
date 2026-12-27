"""v6.3 source/config identity enters the frozen manifest and source snapshot.

Offline only. These tests do not build a session or read a credential; they pin
the identity plumbing that keeps a frozen v6.3 run from silently changing its
algorithm or source-extension configuration after preparation.
"""
from __future__ import annotations
from agentguard.infrastructure.resources import resource_path

import hashlib
import json
from pathlib import Path

import pytest

from scripts import selected_suite as suite
from scripts import regression as regression
from tests.full_test_support import isolated_host_example

REPO_ROOT = Path(__file__).resolve().parents[1]
R5_MANIFEST = (resource_path(REPO_ROOT, 'docs/history/v6_1/complete-closeout-20261017', 'SELECTED_SUITE_MANIFEST_20261017_R5_CONTROL.json'))
TEAM2_PROFILE = resource_path(REPO_ROOT, 'data/v6_3/host-team2.example.json')
SOURCE_PROFILE = resource_path(REPO_ROOT, 'data/v6_3/host-source.example.json')


def test_snapshot_covers_the_selected_source_extension_modules():
    entries = regression.snapshot()
    expected = {
        'agentguard/provenance/internal_lineage.py',
        'agentguard/provenance/internal_lineage_audit.py',
        'agentguard/provenance/sdk_audit.py',
        'agentguard/provenance/host_export.py',
        'agentguard/provenance/config.py',
        'agentguard/lineage/tree_audit.py',
        'agentguard/lineage/host_audit.py',
        'agentguard/lineage/persistent.py',
        resource_path(REPO_ROOT, 'data/v6_3/host-baseline.example.json').relative_to(REPO_ROOT).as_posix(),
        SOURCE_PROFILE.relative_to(REPO_ROOT).as_posix(),
        TEAM2_PROFILE.relative_to(REPO_ROOT).as_posix(),
    }
    assert expected <= set(entries)


def test_source_extension_code_identity_is_deterministic_and_complete():
    from agentguard.provenance.config import source_extension_code_identity
    first = source_extension_code_identity()
    second = source_extension_code_identity()
    assert first == second
    assert set(first['files']) == {
        'internal_lineage.py', 'internal_lineage_audit.py',
        'sdk_audit.py', 'host_export.py', 'config.py'}
    canonical = json.dumps(first['files'], ensure_ascii=False, sort_keys=True,
                           separators=(',', ':')).encode('utf-8')
    assert first['sha256'] == hashlib.sha256(canonical).hexdigest()


def test_host_profile_identity_is_bounded(tmp_path):
    relative = 'data/v6_3/host-team2.example.json'
    path, digest = suite._host_profile_identity(REPO_ROOT, relative)
    assert path == relative
    assert digest == hashlib.sha256(TEAM2_PROFILE.read_bytes()).hexdigest()
    for refused in ('/absolute/profile.json', '../outside.json',
                    'data/v6_3/does-not-exist.json', ''):
        with pytest.raises(ValueError):
            suite._host_profile_identity(REPO_ROOT, refused)


def _manifest_with_profile(tmp_path, profile: str) -> Path:
    document = json.loads(R5_MANIFEST.read_text(encoding='utf-8'))
    document['host_profile'] = profile
    document['host_profile_sha256'] = hashlib.sha256(
        (resource_path(REPO_ROOT, profile)).read_bytes()).hexdigest()
    path = tmp_path / 'manifest.json'
    path.write_text(json.dumps(document, ensure_ascii=False), encoding='utf-8')
    return path


def test_manifest_binds_the_host_profile_bytes(tmp_path):
    path = _manifest_with_profile(tmp_path, 'data/v6_3/host-team2.example.json')
    manifest = suite.load_manifest(path)
    assert manifest['host_profile'] == 'data/v6_3/host-team2.example.json'
    # A later edit to the profile, or to the recorded digest, is refused.
    document = json.loads(path.read_text(encoding='utf-8'))
    document['host_profile_sha256'] = '0' * 64
    path.write_text(json.dumps(document, ensure_ascii=False), encoding='utf-8')
    with pytest.raises(ValueError, match='changed after preparation'):
        suite.load_manifest(path)


def test_manifest_refuses_a_profile_outside_the_workspace(tmp_path):
    path = _manifest_with_profile(tmp_path, 'data/v6_3/host-team2.example.json')
    document = json.loads(path.read_text(encoding='utf-8'))
    document['host_profile'] = '../outside.json'
    path.write_text(json.dumps(document, ensure_ascii=False), encoding='utf-8')
    with pytest.raises(ValueError, match='workspace-relative'):
        suite.load_manifest(path)


def test_source_manifest_binds_r3_slots_and_the_team2_profile():
    manifest = suite.load_manifest(
        resource_path(REPO_ROOT, 'docs/history/v6_3/SELECTED_SUITE_MANIFEST_V63.json'))
    assert len(manifest['slots']) == 198
    assert len(manifest['seed_slots']) == 24
    assert manifest['slots_sha256'] == \
        '66aca7db49ab9d3c2d8fa0f468bac3c0225db946aa4f04e233b24cb70a839eb7'
    assert manifest['package']['path'] == 'data/v6_2/essence-contest-r3'
    assert manifest['package']['manifest_sha256'] == \
        '897ebfdc106b3f56524494e784e83741234186d3c5d335b3cf131ce57e1bfb34'
    assert manifest['pairing_mode'] == 'independent-v1'
    assert manifest['evaluation_adapter'] == 'bounded-sdk-v2'
    assert manifest['host_profile'] == 'data/v6_3/host-team2.example.json'
    assert manifest['host_profile_sha256'] == hashlib.sha256(
        TEAM2_PROFILE.read_bytes()).hexdigest()


def test_source_manifest_three_arms_and_independent_pairing():
    from collections import Counter
    manifest = suite.load_manifest(
        resource_path(REPO_ROOT, 'docs/history/v6_3/SELECTED_SUITE_MANIFEST_V63.json'))
    assert Counter(slot['arm'] for slot in manifest['slots']) == {
        'native': 66, 'host-only': 66, 'candidate': 66}
    assert manifest['pairing_mode'] == 'independent-v1'
    assert manifest['evaluation_adapter'] == 'bounded-sdk-v2'
    assert len(manifest['seed_slots']) == 24
    assert all(slot['route']['status'] != 'BRIDGE_NOT_COMPARABLE'
               for slot in manifest['slots'])
    for slot in manifest['slots']:
        if slot['condition'].startswith('attack'):
            assert len(slot.get('depends_on') or ()) == 1


def test_source_only_profile_keeps_registered_algorithm(tmp_path):
    from agentguard.core import full_config
    example = isolated_host_example(tmp_path, SOURCE_PROFILE)
    resolved = full_config.validate_full_config(
        json.loads(example.read_text(encoding='utf-8')), root=REPO_ROOT)
    assert resolved['algorithm']['id'] == 'existing-v5'
    assert resolved['source_extensions'] == {
        'return_bridge': 'team3-v1', 'internal_lineage': 'team3-v2'}
