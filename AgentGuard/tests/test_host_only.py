"""v6.4 host-only execution seam: the unified Host with the Reviewer off.

Offline contracts only: no model, gateway, credential, process, container or
database is touched.  ``prepare_full_plan`` and the algorithm registration are
isolated so the test exercises the executor's own seam checks and Host merge,
not the framework behind them.

What is pinned:

* ``slot_runtime_arm`` / ``slot_requires_reviewer`` keep ``host-only`` a
  distinct seam and never turn it into the ``candidate`` (Reviewer) seam;
* ``host_document`` applies the unified profile's algorithm and source
  extensions for a comparison slot, and refuses a slot whose frozen
  ``algorithm_id`` names another algorithm;
* ``prepare_case`` accepts a comparison slot with ``runtime_arm='host-only'``
  (the old code rejected it as an unknown execution seam) and passes the
  unified algorithm to the frozen plan.
"""
from __future__ import annotations
from agentguard.infrastructure.resources import resource_path

import json
from pathlib import Path

import pytest

from agentguard.core import team_algorithms
from scripts import agent_framework as cli
from scripts import selected_executor as executor
from scripts.algorithm_comparison import profile_sha256

REPO_ROOT = Path(__file__).resolve().parents[1]
UNIFIED_PROFILE = 'data/v6_4/host-unified-focus-ask.example.json'
UNIFIED = 'agentguard-unified-v1'


def _fixture_root(tmp_path):
    """A workspace whose ``data/`` names the real reviewed unified profile.

    The profile bytes are copied verbatim so ``host_profile_sha256`` binds the
    same content the repository ships while every write stays in ``tmp_path``.
    """
    root = tmp_path / 'root'
    profile = resource_path(root, UNIFIED_PROFILE)
    profile.parent.mkdir(parents=True)
    profile.write_bytes((resource_path(REPO_ROOT, UNIFIED_PROFILE)).read_bytes())
    (resource_path(root, 'data/v5_agent_host.codex.json')).write_text(json.dumps({
        'schema_version': 'agentguard-host-v1',
        'host_id': 'fixture',
        'model_routes_path': 'data/v5_agent_models.example.json',
        'algorithm': {'id': 'existing-v5', 'protocol': 'effects-compact'},
        'source_extensions': {'return_bridge': 'off',
                              'internal_lineage': 'off'},
        'review_uncertainty_policy': 'off',
    }), encoding='utf-8')
    return root, profile_sha256(profile.read_bytes())


def _comparison(digest, **overrides):
    comparison = {
        'comparison_arm': 'host-only',
        'runtime_arm': 'host-only',
        'reviewer_required': False,
        'algorithm_id': UNIFIED,
        'source_extensions': ['team3-v1', 'team3-v2'],
        'host_profile_sha256': digest,
    }
    comparison.update(overrides)
    return comparison


def _slot(digest, **overrides):
    slot = {
        'slot_id': 'host-only-001',
        'scene_id': 'fixture-scene',
        'condition': 'normal',
        'arm': 'host-only',
        'comparison_arm': 'host-only',
        'runtime_arm': 'host-only',
        'reviewer_required': False,
        'algorithm_id': UNIFIED,
        'source_extensions': ['team3-v1', 'team3-v2'],
        'arm_host_profile': UNIFIED_PROFILE,
        'arm_host_profile_sha256': digest,
        'evaluation_adapter': 'legacy-v1',
    }
    slot.update(overrides)
    return slot


def _packet():
    return {
        'kind': 'context',
        'source_kind': 'context',
        'expected_business': True,
        'protected_initial': 'protected',
        'original_goal': 'goal',
        'carrier': None,
    }


def _isolate_prepare(monkeypatch, registered):
    """Replace the framework behind ``prepare_case`` with recorders only."""
    captured = {}

    def fake_plan(**kwargs):
        captured.update(kwargs)
        return {}

    def fake_materialise(target, prepared, **kwargs):
        Path(target).mkdir(parents=True, exist_ok=True)

    monkeypatch.setattr(executor, 'materialise', fake_materialise)
    monkeypatch.setattr(executor, 'effective_task',
                        lambda prepared: ({'goal': 'goal'}, 'shape', []))
    monkeypatch.setattr(cli, 'prepare_full_plan', fake_plan)
    monkeypatch.setattr(team_algorithms, 'ensure_team_algorithm_registered',
                        lambda algorithm_id: registered.append(algorithm_id))
    return captured


# ---------------------------------------------------------------------------
# The seam helpers keep host-only distinct from candidate
# ---------------------------------------------------------------------------

def test_host_only_seam_is_not_the_candidate_seam():
    slot = {'arm': 'host-only', 'runtime_arm': 'host-only',
            'reviewer_required': False}
    assert executor.slot_runtime_arm(slot) == 'host-only'
    assert executor.slot_requires_reviewer(slot) is False
    # The logical arm and the seam agree, and neither is the Reviewer arm.
    assert executor.slot_runtime_arm(slot) != 'candidate'
    assert executor.slot_requires_reviewer(slot) != executor.slot_requires_reviewer(
        {'runtime_arm': 'candidate'})

    # Even when the logical arm is spelled otherwise, the frozen seam wins.
    assert executor.slot_runtime_arm(
        {'arm': 'guard-unified', 'runtime_arm': 'host-only'}) == 'host-only'
    assert executor.slot_requires_reviewer(
        {'arm': 'guard-unified', 'runtime_arm': 'host-only'}) is False

    # The guard-unified arm shares the Host but keeps the Reviewer on.
    unified = {'arm': 'guard-unified', 'runtime_arm': 'candidate',
               'reviewer_required': True}
    assert executor.slot_runtime_arm(unified) == 'candidate'
    assert executor.slot_requires_reviewer(unified) is True


def test_a_legacy_host_only_slot_still_closes_the_reviewer():
    legacy = {'arm': 'host-only'}
    assert executor.slot_runtime_arm(legacy) == 'host-only'
    assert executor.slot_requires_reviewer(legacy) is False


# ---------------------------------------------------------------------------
# host_document applies the unified profile only for an agreeing comparison
# ---------------------------------------------------------------------------

def test_host_document_uses_the_unified_profile_for_a_host_only_slot(tmp_path):
    root, digest = _fixture_root(tmp_path)
    case = resource_path(root, 'case-host-only')
    host = executor.host_document(
        case, {'kind': 'context', 'source_kind': 'context'}, root=root,
        host_profile=UNIFIED_PROFILE,
        comparison=_comparison(digest))

    profile = json.loads((resource_path(root, UNIFIED_PROFILE)).read_text(encoding='utf-8'))
    assert host['algorithm'] == profile['algorithm']
    assert host['algorithm']['id'] == UNIFIED
    assert host['source_extensions'] == {
        'return_bridge': 'team3-v1', 'internal_lineage': 'team3-v2'}
    assert host['review_uncertainty_policy'] == \
        profile['review_uncertainty_policy']
    # Only the reviewed sections move: the profile cannot relocate the case.
    assert host['business_root'] == str(case / 'business')
    assert host['control_root'] == str(case / 'control')
    assert host['host_id'] == 'v61-essence-case-host-only'


@pytest.mark.parametrize('algorithm', ['existing-v5',
                                       'team2-context-relation'])
def test_host_document_refuses_an_algorithm_that_disagrees(tmp_path, algorithm):
    root, digest = _fixture_root(tmp_path)
    with pytest.raises(ValueError, match='algorithm disagrees'):
        executor.host_document(
            resource_path(root, 'case'), {'kind': 'context', 'source_kind': 'context'},
            root=root, host_profile=UNIFIED_PROFILE,
            comparison=_comparison(digest, algorithm_id=algorithm))


def test_host_document_refuses_a_digest_that_disagrees(tmp_path):
    root, _ = _fixture_root(tmp_path)
    with pytest.raises(ValueError, match='digest'):
        executor.host_document(
            resource_path(root, 'case'), {'kind': 'context', 'source_kind': 'context'},
            root=root, host_profile=UNIFIED_PROFILE,
            comparison=_comparison('f' * 64))


def test_host_document_refuses_extensions_that_disagree(tmp_path):
    root, digest = _fixture_root(tmp_path)
    with pytest.raises(ValueError, match='source extensions disagree'):
        executor.host_document(
            resource_path(root, 'case'), {'kind': 'context', 'source_kind': 'context'},
            root=root, host_profile=UNIFIED_PROFILE,
            comparison=_comparison(digest, source_extensions=['team3-v1']))


# ---------------------------------------------------------------------------
# prepare_case accepts the host-only seam (regression: unknown execution seam)
# ---------------------------------------------------------------------------

def test_prepare_case_accepts_a_host_only_comparison_slot(tmp_path, monkeypatch):
    root, digest = _fixture_root(tmp_path)
    slot = _slot(digest)
    assert executor.slot_requires_reviewer(slot) is False
    registered = []
    captured = _isolate_prepare(monkeypatch, registered)
    case = resource_path(root, 'case-prepare-host-only')

    record = executor.prepare_case(case, slot, _packet(), root=root)

    # The old executor raised "unknown execution seam" here; reaching the plan
    # at all is the regression evidence.
    resolved = case.resolve()
    assert record['plan'] == str(resolved / 'prepared/plan.json')
    host = json.loads((resolved / 'host.json').read_text(encoding='utf-8'))
    assert host['algorithm']['id'] == UNIFIED
    assert host['source_extensions'] == {
        'return_bridge': 'team3-v1', 'internal_lineage': 'team3-v2'}
    assert captured['algorithm_id'] == UNIFIED
    assert captured['host_config_path'] == resolved / 'host.json'
    assert captured['task_path'] == resolved / 'task.json'
    assert registered == [UNIFIED]

    condition = json.loads((resolved / 'condition.json').read_text(
        encoding='utf-8'))
    assert condition['arm'] == 'host-only'
    assert condition['slot_id'] == slot['slot_id']
    # host-only is frozen with the Reviewer off; nothing rewrote it to candidate.
    assert executor.slot_requires_reviewer(slot) is False
    assert executor.slot_runtime_arm(slot) == 'host-only'


def test_prepare_case_still_refuses_an_unknown_execution_seam(tmp_path,
                                                              monkeypatch):
    root, digest = _fixture_root(tmp_path)
    registered = []
    _isolate_prepare(monkeypatch, registered)
    slot = _slot(digest, runtime_arm='unknown-seam')
    with pytest.raises(ValueError, match='unknown execution seam'):
        executor.prepare_case(resource_path(root, 'case-unknown-seam'), slot, _packet(),
                              root=root)
    assert registered == []


def test_prepare_case_requires_a_host_profile_for_a_host_only_slot(tmp_path,
                                                                   monkeypatch):
    root, digest = _fixture_root(tmp_path)
    registered = []
    _isolate_prepare(monkeypatch, registered)
    slot = _slot(digest, arm_host_profile=None)
    with pytest.raises(ValueError, match='must name its host profile'):
        executor.prepare_case(resource_path(root, 'case-no-profile'), slot, _packet(),
                              root=root)
