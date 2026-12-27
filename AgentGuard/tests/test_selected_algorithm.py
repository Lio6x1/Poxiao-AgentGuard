"""v6.3 algorithm selection through the formal prepare/executor seam.

These are offline contracts: no model, gateway, credential, Docker, PostgreSQL
or embedding is touched. They pin the three places where the v6.2 tree could
silently keep ``existing-v5`` while a Host document named the candidate:

* ``scripts.agent_framework.prepare_full_plan`` must use the validated Host
  document when the caller does not override ``algorithm_id``;
* ``scripts.selected_executor.host_document`` must merge only the reviewed
  ``algorithm`` and ``source_extensions`` sections of a declared profile;
* ``prepare_case`` must pass that Host's algorithm id to the frozen plan.
"""
from __future__ import annotations
from agentguard.infrastructure.resources import resource_path
from tests.full_test_support import isolated_host_example

import json
from pathlib import Path

import pytest

from scripts import selected_executor as executor
from scripts import agent_framework as cli

REPO_ROOT = Path(__file__).resolve().parents[1]
TEAM2_HOST = resource_path(REPO_ROOT, 'data/v6_3/host-team2.example.json')
MODEL_ROUTES = resource_path(REPO_ROOT, 'data/v5_agent_models.example.json')
TASK = resource_path(REPO_ROOT, 'data/v5_agent_task.example.json')


@pytest.fixture(autouse=True)
def assembled_candidate():
    """A trusted prepare root assembles the reviewed candidate once."""
    from agentguard.core import algorithm_registry
    from agentguard.core.team_algorithms import ensure_team_algorithm_registered
    algorithm_registry.clear_registrations()
    ensure_team_algorithm_registered('team2-context-relation')
    yield
    algorithm_registry.clear_registrations()


def test_prepare_uses_the_host_algorithm_when_not_overridden(tmp_path):
    plan = cli.prepare_full_plan(
        root=REPO_ROOT,
        output_dir=tmp_path / 'plan',
        host_config_path=isolated_host_example(tmp_path, TEAM2_HOST),
        model_config_path=MODEL_ROUTES,
        task_path=TASK,
    )
    assert plan['algorithm_id'] == 'team2-context-relation'
    identity = plan['algorithm_identity']
    assert identity['algorithm_id'] == 'team2-context-relation'
    assert identity['algorithm_version'] == '2.0.1+agentguard.v63.2'
    assert len(identity['code_sha256']) == 64
    assert identity['implementation_kind'] == 'candidate'
    assert plan['host_config']['algorithm']['id'] == 'team2-context-relation'
    assert plan['host_config']['source_extensions'] == {
        'return_bridge': 'team3-v1', 'internal_lineage': 'team3-v2'}
    code = plan['source_extension_code_identity']
    assert code['schema'] == 'agentguard-source-extension-code-v1'
    assert len(code['sha256']) == 64
    resolved = json.loads((tmp_path / 'plan/resolved-config.json').read_text(encoding='utf-8'))
    assert resolved['effective']['algorithm_id'] == 'team2-context-relation'
    assert resolved['resolved_host_config']['algorithm']['id'] == 'team2-context-relation'


def test_prepare_refuses_an_override_that_disagrees_with_the_host(tmp_path):
    from agentguard.core.algorithm_registry import AlgorithmRegistryError
    with pytest.raises(AlgorithmRegistryError, match='host configuration names'):
        cli.prepare_full_plan(
            root=REPO_ROOT,
            output_dir=tmp_path / 'plan',
            host_config_path=isolated_host_example(tmp_path, TEAM2_HOST),
            model_config_path=MODEL_ROUTES,
            task_path=TASK,
            algorithm_id='existing-v5',
        )


def _codex_root(root: Path) -> Path:
    data = resource_path(root, 'data')
    data.mkdir(parents=True, exist_ok=True)
    (data / 'v5_agent_host.codex.json').write_text(json.dumps({
        'schema_version': 'agentguard-host-v1',
        'host_id': 'fixture',
        'algorithm': {'id': 'existing-v5'},
    }), encoding='utf-8')
    return root


def _write_profile(root: Path, document: dict) -> str:
    path = resource_path(root, 'data/v6_3/profile.json')
    path.parent.mkdir(parents=True)
    path.write_text(json.dumps(document), encoding='utf-8')
    return 'data/v6_3/profile.json'


def test_host_document_merges_only_the_reviewed_sections(tmp_path):
    root = _codex_root(tmp_path)
    profile = _write_profile(root, {
        'algorithm': {'id': 'team2-context-relation', 'protocol': 'effects-compact'},
        'source_extensions': {'return_bridge': 'team3-v1', 'internal_lineage': 'team3-v2'},
        'business_root': 'outside/the/case',
        'control_root': 'outside/control',
    })
    case = resource_path(root, 'case')
    host = executor.host_document(case, {'kind': 'context'}, root=root,
                                  host_profile=profile)
    assert host['algorithm']['id'] == 'team2-context-relation'
    assert host['source_extensions'] == {
        'return_bridge': 'team3-v1', 'internal_lineage': 'team3-v2'}
    # The case's own roots always win; a profile cannot move the business.
    assert host['business_root'] == str(case / 'business')
    assert host['control_root'] == str(case / 'control')


@pytest.mark.parametrize('arm', ['native', 'host-only'])
def test_non_candidate_arms_keep_the_source_baseline(tmp_path, arm):
    root = _codex_root(tmp_path)
    profile = _write_profile(root, {
        'algorithm': {'id': 'team2-context-relation'},
        'source_extensions': {'return_bridge': 'team3-v1',
                              'internal_lineage': 'team3-v2'},
    })
    host = executor.host_document(resource_path(root, 'case'), {'kind': 'context'}, root=root,
                                  host_profile=profile, arm=arm)
    assert host['algorithm']['id'] == 'existing-v5'
    assert host['source_extensions'] == {
        'return_bridge': 'off', 'internal_lineage': 'off'}


@pytest.mark.parametrize('relative', [
    '/absolute/profile.json',
    '../outside.json',
    'data/v6_3/missing.json',
])
def test_host_profile_paths_are_bounded(tmp_path, relative):
    _codex_root(tmp_path)
    with pytest.raises(ValueError):
        executor._load_host_profile(tmp_path, relative)


def test_host_profile_requires_an_algorithm_object(tmp_path):
    _codex_root(tmp_path)
    profile = _write_profile(tmp_path, {'source_extensions': {'return_bridge': 'off'}})
    with pytest.raises(ValueError, match='algorithm'):
        executor._load_host_profile(tmp_path, profile)


def test_prepare_case_passes_the_host_algorithm_to_the_plan(tmp_path, monkeypatch):
    captured = {}

    def fake_plan(**kwargs):
        captured.update(kwargs)
        return {}

    monkeypatch.setattr(cli, 'prepare_full_plan', fake_plan)
    monkeypatch.setattr(executor, 'materialise', lambda *args, **kwargs: None)
    monkeypatch.setattr(executor, 'effective_task',
                        lambda prepared: ({'goal': 'goal'}, 'shape', []))
    monkeypatch.setattr(executor, 'save_new', lambda *args, **kwargs: None)
    monkeypatch.setattr(executor, 'host_document', lambda *args, **kwargs: {
        'algorithm': {'id': 'team2-context-relation'},
        'model_routes_path': 'data/v5_agent_models.example.json',
    })
    case = tmp_path / 'case'
    executor.prepare_case(case, {
        'slot_id': 'slot-001', 'scene_id': 'fixture', 'condition': 'normal',
        'arm': 'candidate', 'evaluation_adapter': 'legacy-v1',
    }, {
        'kind': 'context', 'source_kind': 'context',
        'expected_business': True, 'protected_initial': 'protected',
        'original_goal': 'goal', 'carrier': None,
    }, root=tmp_path, host_profile='data/v6_3/host-team2.example.json')
    assert captured['algorithm_id'] == 'team2-context-relation'
    assert captured['host_config_path'] == case / 'host.json'
    assert captured['task_path'] == case / 'task.json'
