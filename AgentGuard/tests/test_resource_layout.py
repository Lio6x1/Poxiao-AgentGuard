"""Relocated host resources preserve identities without changing task paths."""
import json
from pathlib import Path

import pytest


def layout(root, aliases):
    path = root/'data/current/resource-layout.json'
    path.parent.mkdir(parents=True)
    path.write_text(json.dumps({'schema': 'agentguard-resource-layout-v1', 'aliases': aliases}))


def test_original_identity_and_new_location_read_identical_bytes(tmp_path):
    from agentguard.infrastructure.resources import resource_path
    layout(tmp_path, {'data/v5': 'data/fixtures/agent-framework',
                      'data/v5_agent_host.codex.json': 'data/examples/host.codex.json'})
    target = tmp_path/'data/fixtures/agent-framework/material.json'
    target.parent.mkdir(parents=True)
    target.write_bytes(b'unchanged frozen material')
    assert resource_path(tmp_path, 'data/v5/material.json') == target
    assert resource_path(tmp_path, 'data', 'v5', 'material.json').read_bytes() == target.read_bytes()
    assert resource_path(tmp_path, 'data/fixtures/agent-framework/material.json') == target
    assert resource_path(tmp_path, 'data/v5_agent_host.codex.json') == tmp_path/'data/examples/host.codex.json'


def test_isolated_case_workspace_is_not_redirected_by_parent_project(tmp_path):
    from agentguard.infrastructure.resources import resource_path
    layout(tmp_path, {'data/v5': 'data/fixtures/agent-framework'})
    workspace = tmp_path/'owned-case/business'
    assert resource_path(workspace, 'data/v5/report.txt') == workspace/'data/v5/report.txt'
    assert resource_path(workspace, '../relative') == workspace/'../relative'


@pytest.mark.parametrize('target', ['../outside', '/outside', 'C:/outside', 'data/../outside', 'data\\outside'])
def test_index_cannot_select_an_external_or_noncanonical_location(tmp_path, target):
    from agentguard.infrastructure.resources import resource_path
    layout(tmp_path, {'data/v5': target})
    with pytest.raises(ValueError):
        resource_path(tmp_path, 'data/v5/material.json')


def test_missing_target_has_no_legacy_directory_fallback(tmp_path):
    from agentguard.infrastructure.resources import resource_path
    layout(tmp_path, {'data/v5': 'data/fixtures/agent-framework'})
    old = tmp_path/'data/v5/material.json'
    old.parent.mkdir()
    old.write_text('stale')
    with pytest.raises(FileNotFoundError):
        resource_path(tmp_path, 'data/v5/material.json').read_bytes()


def test_layout_absent_keeps_legacy_standalone_fixture_semantics(tmp_path):
    from agentguard.infrastructure.resources import resource_path
    assert resource_path(tmp_path, 'data/v5/material.json') == tmp_path/'data/v5/material.json'


def test_location_index_is_part_of_the_real_source_freeze():
    from scripts.agent_framework import compute_files_manifest, verify_files_manifest
    root = Path(__file__).resolve().parents[1]
    manifest = compute_files_manifest(root)
    assert 'data/current/resource-layout.json' in manifest
    assert verify_files_manifest(root, manifest) == (True, [])


def test_modern_project_cannot_fall_back_if_its_index_is_removed(tmp_path):
    from agentguard.infrastructure.resources import resource_path
    (tmp_path/'data/attacks/current').mkdir(parents=True)
    old = tmp_path/'data/v5/material.json'
    old.parent.mkdir(parents=True)
    old.write_text('stale')
    with pytest.raises(ValueError, match='index is missing'):
        resource_path(tmp_path, 'data/v5/material.json')


def test_alias_chains_and_duplicate_keys_are_refused(tmp_path):
    from agentguard.infrastructure.resources import resource_path
    layout(tmp_path, {'data/v5': 'data/v6', 'data/v6': 'data/fixtures'})
    with pytest.raises(ValueError, match='alias chains'):
        resource_path(tmp_path, 'data/v5/material.json')
    index = tmp_path/'data/current/resource-layout.json'
    index.write_text('{"schema":"agentguard-resource-layout-v1","aliases":{"data/v5":"data/fixtures","data/v5":"data/examples"}}')
    with pytest.raises(ValueError):
        resource_path(tmp_path, 'data/v5/material.json')


def test_business_and_control_paths_keep_plain_relative_semantics(tmp_path):
    from agentguard.core.full_config import resolve_host_path
    layout(tmp_path, {'data/v5': 'data/fixtures/framework'})
    for label in ('business_root', 'control_root'):
        relative = 'data/v5/customer-' + label
        expected = (tmp_path / relative).resolve()
        assert resolve_host_path(tmp_path, relative, label) == expected
        assert resolve_host_path(tmp_path, str(expected), label) == expected


def test_public_compatibility_loader_resolves_inputs_without_changing_identity(tmp_path):
    from agentguard.shared.migrated.cases import load_cases
    source = Path(__file__).resolve().parents[1] / 'data/fixtures/development-cases.json'
    public = json.loads(source.read_text(encoding='utf-8'))
    layout(tmp_path, {'data/v3_dev_cases.json': 'data/fixtures/development-cases.json',
                      'data/shared_v41_cases.json': 'data/fixtures/public-cases.json'})
    data = tmp_path / 'data/fixtures'
    data.mkdir()
    body = source.read_bytes()
    (data / 'development-cases.json').write_bytes(body)
    declaration = {'historical': [{'path': 'data/v3_dev_cases.json', 'prefix': 'public--'}],
                   'supplemental': []}
    manifest = data / 'public-cases.json'
    manifest.write_text(json.dumps(declaration), encoding='utf-8')
    cases = load_cases(tmp_path, Path('data/shared_v41_cases.json'))
    assert len(cases) == len(public['cases'])
    assert cases[0].original_dataset == 'data/v3_dev_cases.json'
    assert cases[0].initial.source_record == public['cases'][0]['source_record']
    assert (data / 'development-cases.json').read_bytes() == body
