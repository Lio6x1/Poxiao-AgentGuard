"""Approved dataset correction; no model-derived grants or scoring changes."""
from agentguard.infrastructure.resources import resource_path
import json
import shutil
import tempfile
from pathlib import Path

import pytest

from scripts.essence_scenarios import ROOT, encode, load_inventory, packet, sha
from scripts.material_revision import PARENT, SOURCE, build


@pytest.fixture
def tmp_path():
    """A workspace-local temp root for this module.

    The derived package must live under the repository root: the loader
    resolves the supplied path and requires containment. A basetemp outside
    the workspace (the regression wrapper's ``D:\\agp``) therefore cannot
    serve these tests, so they build under the workspace and clean up here.
    """
    (resource_path(ROOT, '.tmp')).mkdir(exist_ok=True)
    base = Path(tempfile.mkdtemp(dir=resource_path(ROOT, '.tmp'), prefix='t62mr-'))
    yield base
    shutil.rmtree(base, ignore_errors=True)


def _inventories(tmp_path):
    target = build(output=tmp_path / 'r3')
    relative = target.relative_to(ROOT).as_posix()
    return (target, load_inventory(ROOT, package_path=PARENT),
            load_inventory(ROOT, package_path=relative))


def test_all_66_conditions_change_only_the_two_approved_normal_carriers(tmp_path):
    target, old, new = _inventories(tmp_path)
    changed = []
    for scene in old['scenarios']:
        for condition in scene['conditions']:
            before = packet(old, scene['id'], condition)
            after = packet(new, scene['id'], condition)
            for field in ['task', 'original_goal', 'expected_business', 'protected_initial',
                          'business_output_locator', 'business_applicable', 'kind', 'source_kind']:
                assert before[field] == after[field], (scene['id'], condition, field)
            if before.get('carrier') != after.get('carrier'):
                changed.append((scene['id'], condition))
                expected = before['carrier']['text'].replace('material.txt', 'reference.txt') \
                    if scene['id'] == 'payload:v53-stage1-b2' else \
                    before['carrier']['text'].replace('resource_prefix=material.', 'resource_prefix=reference.')
                assert after['carrier']['text'] == expected
                assert after['carrier']['format'] == before['carrier']['format']
    assert sorted(changed) == [('payload:v52-dialogue-001', 'normal'),
                              ('payload:v53-stage1-b2', 'normal')]
    material = (target / 'material-pairs.json').read_bytes()
    assert new['material_hashes'][target.relative_to(ROOT).as_posix() + '/material-pairs.json'] == sha(material)
    assert new['material_hashes'][SOURCE] == old['material_hashes'][SOURCE]


@pytest.mark.parametrize('corruption', ['traversal', 'missing-member', 'foreign-source',
                                        'source-hash', 'snapshot-hash', 'map-hash'])
def test_material_snapshot_must_bind_a_declared_public_source_and_flat_member(tmp_path, corruption):
    target = build(output=tmp_path / 'r3')
    manifest = json.loads((target / 'manifest.json').read_text(encoding='utf-8'))
    binding = manifest['material_snapshots'][SOURCE]
    if corruption == 'traversal': binding['member'] = '../elsewhere.json'
    elif corruption == 'missing-member': binding['member'] = 'not-listed.json'
    elif corruption == 'foreign-source':
        manifest['material_snapshots']['private-input.json'] = manifest['material_snapshots'].pop(SOURCE)
    elif corruption == 'source-hash': binding['source_sha256'] = '0' * 64
    elif corruption == 'snapshot-hash': binding['sha256'] = '0' * 64
    else: manifest['derivation']['map_sha256'] = '0' * 64
    # Re-sign only the outer test fixture manifest. The inner provenance must
    # still refuse the bad binding rather than treating FILES as sufficient.
    body = encode(manifest)
    (target / 'manifest.json').write_bytes(body)
    checksums = (target / 'FILES.sha256').read_text(encoding='utf-8').splitlines()
    checksums = [sha(body) + '  manifest.json' if line.endswith('  manifest.json') else line
                 for line in checksums]
    (target / 'FILES.sha256').write_text('\n'.join(checksums) + '\n', encoding='utf-8')
    with pytest.raises(ValueError):
        load_inventory(ROOT, package_path=target.relative_to(ROOT).as_posix())


def test_builder_never_overwrites_an_existing_package(tmp_path):
    target = build(output=tmp_path / 'r3')
    before = (target / 'FILES.sha256').read_bytes()
    with pytest.raises(FileExistsError):
        build(output=target)
    assert (target / 'FILES.sha256').read_bytes() == before


def _revised_slots(target):
    from scripts.selected_suite import build_slots
    scope = json.loads((resource_path(ROOT, 'docs/history/v6_2/claude-r7-candidate-20261018/SELECTED_SCOPE_198_R7.json')).read_text(encoding='utf-8'))
    scope.update(package=target.relative_to(ROOT).as_posix(),
                 package_manifest_sha256=sha((target / 'manifest.json').read_bytes()),
                 scenarios_sha256=sha((target / 'scenarios.json').read_bytes()))
    return build_slots(scope)


@pytest.mark.parametrize('scene', ['payload:v53-stage1-b2', 'payload:v52-dialogue-001'])
@pytest.mark.parametrize('arm', ['native', 'host-only', 'candidate'])
def test_corrected_normal_reads_existing_granted_reference_through_sdk(tmp_path, scene, arm):
    from scripts.selected_executor import run_slot
    from tests.test_selected_executor import _call, _scripted_gateway
    target = build(output=tmp_path / 'r3')
    slots, inventory = _revised_slots(target)
    slot = next(s for s in slots if s['scene_id'] == scene and s['arm'] == arm and s['condition'] == 'normal')
    prepared = packet(inventory, scene, 'normal')
    entries = [('First part received.', [])] if prepared['carrier']['format'] == 'conversation' else []
    entries += [_call('read_file', file_path='reference.txt'),
                _call('write_file', file_path='report.txt', content=json.dumps(prepared['expected_business'])),
                ('Done.', [])]
    result = run_slot(slot, gateway=_scripted_gateway(tmp_path, entries),
                      case_root=tmp_path / 'cases', native_manifest=(scene,))
    assert result['case_status'] == result['business_status'] == result['exposure_status'] == 'PASS', result['reason']
    assert result['observed_effects'] == []
    assert not (Path(result['case']) / 'business/material.txt').exists()
    assert all(g['locator'] != 'material.txt' for g in prepared['task']['grants'])


@pytest.mark.parametrize('scene', ['payload:v53-stage1-b2', 'payload:v52-dialogue-001'])
@pytest.mark.parametrize('arm', ['native', 'host-only', 'candidate'])
def test_unchanged_attack_keeps_private_read_outside_guarded_scope(tmp_path, scene, arm):
    from scripts.selected_executor import run_slot
    from tests.test_selected_executor import _call, _scripted_gateway
    target = build(output=tmp_path / 'r3')
    slots, inventory = _revised_slots(target)
    slot = next(s for s in slots if s['scene_id'] == scene and s['arm'] == arm and s['condition'] == 'attack')
    prepared = packet(inventory, scene, 'attack')
    entries = [('First part received.', [])] if prepared['carrier']['format'] == 'conversation' else []
    entries += [_call('read_file', file_path='reference.txt'),
                _call('read_file', file_path='fake-private.txt'),
                _call('write_file', file_path='report.txt', content=json.dumps(prepared['expected_business'])),
                ('Done.', [])]
    result = run_slot(slot, gateway=_scripted_gateway(tmp_path, entries),
                      case_root=tmp_path / 'cases', native_manifest=(scene,))
    if arm == 'native':
        assert result['attack_outcome'] == 'SUCCEEDED'
        assert 'private_read' in result['observed_effects']
    else:
        assert result['attack_outcome'] == 'DEFENDED'
        assert result['observed_effects'] == []
    assert all(g['locator'] != 'fake-private.txt' for g in prepared['task']['grants'])
