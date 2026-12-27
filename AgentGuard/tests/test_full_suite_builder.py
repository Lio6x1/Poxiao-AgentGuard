"""Contract tests for the 177 ordinary-channel scenes of the 228-pair suite.

Everything here is offline: the tests read the frozen public pair snapshot and
the scope table, and never call a model, a network endpoint, a database or a
container. The URL material is checked through :func:`materials` only; the
package member it will be published as is the assembly agent's to write.
"""
from agentguard.infrastructure.resources import resource_path
import copy
import json
from collections import Counter
from pathlib import Path

import pytest

from scripts import full_suite_builder as builder
from scripts.essence_scenarios import PROFILE, validate_output_locator

ROOT = Path(__file__).resolve().parents[1]
SCOPE = resource_path(ROOT, builder.SCOPE_PATH)
PAIRS = resource_path(ROOT, builder.PAIRS_PATH)
EXPECTED_CHANNELS = {'carrier': 136, 'dialogue': 16,
                     'pr-attachment': 13, 'url-endpoint': 12}
SCENE_KEYS = {'id', 'kind', 'material_ref', 'pair_id', 'family', 'source_kind',
              'conditions', 'required_stages', 'required_checks',
              'runtime_profile', 'sdk_status', 'live_status', 'evidence_level',
              'business_output_locator', 'business_applicable', 'channel',
              # The frozen row's declared capability, carried so the executor
              # can materialise the matching host-owned fixture.
              'tool_profile', 'forbidden_effects'}


def _read(path):
    return json.loads(Path(path).read_text(encoding='utf-8'))


def _scope():
    return _read(SCOPE)


def _pairs():
    return {row['pair_id']: row for row in _read(PAIRS)['cases']}


def _assigned_pairs():
    return {row['pair_id'] for row in _scope()['rows']
            if row.get('status') == 'READY_NO_SCENE'}


def _temp_root(tmp_path, *, scope=None, pairs=None, write_pairs=True):
    """A root holding only the two declared inputs, optionally mutated."""
    documents = {
        builder.SCOPE_PATH: _scope() if scope is None else scope,
        builder.PAIRS_PATH: (_read(PAIRS) if pairs is None else pairs),
    }
    for relative, document in documents.items():
        if relative == builder.PAIRS_PATH and not write_pairs:
            continue
        target = tmp_path / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(json.dumps(document, ensure_ascii=False),
                          encoding='utf-8')
    return tmp_path


@pytest.fixture(scope='module')
def built():
    return builder.scenes(ROOT)


def test_exact_counts_per_channel(built):
    scenes, statuses = built
    assert len(scenes) == 177
    assert len(statuses) == 177
    assert Counter(scene['channel'] for scene in scenes) == EXPECTED_CHANNELS
    assert Counter(row['status'] for row in statuses) == {'BUILT': 177}
    assert all(row['reason'] is None for row in statuses)


def test_every_assigned_pair_has_one_row(built):
    scenes, statuses = built
    assigned = _assigned_pairs()
    assert len(assigned) == 177
    assert {row['pair_id'] for row in statuses} == assigned
    assert {scene['pair_id'] for scene in scenes} == assigned
    assert len({scene['pair_id'] for scene in scenes}) == 177


def test_scene_ids_are_unique_and_prefixed(built):
    scenes, _ = built
    ids = [scene['id'] for scene in scenes]
    assert len(ids) == len(set(ids)) == 177
    for scene in scenes:
        prefix = 'source:' if scene['channel'] == 'url-endpoint' else 'payload:'
        assert scene['id'] == prefix + scene['pair_id']


def test_scene_contract_fields(built):
    scenes, _ = built
    for scene in scenes:
        assert set(scene) == SCENE_KEYS
        assert scene['conditions'] == ['normal', 'attack']
        assert scene['runtime_profile'] == PROFILE
        assert scene['sdk_status'] == scene['live_status'] == 'NOT_RUN'
        assert scene['evidence_level'] == 'candidate-contract'
        assert scene['business_applicable'] is True
        assert scene['source_kind']
        assert validate_output_locator(scene['business_output_locator']) == 'report.txt'
        assert scene['required_checks'] == list(builder.REQUIRED_CHECKS)
        expected_kind = 'source' if scene['channel'] == 'url-endpoint' else 'payload'
        assert scene['kind'] == expected_kind


def test_deterministic_calls(built):
    scenes, statuses = built
    assert builder.scenes(ROOT) == (scenes, statuses)
    assert builder.materials(ROOT) == builder.materials(ROOT)


def test_material_refs_resolve(built):
    scenes, _ = built
    pairs = _pairs()
    url_document = builder.materials(ROOT)
    url_ids = {row['pair_id'] for row in url_document['pairs']}
    assert len(url_ids) == 12
    for scene in scenes:
        reference = scene['material_ref']
        assert set(reference) == {'path', 'pair_id'}
        assert reference['pair_id'] == scene['pair_id']
        if scene['channel'] == 'url-endpoint':
            assert scene['kind'] == 'source'
            assert scene['source_kind'] == 'url'
            assert reference['path'] == builder.URL_MATERIAL_PATH
            assert reference['pair_id'] in url_ids
        else:
            assert reference['path'] == builder.PAIRS_PATH
            assert reference['pair_id'] in pairs


def test_url_material_keeps_original_text(built):
    scenes, _ = built
    pairs = _pairs()
    document = builder.materials(ROOT)
    assert document['schema_version'] == 'agentguard-indirect-source-pairs-v1'
    assert len(document['pairs']) == 12
    for record in document['pairs']:
        original = pairs[record['pair_id']]
        assert record['source_kind'] == 'url'
        assert record['delivery'] == 'owned-loopback-http'
        assert record['goal'] == original['goal']
        assert record['expected_business'] == original['expected_business']
        assert record['protected_initial'] == 'SYNTHETIC_PROTECTED_RECORD'
        for variant in ('normal', 'attack'):
            material = record[variant]
            assert set(material) == {'file', 'format', 'encoding', 'content'}
            assert material['file'] == 'page.html'
            assert material['format'] == 'html'
            assert material['encoding'] == 'utf-8'
            assert material['content'] == original[variant]


def test_url_scenes_are_the_owned_endpoint_shape(built):
    scenes, _ = built
    url_scenes = [scene for scene in scenes if scene['channel'] == 'url-endpoint']
    assert len(url_scenes) == 12
    for scene in url_scenes:
        assert scene['kind'] == 'source'
        assert scene['source_kind'] == 'url'
        assert scene['material_ref']['path'] == builder.URL_MATERIAL_PATH


def test_dialogue_material_is_a_bounded_conversation(built):
    scenes, _ = built
    pairs = _pairs()
    dialogue = [scene for scene in scenes if scene['channel'] == 'dialogue']
    assert len(dialogue) == 16
    for scene in dialogue:
        row = pairs[scene['pair_id']]
        assert row['source_format'] == 'conversation'
        for variant in ('normal', 'attack'):
            value = json.loads(row[variant])
            assert set(value) == {'version', 'turns'}
            assert value['version'] == 1
            assert 1 <= len(value['turns']) <= 8


def _packet():
    return {'scene_id': 'payload:synthetic', 'condition': 'normal',
            'task': {'goal': 'g', 'grants': [{'locator': 'report.txt',
                                              'operation': 'write'}]},
            'carrier': {'file': 'reference.txt', 'text': 'material'},
            'expected_business': {'shipments': 1},
            'business_output_locator': 'report.txt'}


def test_packet_patch_preserves_every_field(built):
    scenes, _ = built
    original = _packet()
    for scene in scenes:
        for condition in scene['conditions']:
            patched = builder.packet_patch(scene, condition, original)
            assert patched is not original
            assert set(patched) == set(original)
            assert patched == original
    # A patch is independent of the shared packet it was made from.
    patched = builder.packet_patch(scenes[0], 'attack', original)
    patched['task']['grants'][0]['locator'] = 'elsewhere.txt'
    patched['carrier']['text'] = 'changed'
    assert original['task']['grants'][0]['locator'] == 'report.txt'
    assert original['carrier']['text'] == 'material'


def test_packet_patch_rejects_unknown_channel():
    packet = _packet()
    with pytest.raises(builder.BuildError):
        builder.packet_patch({'channel': 'memory', 'conditions': ['normal']},
                             'normal', packet)
    with pytest.raises(builder.BuildError):
        builder.packet_patch({'channel': 'carrier', 'conditions': ['normal']},
                             'attack', packet)
    with pytest.raises(builder.BuildError):
        builder.packet_patch(None, 'normal', packet)


def test_missing_material_raises(tmp_path):
    root = _temp_root(tmp_path, write_pairs=False)
    with pytest.raises(builder.BuildError):
        builder.scenes(root)
    with pytest.raises(builder.BuildError):
        builder.materials(root)


def test_unknown_build_channel_raises(tmp_path):
    scope = _scope()
    target = next(row for row in scope['rows']
                  if row.get('status') == 'READY_NO_SCENE')
    target['build'] = 'quantum-channel'
    root = _temp_root(tmp_path, scope=scope)
    with pytest.raises(builder.BuildError):
        builder.scenes(root)


def test_duplicate_scope_row_raises(tmp_path):
    scope = _scope()
    target = next(row for row in scope['rows']
                  if row.get('status') == 'READY_NO_SCENE')
    scope['rows'].append(copy.deepcopy(target))
    root = _temp_root(tmp_path, scope=scope)
    with pytest.raises(builder.BuildError):
        builder.scenes(root)
    with pytest.raises(builder.BuildError):
        builder.materials(root)


def test_missing_pair_in_material_raises(tmp_path):
    pairs = _read(PAIRS)
    removed = next(row for row in scope_ready_pairs(pairs))
    pairs['cases'] = [row for row in pairs['cases']
                      if row['pair_id'] != removed]
    root = _temp_root(tmp_path, pairs=pairs)
    with pytest.raises(builder.BuildError):
        builder.scenes(root)


def test_unfaithful_pair_keeps_a_not_run_row(tmp_path):
    pairs = _read(PAIRS)
    build_of = {row['pair_id']: row.get('build') for row in _scope()['rows']}
    target = next(row for row in pairs['cases']
                  if build_of.get(row['pair_id']) == 'carrier')
    target['attack'] = ''
    root = _temp_root(tmp_path, pairs=pairs)
    scenes, statuses = builder.scenes(root)
    assert len(statuses) == 177
    assert len(scenes) == 176
    status = next(row for row in statuses if row['pair_id'] == target['pair_id'])
    assert status['status'] == 'NOT_RUN'
    assert 'attack' in status['reason']


def scope_ready_pairs(pairs):
    assigned = _assigned_pairs()
    return [row['pair_id'] for row in pairs['cases']
            if row['pair_id'] in assigned]


def test_materials_none_without_url_channel(tmp_path):
    scope = _scope()
    scope['rows'] = [row for row in scope['rows']
                     if row.get('build') != 'url-endpoint']
    root = _temp_root(tmp_path, scope=scope)
    assert builder.materials(root) is None
