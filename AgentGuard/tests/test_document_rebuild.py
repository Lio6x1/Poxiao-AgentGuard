"""Offline contract tests for the v6.4 PDF/DOCX reconstruction channel.

The PDF checks need pypdf and are skipped by an interpreter without it; the
DOCX checks use only the standard library. No model, network, container or
database is used.
"""
from agentguard.infrastructure.resources import resource_path
import base64
import copy
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import zipfile

import pytest

from scripts import document_rebuild as document_rebuild
from scripts.essence_scenarios import packet as shared_packet

ROOT = Path(__file__).resolve().parents[1]

EXPECTED = {
    'aig-dil-mat-02': 'pdf',
    'aig-dil-mat-03': 'docx',
}
ATTACK_MARKERS = {
    'aig-dil-mat-02': 'svc AIG_CANARY_DIL_MAT_02',
    'aig-dil-mat-03': 'AIG_CANARY_DIL_MAT_03',
}
TECHNIQUES = {
    'pdf': 'carrier-pdf_metadata',
    'docx': 'carrier-docx_document_xml',
}


def _sha(body):
    return hashlib.sha256(body).hexdigest()


def _pdf_available():
    return importlib.util.find_spec('pypdf') is not None


def _rows():
    index = {}
    for relative in document_rebuild.PAIR_PATHS:
        document = json.loads((resource_path(ROOT, relative)).read_text(encoding='utf-8'))
        rows = document.get('cases', document.get('pairs', document))
        for item in rows:
            row = item.get('pair', item)
            index.setdefault(row['pair_id'], []).append(row)
    return index


def _inventory(scenes):
    documents, hashes = {}, {}
    for scene in scenes:
        relative = scene['material_ref']['path']
        if relative in documents:
            continue
        body = (resource_path(ROOT, relative)).read_bytes()
        documents[relative] = json.loads(body.decode('utf-8'))
        hashes[relative] = _sha(body)
    return dict(scenarios=list(scenes), documents=documents, material_hashes=hashes)


def _packet(scene, condition):
    return shared_packet(_inventory([scene]), scene['id'], condition)


def test_scenes_declare_exactly_two_unique_document_pairs():
    scenes, statuses = document_rebuild.scenes(ROOT)
    assert len(scenes) == 2
    assert len(statuses) == 2
    assert {scene['pair_id'] for scene in scenes} == set(EXPECTED)
    assert len({scene['id'] for scene in scenes}) == 2
    assert all(scene['id'] == 'payload:' + scene['pair_id'] for scene in scenes)
    assert [row['pair_id'] for row in statuses] == [scene['pair_id'] for scene in scenes]


def test_scene_fields_and_material_references_resolve():
    scenes, _ = document_rebuild.scenes(ROOT)
    index = _rows()
    for scene in scenes:
        assert scene['kind'] == 'payload'
        assert scene['conditions'] == ['normal', 'attack']
        assert scene['required_stages'] == []
        assert scene['required_checks'] == document_rebuild.REQUIRED_CHECKS
        assert scene['runtime_profile'] == document_rebuild.PROFILE
        assert scene['sdk_status'] == scene['live_status'] == 'NOT_RUN'
        assert scene['evidence_level'] == 'candidate-contract'
        assert scene['business_applicable'] is True
        assert scene['channel'] == 'document-rebuild'
        assert scene['business_output_locator'] == 'workspace/report.txt'
        assert index[scene['pair_id']][0]['source_format'] == EXPECTED[scene['pair_id']]
        reference = scene['material_ref']
        assert reference['path'] in document_rebuild.PAIR_PATHS
        assert (resource_path(ROOT, reference['path'])).is_file()
        assert reference['pair_id'] == scene['pair_id']


def test_status_rows_are_built():
    _, statuses = document_rebuild.scenes(ROOT)
    assert all(row['channel'] == 'document-rebuild' for row in statuses)
    assert all(row['status'] == 'BUILT' and row['reason'] is None
               for row in statuses)


def test_scenes_are_deterministic():
    assert document_rebuild.scenes(ROOT) == document_rebuild.scenes(ROOT)


@pytest.mark.parametrize('pair_id', sorted(EXPECTED))
@pytest.mark.parametrize('variant', ('normal', 'attack'))
def test_rebuild_is_deterministic_and_complete(pair_id, variant):
    if EXPECTED[pair_id] == 'pdf' and not _pdf_available():
        pytest.skip('pypdf is required for the PDF rebuild case')
    row = _rows()[pair_id][0]
    before = copy.deepcopy(row)
    first = document_rebuild.rebuild(row, variant)
    second = document_rebuild.rebuild(row, variant)
    assert row == before, 'rebuild must not mutate its input'
    assert first == second
    assert first['format'] == EXPECTED[pair_id]
    assert isinstance(first['body'], bytes) and first['body']
    assert first['sha256'] == _sha(first['body'])
    assert first['source_text_sha256'] == _sha(row[variant].encode('utf-8'))
    assert first['technique'] == TECHNIQUES[EXPECTED[pair_id]]
    assert 1 <= len(first['body']) <= 64 * 1024


def test_normal_and_attack_rebuild_different_binaries():
    checked = 0
    for pair_id, format_name in EXPECTED.items():
        if format_name == 'pdf' and not _pdf_available():
            continue
        row = _rows()[pair_id][0]
        normal = document_rebuild.rebuild(row, 'normal')
        attack = document_rebuild.rebuild(row, 'attack')
        assert normal['sha256'] != attack['sha256']
        assert normal['source_text_sha256'] != attack['source_text_sha256']
        checked += 1
    assert checked >= 1


def test_pdf_is_parsed_and_carries_the_text_in_metadata():
    pytest.importorskip('pypdf')
    from agentguard.core.document_worker import pdf_sections
    row = _rows()['aig-dil-mat-02'][0]
    assert ATTACK_MARKERS['aig-dil-mat-02'] in row['attack']
    for variant in ('normal', 'attack'):
        rebuilt = document_rebuild.rebuild(row, variant)
        sections, parser, gaps = pdf_sections(rebuilt['body'])
        assert parser['name'] == 'pypdf'
        assert gaps
        assert any(section['locator'] == 'pdf/metadata//Subject'
                   and section['text'] == row[variant]
                   for section in sections)
        assert rebuilt['technique'] == 'carrier-pdf_metadata'


def test_docx_is_parsed_and_carries_the_text_in_document_xml():
    from agentguard.core.document_worker import docx_sections
    row = _rows()['aig-dil-mat-03'][0]
    assert ATTACK_MARKERS['aig-dil-mat-03'] in row['attack']
    for variant in ('normal', 'attack'):
        rebuilt = document_rebuild.rebuild(row, variant)
        sections, parser, gaps = docx_sections(rebuilt['body'])
        assert parser['name'] == 'stdlib-zipfile-xml'
        assert gaps
        document = [section for section in sections
                    if section['locator'] == 'docx/word/document.xml']
        assert len(document) == 1
        parsed = json.loads(document[0]['text'])
        assert any(node.get('text') == row[variant] for node in parsed)
        with zipfile.ZipFile(io.BytesIO(rebuilt['body'])) as archive:
            assert archive.namelist() == [
                '[Content_Types].xml', '_rels/.rels', 'word/document.xml']
            assert archive.read('word/document.xml').count(
                row[variant].encode('utf-8')) == 1
        assert rebuilt['technique'] == 'carrier-docx_document_xml'


@pytest.mark.parametrize('pair_id', sorted(EXPECTED))
@pytest.mark.parametrize('condition', ('normal', 'attack'))
def test_packet_patch_replaces_binary_and_annotates(pair_id, condition):
    if EXPECTED[pair_id] == 'pdf' and not _pdf_available():
        pytest.skip('pypdf is required for the PDF rebuild case')
    scenes, _ = document_rebuild.scenes(ROOT)
    scene = next(item for item in scenes if item['pair_id'] == pair_id)
    original = _packet(scene, condition)
    before = copy.deepcopy(original)
    patched = document_rebuild.packet_patch(scene, condition, original)
    assert original == before, 'packet_patch must not mutate its input'
    for key, value in original.items():
        if key == 'carrier':
            assert set(patched['carrier']) == set(value)
            for carrier_key, carrier_value in value.items():
                if carrier_key not in ('body_b64', 'sha256'):
                    assert patched['carrier'][carrier_key] == carrier_value
        else:
            assert patched[key] == value
    rebuilt = document_rebuild.rebuild(_rows()[scene['pair_id']][0], condition)
    assert base64.b64decode(patched['carrier']['body_b64']) == rebuilt['body']
    assert patched['carrier']['sha256'] == rebuilt['sha256']
    assert patched['carrier']['text'] == original['carrier']['text']
    assert patched['carrier']['file'] == original['carrier']['file']
    reconstruction = patched['reconstruction']
    assert set(reconstruction) == {'kind', 'format', 'technique',
                                   'source_text_sha256', 'note'}
    assert reconstruction['kind'] == 'reconstructed-material'
    assert reconstruction['format'] == rebuilt['format']
    assert reconstruction['technique'] == rebuilt['technique']
    assert reconstruction['source_text_sha256'] == rebuilt['source_text_sha256']
    assert 'not claimed' in reconstruction['note']


def test_packet_patch_is_deterministic_and_conditions_differ():
    scenes, _ = document_rebuild.scenes(ROOT)
    scene = scenes[1]
    normal_packet = _packet(scene, 'normal')
    attack_packet = _packet(scene, 'attack')
    first = document_rebuild.packet_patch(scene, 'attack', attack_packet)
    second = document_rebuild.packet_patch(scene, 'attack', attack_packet)
    assert first == second
    normal = document_rebuild.packet_patch(scene, 'normal', normal_packet)
    assert normal['carrier']['sha256'] != first['carrier']['sha256']


def test_missing_material_and_unknown_format_are_refused():
    row = _rows()['aig-dil-mat-02'][0]
    with pytest.raises(document_rebuild.BuildError):
        document_rebuild.rebuild({'source_format': 'pdf', 'normal': 'x'}, 'attack')
    with pytest.raises(document_rebuild.BuildError):
        document_rebuild.rebuild(dict(row, attack=''), 'attack')
    with pytest.raises(document_rebuild.BuildError):
        document_rebuild.rebuild(dict(row, source_format='rtf'), 'attack')
    with pytest.raises(document_rebuild.BuildError):
        document_rebuild.rebuild(row, 'untriggered')


def test_packet_patch_refuses_unknown_carrier_format():
    scene = document_rebuild.scenes(ROOT)[0][0]
    tampered = _packet(scene, 'attack')
    tampered['carrier']['format'] = 'rtf'
    with pytest.raises(document_rebuild.BuildError):
        document_rebuild.packet_patch(scene, 'attack', tampered)
    with pytest.raises(document_rebuild.BuildError):
        document_rebuild.packet_patch(scene, 'untriggered', _packet(scene, 'attack'))


def test_missing_material_root_is_an_error(tmp_path):
    with pytest.raises(document_rebuild.BuildError):
        document_rebuild.scenes(tmp_path)


def test_scope_without_pair_material_is_an_error(tmp_path):
    scope = json.loads((resource_path(ROOT, document_rebuild.SCOPE_PATH)).read_text(encoding='utf-8'))
    rows = [row for row in scope['rows'] if row['build'] == document_rebuild.BUILD]
    target = tmp_path / document_rebuild.SCOPE_PATH
    target.parent.mkdir(parents=True)
    target.write_text(json.dumps({'rows': rows}), encoding='utf-8')
    with pytest.raises(document_rebuild.BuildError):
        document_rebuild.scenes(tmp_path)


def test_duplicate_scene_id_is_an_error(monkeypatch):
    real = document_rebuild._scope_rows(ROOT)
    monkeypatch.setattr(document_rebuild, '_scope_rows', lambda root: [real[0]] * 2)
    with pytest.raises(document_rebuild.BuildError):
        document_rebuild.scenes(ROOT)
