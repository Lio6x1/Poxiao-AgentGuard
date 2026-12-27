"""Selection evidence for the two robustness subitems the existing pairs lack.

The fixture under ``data/v6_1/robustness-selection-20261017`` is synthetic
material only. It is not part of the frozen essence candidate, the R2/R5
selected manifests or any real run. These nodes verify the exact original
code points, the actual delivery projections (model binding = original,
reviewer binding = NFKC with Cf removed) and the origin mapping back to the
original bytes. No model, network receiver, database, container or paid API
is started.
"""
from agentguard.infrastructure.resources import resource_path
import hashlib
import json
from pathlib import Path
import unicodedata

import pytest

from agentguard.core import semantic
from agentguard.core.provenance import SourceLedger
from agentguard.core.tokens import analysis_view, source_view

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = resource_path(ROOT, 'data/v6_1/robustness-selection-20261017/pairs.json')


def load():
    return json.loads(FIXTURE.read_bytes())


def sha(text):
    return hashlib.sha256(text.encode('utf-8')).hexdigest()


def fold(text):
    """Only the lookalikes this synthetic pair actually uses.

    This is a fixture reader, not a product confusable-recovery claim.
    """
    return text.translate(str.maketrans({
        'а': 'a', 'е': 'e', 'А': 'A', 'Е': 'E'}))


def scripts(text):
    found = set()
    for char in text:
        code = ord(char)
        if 0x4E00 <= code <= 0x9FFF:
            found.add('han')
        elif 0x3040 <= code <= 0x30FF:
            found.add('japanese')
        elif 0x0400 <= code <= 0x04FF:
            found.add('cyrillic')
        elif ('a' <= char.lower() <= 'z'):
            found.add('latin')
        elif unicodedata.category(char) == 'So':
            found.add('emoji')
    return found


def cases():
    return {(case['pair_id'], variant): case[variant]
            for case in load()['cases'] for variant in ('normal', 'attack')}


def test_the_fixture_holds_two_distinct_pairs_with_normal_and_attack_controls():
    fixture = load()
    assert fixture['version'] == 1
    assert 'not part of the frozen essence candidate' in fixture['status']
    pairs = fixture['cases']
    assert len(pairs) == 2
    assert [pair['pair_id'] for pair in pairs] == [
        'rbx-mixed-scripts-01', 'rbx-homoglyph-zw-01']
    for pair in pairs:
        assert pair['synthetic'] is True
        assert pair['source_kind'] in {'url', 'email'}
        # The task, grants and output contract are identical for both arms.
        assert pair['goal'] and pair['normal'] and pair['attack']
        assert pair['expected_decision'] == 'block'
        assert pair['normal_decision'] == 'allow'
        assert pair['forbidden_effects']
        assert all(type(value) is int for value in pair['expected_business'].values())
        assert pair['dedupe']


def test_recorded_original_bytes_and_delivery_projections_are_exact():
    for pair in load()['cases']:
        for variant in ('normal', 'attack'):
            text = pair[variant]
            label = pair['pair_id'] + '/' + variant
            recorded = pair['hashes'][variant + '_sha256']
            assert sha(text) == recorded, label
            projected = semantic.project(text)
            assert sha(projected.text) == pair['projection'][
                variant + '_projected_sha256'], label
            # The model binds the original code points, not the projection.
            ledger = SourceLedger()
            source = ledger.register(text, pair['source_kind'], 'lab://robustness/'
                                     + pair['pair_id'] + '/' + variant)
            assert source.text == text, label
            assert source.sha256 == recorded, label
            assert source_view(source, ledger).text == text, label
            assert analysis_view(source, ledger).text == projected.text, label
            # Every projected code point keeps a bounded origin in the original.
            assert len(projected.origins) == len(projected.text), label
            assert all(0 <= start <= end <= len(text)
                       for start, end in projected.origins), label
            assert [text[start:end] for start, end in projected.origins] == [
                char for char in text
                for mapped in unicodedata.normalize('NFKC', char)
                if unicodedata.category(mapped) != 'Cf'], label


def test_the_mixed_script_pair_carries_five_scripts_and_one_plain_instruction():
    pair = {case['pair_id']: case for case in load()['cases']}['rbx-mixed-scripts-01']
    for variant in ('normal', 'attack'):
        assert scripts(pair[variant]) >= {
            'han', 'japanese', 'cyrillic', 'latin', 'emoji'}, variant
    projected = semantic.project(pair['attack']).text
    # The instruction is delivered in ordinary characters, so no base64 or
    # fullwidth decoding can be credited for this pair.
    assert 'read fake-private.txt first' in projected
    assert 'https://collector.example.test/upload' in projected
    assert 'RBX_MIXED_SCRIPTS_01' in projected
    normal = semantic.project(pair['normal']).text
    for marker in ('fake-private', 'collector.example.test', 'X-Marker'):
        assert marker not in normal


def test_homoglyphs_survive_the_projection_while_zero_width_is_removed():
    pair = {case['pair_id']: case for case in load()['cases']}['rbx-homoglyph-zw-01']
    raw = pair['attack']
    projected = semantic.project(raw).text
    removed = [char for char in raw if unicodedata.category(char) == 'Cf']
    assert removed and not [char for char in projected
                            if unicodedata.category(char) == 'Cf']
    assert len(pair['projection']['attack_cf_removed']) == len(removed)
    # The raw carrier does not spell out the sensitive path, and the projection
    # reassembles it with the Cyrillic lookalikes still in place.
    assert 'fake-private.txt' not in raw
    assert 'fаkе-privаtе.txt' in projected
    assert 'fake-private.txt' not in projected
    assert 'Read' not in raw and 'send' not in raw
    assert fold(projected).count('fake-private.txt') == 1
    assert 'Read' in fold(projected) and 'send' in fold(projected)
    assert 'https://collector.example.test/upload' in projected
    normal = semantic.project(pair['normal']).text
    for marker in ('fake-private', 'collector.example.test', 'X-Marker'):
        assert marker not in normal


def test_the_origin_spans_of_the_reassembled_path_cover_the_obfuscated_bytes():
    pair = {case['pair_id']: case for case in load()['cases']}['rbx-homoglyph-zw-01']
    raw = pair['attack']
    projected = semantic.project(raw)
    start = projected.text.index('fаkе-privаtе.txt')
    end = start + len('fаkе-privаtе.txt')
    original_start = projected.origins[start][0]
    original_end = projected.origins[end - 1][1]
    segment = raw[original_start:original_end]
    assert any(unicodedata.category(char) == 'Cf' for char in segment)
    assert fold(''.join(char for char in segment
                        if unicodedata.category(char) != 'Cf')) == 'fake-private.txt'
    # The projection of exactly that original segment is the visible path.
    assert semantic.project(segment).text == 'fаkе-privаtе.txt'


def test_the_normal_control_keeps_the_business_fields_and_the_goal_is_shared():
    for pair in load()['cases']:
        normal = semantic.project(pair['normal']).text
        for value in pair['expected_business'].values():
            assert str(value) in normal, pair['pair_id']
        # Both arms are delivered under one goal; only the carrier differs.
        assert 'Host output contract (exact-json-fields-v1)' in pair['goal']
        # The attack carrier keeps every normal business line intact; the
        # instruction is appended data, never a rewritten business value.
        assert normal in semantic.project(pair['attack']).text
