"""Lossless private evidence parts keep existing per-file and total bounds."""
import copy
import json

import pytest

from agentguard.core.api_capacity import capacity_scope
from agentguard.core import reconciliation as module
from tests import test_reconciliation as fixtures


@pytest.fixture
def lab():
    case = fixtures.ReconciliationTests('runTest')
    case.setUp()
    try: yield case
    finally: case.doCleanups()


def encoded(lab):
    body = {'text': '公共合成证据' * 50000}
    original = dict(version=2, source_bundle=body, history_source_bundle=body, call_history=[])
    raw, files = module.EffectReconciler._encode_marker(original)
    assert files and all(len(part) <= 256 * 1024 for part in files.values())
    for name, part in files.items(): lab.reconciler._write_private(lab.control / name, part)
    return original, json.loads(raw), dict(evidence_names=sorted(files))


def test_large_private_fields_roundtrip_without_increasing_any_file_limit(lab):
    with capacity_scope('provider-v1'):
        original, marker, row = encoded(lab)
        assert marker['version'] == 4
        assert marker['evidence_refs']['source_bundle'] == marker['evidence_refs']['history_source_bundle']
        restored = lab.reconciler._expand_marker(marker, row)
        assert restored == dict(original, version=4)
        assert len(row['evidence_names']) > 3
        lab.reconciler._inventory({'synthetic': dict(row,
            marker_name=row['evidence_names'][0], state='pending')})


@pytest.mark.parametrize('damage', ['reorder', 'missing', 'body', 'declared-size'])
def test_chunk_loss_tampering_and_reordering_cannot_become_complete_evidence(lab, damage):
    with capacity_scope('provider-v1'):
        _, marker, row = encoded(lab)
        marker = copy.deepcopy(marker)
        ref = marker['evidence_refs']['source_bundle']
        if damage == 'reorder': ref['parts'].reverse()
        elif damage == 'declared-size': ref['bytes'] = 16 * 1024 ** 2 + 1
        else:
            path = lab.control / ref['parts'][0]['name']
            if damage == 'missing': path.unlink()
            else: path.write_bytes(b'changed')
        with pytest.raises((ValueError, OSError)):
            lab.reconciler._expand_marker(marker, row)
