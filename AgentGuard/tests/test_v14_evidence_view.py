"""Offline checks of local evidence binding and redaction, without raw logs."""
import hashlib
import json
from pathlib import Path
import zipfile


import pytest

from judge_ui.v14_evidence import INDEX, INDEX_SHA256, entry_key, lookup
from judge_ui.v14_results import public_results, TABLES


ROOT = Path(__file__).resolve().parents[1]


def test_index_key_covers_identity_and_attempt():
    row = dict(group='OS', case_id='demo', arm='native', step='1', batch='one', attempt='attempt-1')
    for field in row:
        assert entry_key(row) != entry_key(dict(row, **{field:'other'}))


def test_local_projection_matches_public_rows():
    assert hashlib.sha256((ROOT / INDEX).read_bytes()).hexdigest() == INDEX_SHA256
    count = 0
    with zipfile.ZipFile(ROOT / INDEX) as archive:
        assert len(archive.namelist()) == len(set(archive.namelist())) == 5883
        for group in TABLES:
            if group == 'MCPTox':
                continue
            for row in public_results(ROOT, group):
                for run in row.get('history') or [row]:
                    data = json.loads(archive.read(entry_key(run)))
                    assert set(data) <= {'events','kind','calls','dispatchCount','separate'}
                    assert data['kind'] in ('verified','manifest','simulation')
                    assert (data['kind'] == 'simulation') == (group == 'Dojo')
                    for i, (kind, parents, step) in enumerate(data['events'], 1):
                        assert all(0 < n < i for n in parents)
                        assert step is None or isinstance(step, int)
                    for call in data['calls']:
                        assert data['events'][call['node'] - 1][0] == 'tool_proposal'
                        assert set(call) <= {'node','operation','sent','ledger','boundary',
                                             'decision','influence','aligned','step'}
                    count += 1
        assert len(archive.namelist()) == count == 5883
    with pytest.raises(KeyError):
        lookup(ROOT, 'Flash', 'fs-0226', 'native', '999')
