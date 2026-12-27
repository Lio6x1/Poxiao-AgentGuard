"""Check the portable projection without accessing any raw run."""
import csv
from pathlib import Path

from agentguard.infrastructure.resources import resource_path
from judge_ui import v10_presentation as public
from scripts.build_public_timeline import project

ROOT = Path(__file__).resolve().parents[1]


def test_projection_only_exports_public_fields():
    events = [
        dict(sequence=1,type='source_input',uri='sample'),
        dict(sequence=2,type='tool_proposal',request_id='opaque',tool='fs.read',arguments='sample'),
        dict(sequence=4,type='tool_decision',request_id='opaque',decision='ask',reasons=['sample']),
        dict(sequence=5,type='tool_proposal',request_id='other',tool='unlisted'),
        dict(sequence=6,type='tool_return',request_id='other',result='sample'),
    ]
    assert project(events) == [[2,'propose','fs.read','',1],[4,'decision','fs.read','ask',1],
                               [5,'propose','','',2],[6,'return','','',2]]


def test_projection_matches_published_rows_and_coverage():
    rows = public.published_records(ROOT)['rows']
    stats = {}
    for row in rows:
        group = tuple(row[k] for k in public._EVENT_FIELDS[:4])
        totals = stats.setdefault(group, [0]*5)
        events = public.event_timeline(ROOT, row)
        assert bool(events) == row['trace_verified']
        assert all(a['seq'] < b['seq'] for a,b in zip(events,events[1:]))
        assert all(set(e)=={'phase','kind','seq','request','tool','status'} for e in events)
        totals[0] += 1
        totals[1] += bool(events)
        totals[2] += any(e['kind']=='工具派发' for e in events)
        totals[3] += len(events)
        totals[4] += not events
        if row['display']=='宿主未派发':
            assert any(e['kind']=='工具判定' for e in events)
            assert not any(e['kind']=='工具派发' for e in events)
    path = resource_path(ROOT, 'data/evidence/evaluations/v10-timeline/coverage.csv')
    with path.open(encoding='utf-8-sig',newline='') as f:
        reader = csv.reader(f)
        next(reader)
        assert stats == {tuple(r[:4]):list(map(int,r[4:])) for r in reader}
    assert list(map(sum,zip(*stats.values()))) == [3310,3306,3298,56646,4]


def test_unmatched_or_modified_projection_has_no_timeline(tmp_path):
    row = public.trace_record(ROOT, {})['record']
    assert public.event_timeline(ROOT,row)
    for field in public._EVENT_FIELDS:
        assert not public.event_timeline(ROOT,dict(row,**{field:'mismatch'}))
    assert not public.event_timeline(ROOT,dict(row,trace_verified=False))
    path = tmp_path/public._EVENT_FILE
    path.parent.mkdir(parents=True)
    path.write_bytes(b'{"untrusted":true}')
    assert not public.event_timeline(tmp_path,row)

