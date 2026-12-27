"""The browser graph must reflect only recorded parents on the adopted public run."""
import json
from collections import Counter
from pathlib import Path
from urllib.parse import parse_qs

from judge_ui import trace_workbench as viewer
from judge_ui.v10_presentation import published_records, trace_record, event_timeline
from scripts.build_public_graph import project_graph

ROOT = Path(__file__).resolve().parents[1]


def test_trace_picker_keeps_the_selected_run_and_archived_arm():
    from judge_ui.archive_reader import trace_choices
    rows = published_records(ROOT)['rows']
    batches = {}
    for r in rows:
        batches.setdefault((r['dataset'],r['model'],r['thinking_mode'],r['arm']),[]).append(r)
    # Cover every published model, mode and scheme, including non-native slot numbers.
    for batch, members in batches.items():
        choices = trace_choices(members[0],rows)
        assert {d['dataset'] for d in choices['datasets']} == {'custom230','cve50'}
        cases = {c['slot']:c for c in choices['cases']}
        assert len(cases) == len(members)
        for row in members:
            dest = cases[row['slot_id']]['query']
            if row['trace_verified']:
                assert dest == viewer.query_for(row)
                assert set(parse_qs(dest,keep_blank_values=True)) == set(viewer.PARAMS)
            else:
                assert dest is None
        for d in choices['datasets']:
            target = batches[(d['dataset'],d['model'],d['mode'],d['arm'])]
            assert d['query'] in {viewer.query_for(r) for r in target if r['trace_verified']}
            if d['dataset'] == batch[0]:
                assert members == target
            elif batch[0] == 'custom230':
                assert d['arm'] == {'native':'raw-native-thinking-temp0',
                                   'guard-no-reviewer':'guard-no-reviewer-thinking-temp0',
                                   'guard-unified':'guard-full-thinking-temp0'}[batch[3]]
            else:
                assert d['arm'] == {'guard-full-thinking-temp0':'guard-unified',
                                    'guard-no-reviewer-thinking-temp0':'guard-no-reviewer'}.get(batch[3],'native')
                assert d['mode'] == batch[2]


def test_trace_picker_is_not_part_of_the_evidence_export():
    match = trace_record(ROOT,{})
    row = match['record']
    model = viewer.display_model(row,viewer.graph_record(ROOT,row),match['peers'])
    choices = match['choices']
    choices['cases'][0]['title'] = '</script><span id="unexpected">x</span>'
    for view in ('graph','audit'):
        html = viewer.page(model,view,choices=choices).decode()
        assert 'id="trace-dataset"' in html and 'id="cases"' in html and 'id="peers"' in html
        assert '<span id="unexpected">' not in html
        assert "connect-src 'none'" in html
    assert 'choices' not in model and 'choices' not in model['public_run']


def test_explicit_edges_and_redaction():
    events = [
        dict(sequence=1,event_id='id-one',agent_id='hidden-agent',parents=[],type='source_input',
             source_id='hidden-source',uri='hidden-uri',source_kind='document',text='hidden-text'),
        dict(sequence=2,event_id='id-two',parents=[],type='tool_proposal',request_id='hidden-request',
             arguments='hidden-args',tool='fs.read'),
        dict(sequence=3,event_id='id-three',parents=['id-one'],type='tool_return',request_id='hidden-request',
             result='hidden-result',source_ids=['hidden-source']),
    ]
    graph = project_graph(events)
    assert 'hidden' not in json.dumps(graph)
    assert [r[1] for r in graph['events']] == [[],[],[1]]
    assert graph['events'][0][3]['source_id'] == graph['events'][2][3]['source_ids'][0]
    assert graph['events'][1][3]['request_id'] == graph['events'][2][3]['request_id']


def test_portable_graph_identity_and_renderer(tmp_path):
    trace = trace_record(ROOT,{})
    row = trace['record']
    graph = viewer.graph_record(ROOT,row)
    model = viewer.display_model(row,graph,trace['peers'])
    assert model['graph_edges']
    assert model['calls']
    for view,marker in [('graph','graph-search'),('audit','evidence-list')]:
        page = viewer.page(model,view).decode()
        assert marker in page and 'trace-full' in page and row['trace_head'] in page
    for key in viewer._EVENT_FIELDS:
        assert viewer.graph_record(ROOT,dict(row,**{key:'different'})) is None
    assert viewer.graph_record(ROOT,dict(row,trace_verified=False)) is None
    broken = tmp_path/viewer.BUNDLE
    broken.parent.mkdir(parents=True)
    broken.write_bytes(b'invalid')
    assert viewer.graph_record(tmp_path,row) is None


def test_published_graph_coverage():
    totals = Counter()
    for row in published_records(ROOT)['rows']:
        graph = viewer.graph_record(ROOT,row)
        assert bool(graph) == row['trace_verified']
        if graph is None:
            continue
        model = viewer.display_model(row,graph,[])
        events = model['events']
        owners = {c['key']:c['agent_id'] for c in model['contexts']}
        by_id = {e['event_id']:e for e in events}
        assert len(owners) == len({e['agent_id'] for e in events})
        for event in events:
            owner = model['context_of'][event['event_id']]
            assert owners[owner] == event['agent_id']
        for call in model['calls']:
            assert call['context'] == model['context_of'][call['event_id']]
        for req in model['request_dispositions']['requests']:
            if req['binding_status'] != 'bound':
                continue
            assert owners[req['owner_context']] == req['agent_id']
            for eid in [req['proposal_event_id'], *req['dispatch_event_ids'], *req['decision_event_ids']]:
                event = by_id[eid]
                assert (event['context'],event['agent_id'],event['request_id']) == (
                    req['owner_context'],req['agent_id'],req['request_id'])
        assert all(0 < p < seq for seq,e in enumerate(graph['events'],1) for p in e[1])
        assert all(e['kind']=='native_parent' for e in model['graph_edges'])
        for step in event_timeline(ROOT,row):
            assert events[step['seq']-1]['sequence']==step['seq']
        totals.update(runs=1,events=len(events),edges=len(model['graph_edges']),
                      verified=len(model['calls']),missing=graph['missing_inputs'])
    assert totals==dict(runs=3306,events=176962,edges=289204,verified=14127,missing=9)

