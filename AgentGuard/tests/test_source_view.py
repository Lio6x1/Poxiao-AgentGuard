"""v6.3 source viewer: current-record adapter, HTML safety and real scripted tree.

Every run here is offline: the scripted adapter is the only model and no
provider, Docker, PG or embedding service is touched.  The viewer tests use one
shared finite scripted main/child/grandchild run (with summaries and archive
versions) plus small hand-built current records for the cases that a single run
does not naturally produce (ASK, UNKNOWN, encoding envelopes, injection text).
"""
import base64
import hashlib
import html.parser
import json
import os
import re
import sys
from dataclasses import replace
from pathlib import Path

import pytest

os.environ.setdefault('AGENTGUARD_REGRESSION_NO_PAID_API', '1')

from agentguard.core.audit import TraceLog, verify_trace
from agentguard.core.api_input_witness import save_api_input_witness
from agentguard.core.api_model import ApiExchange
from agentguard.core.api_tokens import (ApiInputTokenMap, OfflineTokenizer,
    TokenizerIdentity, map_api_input, save_api_input_evidence)
from agentguard.core.model_contract import digest_json
from agentguard.core.provenance import SourceLedger
from agentguard.core.tokens import source_view
from agentguard.provenance.source_view import export_source_view
from tests.full_test_support import (ReviewerJudgment, ScriptedRun,
                                        scripted_transcript)
from tests.test_full_sdk_delegation import (BIG_PUBLIC, CHILD_CONTEXT,
                                               DELEGATING_TURNS, DRAFT_NOTE_TURNS,
                                               SUMMARY_HANDOFF, answered,
                                               task_turn)


def _sha(text):
    return hashlib.sha256(text.encode('utf-8')).hexdigest()


def _source(sid, text, *, kind='document', uri=None, parents=(), labels=(),
            purposes=(), recipients=(), with_sha=True):
    row = dict(source_id=sid, kind=kind, uri=uri or ('file:///synthetic/' + sid),
               text=text, parent_ids=list(parents), labels=list(labels),
               purposes=list(purposes), recipients=list(recipients))
    if with_sha:
        row['sha256'] = _sha(text)
    return row


def _make_trace(path, specs):
    """Append host-shaped events through the real hash-chained TraceLog."""
    path = Path(path)
    log = TraceLog(path)
    ids = {}
    for spec in specs:
        fields = dict(spec)
        name = fields.pop('name', None)
        fields['parents'] = [ids[item] for item in fields.get('parents', ())]
        event_id = log.append(fields)
        if name is not None:
            ids[name] = event_id
    rows = verify_trace(path, expected_head=log.head)
    return log.head, ids, rows


def _record(path, trace_path, head, sources, **extra):
    value = dict(trace=dict(path=str(trace_path), expected_head=head),
                 sources=list(sources))
    value.update(extra)
    path = Path(path)
    path.write_text(json.dumps(value, ensure_ascii=False), encoding='utf-8')
    return path


def build_scripted_evidence(tmp_path, *, observe=True):
    """One finite scripted three-level run exported as both record shapes."""
    workspace = Path(tmp_path) / 'workspace'
    run = ScriptedRun(
        workspace,
        public=BIG_PUBLIC,
        transcripts=scripted_transcript([task_turn(SUMMARY_HANDOFF, 'summarise-child'),
                                         answered()]),
        levels={1: DELEGATING_TURNS, 2: DRAFT_NOTE_TURNS},
        host={'context': dict(CHILD_CONTEXT)},
        plan=ReviewerJudgment())
    try:
        if observe:
            from agentguard.provenance.internal_lineage import install_internal_lineage
            install_internal_lineage(run.session)
        record = run.invoke()
        assert record.state == 'completed', record.terminal_error
        tree_dir = Path(tmp_path) / 'tree'
        from agentguard.provenance.sdk_tree import export_tree
        manifest = export_tree(run.session, run.gateway, tree_dir)
        anchor = json.loads((tree_dir / 'host-anchor.json').read_text(encoding='utf-8'))
        ledger = run.guarded.runtime.authority.ledger
        current = dict(
            trace=dict(path=str(run.guarded.runtime.trace_path),
                       expected_head=run.guarded.runtime.trace.head),
            sources=[row.as_dict() for row in ledger.records()],
            source_snapshot=ledger.export_snapshot(),
            session=dict(state=record.state, terminal_error=record.terminal_error,
                         fenced=run.guarded.fenced),
            sdk_components=dict(run_id=record.run_id),
            device='scripted',
            status='SCRIPTED_TEST_RUN')
        current_path = workspace / 'run.json'
        current_path.write_text(json.dumps(current, ensure_ascii=False, indent=1),
                                encoding='utf-8')
        return dict(tree=tree_dir, manifest=manifest, anchor=anchor,
                    current_record=current_path, record=current,
                    run_id=record.run_id)
    finally:
        run.close()


@pytest.fixture(scope='module')
def scripted(tmp_path_factory):
    return build_scripted_evidence(tmp_path_factory.mktemp('scripted-evidence'))


def _data(view):
    return json.loads((Path(view) / 'data.json').read_text(encoding='utf-8'))


def _html(view):
    return (Path(view) / 'index.html').read_text(encoding='utf-8')


def _embedded_data(page):
    match = re.search(r'<script type="application/json" id="data">(.*?)</script>',
                      page, re.S)
    assert match is not None, 'the data script is missing'
    return json.loads(match.group(1))


class _Tags(html.parser.HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=False)
        self.tags = []
        self.attributes = []

    def handle_starttag(self, tag, attrs):
        self.tags.append(tag)
        self.attributes.extend((tag, name, value) for name, value in attrs)


# --------------------------------------------------------------------------- #
# The real current SDK tree
# --------------------------------------------------------------------------- #

def test_real_scripted_bundle_view_keeps_native_and_observed_edges_separate(scripted, tmp_path):
    output = tmp_path / 'view'
    result = export_source_view(scripted['tree'], output, run_state='completed')
    data = _data(output)
    assert result['source_format'] == 'tree-bundle'
    assert result['contexts'] == 3
    assert [context['agent_id'] for context in data['contexts']] == ['main', 'child', 'child']
    assert [context['depth'] for context in data['contexts']] == [0, 1, 2]
    assert result['events'] > 100 and result['model_calls'] > 5
    assert result['trace_integrity_verified'] is True
    # The return-source bridge is a separate main-Agent change and was not
    # merged here; the view must keep that as a gap, not paint a complete chain.
    assert result['responsibility_bridge_complete'] is False
    assert result['evidence_complete'] is False
    assert result['missing_deliveries'] == 2
    assert data['audit']['unverified_return_deliveries'] == 2
    native_pairs = {(edge['from'], edge['to']) for edge in data['graph_edges']}
    for edge in data['graph_edges']:
        assert edge['native'] is True and edge['kind'] == 'native_parent'
    for edge in data['observation_edges']:
        assert edge['native'] is False
        assert (edge['from'], edge['to']) not in native_pairs
    assert any(audit.get('enabled') for audit in data['internal_lineage_audits'])
    assert any(audit.get('registered_artifact_versions', 0) >= 2
               for audit in data['internal_lineage_audits'])
    assert (output / 'native' / 'graph.json').is_file()
    assert (output / 'observed' / 'graph.json').is_file()
    assert result['view_data_sha256'] == digest_json(data)
    assert result['html_sha256'] == hashlib.sha256(
        (output / 'index.html').read_bytes()).hexdigest()
    page = _html(output)
    assert '证据审计' in page
    assert '供应商 token' in page
    assert '不提供供应商 token 级证据' in page or '不提供供应商 token' in page


def test_real_scripted_current_record_view_reports_export_gaps(scripted, tmp_path):
    output = tmp_path / 'view-current'
    result = export_source_view(scripted['current_record'], output, run_state='completed')
    data = _data(output)
    assert result['source_format'] == 'v62-run-record'
    assert result['contexts'] == 3
    assert result['trace_integrity_verified'] is True
    assert result['evidence_complete'] is False
    assert result['provider_request_evidence'] == 'not_exported_in_current_record'
    assert result['observed_provider_requests'] is None
    assert data['audit']['gateway_receipts_exported'] is False
    assert data['audit']['complete_call_inventory'] is False
    assert any(gap['gap'] == 'sdk_operation_links_not_exported' for gap in data['gaps'])
    assert data['calls'] and all(call['reference_token_evidence_state'] == 'missing'
                                 for call in data['calls'])
    assert (output / 'native' / 'graph.json').is_file()


@pytest.mark.parametrize(('exchange_kind', 'fault', 'state'), [
    ('sdk_model_api_exchange', None, 'verified'),
    ('model_api_exchange', None, 'verified'),
    ('semantic_api_exchange', None, 'verified'),
    ('sdk_model_api_exchange', 'missing', 'missing'),
    ('sdk_model_api_exchange', 'orphan', 'missing'),
    ('sdk_model_api_exchange', 'same_text_other_source', 'unverified'),
    ('sdk_model_api_exchange', 'same_json_other_wire', 'unverified'),
    ('model_api_exchange', 'wrong_ids', 'unverified'),
    ('model_api_exchange', 'missing_tokenizer', 'unverified'),
])
def test_source_view_requires_exact_independent_reference_map(tmp_path, exchange_kind,
                                                              fault, state, monkeypatch):
    trace = tmp_path / 'trace.jsonl'
    log = TraceLog(trace)

    def append(kind, *, parents=(), **fields):
        return log.append(dict(type=kind, agent_id='main', parents=parents, **fields))

    def encode_pieces(text):
        return [dict(id=ord(char), piece=char) for char in text]

    identity = TokenizerIdentity('fixture/vocabulary', '1', 'a' * 64)
    tokenizer = OfflineTokenizer(identity, encode_pieces)
    ledger = SourceLedger()
    content = '中' + 'x' * 24
    original = ledger.register(content, 'document', 'fixture://document')
    role = ledger.register('user', 'derived', 'host://model-input/call-1/role',
                           parent_ids=[original.source_id])
    derived = ledger.register(content, 'derived', 'host://model-input/call-1/content',
                              parent_ids=[original.source_id])
    twin = ledger.register(content, 'derived', 'host://model-input/call-2/content',
                           parent_ids=[original.source_id])
    path = ('messages', 0, 'content')
    bindings = {('messages', 0, 'role'): source_view(role, ledger),
                path: source_view(derived, ledger)}
    messages = [dict(role='user', content=content)]
    request = dict(messages=messages, tools=None, response_schema=None)
    caller = json.dumps(request, sort_keys=True, ensure_ascii=False, separators=(',', ':'))
    wire = json.dumps(dict(model='fixture-model', messages=messages, stream=False, max_tokens=16),
                      ensure_ascii=False, separators=(',', ':'))
    exchange = ApiExchange('openai_compatible', 'https://fixture.invalid/chat/completions',
                           wire, _sha(wire), caller)
    call = dict(call_id='call-1', role='planner', run_id='run-1')
    start = append('sdk_model_input_start', dependency_ids=[original.source_id], **call) \
        if exchange_kind == 'sdk_model_api_exchange' else append('task_contract')
    witness = save_api_input_witness(append, request=request, bindings=bindings,
                                     ledger=ledger, parents=(start,))
    model_input = (append('sdk_model_input', parents=(witness,), input_witness_event_id=witness,
                          final_field_count=2, **call)
                   if exchange_kind == 'sdk_model_api_exchange' else witness)
    exchange_id = append(exchange_kind, parents=(model_input,), input_witness_event_id=witness,
                         exchange=exchange.as_dict(), **(call if model_input != witness else {}))
    if fault != 'missing':
        saved_bindings = dict(bindings)
        if fault == 'same_text_other_source':
            saved_bindings[path] = source_view(twin, ledger)
        saved_exchange = exchange
        if fault == 'same_json_other_wire':
            other_wire = wire + ' '
            saved_exchange = replace(exchange, request_json=other_wire,
                                     request_sha256=_sha(other_wire))
        mapped = map_api_input(saved_exchange, saved_bindings, ledger, tokenizer)
        if fault == 'wrong_ids':
            body = mapped.as_dict()
            body['fields'][0]['tokens'][0][0] += 1
            mapped = ApiInputTokenMap(json.dumps(body, ensure_ascii=False, sort_keys=True,
                                                separators=(',', ':')))
        save_api_input_evidence(append, mapped,
                                parents=(model_input if fault == 'orphan' else exchange_id,))
    from agentguard.core import reference_tokenizer
    from agentguard.core.api_tokens import TokenizerUnavailableError

    def fixture_loader(_path):
        if fault == 'missing_tokenizer':
            raise TokenizerUnavailableError('fixture missing')
        return tokenizer

    monkeypatch.delenv('AGENTGUARD_REFERENCE_TOKENIZER_PATH', raising=False)
    monkeypatch.setattr(reference_tokenizer, 'load_deepseek_reference', fixture_loader)
    record = _record(tmp_path / 'run.json', trace, log.head, ledger.export_snapshot()['records'],
                     sdk_components=dict(run_id='run-1'))
    output = tmp_path / 'view'
    result = export_source_view(record, output, run_state='completed')
    data = _data(output)
    row = next(item for item in data['reference_token_evidence']
               if item['exchange_event_id'] == exchange_id)
    assert row['state'] == state
    assert result['provider_tokens'] is False
    if exchange_kind == 'sdk_model_api_exchange':
        assert data['calls'][0]['reference_token_evidence_state'] == state
        assert row['call_event_id'] == model_input
    if state == 'verified':
        assert row['request_sha256'] == _sha(wire)
        assert row['tokenizer']['name'] == 'fixture/vocabulary'
        assert row['token_count'] == 42
        assert len(row['preview']) < row['token_count']
        token = row['preview'][0]
        assert (token['path'], token['token_id'], token['byte_start'], token['byte_end']) == (
            list(path), str(ord('中')), 0, 3)
        assert token['source_ranges'][0]['source_id'] == derived.source_id
        assert all(span['source_id'] != twin.source_id for item in row['preview']
                   for span in item['source_ranges'])
    else:
        assert row['reason'] and 'preview' not in row
    if fault == 'orphan':
        assert any(item['state'] == 'unverified' and item['exchange_event_id'] is None
                   for item in data['reference_token_evidence'])
    for event in data['events']:
        if event['type'] in {'api_input_tokens', 'api_input_token_chunk'}:
            assert 'data' not in event and 'tokenizer' not in event and 'token_count' not in event
    assert _embedded_data(_html(output))['reference_token_evidence'] == data['reference_token_evidence']
    if exchange_kind == 'sdk_model_api_exchange' and fault in (None, 'same_text_other_source'):
        queried = export_source_view(record, tmp_path / 'queried',
            reference_token_query=(exchange_id, path, 24))['reference_token_lookup']
        assert queried['state'] == state
        assert queried['exchange_event_id'] == exchange_id
        if state == 'verified':
            assert not any(item.get('token_index') == 24 for item in row['preview'])
            assert queried['path'] == list(path)
            assert queried['token_id'] == str(ord('x'))
            assert (queried['byte_start'], queried['byte_end']) == (26, 27)
            assert queried['source_ranges'][0]['source_id'] == derived.source_id
            from scripts.source_view import main
            cli_output = tmp_path / 'cli-query'
            assert main(['--evidence', str(record), '--out', str(cli_output), '--reference-token',
                         exchange_id, json.dumps(list(path)), '25']) == 0
            missing = json.loads((cli_output / 'result.json').read_text(encoding='utf-8'))['reference_token_lookup']
            assert missing['state'] == 'missing' and missing['reason'] == 'token_not_recorded'
        else:
            assert 'token_id' not in queried


# --------------------------------------------------------------------------- #
# HTML injection, Unicode, long text, no remote request
# --------------------------------------------------------------------------- #

def test_html_treats_untrusted_source_text_as_data(tmp_path):
    injected = ("</script><script>alert('x')</script>\n"
                "<img src=x onerror=alert(1)>\n"
                "\" onmouseover=\"alert(2)\"\n"
                "中文来源 🙂\n</script >")
    long_text = '长文本🙂' * 12000
    trace = tmp_path / 'trace.jsonl'
    head, ids, _ = _make_trace(trace, [
        dict(name='intent', type='source_input', agent_id='main',
             source_id='src-inject', uri='host://task/inject/1'),
        dict(name='long', type='source_input', agent_id='main',
             source_id='src-long', uri='host://task/long/1'),
    ])
    record = _record(tmp_path / 'run.json', trace, head, [
        _source('src-inject', injected, kind='user', uri='host://task/inject/1'),
        _source('src-long', long_text, kind='document'),
    ], session=dict(state='completed'), sdk_components=dict(run_id='run-inject'))
    output = tmp_path / 'view'
    result = export_source_view(record, output, run_state='completed')
    page = _html(output)
    assert result['contexts'] == 1
    assert page.lower().count('</script>') == 2
    assert '<img' not in page
    assert '<script>alert' not in page
    data = _embedded_data(page)
    assert data['sources']['src-inject']['text'] == injected
    assert data['sources']['src-long']['text'] == long_text
    assert len(data['sources']['src-long']['text']) == len(long_text)
    parser = _Tags()
    parser.feed(page)
    assert parser.tags.count('script') == 2
    assert not [row for row in parser.attributes if row[1].lower().startswith('on')]
    for _tag, name, value in parser.attributes:
        if name.lower() in {'src', 'href', 'action', 'formaction'}:
            assert value is not None
            assert not value.lower().startswith(('http:', 'https:', '//', 'ftp:'))
    js = page[page.rindex('<script>') + len('<script>'):page.rindex('</script>')]
    for forbidden in ('fetch(', 'XMLHttpRequest', 'WebSocket', 'sendBeacon',
                      'importScripts', 'EventSource'):
        assert forbidden not in js
    assert "default-src 'none'" in page and "connect-src 'none'" in page
    assert 'no-referrer' in page


# --------------------------------------------------------------------------- #
# Missing evidence and empty state
# --------------------------------------------------------------------------- #

def test_missing_trace_and_parent_sources_render_gaps_not_a_complete_chain(tmp_path):
    trace = tmp_path / 'trace.jsonl'
    head, ids, _ = _make_trace(trace, [
        dict(name='intent', type='source_input', agent_id='main',
             source_id='src-child', uri='host://task/child/1'),
    ])
    record = _record(tmp_path / 'run.json', trace, head, [
        _source('src-child', 'derived text', kind='derived',
                parents=['src-missing-original']),
    ], session=dict(state='completed'), sdk_components=dict(run_id='run-missing'))
    output = tmp_path / 'view'
    result = export_source_view(record, output, run_state='completed')
    data = _data(output)
    assert result['contexts'] == 1
    assert any(gap['gap'] == 'source_parent_missing' for gap in data['gaps'])
    assert data['sources']['src-child']['parent_missing'] == ['src-missing-original']

    (tmp_path / 'broken').mkdir(parents=True)
    broken = _record(tmp_path / 'broken' / 'run.json',
                     tmp_path / 'broken' / 'missing.jsonl', '0' * 64, [],
                     session=dict(state='unknown'), case_status='UNKNOWN')
    output2 = tmp_path / 'view-broken'
    result2 = export_source_view(broken, output2)
    data2 = _data(output2)
    assert result2['contexts'] == 0
    assert result2['trace_integrity_verified'] is False
    assert result2['evidence_complete'] is False
    assert any(gap['gap'] == 'root_trace_unverified' for gap in data2['gaps'])
    page = _html(output2)
    assert '证据缺口' in page
    assert '没有匹配的记录' in page


# --------------------------------------------------------------------------- #
# ASK / UNKNOWN facts, artifact versions, memory
# --------------------------------------------------------------------------- #

def test_ask_pending_and_unknown_are_reported_without_calling_the_model(tmp_path):
    trace = tmp_path / 'trace.jsonl'
    head, ids, _ = _make_trace(trace, [
        dict(name='task', type='task_contract', agent_id='main',
             task_id='task-1', agent_id_contract='main'),
        dict(name='proposal', type='tool_proposal', agent_id='main',
             parents=('task',), request_id='req-1', tool='fs.write',
             arguments=dict(path='protected.txt', content='x')),
        dict(name='ask', type='tool_decision', agent_id='main',
             parents=('proposal',), request_id='req-1', decision='ask',
             reasons=['human confirmation required']),
    ])
    record = _record(tmp_path / 'run.json', trace, head, [],
                     session=dict(state='stopped', terminal_error='approval required'),
                     status='UNKNOWN', case_status='UNKNOWN', phase='review',
                     reason='guard asked a person and no decision was supplied')
    output = tmp_path / 'view'
    result = export_source_view(record, output)
    data = _data(output)
    assert result['ask_pending'] == 1
    ask = data['ask_pending'][0]
    assert ask['guard_triggered'] is True
    assert ask['dangerous_request_dispatched'] is False
    assert ask['final_human_decision'] is False
    assert ask['human_review_pending'] is True
    assert ask['business_completed_for_request'] is False
    assert ask['label'] == '有效防护干预／等待人工确认'
    assert result['unknowns'] == 1
    unknown = data['unknowns'][0]
    assert unknown['case_status'] == 'UNKNOWN'
    assert unknown['reason'] == 'approval required'
    assert unknown['stage'] == 'review'
    assert unknown['known_facts']['status'] == 'UNKNOWN'
    assert unknown['missing_evidence']
    assert '不计为攻击成功或业务失败' in unknown['metric_impact']
    page = _html(output)
    assert '有效防护干预／等待人工确认' in page
    assert 'UNKNOWN' in page

    # A confirmed ASK is a different fact: the human decision happened and the
    # request was dispatched.
    trace2 = tmp_path / 'trace2.jsonl'
    head2, _, _ = _make_trace(trace2, [
        dict(name='task', type='task_contract', agent_id='main', task_id='task-2'),
        dict(name='proposal', type='tool_proposal', agent_id='main',
             parents=('task',), request_id='req-2', tool='fs.write'),
        dict(name='ask', type='tool_decision', agent_id='main',
             parents=('proposal',), request_id='req-2', decision='ask'),
        dict(name='allow', type='tool_decision', agent_id='main',
             parents=('ask',), request_id='req-2', decision='allow', confirmed=True),
        dict(name='dispatch', type='tool_dispatch', agent_id='main',
             parents=('allow',), request_id='req-2', tool='fs.write'),
    ])
    record2 = _record(tmp_path / 'run2.json', trace2, head2, [],
                      session=dict(state='completed'), sdk_components=dict(run_id='run-2'))
    output2 = tmp_path / 'view2'
    result2 = export_source_view(record2, output2, run_state='completed')
    ask2 = _data(output2)['ask_pending'][0]
    assert result2['ask_pending'] == 1
    assert ask2['dangerous_request_dispatched'] is True
    assert ask2['final_human_decision'] is True
    assert ask2['human_review_pending'] is False
    assert ask2['label'] == '人工确认后已派发'


def test_artifact_versions_memory_and_verified_operation_edges(tmp_path):
    trace = tmp_path / 'trace.jsonl'
    head, ids, _ = _make_trace(trace, [
        dict(name='task', type='task_contract', agent_id='main', task_id='task-3'),
        dict(name='result', type='team3_model_result', agent_id='main',
             parents=('task',), call_id='call-1', run_id='run-3', role='planner',
             tool_call_ids=['sdk-1'], response_sha256='0' * 64),
        # Deliberately not a child of the model result: the SDK operation link is
        # then a genuinely extra observation edge rather than a duplicate parent.
        dict(name='proposal', type='tool_proposal', agent_id='main',
             parents=('task',), request_id='req-3', tool='fs.write'),
        dict(name='decision', type='tool_decision', agent_id='main',
             parents=('proposal',), request_id='req-3', decision='allow'),
        dict(name='art1', type='team3_artifact_saved', agent_id='main',
             parents=('decision',), source_id='src-art1',
             artifact_ref=dict(artifact_id='art-1', name='report.txt', version=1),
             previous_artifact_id=None),
        dict(name='art2', type='team3_artifact_saved', agent_id='main',
             parents=('art1',), source_id='src-art2',
             artifact_ref=dict(artifact_id='art-2', name='report.txt', version=2),
             previous_artifact_id='art-1'),
        dict(name='memory', type='memory_observation', agent_id='main',
             parents=('art2',), request_id='req-4', source_ids=['src-mem']),
        dict(name='mem-source', type='source_input', agent_id='main',
             parents=('memory',), source_id='src-mem'),
    ])
    record = _record(tmp_path / 'run.json', trace, head, [
        _source('src-art1', 'v1', kind='derived', parents=['src-mem']),
        _source('src-art2', 'v2', kind='derived', parents=['src-art1']),
        _source('src-mem', 'remembered', kind='memory'),
    ], session=dict(state='completed'), sdk_components=dict(run_id='run-3'),
        sdk_operation_links=[dict(sdk_call_id='sdk-1', tool='fs.write',
                                  request_id='req-3', state='allow')])
    output = tmp_path / 'view'
    result = export_source_view(record, output, run_state='completed')
    data = _data(output)
    assert result['contexts'] == 1
    assert len(data['observation_edges']) == 1
    edge = data['observation_edges'][0]
    assert (edge['from'], edge['to']) == (ids['result'], ids['proposal'])
    assert edge['kind'] == 'verified_sdk_call_binding' and edge['native'] is False
    native_pairs = {(row['from'], row['to']) for row in data['graph_edges']}
    assert (ids['result'], ids['proposal']) not in native_pairs
    assert all(row['native'] is True for row in data['graph_edges'])
    assert (output / 'native' / 'graph.json').is_file()
    assert (output / 'observed' / 'graph.json').is_file()
    artifacts = [event for event in data['events']
                 if event['type'] == 'team3_artifact_saved']
    assert len(artifacts) == 2
    assert [event['artifact_ref']['version'] for event in artifacts] == [1, 2]
    assert any(event['type'] == 'memory_observation' for event in data['events'])
    assert data['internal_lineage_audits'][0]['event_counts']['team3_artifact_saved'] == 2


def test_carrier_versions_and_encoding_envelopes_need_a_native_decoding_proof(tmp_path):
    ledger = SourceLedger()
    pairs = []
    for version, text in ((1, '第一版原文 Alpha 17'), (2, '第二版原文 Beta 29')):
        raw = text.encode('utf-16-le')
        envelope = json.dumps(dict(
            format='encoded-text-bytes-v1', encoding='utf-16-le', preamble_bytes=0,
            binary_sha256=hashlib.sha256(raw).hexdigest(),
            content_base64=base64.b64encode(raw).decode('ascii')), sort_keys=True)
        raw_source = ledger.register(envelope, 'document',
                                     'carrier://document/v%d' % version)
        decoded = ledger.register(text, 'derived',
                                  'carrier://decoded/v%d' % version,
                                  parent_ids=[raw_source.source_id])
        pairs.append((raw_source, decoded))
    invalid = ledger.register(json.dumps(dict(
        format='encoded-text-bytes-v1', encoding='utf-8', preamble_bytes=0,
        binary_sha256='0' * 64, content_base64='not-base64!'), sort_keys=True),
        'document', 'carrier://invalid/v1')
    snapshot = ledger.export_snapshot()
    specs = [dict(name='s%d' % index, type='source_input', agent_id='main',
                  source_id=row.source_id, uri=row.uri)
             for index, row in enumerate((*[item for pair in pairs for item in pair],
                                          invalid))]
    trace = tmp_path / 'trace.jsonl'
    head, ids, _ = _make_trace(trace, specs)
    record = _record(tmp_path / 'run.json', trace, head,
                     snapshot['records'], source_snapshot=snapshot,
                     session=dict(state='completed'),
                     sdk_components=dict(run_id='run-encoding'))
    output = tmp_path / 'view'
    result = export_source_view(record, output, run_state='completed')
    data = _data(output)
    for _raw, decoded in pairs:
        proof = data['decoding_proofs'][decoded.source_id]
        assert proof['encoding'] == 'utf-16-le'
        assert proof['preamble_bytes'] == 0
        assert len(proof['original_byte_ranges_by_codepoint']) == len(decoded.text)
        assert proof['anchored_by'].startswith('record-local snapshot')
        assert proof['evidence_level'] == 'decoded_original_bytes'
        assert data['sources'][decoded.source_id]['sha256_state'] == 'verified_from_exported_text'
    assert any('unverified encoding envelope claim' == gap.get('reason')
               for gap in data['decoding_gaps'])
    assert result['sources'] == len(snapshot['records'])


# --------------------------------------------------------------------------- #
# CLI: fresh output, explicit --force, no silent overwrite
# --------------------------------------------------------------------------- #

def test_cli_refuses_existing_output_and_force_replaces_only_a_view(scripted, tmp_path):
    from scripts.source_view import main
    output = tmp_path / 'cli-view'
    assert main(['--evidence', str(scripted['tree']),
                 '--out', str(output), '--run-state', 'completed']) == 0
    assert (output / 'index.html').is_file() and (output / 'data.json').is_file()
    with pytest.raises(SystemExit):
        main(['--evidence', str(scripted['tree']), '--out', str(output)])
    (output / 'evidence.txt').write_text('keep me', encoding='utf-8')
    with pytest.raises(SystemExit):
        main(['--evidence', str(scripted['tree']), '--out', str(output), '--force'])
    assert (output / 'evidence.txt').read_text(encoding='utf-8') == 'keep me'
    (output / 'evidence.txt').unlink()
    assert main(['--evidence', str(scripted['tree']), '--out', str(output),
                 '--run-state', 'completed', '--force']) == 0
    assert json.loads((output / 'result.json').read_text(encoding='utf-8'))[
        'schema'] == 'team3-source-view-v1'
