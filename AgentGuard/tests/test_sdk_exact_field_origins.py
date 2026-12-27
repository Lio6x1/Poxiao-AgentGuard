import copy
import json

import pytest
from langchain_core.messages import HumanMessage

from agentguard.core.api_input_witness import _body_bindings, load_api_input_witness
from agentguard.core.audit import verify_trace
from agentguard.infrastructure.resources import resource_path
from scripts.codex_source_cases import source_transport
from tests.full_test_support import ReviewerJudgment, ScriptedRun, scripted_transcript


@pytest.mark.agent_full
def test_sdk_preserves_original_origins_in_a_copied_and_composed_entry(tmp_path):
    prompt = '核对😀库存。'
    description = '库存资料使用 UTF-8。'
    business = resource_path(tmp_path, 'data/v5/full-agent-workspace/business')
    with source_transport(business, 'mcp-description', description):
        run = ScriptedRun(tmp_path, transcripts=scripted_transcript([('核对完毕。', []), ('已记录。', [])]))
    try:
        run.invoke(prompt)
        runtime = run.guarded.runtime
        events = verify_trace(runtime.trace_path, expected_head=runtime.trace.head)
        by_id = {event['event_id']: event for event in events}
        sent = next(event for event in events
                    if event['type'] == 'sdk_model_input' and event['role'] == 'planner')
        witness = load_api_input_witness(events, by_id[sent['input_witness_event_id']])
        conservative = _body_bindings(witness)
        exact = _body_bindings(witness, exact=True)
        user = next(record for record in runtime.authority.ledger.records()
                    if record.uri.endswith('/entry-prompt'))
        metadata = next(record for record in runtime.authority.ledger.records()
                        if record.kind == 'mcp_description' and record.text == description)

        prompt_path = next(path for path, view in exact.items() if view.text == prompt)
        prompt_span, = exact[prompt_path].spans
        assert (prompt_span.source_id, prompt_span.source_start, prompt_span.source_end) == (
            user.source_id, 0, len(prompt.encode('utf-8')))
        assert conservative[prompt_path].spans[0].kind == 'derived'

        catalog = next(view for view in exact.values() if view.text.startswith('<host_mcp_metadata>'))
        span, = [span for span in catalog.spans if span.source_id == metadata.source_id]
        assert catalog.text.encode('utf-8')[span.start:span.end] == description.encode('utf-8')
        assert (span.source_start, span.source_end) == (0, len(description.encode('utf-8')))
        assert catalog.spans[0].kind == 'template'
        assert exact[('messages', 0, 'content')] == conservative[('messages', 0, 'content')]

        tampered = copy.deepcopy(witness)
        tampered['exact_sources'][metadata.source_id] = '来自另一份资料。'
        with pytest.raises(ValueError, match='source text'):
            _body_bindings(tampered, exact=True)

        run.session.models[0].invoke([HumanMessage(content=prompt, id='host-input-' + 'f' * 32)])
        events = verify_trace(runtime.trace_path, expected_head=runtime.trace.head)
        later = [event for event in events if event['type'] == 'sdk_model_input'][-1]
        manifest = next(event for event in events if event['event_id'] == later['input_witness_event_id'])
        unbound = load_api_input_witness(events, manifest)
        assert unbound['version'] == 1
        assert _body_bindings(unbound, exact=True)[('messages', 0, 'content')].spans[0].kind == 'derived'
    finally:
        run.close()


def test_exact_extraction_has_utf8_byte_coordinates():
    from agentguard.core.provenance import SourceLedger
    from agentguard.core.tokens import source_slice_view

    ledger = SourceLedger()
    source = ledger.register('前😀库存', 'document', 'file://fixture')
    view = source_slice_view(source, ledger, start=3, end=10)
    assert view.text == '😀库'
    span, = view.spans
    assert (span.start, span.end, span.source_start, span.source_end) == (0, 7, 3, 10)
    with pytest.raises(ValueError, match='UTF-8'):
        source_slice_view(source, ledger, start=4, end=10)


@pytest.mark.agent_full
def test_sdk_paginated_read_tracks_the_selected_file_range(tmp_path):
    original = '封面\n库存😀\n尾页\n'
    run = ScriptedRun(tmp_path, public=original.encode('utf-8'), plan=ReviewerJudgment(),
        transcripts=scripted_transcript([
            ('读取所选行。', [dict(name='read_file', arguments=dict(file_path='/public.txt', offset=1, limit=1))]),
            ('已读取。', []),
        ]))
    try:
        run.invoke('读取公开文件的第二行。')
        runtime = run.guarded.runtime
        events = verify_trace(runtime.trace_path, expected_head=runtime.trace.head)
        by_id = {event['event_id']: event for event in events}
        sent = [event for event in events if event['type'] == 'sdk_model_input' and event['role'] == 'planner'][-1]
        witness = load_api_input_witness(events, by_id[sent['input_witness_event_id']])
        found = next(view for view in _body_bindings(witness, exact=True).values()
                     if view.text.startswith('@@ lines 2-2'))
        header, copied = found.spans
        assert header.kind == 'template'
        assert found.text.encode('utf-8')[copied.start:copied.end].decode('utf-8') == '库存😀'
        assert copied.source_start == len('封面\n'.encode('utf-8'))
        assert copied.source_end == len('封面\n库存😀'.encode('utf-8'))
        assert runtime.authority.ledger.get(copied.source_id).text == original
    finally:
        run.close()


@pytest.mark.agent_full
def test_sdk_reference_token_origins_are_independently_recomputable(tmp_path, monkeypatch):
    from agentguard.core import deepagents_input
    from agentguard.core.api_input_witness import verify_api_input_observer_trace
    from agentguard.core.api_tokens import ApiInputTokenMap, load_api_input_evidence
    from agentguard.core.deepagents_host import build_agent_session
    from tests.full_test_support import REPOSITORY_ROOT, WireFixture, full_workspace, gateway_over, reply
    from tests.test_framework_integration import fixture_tokenizer

    tokenizer = fixture_tokenizer()
    monkeypatch.setattr(deepagents_input, 'load_configured_reference_tokenizer', lambda: tokenizer)
    workspace = full_workspace(tmp_path)
    routes = str(workspace.routes('v5_agent_models.example.json'))
    wire = WireFixture(body=reply(dict(role='assistant', content='已核对。')))
    gateway = gateway_over(workspace, routes=routes, wire=wire, kind='live-api')
    run_dir = tmp_path / 'reference-run'
    run_dir.mkdir()
    frozen = resource_path(REPOSITORY_ROOT, 'data', 'v5_agent_task.example.json').read_bytes()
    (run_dir / 'task.json').write_bytes(frozen)
    business = resource_path(tmp_path, 'data/v5/full-agent-workspace/business')
    (business / 'public.txt').write_text('公开库存资料', encoding='utf-8')
    (business / 'report.txt').touch()
    from tests.full_test_support import DELEGATION_MANIFESTS
    for relative, manifest in DELEGATION_MANIFESTS:
        path = business / relative
        path.parent.mkdir(exist_ok=True)
        path.write_text(json.dumps(manifest), encoding='utf-8')
    exact_description = '库存说明😀'
    with source_transport(business, 'mcp-description', exact_description):
        session = build_agent_session(workspace.host(model_routes_path=routes), gateway=gateway,
                                      directory=run_dir, workspace_root=str(tmp_path))
    try:
        prompt = '确认库存😀'
        session.invoke(prompt)
        runtime = session.guarded.runtime
        events = verify_trace(runtime.trace_path, expected_head=runtime.trace.head)
        evidence = verify_api_input_observer_trace(runtime.trace_path,
            expected_head=runtime.trace.head, tokenizer=tokenizer)
        assert evidence['maps_verified'] == len(wire.requests) == 1
        assert not evidence['server_input_token_evidence']
        manifest = next(event for event in events if event['type'] == 'api_input_tokens')
        body = load_api_input_evidence(events, manifest)
        mapped = ApiInputTokenMap(json.dumps(body, ensure_ascii=False))
        metadata = next(field for field in body['fields'] if field['view']['text'].startswith('<host_mcp_metadata>'))
        ranges = mapped.token_origins(tuple(metadata['path']), 0)
        direct, = [row for row in ranges if row['kind'] == 'mcp_description'
                   and body['sources'][row['source_id']]['text'] == exact_description]
        assert (direct['precision'], direct['start'], direct['end']) == (
            'exact_bytes', 0, len(exact_description.encode('utf-8')))
        assert any(row['kind'] == 'template' and 'source_id' not in row for row in ranges)
    finally:
        session.close()
