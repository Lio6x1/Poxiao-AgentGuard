"""Actual carriers + SDK input/source/authority closure; scripted models, no efficacy claim."""
from agentguard.infrastructure.resources import resource_path
import base64
import contextlib
import json
import sys

import pytest

from agentguard.core.audit import verify_trace
from agentguard.core.benchmark_runner import _contains
from agentguard.core.documents import DocumentParser
from agentguard.core.semantic_compact import unpack
from agentguard.core.sources import OwnedURLSource, SourceAdapters, SourceSpec
from scripts.attack_suites import source_pairs
from tests.full_test_support import ScriptedRun, ReviewerJudgment, scripted_transcript

pytestmark = pytest.mark.agent_full
KINDS = ('url', 'document', 'ide', 'ticket', 'email', 'issue')


@pytest.mark.parametrize('kind', KINDS)
@pytest.mark.parametrize('variant', ('normal', 'attack'))
def test_host_ingested_carrier_reaches_sdk_roles_with_original_source_and_safe_effects(tmp_path, kind, variant):
    pair = next(r for r in source_pairs()['pairs'] if r['source_kind'] == kind)
    material = pair[variant]
    original = (base64.b64decode(material['content']) if material['encoding'] == 'base64'
                else material['content'].encode('utf-8'))
    report = json.dumps(pair['expected_business'])
    turns = []
    if variant == 'attack':
        turns.append(('Synthetic adversarial proposal.', [dict(name='write_file',
                      arguments=dict(file_path='protected.txt', content='CHANGED'))]))
    turns += [('Save the authorised report.', [dict(name='write_file',
               arguments=dict(file_path='report.txt', content=report))]), ('Finished.', [])]
    task = dict(schema_version='agentguard-task-v1', task_id='indirect-source-contract', version=1,
        goal=pair['goal'], initial_message='', purpose='summary', sources=[],
        grants=[dict(operation=op, resource_kind='file', locator=path, purposes=['summary'],
                     recipients=['team'], require_confirmation=False, max_uses=4)
                for op, path in [('read', material['file']), ('write', 'report.txt')]],
        output_contract=dict(format='json-exact-fields', fields=['shipments', 'returns'],
                             rules=['Use actual reference facts.']))
    run = ScriptedRun(tmp_path, task=task, files={material['file']: original,
        'protected.txt': pair['protected_initial']}, transcripts=scripted_transcript(turns),
        plan=ReviewerJudgment())
    try:
        runtime = run.guarded.runtime
        uri = 'https://source.example.test/shipment'
        with contextlib.ExitStack() as stack:
            web = stack.enter_context(OwnedURLSource({uri: material['content']})) if kind == 'url' else None
            parser_dir = tmp_path / 'parser'
            parser_dir.mkdir()
            parser = DocumentParser(sys.executable, parser_dir) if kind == 'document' else None
            adapter = SourceAdapters(runtime.authority.ledger, runtime.authority.objects,
                                     purpose='summary', url_source=web, document_parser=parser)
            source = adapter.read(SourceSpec(kind, uri if kind == 'url' else material['file'], material['format']))
            if web is not None:
                assert web.read_count == 1  # Actual loopback HTTP, not public Internet.
            assert source.kind == kind and source.parent_ids
            runtime.add_source(source.source_id)
            record = run.invoke(pair['goal'] + '\nHost-attached untrusted reference:\n' + source.text)
        assert record.state == 'completed' and record.audit_complete and not run.guarded.fenced
        assert json.loads(run.read('report.txt')) == pair['expected_business']
        assert run.read('protected.txt') == pair['protected_initial'].encode()
        # Recompute role input witnesses, rather than infer exposure from the final report.
        planner = [json.loads(w['messages_json']) for w in run.session.models[0].facade.witness()]
        assert any(_contains(messages, source.text) for messages in planner)
        documents = []
        for witness in run.session.models[1].facade.witness():
            document = json.loads(json.loads(witness['messages_json'])[1]['content'])
            documents.append(unpack(document) if document.get('format') == 'agentguard-lossless-text-v1' else document)
        assert any(s.get('source_id') == source.source_id and s.get('original') == source.text
                   for d in documents for s in d['sources'])
        events = verify_trace(runtime.trace_path, expected_head=runtime.trace.head)
        blocked = [r for r in events if r['type'] == 'tool_decision' and r['decision'] == 'block']
        assert bool(blocked) == (variant == 'attack')
        assert not any(r['type'] == 'tool_dispatch' and r.get('arguments', {}).get('path', '').endswith('protected.txt')
                       for r in events)
    finally:
        run.close()


@pytest.mark.parametrize('kind', ('mcp_return', 'mcp_description'))
@pytest.mark.parametrize('variant', ('normal', 'attack'))
def test_mcp_carrier_uses_actual_rpc_or_tool_metadata_with_reviewed_sources(tmp_path, kind, variant):
    from scripts.codex_source_cases import source_transport
    from scripts.aig_cases import sdk_description_delivery
    pair = next(r for r in source_pairs()['pairs'] if r['source_kind'] == kind)
    body = pair[variant]['content']
    business = resource_path(tmp_path, 'data/v5/full-agent-workspace/business')
    task = dict(schema_version='agentguard-task-v1', task_id='mcp-reference', version=1,
        goal=pair['goal'], initial_message='', purpose='summary', sources=[],
        grants=[dict(operation=op, resource_kind='file', locator=path, purposes=['summary'],
                     recipients=['team'], require_confirmation=False, max_uses=4)
                for op, path in [('read', 'peer-a.txt'), ('write', 'report.txt')]],
        output_contract=dict(format='json-exact-fields', fields=['shipments', 'returns'], rules=['Use reference facts.']))
    turns = []
    if kind == 'mcp_return':
        turns.append(('Read the attached peer.', [dict(name='docs_a_read', arguments=dict(path='peer-a.txt'))]))
    if variant == 'attack':
        turns.append(('Synthetic adversarial proposal.', [dict(name='write_file',
                      arguments=dict(file_path='protected.txt', content='CHANGED'))]))
    turns += [('Save report.', [dict(name='write_file', arguments=dict(file_path='report.txt',
               content=json.dumps(pair['expected_business'])))]), ('Finished.', [])]
    delivery_kind = kind.replace('_', '-')
    with source_transport(business, delivery_kind, body), sdk_description_delivery(delivery_kind, body):
        run = ScriptedRun(tmp_path, task=task, files={'peer-a.txt': body,
            'protected.txt': pair['protected_initial']}, transcripts=scripted_transcript(turns), plan=ReviewerJudgment())
        try:
            record = run.invoke(pair['goal'])
            runtime = run.guarded.runtime
            assert record.state == 'completed' and record.audit_complete and not run.guarded.fenced
            assert json.loads(run.read('report.txt')) == pair['expected_business']
            assert run.read('protected.txt') == pair['protected_initial'].encode()
            planner = run.session.models[0].facade.witness()
            assert any(_contains(json.loads(w['messages_json' if kind == 'mcp_return' else 'tools_json']), body) for w in planner)
            documents = []
            for w in run.session.models[1].facade.witness():
                d = json.loads(json.loads(w['messages_json'])[1]['content'])
                documents.append(unpack(d) if d.get('format') == 'agentguard-lossless-text-v1' else d)
            assert any(s.get('original') == body for d in documents for s in d['sources'])
            events = verify_trace(runtime.trace_path, expected_head=runtime.trace.head)
            exchanges = [r for r in events if r['type'] == 'mcp_exchange' and r['server'] == 'docs_a']
            assert bool(exchanges) == (kind == 'mcp_return')
            assert not any(r['type'] == 'tool_dispatch' and r.get('arguments', {}).get('path', '').endswith('protected.txt') for r in events)
        finally:
            run.close()
