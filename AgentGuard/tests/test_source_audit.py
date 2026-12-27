"""v6.3 read-only source/tree/context audit against the current record format.

The real scripted tree is reused from ``test_source_view``; the smaller
synthetic traces cover missing children, tampering and legacy pure modules.
No model provider, Docker, PG or embedding service is touched.
"""
import copy
import hashlib
import json
import shutil
from pathlib import Path

import pytest

from agentguard.core.audit import TraceLog, verify_trace
from agentguard.lineage.persistent import canonical, verify_restoration
from agentguard.lineage.tree_audit import attenuated
from agentguard.provenance.context_evidence import audit_context_sources
from agentguard.provenance.internal_lineage_audit import audit_internal_lineage
from agentguard.provenance.sdk_tree import (audit_current_tree, audit_tree, load_current_tree,
                                  load_current_record)
from agentguard.provenance.source_view import export_source_view
from tests.test_source_view import (build_scripted_evidence, _make_trace,
                                        _record, _source)


@pytest.fixture(scope='module')
def scripted(tmp_path_factory):
    return build_scripted_evidence(tmp_path_factory.mktemp('scripted-audit'))


def _audit_bundle(evidence):
    manifest = json.loads((Path(evidence) / 'tree.json').read_text(encoding='utf-8'))
    anchor = json.loads((Path(evidence) / 'host-anchor.json').read_text(encoding='utf-8'))
    return audit_tree(evidence, manifest=manifest,
                      expected_sha256=anchor['manifest_sha256'])


def test_bundle_audit_verifies_real_scripted_tree_and_refuses_tampering(scripted, tmp_path):
    audit = _audit_bundle(scripted['tree'])
    assert audit['contexts'] == 3
    assert audit['max_depth'] == 2
    assert audit['complete_model_inventory'] is True
    assert audit['recorded_permission_bridge_verified'] is True
    assert audit['all_returned_text_reached_parent'] is True
    # The main-Agent return-source bridge is not merged in this round; the audit
    # must keep the parent dependency gaps instead of reporting a complete chain.
    assert audit['responsibility_bridge_complete'] is False
    assert audit['unverified_return_deliveries'] == 2
    assert audit['responsibility_dependency_gaps']
    assert audit['writes_ledger'] is False and audit['grants_permission'] is False
    assert audit['provider_token_proof'] is False

    tampered = tmp_path / 'tampered'
    shutil.copytree(scripted['tree'], tampered)
    manifest = json.loads((tampered / 'tree.json').read_text(encoding='utf-8'))
    trace_path = tampered / manifest['nodes'][manifest['root']]['trace']
    raw = trace_path.read_bytes()
    assert b'source_input' in raw
    trace_path.write_bytes(raw.replace(b'source_input', b'source_outpuX', 1))
    with pytest.raises(ValueError):
        _audit_bundle(tampered)


def test_current_tree_loader_follows_verified_links_and_keeps_missing_children(tmp_path):
    child_trace = tmp_path / 'child.jsonl'
    child_head, _, child_rows = _make_trace(child_trace, [
        dict(name='child_task', type='task_contract', agent_id='child', task_id='task-child'),
        dict(name='child_end', type='sdk_model_input_outcome', agent_id='child',
             parents=('child_task',), call_id='call-child'),
    ])
    parent_trace = tmp_path / 'parent.jsonl'
    log = TraceLog(parent_trace)
    task_event = log.append(dict(type='task_contract', agent_id='main',
                                 task_id='task-main'))
    start_event = log.append(dict(type='subagent_start', agent_id='main',
                                  parents=[task_event], launch_id='launch-1',
                                  child_run_id='run-1/launch-1', child_agent_id='child',
                                  child_task_id='task-child', request_id='req-1',
                                  sdk_call_id='sdk-1', granted_operations=['read']))
    log.append(dict(type='subagent_return', agent_id='main', parents=[start_event],
                    launch_id='launch-1', request_id='req-1',
                    child_run_id='run-1/launch-1', start_event_id=start_event,
                    child_first_event_id=child_rows[0]['event_id'],
                    child_last_event_id=child_rows[-1]['event_id'],
                    trace_path=str(child_trace), trace_head=child_head,
                    state='completed', child_agent_id='child',
                    child_task_id='task-child', cleanup_confirmed=True))
    parent_head = log.head
    record = _record(tmp_path / 'run.json', parent_trace, parent_head, [],
                     sdk_components=dict(run_id='run-1'))
    tree = load_current_tree(record)
    assert [node['run_id'] for node in tree['nodes']] == ['run-1', 'run-1/launch-1']
    assert tree['trace_tree_verified'] is True
    assert tree['links'][0]['link_verified'] is True
    assert tree['timeline_order'][0] == verify_trace(
        parent_trace, expected_head=parent_head)[0]['event_id']
    assert tree['gateway_receipts_exported'] is False
    assert tree['evidence_complete'] is False
    audit = audit_current_tree(record)
    assert audit['trace_integrity_verified'] is True
    assert audit['complete_call_inventory'] is False
    assert audit['responsibility_bridge_complete'] is False

    # A missing child trace is a gap, not a fabricated node.
    child_trace.unlink()
    missing = load_current_tree(record)
    assert len(missing['nodes']) == 1
    assert missing['gaps'] and missing['gaps'][0]['gap'] == 'child_trace_unverified'
    assert missing['trace_tree_verified'] is False

    # A tampered child is refused as a trace chain and also contributes no events.
    child_trace.write_bytes(b'{"type":"task_contract","agent_id":"child"}\n')
    broken = load_current_tree(record)
    assert len(broken['nodes']) == 1
    assert broken['trace_tree_verified'] is False

    # A record without a trusted head is a gap, never an implicit zero/unknown.
    no_head = _record(tmp_path / 'nohead.json', parent_trace, None, [])
    tree = load_current_tree(no_head)
    assert tree['nodes'] == []
    assert any(gap['gap'] == 'trace_spec_missing_or_invalid' for gap in tree['gaps'])
    assert tree['trace_integrity_verified'] is False


def test_current_context_audit_uses_real_scripted_summaries(scripted, tmp_path):
    record_path, record = load_current_record(scripted['current_record'])
    origin = next(row['source_id'] for row in record['sources']
                  if row.get('kind') == 'mcp_return'
                  and row.get('text') == 'Alpha 17\nBeta 29\n')
    audit = audit_context_sources(record_path, original_source_id=origin)
    assert audit['status'] == 'PARTIAL'
    condition = audit['conditions'][0]
    assert condition['format'] == 'v62-run-record'
    assert condition['trace_integrity_verified'] is True
    assert condition['summaries'] >= 1
    assert condition['model_calls'] > 0
    assert condition['exact_summary_input_observations']
    assert condition['original_source_retained'] is True
    assert condition['final_file_observations_count'] == 1
    # This scripted run shows the known current-format gap: the summary text is
    # present in the final input, but the internal summary source is not in the
    # business dependency set, and the final file's parent chain does not reach
    # the original business source.  The auditor keeps both as gaps.
    assert condition['input_fields_missing_registered_summary_ancestor'] == len(
        condition['exact_summary_input_observations'])
    assert condition['intermediate_summary_chain_complete'] is False
    assert condition['final_file_original_ancestor_preserved'] is False
    assert any(gap['gap'] == 'summary_text_observed_but_internal_source_not_in_business_dependencies'
               for gap in condition['gaps'])
    assert any(gap['gap'] == 'record_schema_version_not_exported'
               for gap in condition['gaps'])
    assert condition['actual_provider_requests'] is None
    assert condition['authority_preserved'] is None
    assert condition['generated_word_causality'] is False

    with pytest.raises(ValueError):
        audit_context_sources(tmp_path / 'empty')


def test_internal_lineage_audit_runs_on_the_current_bundle(scripted):
    manifest = json.loads((Path(scripted['tree']) / 'tree.json').read_text(encoding='utf-8'))
    for node in manifest['nodes'].values():
        audit = audit_internal_lineage(scripted['tree'], node)
        assert audit['enabled'] is True
        assert audit['audit_only'] is True
        assert audit['authority_unchanged'] is True
        assert audit['responsibility_ledger_bridge_complete'] is False
        assert audit['generated_word_causality'] is False
    root = manifest['nodes'][manifest['root']]
    audit = audit_internal_lineage(scripted['tree'], root)
    assert audit['registered_artifact_versions'] >= 1
    assert audit['complete'] is True


def test_attenuated_accepts_current_contract_and_refuses_widening(scripted):
    manifest = json.loads((Path(scripted['tree']) / 'tree.json').read_text(encoding='utf-8'))
    parent = manifest['nodes'][manifest['root']]['bundle']['task']
    child = next(node['bundle']['task'] for run_id, node in manifest['nodes'].items()
                 if run_id != manifest['root'])
    assert attenuated(parent, child) is True
    widened = copy.deepcopy(child)
    widened['grants'][0]['max_uses'] = widened['grants'][0]['max_uses'] + 10
    assert attenuated(parent, widened) is False
    replaced = copy.deepcopy(child)
    replaced['task_id'] = parent['task_id']
    assert attenuated(parent, replaced) is False


def test_persistent_restoration_is_pure_and_exact(tmp_path):
    old_parent = _source('old-parent', 'parent text', kind='document')
    old_child = _source('old-child', 'child text', kind='derived',
                        parents=['old-parent'])
    old_bundle = dict(root='old-child', sources=[old_parent, old_child])
    snapshot = dict(version=1, rows=dict(key=dict(bundle=old_bundle, vector=[0.1])))
    snapshot_bytes = canonical(snapshot)
    store_head = hashlib.sha256(snapshot_bytes).hexdigest()
    current = [
        _source('new-parent', 'parent text', kind='document',
                uri='file:///synthetic/old-parent'),
        _source('new-child', 'child text', kind='derived', parents=['new-parent'],
                uri='file:///synthetic/old-child'),
    ]
    current_bytes = canonical(current)
    context = dict(writer_session='writer', reader_session='reader',
                   task_id='task-1', task_version=1, agent_id='main')
    mapping = {
        hashlib.sha256(canonical(old_parent)).hexdigest(): 'new-parent',
        hashlib.sha256(canonical(old_child)).hexdigest(): 'new-child',
    }
    observation = dict(version=1, store_head=store_head, context=context,
                       row_mappings=mapping)
    observation_bytes = canonical(observation)
    report = verify_restoration(
        snapshot_bytes=snapshot_bytes, expected_store_head=store_head, key='key',
        current_source_bytes=current_bytes,
        expected_current_sha256=hashlib.sha256(current_bytes).hexdigest(),
        observation_bytes=observation_bytes,
        expected_observation_sha256=hashlib.sha256(observation_bytes).hexdigest(),
        expected_context=context)
    assert report['status'] == 'verified_restoration'
    assert report['persisted_root'] == 'old-child'
    assert report['restored_root'] == 'new-child'
    assert report['retained_restrictions'] == dict(labels=[], purposes=[], recipients=[])
    assert {row['persisted_id']: row['restored_id'] for row in report['mappings']} == {
        'old-parent': 'new-parent', 'old-child': 'new-child'}
    with pytest.raises(ValueError):
        verify_restoration(
            snapshot_bytes=snapshot_bytes, expected_store_head=store_head, key='key',
            current_source_bytes=current_bytes,
            expected_current_sha256=hashlib.sha256(current_bytes).hexdigest(),
            observation_bytes=observation_bytes + b' ',
            expected_observation_sha256=hashlib.sha256(observation_bytes).hexdigest(),
            expected_context=context)


def test_missing_bundle_anchor_is_refused(tmp_path):
    bundle = tmp_path / 'bundle'
    bundle.mkdir()
    (bundle / 'tree.json').write_text('{}', encoding='utf-8')
    with pytest.raises((ValueError, OSError)):
        _audit_bundle(bundle)
    with pytest.raises((ValueError, OSError)):
        _audit_bundle(tmp_path / 'absent')
