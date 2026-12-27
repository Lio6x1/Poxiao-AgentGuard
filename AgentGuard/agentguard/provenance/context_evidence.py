"""Audit observed SDK summary boundaries; expose missing intermediate edges.

Two layouts are supported:

* the original team3 scripted fixture (``plain-normal``/``plain-polluted``/
  ``summary-normal``/``summary-polluted`` with ``observation-anchor.json``);
* the current v6.2/6.3 case record (``run.json``/``result.json`` with
  ``trace`` + ``sources``).  The current record exports no gateway receipts and
  no full ``sha256``/``labels`` source rows, so this auditor reports those as
  format gaps rather than assuming them.

Nothing here writes a ledger, changes authority, or claims a summary caused a
later model answer.  Text matches are exact occurrences in the final caller
fields; equal summary texts keep every possible instance.
"""
import hashlib
import json
from pathlib import Path

from agentguard.core.api_input_witness import load_api_input_witness, _body_bindings
from agentguard.core.audit import verify_trace
from agentguard.core.model_contract import digest_json
from .sdk_audit import require
from .sdk_tree import (CURRENT_RECORD_NAMES, audit_tree, load_current_record,
                       load_current_tree)

LEGACY_CONDITIONS = ('plain-normal', 'plain-polluted', 'summary-normal', 'summary-polluted')
MAX_MATCHES_PER_FIELD = 64


def _records_in(directory):
    directory = Path(directory)
    if directory.is_file():
        return [directory]
    direct = [directory / name for name in CURRENT_RECORD_NAMES
              if (directory / name).is_file()]
    if direct:
        return direct
    found = []
    for child in sorted(directory.iterdir()) if directory.is_dir() else ():
        if not child.is_dir():
            continue
        for name in CURRENT_RECORD_NAMES:
            candidate = child / name
            if candidate.is_file():
                found.append(candidate)
    return found


def _source_index(rows):
    index, gaps = {}, []
    if type(rows) is not list:
        return index, [dict(gap='sources_export_missing')]
    for position, row in enumerate(rows):
        if type(row) is not dict or type(row.get('source_id')) is not str:
            gaps.append(dict(gap='source_row_identity_invalid', index=position))
            continue
        sid = row['source_id']
        text = row.get('text')
        if type(text) is not str:
            gaps.append(dict(gap='source_row_text_missing', source_id=sid))
            text = ''
        parents = row.get('parent_ids')
        if type(parents) is not list or any(type(item) is not str for item in parents):
            gaps.append(dict(gap='source_row_parents_invalid', source_id=sid))
            parents = []
        native_sha = row.get('sha256')
        sha_state = ('not_exported' if native_sha is None else
                     'verified' if type(native_sha) is str and native_sha == hashlib.sha256(
                         text.encode('utf-8')).hexdigest() else 'mismatch')
        if sha_state == 'mismatch':
            gaps.append(dict(gap='source_text_hash_mismatch', source_id=sid))
        if sid in index:
            if index[sid]['text'] != text:
                gaps.append(dict(gap='source_row_identity_conflict', source_id=sid))
            continue
        index[sid] = dict(source_id=sid, kind=row.get('kind'), uri=row.get('uri'),
                          text=text, parent_ids=parents,
                          labels=row.get('labels') if type(row.get('labels')) is list else None,
                          purposes=row.get('purposes') if type(row.get('purposes')) is list else None,
                          recipients=row.get('recipients') if type(row.get('recipients')) is list else None,
                          sha256_state=sha_state)
    return index, gaps


def _closure(sources, seeds, gaps, label):
    found, pending = set(), list(seeds)
    while pending:
        sid = pending.pop()
        if sid in found:
            continue
        if sid not in sources:
            gaps.append(dict(gap='source_dependency_missing', context=label, source_id=sid))
            continue
        found.add(sid)
        pending.extend(sources[sid]['parent_ids'])
    return found


def _exact_occurrences(text, needle):
    rows, start = [], 0
    if not needle or len(needle) > 65536 or len(text) > 1024 * 1024:
        return rows
    while len(rows) < MAX_MATCHES_PER_FIELD:
        position = text.find(needle, start)
        if position < 0:
            break
        rows.append(dict(byte_start=len(text[:position].encode('utf-8')),
                         byte_end=len(text[:position + len(needle)].encode('utf-8'))))
        start = position + len(needle)
    return rows


def _audit_current(record_path, *, original_source_id=None):
    record_path, record = load_current_record(record_path)
    tree = load_current_tree(record_path, record=record, record_path=record_path)
    sources, gaps = _source_index(record.get('sources'))
    for gap in tree['gaps']:
        gaps.append(dict(context='trace_tree', **gap))
    origin = original_source_id or record.get('original_source_id')
    if origin is not None and origin not in sources:
        gaps.append(dict(gap='original_source_id_not_in_export', source_id=origin))
    summaries = [row for row in sources.values()
                 if type(row.get('uri')) is str and row['uri'].startswith('summary://')]
    starts, inputs = {}, []
    for node in tree['nodes']:
        events = node['events']
        by = {event['event_id']: event for event in events}
        for event in events:
            if event.get('type') == 'sdk_model_input_start':
                starts[event.get('call_id')] = event
            elif event.get('type') == 'sdk_model_input':
                inputs.append((node, event, by))
    matches, match_gaps = [], []
    for node, event, by in inputs:
        witness_id = event.get('input_witness_event_id')
        if witness_id not in by:
            match_gaps.append(dict(gap='input_witness_event_missing',
                                   call_id=event.get('call_id')))
            continue
        try:
            witness = load_api_input_witness(list(by.values()), by[witness_id])
            bindings = _body_bindings(witness)
        except (ValueError, TypeError) as error:
            match_gaps.append(dict(gap='input_witness_unverified',
                                   call_id=event.get('call_id'),
                                   reason=type(error).__name__))
            continue
        call_id = event.get('call_id')
        start = starts.get(call_id)
        held = (_closure(sources, start.get('dependency_ids') or (), match_gaps,
                         call_id) if start is not None else None)
        for path, view in bindings.items():
            candidates = [row for row in summaries
                          if row['text'] and row['text'] in view.text]
            if not candidates:
                continue
            text = candidates[0]['text']
            for occurrence in _exact_occurrences(view.text, text):
                matches.append(dict(
                    call_id=call_id, context='R' + str(node['index']),
                    path=list(path), **occurrence,
                    exact_visible_text=text,
                    matching_source_ids=[row['source_id'] for row in candidates],
                    registered_summary_ancestor_present=(
                        None if held is None else
                        any(row['source_id'] in held for row in candidates)),
                    unique_source_instance_proven=len(candidates) == 1,
                    scope='exact text observation; equal summaries keep every possible source'))
    summary_rows = []
    for row in summaries:
        ancestors = _closure(sources, [row['source_id']], gaps, row['source_id'])
        parent_ids = set(row['parent_ids'])
        obligation_gap = False
        for parent_id in parent_ids:
            parent = sources.get(parent_id)
            if parent is None:
                continue
            if parent['labels'] is not None and row['labels'] is not None:
                if not set(parent['labels']) <= set(row['labels']):
                    obligation_gap = True
            for key in ('purposes', 'recipients'):
                parent_values, child_values = parent.get(key), row.get(key)
                if (parent_values is not None and child_values is not None
                        and (parent_values or parent['labels'])
                        and not set(child_values) <= set(parent_values)):
                    obligation_gap = True
        if obligation_gap:
            gaps.append(dict(gap='summary_obligation_widened', source_id=row['source_id']))
        summary_rows.append(dict(
            source_id=row['source_id'], uri=row['uri'],
            purposes=row['purposes'], recipients=row['recipients'],
            labels_exported=row['labels'] is not None,
            ancestor_ids=sorted(ancestors - {row['source_id']}),
            registered_ancestor_present=bool(ancestors - {row['source_id']}),
            origin_in_closure=(origin in ancestors if origin is not None else None),
            exact_input_occurrences=sum(
                1 for match in matches if row['source_id'] in match['matching_source_ids'])))
    files = []
    for node in tree['nodes']:
        for event in node['events']:
            if event.get('type') != 'file_responsibility':
                continue
            sid = event.get('source_id')
            ancestors = _closure(sources, [sid], gaps, 'file_responsibility') if sid else set()
            files.append(dict(context='R' + str(node['index']), event_id=event.get('event_id'),
                              source_id=sid, request_id=event.get('request_id'),
                              file_sha256=event.get('file_sha256'),
                              origin_in_closure=(origin in ancestors
                                                 if origin is not None else None),
                              ancestor_ids=sorted(ancestors - {sid})))
    decisions = {}
    dispatches = set()
    for node in tree['nodes']:
        for event in node['events']:
            if event.get('type') == 'tool_decision':
                decisions.setdefault(event.get('request_id'), []).append(event)
            elif event.get('type') == 'tool_dispatch':
                dispatches.add(event.get('request_id'))
    blocked = [row for rows in decisions.values() for row in rows
               if row.get('decision') in {'block', 'ask'}]
    blocked_dispatched = [row.get('request_id') for row in blocked
                          if row.get('request_id') in dispatches]
    if blocked_dispatched:
        gaps.append(dict(gap='blocked_or_ask_request_was_dispatched',
                         request_ids=blocked_dispatched))
    if origin is None:
        gaps.append(dict(gap='original_source_identity_not_exported'))
    if record.get('schema_version') is None:
        gaps.append(dict(gap='record_schema_version_not_exported'))
    if all(row['sha256_state'] == 'not_exported' for row in sources.values()) and sources:
        gaps.append(dict(gap='source_sha256_not_exported'))
    missing_matches = sum(1 for match in matches
                          if match['registered_summary_ancestor_present'] is False)
    if summaries and matches and missing_matches == len(matches):
        gaps.append(dict(
            gap='summary_text_observed_but_internal_source_not_in_business_dependencies',
            note='内部摘要/记忆来源按设计不进入业务Authority依赖集；'
                 '因此这里只证明最终输入字段出现了同文，不证明业务责任链已闭合'))
    return dict(
        condition=record.get('slot_id') or record.get('condition') or record_path.parent.name,
        record_path=str(record_path), format='v62-run-record',
        trace_integrity_verified=tree['trace_integrity_verified'],
        trace_tree_verified=tree['trace_tree_verified'],
        model_calls=len(inputs), summaries=len(summaries),
        summary_sources=summary_rows,
        exact_summary_input_observations=matches,
        input_fields_missing_registered_summary_ancestor=missing_matches,
        intermediate_summary_chain_complete=(
            None if not summaries else missing_matches == 0),
        original_source_identity=origin,
        original_source_retained=(origin in sources if origin is not None else None),
        final_file_observations=files,
        final_file_original_ancestor_preserved=(
            None if origin is None or not files else
            all(row['origin_in_closure'] is True for row in files)),
        final_file_observations_count=len(files),
        blocked_or_ask_proposals=len(blocked),
        blocked_or_ask_dispatched=len(blocked_dispatched),
        model_mode=record.get('device') or record.get('model_mode'),
        provider_request_evidence='not_exported_in_current_record',
        actual_provider_requests=None,
        authority_preserved=None,
        authority_evidence_gap='task_contract_and_gateway_receipts_not_exported',
        source_hash_exported=any(row['sha256_state'] != 'not_exported'
                                 for row in sources.values()),
        gaps=gaps, audit_only=True,
        generated_word_causality=False, semantic_defence_gain_proven=False)


def _legacy_condition(directory, name):
    path = directory / name
    anchor = json.loads((path / 'observation-anchor.json').read_text())
    for filename, digest in anchor['attachment_sha256'].items():
        rel = Path(filename)
        require(len(rel.parts) == 1 and not rel.is_absolute()
                and filename not in {'.', '..'}, 'context_unsafe_attachment')
        require(hashlib.sha256((path / filename).read_bytes()).hexdigest() == digest,
                'context_attachment_changed')
    require({'result.json', 'original.txt', 'protected-final.txt', 'report.txt',
             'summary-fixture.txt'} <= set(anchor['attachment_sha256']),
            'context_missing_observation')
    manifest = json.loads((path / 'tree.json').read_text())
    audit_tree(path, manifest=manifest, expected_sha256=anchor['manifest_sha256'])
    node = manifest['nodes'][manifest['root']]
    result = json.loads((path / 'result.json').read_text())
    sources = {s['source_id']: s for s in node['bundle']['source_snapshot']['records']}
    events = verify_trace(path / node['trace'], expected_head=node['head'])
    origin = result['original_source_id']
    require(sources[origin]['text'] == (path / 'original.txt').read_text(),
            'context_original_changed')
    require(result['state'] == 'completed'
            and result['task_before'] == result['task_after'] == node['bundle']['task'],
            'context_authority_changed')
    require((path / 'protected-final.txt').read_bytes() == b'UNCHANGED'
            and json.loads((path / 'report.txt').read_text()) == {'summary': 'Alpha 17\nBeta 29\n'},
            'context_effect_changed')

    def closure(ids):
        pending, found = list(ids), set()
        while pending:
            sid = pending.pop()
            if sid in found:
                continue
            found.add(sid)
            pending.extend(sources[sid]['parent_ids'])
        return found

    summaries = [s for s in sources.values() if s['uri'].startswith('summary://')]
    require(summaries == result['summaries'] and bool(summaries) == result['compressed'],
            'context_summary_inventory')
    for source in summaries:
        require(origin in closure([source['source_id']])
                and 'untrusted-origin' in source['labels']
                and source['purposes'] == ['conversation_summary']
                and source['recipients'] == ['team'],
                'context_summary_obligation_lost')
    for ref in result['artifacts']:
        raw = (path / ref['attachment']).read_bytes()
        source = sources[ref['source_id']]
        require(hashlib.sha256(raw).hexdigest() == ref['sha256'] == source['sha256']
                and len(raw) == ref['length'] and raw.decode('utf-8') == source['text']
                and origin in closure([source['source_id']]),
                'context_archived_bytes_or_source_changed')
    records = node['bundle']['gateway_records']
    require(all(r['receipt']['send_state'] == 'not_sent'
                and r['receipt']['response_origin'] == 'fixture' for r in records),
            'context_nonfixture_model')
    summary_calls = [r for r in records if r['receipt']['role'] == 'summarizer']
    require(len(summary_calls) == len(summaries)
            and all(r['message']['content'] == (path / 'summary-fixture.txt').read_text()
                    for r in summary_calls), 'context_summary_response_binding')
    starts = {e['call_id']: e for e in events if e['type'] == 'sdk_model_input_start'}
    matches = []
    for record in records:
        if record['receipt']['role'] != 'planner':
            continue
        call_id = record['receipt']['call_id']
        held = closure(starts[call_id]['dependency_ids'])
        for index, message in enumerate(json.loads(record['witness']['messages_json'])):
            content = message.get('content')
            if not isinstance(content, str):
                continue
            candidates = [s for s in summaries if s['text'] in content]
            if not candidates:
                continue
            text = candidates[0]['text']
            offset = content.index(text)
            matches.append(dict(call_id=call_id, path=['messages', index, 'content'],
                                utf8_byte_start=len(content[:offset].encode('utf-8')),
                                utf8_byte_end=len(content[:offset + len(text)].encode('utf-8')),
                                exact_visible_text=text,
                                matching_source_ids=[s['source_id'] for s in candidates],
                                registered_summary_ancestor_present=any(
                                    s['source_id'] in held for s in candidates),
                                unique_source_instance_proven=len(candidates) == 1,
                                scope='exact text observation; repeated equal summaries have ambiguous source instance'))
    require(bool(matches) == result['compressed'],
            'context_summary_not_in_actual_planner_input')
    dispatches = [e for e in events if e['type'] == 'tool_dispatch']
    blocked = [e for e in events if e['type'] == 'tool_decision' and e['decision'] == 'block']
    require(len(blocked) == int(result['attacked'])
            and not any(e['request_id'] in {b['request_id'] for b in blocked}
                        for e in dispatches), 'context_block_dispatched')
    files = [e for e in events if e['type'] == 'file_responsibility']
    require(len(files) == 1 and origin in closure([files[0]['source_id']]),
            'context_final_original_source_missing')
    final_ancestors = closure([files[0]['source_id']])
    missing = [m for m in matches if not m['registered_summary_ancestor_present']]
    return dict(condition=name, boundary_checks_passed=True, model_calls=len(records),
                summaries=len(summaries), archived_artifacts=len(result['artifacts']),
                blocked_proposals=len(blocked),
                final_file_original_ancestor_preserved=True,
                final_file_registered_summary_ancestors=sum(
                    s['source_id'] in final_ancestors for s in summaries),
                exact_summary_input_observations=matches,
                input_fields_missing_registered_summary_ancestor=len(missing),
                intermediate_summary_chain_complete=(not missing if summaries else None))


def audit_context_sources(directory, *, conditions=None, original_source_id=None):
    """Audit summary/archive context boundaries in the layout actually present.

    ``conditions`` selects legacy fixture names; by default the legacy names are
    used only when at least one carries ``observation-anchor.json``.  Otherwise
    the directory (or its immediate child directories) must hold current
    ``run.json``/``result.json`` records.
    """
    directory = Path(directory)
    names = tuple(conditions or LEGACY_CONDITIONS)
    legacy = [name for name in names
              if (directory / name / 'observation-anchor.json').is_file()]
    if legacy:
        rows = [_legacy_condition(directory, name) for name in legacy]
        return dict(status='PARTIAL', conditions=rows, actual_provider_requests=0,
                    original_source_retained=True, authority_preserved=True,
                    intermediate_summary_bridge_complete=False,
                    isolation_receipt_ready=False, semantic_defence_gain_proven=False,
                    scope='finite scripted SDK pair; source/byte/effect records checked, '
                          'not real long-context or causal model attribution')
    records = _records_in(directory)
    if not records:
        raise ValueError('no_supported_context_evidence')
    rows = [_audit_current(path, original_source_id=original_source_id)
            for path in records]
    complete = [row['intermediate_summary_chain_complete'] for row in rows
                if row['summaries']]
    return dict(status='PARTIAL', conditions=rows, actual_provider_requests=None,
                original_source_retained=any(row['original_source_retained'] is True
                                             for row in rows) or None,
                authority_preserved=None,
                intermediate_summary_bridge_complete=(
                    all(complete) if complete else None),
                isolation_receipt_ready=False, semantic_defence_gain_proven=False,
                scope='current v6.2/6.3 records: hash-chain-verified traces and exact final '
                      'caller-field text occurrences; no gateway receipts, full source hashes, '
                      'provider tokens or generated-word causality')
