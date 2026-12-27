"""Verify audit-only internal flow without converting it to business authority.

Adapted to the v6.2 record format: ``team3_lineage_started`` /
``team3_lineage_installed`` / ``team3_lineage_gap``,
``team3_internal_source`` (with ``producer_candidates``),
``team3_artifact_saved``, ``team3_internal_input`` /
``team3_artifact_reference`` over the native ``sdk_model_input`` witness, and
``team3_model_result``.

A missing run id, trace head, original gateway record or bounded inventory is
reported as a gap.  This module never fills such a field, never re-derives a
missing trace and never turns an unobserved call into a closed one.
"""
import json
from pathlib import Path

from agentguard.core.api_input_witness import load_api_input_witness, _body_bindings
from agentguard.core.audit import verify_trace
from agentguard.core.deepagents_backend import GuardedBackend
from agentguard.core.model_contract import digest_json
from .sdk_audit import require


def _node_shape(directory, node):
    directory = Path(directory)
    require(type(node) is dict, 'lineage_node_required')
    for field in ('trace', 'head', 'bundle'):
        require(field in node, 'lineage_node_' + field + '_missing')
    bundle = node['bundle']
    require(type(bundle) is dict, 'lineage_bundle_required')
    for field in ('run_id', 'task', 'gateway_records', 'source_snapshot'):
        require(field in bundle, 'lineage_bundle_' + field + '_missing')
    task = bundle['task']
    require(type(task) is dict and all(k in task for k in ('agent_id', 'version')),
            'lineage_bundle_task_identity_missing')
    snapshot = bundle['source_snapshot']
    require(type(snapshot) is dict and type(snapshot.get('records')) is list,
            'lineage_bundle_source_snapshot_missing')
    require(type(bundle['gateway_records']) is list, 'lineage_bundle_gateway_missing')
    trace = directory / node['trace']
    require(trace.is_file(), 'lineage_trace_original_missing')
    return directory, node, bundle, task, snapshot


def audit_internal_lineage(directory, node):
    directory, node, bundle, task, snapshot = _node_shape(directory, node)
    rows = verify_trace(directory / node['trace'], expected_head=node['head'])
    by = {e['event_id']: e for e in rows}
    records = {r['receipt']['call_id']: r for r in bundle['gateway_records']}
    sources = {s['source_id']: s for s in snapshot['records']}
    starts = {e['call_id']: e for e in rows if e['type'] == 'sdk_model_input_start'}
    inputs = {e['call_id']: e for e in rows if e['type'] == 'sdk_model_input'}
    registrations = {e['source_id']: e for e in rows
                     if e['type'] in {'team3_internal_source', 'team3_artifact_saved'}}
    saves = {e['artifact_ref']['artifact_id']: e for e in rows
             if e['type'] == 'team3_artifact_saved'}
    references = [e for e in rows if e['type'] == 'team3_artifact_reference']
    use_events = [e for e in rows if e['type'] == 'team3_internal_input']
    results = {e['call_id']: e for e in rows if e['type'] == 'team3_model_result'}
    installed = any(e['type'] == 'team3_lineage_installed' for e in rows)
    started = any(e['type'] == 'team3_lineage_started' for e in rows)
    install_failures = [e for e in rows if e['type'] == 'team3_lineage_install_failed']
    inventory = bundle.get('internal_lineage_inventory')
    enabled = bool(registrations or results or inventory is not None or installed)
    if not enabled:
        gaps = ['observer_not_installed']
        if started:
            gaps.append('observer_install_incomplete')
        for event in install_failures:
            gaps.append(dict(gap='observer_install_failed', stage=event.get('stage'),
                             error_type=event.get('error_type')))
        return dict(enabled=False, complete=False, graph_edges=[], gaps=gaps,
                    installed=False, authority_unchanged=True, audit_only=True,
                    responsibility_ledger_bridge_complete=False,
                    generated_word_causality=False)

    def ancestor(eid, target):
        pending, seen = [eid], set()
        while pending:
            current = pending.pop()
            if current == target:
                return True
            if current not in seen:
                seen.add(current)
                pending.extend(by[current]['parents'])
        return False

    gaps, artifact_gaps = [], []
    successful = {cid for cid, record in records.items() if record['status'] == 'ok'}
    # A successful call whose result observation is absent is an observation
    # gap, not a tamper verdict: the observer records the failure and refuses
    # the next send.  Extra results (never successful) would be a contradiction.
    for cid in sorted(successful - set(results)):
        gaps.append(dict(call_id=cid, gap='model_result_observation_missing'))
    require(not (set(results) - successful), 'lineage_result_inventory')
    for cid in sorted(successful - set(inputs)):
        gaps.append(dict(call_id=cid, gap='model_input_observation_missing'))
    require(len(registrations) == len([e for e in rows
            if e['type'] in {'team3_internal_source', 'team3_artifact_saved'}]),
            'lineage_duplicate_registration')
    require(len(saves) == len([e for e in rows if e['type'] == 'team3_artifact_saved']),
            'lineage_duplicate_artifact_version')
    for sid, event in registrations.items():
        source = sources.get(sid)
        require(source is not None and source['kind'] == 'derived'
                and event['source_digest'] == digest_json(source)
                and source['uri'].startswith(event['scheme'] + '://' + bundle['run_id'] + '/'
                                             + task['agent_id'] + '/'),
                'lineage_internal_source_changed')
        for parent in source['parent_ids']:
            if parent in registrations:
                require(ancestor(event['event_id'], registrations[parent]['event_id']),
                        'lineage_internal_parent_event_missing')
        candidates = event.get('producer_candidates')
        if candidates is None:  # records written before producer_candidates existed
            candidates = [] if event.get('producer_call_id') is None else [
                event['producer_call_id']]
        require(type(candidates) is list
                and all(type(cid) is str and cid in results for cid in candidates),
                'lineage_summary_producer_changed')
        if event['scheme'] == 'summary':
            if not candidates:
                artifact_gaps.append(dict(source_id=sid,
                                          gap='summary_producer_not_identified'))
            for cid in candidates:
                require(records[cid]['receipt']['role'] == 'summarizer'
                        and records[cid]['message'].get('content') == source['text']
                        and ancestor(event['event_id'], results[cid]['event_id']),
                        'lineage_summary_producer_changed')
            recorded = event.get('producer_call_id')
            require(recorded is None or recorded in candidates,
                    'lineage_summary_producer_disagrees_with_candidates')
    for cid, event in results.items():
        record = records.get(cid)
        require(record is not None, 'lineage_result_has_no_gateway_record')
        if cid not in inputs:
            continue  # already reported above
        require(event['response_sha256'] == digest_json(record['message'])
                and event['role'] == record['receipt']['role']
                and event['run_id'] == record['receipt']['run_id']
                and event['tool_call_ids'] == [call['id'] for call in
                                               (record['message'].get('tool_calls') or [])]
                and ancestor(event['event_id'], inputs[cid]['event_id']),
                'lineage_return_message_changed')
    expected_uses = {}
    field_views = {}
    for cid, event in inputs.items():
        body = load_api_input_witness(rows, by[event['input_witness_event_id']])
        field_views[cid] = _body_bindings(body)
        for path, view in field_views[cid].items():
            matches = []
            for sid, registered in registrations.items():
                # The registration must precede this input, not merely exist in
                # a final ledger whose later equal texts could be mistaken for it.
                if registered['sequence'] >= event['sequence']:
                    continue
                text, start = sources[sid]['text'], 0
                while text and (position := view.text.find(text, start)) >= 0:
                    matches.append(dict(
                        source_id=sid, registration_event_id=registered['event_id'],
                        byte_start=len(view.text[:position].encode('utf-8')),
                        byte_end=len(view.text[:position + len(text)].encode('utf-8'))))
                    start = position + len(text)
            if matches:
                expected_uses[cid, tuple(path)] = matches
    automatic = inventory is not None
    if inventory is not None:
        require(inventory.get('protocol') == 'team3-source-audit-v2'
                and inventory.get('namespace') == [bundle['run_id'], task['agent_id'],
                                                   'task-' + str(task['version'])],
                'lineage_store_inventory_identity')
        if (not inventory.get('healthy')
                or set(inventory.get('native_store_source_ids', ())) != set(registrations)
                or set(inventory.get('observed_source_ids', ())) != set(registrations)
                or set(inventory.get('artifact_ids', ())) != set(saves)):
            artifact_gaps.append(dict(gap='native_internal_store_observation_inventory_incomplete'))
    else:
        artifact_gaps.append(dict(gap='automatic_content_inventory_unavailable'))
    if not installed:
        gaps.append(dict(gap='observer_installed_marker_missing'))
    for event in rows:
        if event['type'] == 'team3_lineage_gap':
            artifact_gaps.append(dict(gap='recorded_source_observer_failure',
                                      stage=event.get('stage'),
                                      event_id=event['event_id']))
    for aid, event in saves.items():
        ref = event['artifact_ref']
        source = sources[event['source_id']]
        require(ref['source_id'] == source['source_id']
                and ref['namespace'] == [bundle['run_id'], task['agent_id'],
                                         'task-' + str(task['version'])]
                and isinstance(ref['version'], int) and ref['version'] >= 1,
                'lineage_artifact_namespace_or_version')
        candidates = []
        if event['source_text_is_body']:
            require(source['sha256'] == ref['sha256']
                    and len(source['text'].encode('utf-8')) == ref['length']
                    and event['body_readback_verified'] is True,
                    'lineage_artifact_readback_binding')
            for cid, native in inputs.items():
                if native['sequence'] >= event['sequence']:
                    continue
                for path, view in field_views[cid].items():
                    if view.text == source['text']:
                        candidates.append((native['event_id'], tuple(path)))
        else:
            require(event['body_readback_verified'] is False,
                    'lineage_descriptor_claimed_raw_readback')
            artifact_gaps.append(dict(source_id=source['source_id'],
                                      gap='artifact_body_not_recoverable_from_ledger_text'))
        observed_candidates = [(c['input_event_id'], tuple(c['path']))
                               for c in event['input_candidates']]
        require(len(observed_candidates) == len(candidates)
                and set(observed_candidates) == set(candidates),
                'lineage_archived_input_field_candidates')
        require(all(ancestor(event['event_id'], eid) for eid, _ in observed_candidates),
                'lineage_archive_input_edge_missing')
        previous = event['previous_artifact_id']
        prior = [saved for saved in saves.values()
                 if saved['sequence'] < event['sequence']
                 and saved['artifact_ref']['name'] == ref['name']] if ref['name'] else []
        if prior:
            actual_previous = max(prior, key=lambda e: e['sequence'])
            require(previous == actual_previous['artifact_ref']['artifact_id']
                    and actual_previous['artifact_ref']['version'] + 1 == ref['version']
                    and ancestor(event['event_id'], actual_previous['event_id']),
                    'lineage_archive_version_order')
        else:
            require(previous is None and ref['version'] == 1,
                    'lineage_archive_first_version')
    expected_references = {}
    for cid, native in inputs.items():
        current = {}
        for saved in saves.values():
            name = saved['artifact_ref']['name']
            if name and saved['sequence'] < native['sequence']:
                current[name] = saved
        for path, view in field_views[cid].items():
            matches = []
            for name, saved in current.items():
                start = 0
                while (position := view.text.find(name, start)) >= 0:
                    matches.append(dict(
                        artifact_id=saved['artifact_ref']['artifact_id'],
                        saved_event_id=saved['event_id'],
                        byte_start=len(view.text[:position].encode('utf-8')),
                        byte_end=len(view.text[:position + len(name)].encode('utf-8'))))
                    start = position + len(name)
            if matches:
                expected_references[cid, tuple(path)] = matches
    require(len(references) == len(expected_references),
            'lineage_archive_reference_inventory')
    seen_references = set()
    for event in references:
        cid, path = event['call_id'], tuple(event['path'])
        key = cid, path
        require(key not in seen_references
                and event['matches'] == expected_references.get(key),
                'lineage_archive_reference_bytes')
        seen_references.add(key)
        require(event['grants_permission'] is False
                and event['input_event_id'] == inputs[cid]['event_id']
                and event['input_witness_event_id'] == inputs[cid]['input_witness_event_id']
                and event['run_id'] == inputs[cid]['run_id']
                and event['role'] == inputs[cid]['role']
                and ancestor(event['event_id'], inputs[cid]['event_id'])
                and all(ancestor(event['event_id'], m['saved_event_id'])
                        for m in event['matches']),
                'lineage_archive_reference_identity')
        if cid in results:
            require(ancestor(results[cid]['event_id'], event['event_id']),
                    'lineage_archive_reference_result_edge')
        elif records.get(cid, {}).get('status') == 'ok':
            gaps.append(dict(call_id=cid, gap='model_result_observation_missing_after_artifact_reference'))
        else:
            artifact_gaps.append(dict(call_id=cid, gap='model_failed_after_artifact_reference'))
    require(len(use_events) == len(expected_uses), 'lineage_internal_use_inventory')
    observations = []
    seen = set()
    for event in use_events:
        cid, path = event['call_id'], tuple(event['path'])
        key = cid, path
        require(key in expected_uses and key not in seen
                and event['matches'] == expected_uses[key], 'lineage_byte_match_changed')
        seen.add(key)
        native = inputs[cid]
        require(event['input_event_id'] == native['event_id']
                and event['input_witness_event_id'] == native['input_witness_event_id']
                and event['grants_permission'] is False
                and event['run_id'] == native['run_id']
                and event['role'] == native['role']
                and ancestor(event['event_id'], native['event_id']),
                'lineage_input_identity_changed')
        if cid in results:
            require(ancestor(results[cid]['event_id'], event['event_id']),
                    'lineage_input_result_edge_missing')
        elif records.get(cid, {}).get('status') == 'ok':
            gaps.append(dict(call_id=cid, gap='model_result_observation_missing_after_internal_input'))
        else:
            gaps.append(dict(call_id=cid, gap='model_failed_after_internal_input'))
        for match in event['matches']:
            require(ancestor(event['event_id'], match['registration_event_id']),
                    'lineage_source_use_edge_missing')
        grouped = {}
        for match in event['matches']:
            grouped.setdefault((match['byte_start'], match['byte_end']), []).append(
                match['source_id'])
        observations.append(dict(
            event_id=event['event_id'], call_id=cid, path=list(path),
            occurrences=[dict(byte_start=start, byte_end=end, possible_source_ids=sids,
                              instance_unique=len(sids) == 1)
                         for (start, end), sids in grouped.items()]))
    # Internal-purpose records must stay out of Authority's business input set.
    require(all(not set(registrations) & set(start['dependency_ids'])
                for start in starts.values()),
            'lineage_audit_source_leaked_into_business_dependencies')
    proposals = {e['request_id']: e for e in rows if e['type'] == 'tool_proposal'}
    decisions = {e['request_id']: e for e in rows if e['type'] == 'tool_decision'}
    graph_edges, operations, sdk_ids = [], [], {}
    for cid, record in records.items():
        if record['status'] != 'ok' or record['receipt']['role'] not in {'planner', 'child'}:
            continue
        for call in record['message'].get('tool_calls') or []:
            require(call['id'] not in sdk_ids, 'lineage_reused_sdk_call_id')
            sdk_ids[call['id']] = cid, call
    seen_requests = set()
    links_present = 'sdk_operation_links' in bundle
    if not links_present:
        gaps.append(dict(gap='sdk_operation_links_unavailable'))
    for link in bundle.get('sdk_operation_links', []):
        rid = link['request_id']
        require(rid not in seen_requests and rid in proposals
                and link['sdk_call_id'] in sdk_ids, 'lineage_sdk_operation_binding')
        seen_requests.add(rid)
        cid, call = sdk_ids[link['sdk_call_id']]
        proposal = proposals[rid]
        require(cid in results and results[cid]['sequence'] < proposal['sequence']
                and link['tool'] == proposal['tool']
                and decisions[rid]['decision'] == link['state'],
                'lineage_operation_order_or_state')
        # Use the actual host backend's locator conversion, never basename-only
        # matching which could conflate different paths.
        is_write = call['function']['name'] == 'write_file' and proposal['tool'] == 'fs.write'
        is_read = call['function']['name'] == 'read_file' and proposal['tool'] == 'fs.read'
        is_delegate = call['function']['name'] == 'task' and proposal['tool'] == 'agent.delegate'
        supported = is_write or is_read or is_delegate
        if supported:
            args = call['function']['arguments']
            args = json.loads(args) if isinstance(args, str) else args
            if is_write:
                require(set(args) == {'file_path', 'content'}
                        and proposal['arguments'] == dict(
                            path=GuardedBackend.locator(args['file_path']),
                            content=args['content']),
                        'lineage_exact_sdk_write_arguments')
            elif is_read:
                require('file_path' in args and set(args) <= {'file_path', 'offset', 'limit'}
                        and proposal['arguments'] == dict(
                            path=GuardedBackend.locator(args['file_path'])),
                        'lineage_exact_sdk_read_arguments')
            else:
                launches = [e for e in rows
                            if e['type'] == 'subagent_start' and e['request_id'] == rid]
                # The actual Host launch binds the requested template and SDK
                # call. Its manifest was admitted by the unchanged delegation
                # executor; this audit does not invent a name-to-path rule.
                require(set(args) == {'description', 'subagent_type'}
                        and proposal['arguments']['task'] == args['description']
                        and set(proposal['arguments']) == {'task', 'manifest'},
                        'lineage_exact_sdk_delegate_binding')
                if launches:
                    require(len(launches) == 1
                            and launches[0]['template_id'] == args['subagent_type']
                            and launches[0]['sdk_call_id'] == link['sdk_call_id'],
                            'lineage_exact_sdk_delegate_binding')
                else:
                    # A refusal has no child launch to authenticate the
                    # template mapping. Retain its actual native proposal,
                    # but do not claim a complete parameter association.
                    supported = False
            if supported:
                graph_edges.append(dict(from_event=results[cid]['event_id'],
                                        to_event=proposal['event_id'],
                                        kind='verified_sdk_call_binding'))
        operations.append(dict(**link, model_call_id=cid,
                               exact_write_arguments_verified=is_write,
                               exact_host_arguments_verified=supported))
    return dict(enabled=True, complete=bool(results) and seen == set(expected_uses)
                and not gaps and not artifact_gaps,
                installed=installed,
                registered_internal_sources=sum(
                    e['type'] == 'team3_internal_source' for e in registrations.values()),
                registered_artifact_versions=len(saves),
                artifact_reference_observations=len(references),
                archive_input_field_matches=sum(len(e['input_candidates'])
                                                for e in saves.values()),
                artifact_gaps=artifact_gaps, input_observations=observations,
                automatic_content_inventory_supported=automatic,
                automatic_content_inventory_complete=automatic and not artifact_gaps,
                model_results=len(results), operations=operations,
                graph_edges=graph_edges, gaps=gaps,
                operation_arguments_complete=links_present and all(
                    op['exact_host_arguments_verified'] for op in operations),
                unsupported_operation_tools=sorted(
                    {op['tool'] for op in operations
                     if not op['exact_host_arguments_verified']}),
                audit_only=True, authority_unchanged=True,
                responsibility_ledger_bridge_complete=False,
                generated_word_causality=False,
                duplicate_text_instance_resolution='all prior matching instances retained')
