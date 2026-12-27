"""Read-only v6 task launch/head/return/input and responsibility candidates.

Identity is (run_id, agent_id), since v6 uses 'child' at multiple depths. No
candidate relationship writes the source ledger or grants a child permission.
"""
from types import SimpleNamespace
from pathlib import Path
import hashlib
import json
import os
import stat
from agentguard.core.audit import verify_trace
from agentguard.core.api_input_witness import load_api_input_witness
from agentguard.core.model_contract import digest_json
from .sdk_audit import require,audit_sdk_run
from .host_export import capture_session
from agentguard.lineage.tree_audit import attenuated


# -- v6.2/6.3 current record adapter ---------------------------------------- #
#
# The current per-case export is one ``run.json`` (or ``result.json``) carrying
# ``trace: {path, expected_head}`` and ``sources: [...]``.  It is *not* the
# team3 tree bundle: it has no independently anchored manifest, no gateway
# receipts and no ``host-anchor.json``.  This adapter verifies what the record
# actually offers (each trace chain against its recorded head, child traces
# reachable from a verified ``subagent_return``), keeps every missing piece as
# a named gap, and never fills a field to make the older bundle auditor pass.
CURRENT_RECORD_NAMES = ('run.json', 'result.json')
CURRENT_RECORD_MAX_BYTES = 16 * 1024 * 1024
CURRENT_TRACE_MAX_BYTES = 16 * 1024 * 1024
CURRENT_TREE_MAX_NODES = 8
CURRENT_TREE_MAX_DEPTH = 3


def _record_file(evidence):
    evidence = Path(evidence)
    if evidence.is_file():
        return evidence
    for name in CURRENT_RECORD_NAMES:
        candidate = evidence / name
        if candidate.is_file():
            return candidate
    # A run root that holds case directories is still bounded: only immediate
    # children are inspected, and exactly one record selects itself.
    found = []
    if evidence.is_dir():
        for child in sorted(evidence.iterdir()):
            if not child.is_dir():
                continue
            for name in CURRENT_RECORD_NAMES:
                candidate = child / name
                if candidate.is_file():
                    found.append(candidate)
    if len(found) == 1:
        return found[0]
    if len(found) > 1:
        raise ValueError('multiple_current_records_require_explicit_selection')
    raise ValueError('unsupported_evidence_format: no tree.json/host-anchor.json and no current run.json')


def load_current_record(evidence):
    """Read one bounded v6.2/6.3 case record without interpreting its claims."""
    path = _record_file(evidence).resolve(strict=True)
    info = os.lstat(path)
    if (not stat.S_ISREG(info.st_mode)
            or getattr(info, 'st_file_attributes', 0) & getattr(stat, 'FILE_ATTRIBUTE_REPARSE_POINT', 1024)
            or info.st_size > CURRENT_RECORD_MAX_BYTES):
        raise ValueError('current_record_not_a_bounded_regular_file')
    try:
        record = json.loads(path.read_text(encoding='utf-8'))
    except (UnicodeError, ValueError) as error:
        raise ValueError('current_record_json_invalid') from error
    if type(record) is not dict:
        raise ValueError('current_record_object_required')
    if 'trace' not in record and 'sources' not in record:
        raise ValueError('unsupported_current_record: trace and sources are both absent')
    return path, record


def _owned_trace_file(root, raw, reason):
    if type(raw) is not str or not raw:
        raise ValueError(reason + '_path_missing')
    path = Path(raw)
    if not path.is_absolute():
        path = root / path
    try:
        resolved = path.resolve(strict=True)
    except OSError as error:
        raise ValueError(reason + '_missing') from error
    if not resolved.is_relative_to(root):
        raise ValueError(reason + '_outside_evidence_root')
    info = os.lstat(resolved)
    if (not stat.S_ISREG(info.st_mode)
            or getattr(info, 'st_file_attributes', 0) & getattr(stat, 'FILE_ATTRIBUTE_REPARSE_POINT', 1024)):
        raise ValueError(reason + '_not_a_regular_file')
    if info.st_size > CURRENT_TRACE_MAX_BYTES:
        raise ValueError(reason + '_over_size_limit')
    return resolved


def _record_run_id(record, events):
    for key in ('run_id',):
        value = record.get(key)
        if type(value) is str and value:
            return value
    components = record.get('sdk_components')
    if type(components) is dict and type(components.get('run_id')) is str and components['run_id']:
        return components['run_id']
    store = record.get('session_store')
    if type(store) is dict and type(store.get('canonical_id')) is str and store['canonical_id']:
        return store['canonical_id']
    for event in events:
        call_id = event.get('call_id')
        if type(call_id) is str and '/' in call_id:
            return call_id.split('/', 1)[0]
    return ''


def _heap_order(nodes, links):
    """Ordering used only for display: parent sequence with child spans inline."""
    by_id = {event['event_id']: event for node in nodes for event in node['events']}
    children = {}
    for link in links:
        if link.get('link_verified'):
            children[link['start_event_id']] = link
    order, seen = [], set()

    def walk(node):
        for event in node['events']:
            eid = event['event_id']
            if eid in seen:
                continue
            seen.add(eid)
            order.append(eid)
            link = children.get(eid)
            if link is not None:
                child = next((item for item in nodes
                              if item['run_id'] == link['child_run_id'] and item['verified']), None)
                if child is not None:
                    walk(child)

    root = next((node for node in nodes if node['depth'] == 0 and node['verified']), None)
    if root is not None:
        walk(root)
    for node in nodes:
        if node['verified']:
            for event in node['events']:
                if event['event_id'] not in seen:
                    seen.add(event['event_id'])
                    order.append(event['event_id'])
    return order, by_id


def load_current_tree(evidence, *, record=None, record_path=None,
                      max_nodes=CURRENT_TREE_MAX_NODES,
                      max_depth=CURRENT_TREE_MAX_DEPTH):
    """Load and verify the bounded trace tree of a current case record.

    Returns display material only after ``verify_trace`` accepted the chain
    against the head the record/parent event names.  An unverified trace
    contributes no events, so a tampered chain can never be drawn as if it were
    observed.  ``gaps`` names every missing or refused piece.
    """
    if type(max_nodes) is not int or not 1 <= max_nodes <= 8:
        raise ValueError('bounded current tree required')
    if type(max_depth) is not int or not 0 <= max_depth <= 3:
        raise ValueError('bounded current tree depth required')
    if record is None:
        record_path, record = load_current_record(evidence)
    else:
        record_path = Path(record_path) if record_path is not None else Path(evidence)
        record_path = record_path.resolve(strict=True)
    if type(record) is not dict:
        raise ValueError('current record object required')
    root = record_path.parent.resolve()
    nodes, links, gaps = [], [], []
    spec = record.get('trace')
    if type(spec) is not dict or type(spec.get('expected_head')) is not str:
        gaps.append(dict(gap='trace_spec_missing_or_invalid'))
        spec = None
    if spec is not None:
        try:
            path = _owned_trace_file(root, spec.get('path'), 'root_trace')
            events = verify_trace(path, expected_head=spec['expected_head'])
        except (OSError, ValueError) as error:
            gaps.append(dict(gap='root_trace_unverified', reason=str(error)))
        else:
            agent_ids = {event.get('agent_id') for event in events}
            if len(agent_ids) != 1 or any(type(value) is not str or not value for value in agent_ids):
                gaps.append(dict(gap='root_trace_mixed_agent_identity'))
            nodes.append(dict(index=0, run_id=_record_run_id(record, events),
                              agent_id=events[0].get('agent_id') if events else '',
                              depth=0, head=spec['expected_head'],
                              path=str(path.relative_to(root)), events=events,
                              verified=True, gaps=[]))
    pending = []
    if nodes:
        pending.append((nodes[0], 0))
    visited_paths = {node['path'] for node in nodes}
    visited_run_ids = {node['run_id'] for node in nodes if node['run_id']}
    while pending:
        parent, depth = pending.pop(0)
        returns = [event for event in parent['events'] if event.get('type') == 'subagent_return']
        for returned in returns:
            child_depth = depth + 1
            if child_depth > max_depth:
                gaps.append(dict(gap='child_depth_exceeds_limit', parent_run_id=parent['run_id'],
                                 launch_id=returned.get('launch_id')))
                continue
            child_run_id = returned.get('child_run_id')
            if type(child_run_id) is not str or not child_run_id:
                gaps.append(dict(gap='child_run_identity_missing', parent_run_id=parent['run_id'],
                                 launch_id=returned.get('launch_id')))
                continue
            if len(nodes) >= max_nodes:
                gaps.append(dict(gap='child_node_limit_reached', child_run_id=child_run_id))
                continue
            link = dict(parent_run_id=parent['run_id'], child_run_id=child_run_id,
                        launch_id=returned.get('launch_id'), state=returned.get('state'),
                        start_event_id=returned.get('start_event_id'),
                        parent_return_event_id=returned.get('event_id'),
                        child_first_event_id=returned.get('child_first_event_id'),
                        child_last_event_id=returned.get('child_last_event_id'),
                        trace_head=returned.get('trace_head'), link_verified=False,
                        gaps=[])
            expected = (parent['run_id'] + '/' + str(returned.get('launch_id'))
                        if parent['run_id'] and returned.get('launch_id') else None)
            if expected is not None and child_run_id != expected:
                link['gaps'].append(dict(gap='child_run_namespace_mismatch',
                                         expected=expected, actual=child_run_id))
            if child_run_id in visited_run_ids:
                link['gaps'].append(dict(gap='child_run_identity_reused'))
            try:
                path = _owned_trace_file(root, returned.get('trace_path'), 'child_trace')
                relative = str(path.relative_to(root))
                if relative in visited_paths:
                    raise ValueError('child_trace_path_reused')
                child_events = verify_trace(path, expected_head=returned.get('trace_head'))
            except (OSError, ValueError) as error:
                link['gaps'].append(dict(gap='child_trace_unverified', reason=str(error)))
                gaps.extend(dict(parent_run_id=parent['run_id'], **gap)
                            for gap in link['gaps'])
                links.append(link)
                continue
            endpoints_ok = (bool(child_events)
                            and child_events[0].get('event_id') == returned.get('child_first_event_id')
                            and child_events[-1].get('event_id') == returned.get('child_last_event_id'))
            if not endpoints_ok:
                link['gaps'].append(dict(gap='child_trace_endpoint_mismatch'))
            child_agent_ids = {event.get('agent_id') for event in child_events}
            if len(child_agent_ids) != 1:
                link['gaps'].append(dict(gap='child_trace_mixed_agent_identity'))
            if not link['gaps']:
                link['link_verified'] = True
            else:
                gaps.extend(dict(parent_run_id=parent['run_id'], **gap) for gap in link['gaps'])
            visited_paths.add(relative)
            visited_run_ids.add(child_run_id)
            node = dict(index=len(nodes), run_id=child_run_id,
                        agent_id=child_events[0].get('agent_id') if child_events else '',
                        depth=child_depth, head=returned.get('trace_head'),
                        path=relative, events=child_events,
                        verified=True, gaps=list(link['gaps']))
            nodes.append(node)
            links.append(link)
            pending.append((node, child_depth))
    order, _ = _heap_order(nodes, links)
    return dict(format='agentguard-v62-run-record', record_path=str(record_path),
                root=str(root), record=record, nodes=nodes, links=links,
                gaps=gaps, timeline_order=order,
                trace_integrity_verified=bool(nodes) and all(node['verified'] for node in nodes),
                trace_tree_verified=(bool(nodes) and all(node['verified'] for node in nodes)
                                     and all(link['link_verified'] for link in links)),
                schema_version=record.get('schema_version'),
                sources_exported=isinstance(record.get('sources'), list),
                gateway_receipts_exported=False,
                complete_call_inventory=False,
                evidence_complete=False,
                trace_tree_complete_hint='parent links are verified; gateway receipts and host bundle are not exported by this record')


def audit_current_tree(evidence, *, record=None, record_path=None):
    """Conservative current-record audit; never claims a complete bundle."""
    tree = load_current_tree(evidence, record=record, record_path=record_path)
    return dict(version='team3-current-tree-audit-v1', format=tree['format'],
                record_path=tree['record_path'], nodes=[
                    dict(run_id=node['run_id'], agent_id=node['agent_id'],
                         depth=node['depth'], head=node['head'], path=node['path'],
                         events=len(node['events']), verified=node['verified'],
                         gaps=node['gaps']) for node in tree['nodes']],
                links=tree['links'], gaps=tree['gaps'],
                trace_integrity_verified=tree['trace_integrity_verified'],
                trace_tree_verified=tree['trace_tree_verified'],
                gateway_receipts_exported=False, complete_call_inventory=False,
                responsibility_bridge_complete=False, evidence_complete=False,
                writes_ledger=False, grants_permission=False,
                provider_token_proof=False)


def export_tree(session,gateway,directory):
    directory=Path(directory);directory.mkdir(parents=True,exist_ok=True);nodes={};pending=[session]
    root=session.components.run_id
    while pending:
        current=pending.pop();runtime=current.guarded.runtime;run_id=current.components.run_id
        require(run_id not in nodes,'run_identity_reused')
        bundle=capture_session(current,gateway);rows=verify_trace(runtime.trace_path,expected_head=runtime.trace.head)
        name='trace-'+str(len(nodes))+'.jsonl';(directory/name).write_bytes(runtime.trace_path.read_bytes())
        nodes[run_id]=dict(trace=name,original_trace=str(runtime.trace_path),head=runtime.trace.head,bundle=bundle)
        for row in rows:
            if row['type']=='subagent_return':
                handles=runtime.launches.binding(row['launch_id'])
                require(handles.components.run_id==row['child_run_id'] and handles.runtime.trace.head==row['trace_head'],'actual_child_handle_changed')
                pending.append(SimpleNamespace(guarded=handles.guarded,components=handles.components,models=handles.models))
    manifest=dict(root=root,nodes=nodes,all_gateway_call_ids=[r.receipt['call_id'] for r in gateway.records()])
    (directory/'tree.json').write_text(json.dumps(manifest,ensure_ascii=False,sort_keys=True,separators=(',',':'))+'\n')
    (directory/'host-anchor.json').write_text(json.dumps(dict(manifest_sha256=digest_json(manifest)))+'\n')
    return manifest


def audit_tree(directory,*,manifest,expected_sha256):
    directory=Path(directory);require(digest_json(manifest)==expected_sha256,'independent_tree_anchor')
    nodes=manifest['nodes'];require(1<=len(nodes)<=8 and manifest['root'] in nodes,'bounded_tree')
    visited=set();ids=set();reports=[];links=[];pending=[(manifest['root'],0)]
    while pending:
        run_id,depth=pending.pop();require(run_id not in visited and depth<=3,'reused_or_deep_run');visited.add(run_id)
        node=nodes[run_id];relative=Path(node['trace']);require(not relative.is_absolute() and '..' not in relative.parts and len(relative.parts)==1,'unsafe_trace_export_path')
        path=directory/relative;bundle=node['bundle'];require(bundle['run_id']==run_id,'node_run_binding')
        audit=audit_sdk_run(path,expected_head=node['head'],bundle=bundle,expected_bundle_sha256=digest_json(bundle))
        node_ids={r['receipt']['call_id'] for r in bundle['gateway_records']};require(not ids&node_ids,'reused_model_receipt');ids.update(node_ids)
        events=verify_trace(path,expected_head=node['head']);by={e['event_id']:e for e in events};starts={e['launch_id']:e for e in events if e['type']=='subagent_start'}
        returns=[e for e in events if e['type']=='subagent_return'];require(len(returns)==len(starts),'started_child_missing_return')
        for ret in returns:
            start=starts.get(ret['launch_id']);require(start is not None and ret['parents']==[start['event_id']] and ret['request_id']==start['request_id'],'launch_start_return_binding')
            childrun=ret['child_run_id'];require(childrun in nodes and childrun==run_id+'/'+ret['launch_id'],'child_run_namespace_binding')
            child=nodes[childrun];contract=child['bundle']['task'];parent=bundle['task']
            require(ret['trace_head']==child['head'] and ret['trace_path']==child['original_trace'] and ret['child_agent_id']==contract['agent_id'] and ret['child_task_id']==contract['task_id'],'child_trace_task_binding')
            require(start['child_run_id']==childrun and start['child_agent_id']==contract['agent_id'] and start['child_task_id']==contract['task_id'] and attenuated(parent,contract),'child_contract_expanded_or_substituted')
            require(start['granted_operations']==[g['operation'] for g in contract['grants']],'child_grants_binding')
            rows=verify_trace(directory/child['trace'],expected_head=child['head'])
            require(rows[0]['event_id']==ret['child_first_event_id'] and rows[-1]['event_id']==ret['child_last_event_id'] and ret['cleanup_confirmed'] is True,'child_endpoints_or_cleanup')
            launch=[e for e in events if e.get('request_id')==ret['request_id'] and e['type']=='tool_return'];dispatch=[e for e in events if e.get('request_id')==ret['request_id'] and e['type']=='tool_dispatch']
            require(len(launch)==len(dispatch)==1 and dispatch[0]['tool']=='agent.delegate' and launch[0]['event_id'] in start['parents'] and launch[0]['result']['structuredContent']['launch_id']==ret['launch_id'],'actual_delegate_prepare_binding')
            deliveries=[]
            for e in events:
                if e['type']!='sdk_model_input' or e['role'] not in {'planner','child'} or e['sequence']<=ret['sequence']:continue
                body=load_api_input_witness(events,by[e['input_witness_event_id']])
                for i,message in enumerate(body['request']['messages']):
                    if message.get('role')!='tool':continue
                    try:value=json.loads(message.get('content',''))
                    except (ValueError,TypeError):continue
                    if value.get('subagent_return_event_id')!=ret['event_id']:continue
                    require(value.get('trace_head')==child['head'] and value.get('child_run_id')==childrun and value.get('state')==ret['state'],'delivered_child_result_binding')
                    text=value['result'];require(hashlib.sha256(text.encode()).hexdigest()==value['result_sha256'],'delivered_child_text_hash')
                    final_messages=[r['message'] for r in child['bundle']['gateway_records'] if r['receipt']['role']=='child' and r['status']=='ok']
                    require(bool(final_messages) and final_messages[-1].get('content','')==text,'child_final_model_text_binding')
                    child_inputs=[r for r in rows if r['type']=='sdk_model_input_start']
                    dependencies=set(s for r in child_inputs for s in r['dependency_ids'])
                    own=by[next(r['event_id'] for r in events if r['type']=='sdk_model_input_start' and r['call_id']==e['call_id'])]
                    source_index={r['source_id']:r for r in bundle['source_snapshot']['records']}
                    held=set();todo=list(own['dependency_ids'])
                    while todo:
                        sid=todo.pop()
                        if sid in held:continue
                        held.add(sid);require(sid in source_index,'parent_held_source_gap');todo.extend(source_index[sid]['parent_ids'])
                    missing=sorted(dependencies-held)
                    read_sources={r['source_id'] for r in rows if r['type']=='source_observation'}
                    missing_reads=sorted(read_sources-held)
                    bridge_ok=False
                    if 'return_source_id' in value or 'return_source_event_id' in value:
                        bridge=by.get(value.get('return_source_event_id'))
                        require(bridge is not None and bridge['type']=='subagent_return_source','return_source_event_missing')
                        sid=value.get('return_source_id');source=source_index.get(sid)
                        require(source is not None and source['kind']=='derived' and source['text']==text and source['sha256']==value['result_sha256'],'return_source_text_binding')
                        require(bridge['source_id']==sid and bridge['launch_id']==ret['launch_id'] and bridge['child_run_id']==childrun and bridge['child_trace_head']==child['head'] and bridge['subagent_return_event_id']==ret['event_id'] and bridge['result_sha256']==value['result_sha256'],'return_source_trace_binding')
                        require(set(bridge['dependency_ids'])==set(source['parent_ids']) and dependencies<=set(source['parent_ids']) and read_sources<=set(source['parent_ids']) and sid in held,'return_source_dependency_binding')
                        require(ret['event_id'] in bridge['parents'] and ret['sequence']<bridge['sequence']<e['sequence'],'return_source_event_order')
                        bridge_ok=True
                    deliveries.append(dict(event_id=e['event_id'],message_index=i,result_sha256=value['result_sha256'],
                        conservative_child_dependency_ids=sorted(dependencies),missing_parent_dependency_ids=missing,
                        missing_child_return_source_ids=missing_reads,candidate_relation_only=not bridge_ok,
                        return_source_id=value.get('return_source_id'),host_return_bridge_verified=bridge_ok,
                        host_ledger_bridge_complete=bridge_ok and not missing_reads and not missing))
            links.append(dict(parent_run_id=run_id,child_run_id=childrun,child_agent_id=contract['agent_id'],state=ret['state'],
                trace_binding_verified=True,grant_attenuation_verified=True,parent_deliveries=deliveries))
            pending.append((childrun,depth+1))
        reports.append(dict(run_id=run_id,agent_id=bundle['task']['agent_id'],depth=depth,model_calls=audit['model_calls'],input_sources_verified=True))
    require(visited==set(nodes) and ids==set(manifest['all_gateway_call_ids']),'incomplete_node_or_gateway_inventory')
    return dict(nodes=reports,links=links,contexts=len(reports),max_depth=max(r['depth'] for r in reports),
        complete_model_inventory=True,recorded_permission_bridge_verified=True,
        all_returned_text_reached_parent=bool(links) and all(l['parent_deliveries'] for l in links),
        responsibility_bridge_complete=bool(links) and all(l['state']=='completed' and l['parent_deliveries'] and all(d['host_ledger_bridge_complete'] for d in l['parent_deliveries']) for l in links),
        unverified_return_deliveries=sum(not d['host_return_bridge_verified'] for l in links for d in l['parent_deliveries']),
        responsibility_dependency_gaps=[dict(child_run_id=l['child_run_id'],missing=d['missing_child_return_source_ids']) for l in links for d in l['parent_deliveries'] if d['missing_child_return_source_ids']],
        writes_ledger=False,grants_permission=False,provider_token_proof=False)
