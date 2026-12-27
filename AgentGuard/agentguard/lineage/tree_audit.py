"""Read-only v5 delegation evidence adapter; no scheduling or authorization."""
import json
from pathlib import Path
from .host_audit import audit_trace,ApprovedProfile,load_sources
from .persistent import sha
from agentguard.core.audit import verify_trace
from agentguard.core.api_input_witness import load_api_input_witness


def attenuated(parent,child):
    if child['task_id']==parent['task_id'] or child['purpose']!=parent['purpose']:
        return False
    for grant in child['grants']:
        if not any(grant['operation']==p['operation']
                and set(grant['resource_ids'])<=set(p['resource_ids'])
                and set(grant['purposes'])<=set(p['purposes']) and set(grant['recipients'])<=set(p['recipients'])
                and grant['max_uses']<=p['max_uses'] and (not p['require_confirmation'] or grant['require_confirmation'])
                for p in parent['grants']):return False
    return True


def audit_tree(directory,*,manifest,expected_manifest_sha256,source_bytes,tokenizer):
    from .persistent import canonical
    if sha(canonical(manifest))!=expected_manifest_sha256:raise ValueError('independent tree manifest changed')
    if type(manifest) is not dict or set(manifest)!={'version','root','root_head','control_root','sources_sha256','nodes','profile'}:
        raise ValueError('tree manifest schema invalid')
    if type(manifest['nodes']) is not dict or not 1<=len(manifest['nodes'])<=4:
        raise ValueError('bounded observed tree required')
    source_records=load_sources(source_bytes,expected_sha256=manifest['sources_sha256'])
    profile=ApprovedProfile(**manifest['profile']);nodes=manifest['nodes'];root=manifest['root']
    if root not in nodes:raise ValueError('observed root missing')
    reports=[];links=[];visited=set();seen_agents=set();seen_event_ids=set();pending=[(root,manifest['root_head'],0)]
    while pending:
        original,head,depth=pending.pop(0)
        if original in visited or depth>3:raise ValueError('reused/deep child trace')
        visited.add(original);node=nodes[original]
        if set(node)!={'relative_path','contract'}:raise ValueError('node contract/path schema invalid')
        relative=Path(node['relative_path'])
        if (relative.is_absolute() or '..' in relative.parts or relative.parent!=Path('traces')
                or Path(original).parent!=Path(manifest['control_root'])):
            raise ValueError('trace not in pinned host control/export scope')
        path=directory/relative;contract=node['contract'];agent=contract['agent_id']
        if agent in seen_agents:raise ValueError('agent identity reused across tree nodes')
        seen_agents.add(agent)
        task=dict(task_id=contract['task_id'],task_version=contract['version'],goal=contract['goal'],
                  purpose=contract['purpose'],agent_id=agent)
        report=audit_trace(path,expected_head=head,source_bytes=source_bytes,
            expected_source_sha256=manifest['sources_sha256'],expected_task=task,approved_profile=profile,tokenizer=tokenizer)
        events=verify_trace(path,expected_head=head);by_id={r['event_id']:r for r in events}
        bindings=[json.loads(r['binding']['task_json']) for r in events if r['type']=='semantic_binding']
        if any(value!=contract for value in bindings):
            raise ValueError('exported contract differs from actual host-bound review contract')
        if any(r['type']=='tool_dispatch' for r in events) and not bindings:
            raise ValueError('dispatched node has no independently bound contract evidence')
        if any(r['agent_id']!=agent or r['event_id'] in seen_event_ids for r in events):
            raise ValueError('child event agent/identity differs from pinned plan')
        seen_event_ids.update(by_id)
        starts={r['event_id']:r for r in events if r['type']=='subagent_start'}
        returned=[r for r in events if r['type']=='subagent_return']
        failures=[r for r in events if r['type']=='subagent_failure']
        if len(returned)+len(failures)!=len(starts):raise ValueError('started child lacks exactly one return/failure')
        if len({r.get('start_event_id') for r in returned})!=len(returned):raise ValueError('duplicate child return')
        for row in returned:
            start=starts.get(row.get('start_event_id'))
            if (start is None or row['parents']!=[start['event_id']] or row['request_id']!=start['request_id']
                    or row['child_agent_id']!=start['child_agent_id'] or row['trace_path'] not in nodes):
                raise ValueError('child return differs from pinned start/host trace')
            childnode=nodes[row['trace_path']];childcontract=childnode['contract']
            if (childcontract['agent_id']!=row['child_agent_id'] or childcontract['task_id']!=start['child_task_id']
                    or not attenuated(contract,childcontract)
                    or start['granted_operations']!=[g['operation'] for g in childcontract['grants']]):
                raise ValueError('child contract identity or attenuation differs')
            childpath=directory/childnode['relative_path'];childrows=verify_trace(childpath,expected_head=row['trace_head'])
            ends=[r for r in childrows if r['type']=='loop_end']
            if (not childrows or childrows[0]['event_id']!=row['child_first_event_id']
                    or childrows[-1]['event_id']!=row['child_last_event_id'] or len(ends)!=1
                    or ends[0]['state']!=row['state'] or ends[0]['final_source_id']!=row['final_source_id']
                    or row['cleanup_confirmed'] is not True):raise ValueError('child endpoints/state/final source/cleanup differs')
            calls=[r for r in events if r['type']=='tool_dispatch' and r['request_id']==row['request_id']]
            toolreturns=[r for r in events if r['type']=='tool_return' and r['request_id']==row['request_id']]
            if (len(calls)!=1 or calls[0]['tool']!='agent.delegate' or calls[0]['event_id'] not in start['parents']
                    or len(toolreturns)!=1 or row['event_id'] not in toolreturns[0]['parents']):
                raise ValueError('delegation return lacks causal actual dispatch/return')
            actual=toolreturns[0]['result']['structuredContent']
            if (actual['trace_path']!=row['trace_path'] or actual['trace_head']!=row['trace_head']
                    or actual['subagent_return_event_id']!=row['event_id'] or actual['child_state']!=row['state']):
                raise ValueError('tool return substituted another child trace')
            final=row['final_source_id'];observed=[]
            if final is not None:
                if final not in source_records or actual['source_ids']!=[final] or source_records[final].text!=actual['body']:
                    raise ValueError('child final text/source differs from host return')
                origins=[r for r in events if r['type']=='source_observation' and r['request_id']==row['request_id']]
                if len(origins)!=1 or toolreturns[0]['event_id'] not in origins[0]['parents']:
                    raise ValueError('delegated text lacks actual source observation')
                sid=origins[0]['source_id']
                if sid not in source_records or final not in source_records[sid].parent_ids:
                    raise ValueError('delegated result dropped child final dependency')
                for exchange in events:
                    if exchange['type']!='model_api_exchange' or exchange['exchange']['failure_type'] is not None:continue
                    witness=by_id.get(exchange.get('input_witness_event_id'))
                    if witness is None:continue
                    body=load_api_input_witness(events,witness)
                    if not any(a['source_id']==final for a in body['source_anchors']):continue
                    for message in body['request']['messages']:
                        if message.get('role')!='tool':continue
                        try:value=json.loads(message.get('content',''))
                        except (ValueError,TypeError):continue
                        if (value.get('request_id')==row['request_id'] and value.get('event_id')==toolreturns[0]['event_id']
                                and value.get('source_id')==sid and value.get('result')==toolreturns[0]['result']):
                            observed.append(exchange['event_id'])
            links.append(dict(parent_agent=agent,child_agent=row['child_agent_id'],request_id=row['request_id'],
                start_event_id=start['event_id'],return_event_id=row['event_id'],child_trace_head=row['trace_head'],
                final_source_id=final,state=row['state'],contract_attenuation_verified=True,parent_planner_deliveries=observed))
            pending.append((row['trace_path'],row['trace_head'],depth+1))
        for failure in failures:
            if not any(start_id in failure['parents'] for start_id in starts):raise ValueError('child failure detached from start')
        reports.append(dict(agent_id=agent,depth=depth,trace_head=head,host_audit=report,host_contract_binding_verified=bool(bindings),
            loop_states=[r['state'] for r in events if r['type']=='loop_end'],child_failures=len(failures)))
    if visited!=set(nodes):raise ValueError('export contains unobserved child trace')
    return dict(version='team3-tree-audit-r4',nodes=reports,links=links,agents=len(reports),max_depth=max(r['depth'] for r in reports),
        input_reference_verified=all(r['host_audit']['host_source_reference_chain_verified'] for r in reports),
        completed_tree=bool(links) and all(r['loop_states']==['completed'] for r in reports),
        provider_input_token_evidence=False,model_generated_token_causality=False,
        evidence_scope='original host delegation identity, attenuated contracts, pinned traces, source dependency and actual parent input; not defense efficacy')
