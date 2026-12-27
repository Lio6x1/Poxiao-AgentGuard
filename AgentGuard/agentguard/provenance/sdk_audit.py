"""Read-only v6 final-field + independently pinned task/source/Gateway audit.

Reuse the main verifier; add external source/obligation/config bindings and a
complete call inventory. No receipt is issued, no policy or source is rewritten.
"""
from dataclasses import asdict
import hashlib
import json
from pathlib import Path
from agentguard.core.audit import verify_trace
from agentguard.core.api_input_witness import (verify_sdk_input_byte_trace,
    load_api_input_witness,_body_bindings)
from agentguard.core.model_contract import ModelRequest,digest_json
from agentguard.core.provenance import SourceLedger


def require(condition,reason):
    if not condition:raise ValueError(reason)


def freeze_gateway(gateway, models, *, run_id=None, agent_id=None):
    """Trusted composition root exports its injected facade witnesses only."""
    witnesses={}
    for model in models:
        facade=model.facade
        for row in facade.witness():
            cid=row['call_id'];require(cid not in witnesses,'duplicate_facade_witness')
            witnesses[cid]=row
    records=[]
    for result in gateway.records():
        receipt=result.receipt;cid=receipt['call_id']
        if run_id is not None and (receipt['run_id'],receipt['agent_id'])!=(run_id,agent_id):continue
        require(cid in witnesses,'gateway_call_has_no_injected_model')
        records.append(dict(receipt=receipt,witness=witnesses[cid],status=result.status,message=result.message))
    require(set(witnesses)=={r['receipt']['call_id'] for r in records},'witness_without_gateway_result')
    return records


def capture_profile(gateway, role):
    profile=gateway.profile_for(role);adapter=gateway.adapter_for(role)
    return dict(profile_id=profile.profile_id,config_sha256=gateway._config_digest(profile,adapter),
                adapter_id=adapter.adapter_id,model_identity=adapter.info.identity())


def audit_sdk_run(trace_path,*,expected_head,bundle,expected_bundle_sha256):
    require(digest_json(bundle)==expected_bundle_sha256,'independent_host_bundle_mismatch')
    require(type(bundle) is dict and all(k in bundle for k in
            ('run_id','task','profiles','gateway_records','source_snapshot')),
            'independent_host_bundle_fields_missing')
    require(Path(trace_path).is_file(),'independent_trace_original_missing')
    snapshot=bundle['source_snapshot'];ledger=SourceLedger.restore_snapshot(snapshot,expected_sha256=digest_json(snapshot))
    sources={r.source_id:r for r in ledger.records()}
    native=verify_sdk_input_byte_trace(trace_path,expected_head=expected_head)
    events=verify_trace(trace_path,expected_head=expected_head);by={r['event_id']:r for r in events}
    task=bundle['task'];agent=task['agent_id'];run_id=bundle['run_id']
    task_events=[e for e in events if e['type']=='task_contract']
    require(len(task_events)==1,'one_current_task_required')
    e=task_events[0]
    require(e['agent_id']==agent and (e['task_id'],e['task_version'],e['goal'],e['purpose'])==(task['task_id'],task['version'],task['goal'],task['purpose']),'independent_task_binding')
    for e in events:
        if e['type']=='semantic_binding':require(json.loads(e['binding']['task_json'])==task,'bound_permission_contract_changed')
    inputs={e['call_id']:e for e in events if e['type']=='sdk_model_input'}
    starts={e['call_id']:e for e in events if e['type']=='sdk_model_input_start'}
    outcomes={e['call_id']:e for e in events if e['type']=='sdk_model_input_outcome'}
    raw={e['call_id']:e for e in events if e['type']=='sdk_model_api_exchange'}
    records=bundle['gateway_records'];require(len(records)<=256,'bounded_gateway_inventory')
    ids=[r['receipt']['call_id'] for r in records]
    require(len(ids)==len(set(ids)),'duplicate_gateway_call')
    require(set(inputs)|set(starts)|set(raw)|set(outcomes)<=set(ids),'unaccounted_trace_model_call')
    gaps=[];reports=[]
    for record in records:
        receipt,witness=record['receipt'],record['witness'];cid=receipt['call_id'];role=receipt['role']
        require(receipt['agent_id']==agent and receipt['run_id']==run_id,'foreign_run_or_agent_receipt')
        profile=bundle['profiles'].get(role);require(profile is not None,'unapproved_model_role')
        require(all(receipt[k]==profile[k] for k in ('profile_id','config_sha256','adapter_id','model_identity')),'independent_model_profile_changed')
        request=ModelRequest(**{k:receipt[k] for k in ('call_id','profile_id','role','agent_id','run_id')},**{k:witness[k] for k in ('messages_json','tools_json','response_schema_json','controls_json','source_bindings_json')})
        require(witness['call_id']==cid and request.caller_sha256==receipt['caller_sha256'] and digest_json(request.source_bindings)==receipt['source_bindings_ref'],'gateway_request_receipt_binding')
        # The v6 contract distinguishes canonical call identity from the
        # adapter's exact transport bytes. Never compare these as one hash.
        if receipt['adapter_id']=='scripted-v1':expected_request=digest_json(request.as_dict())
        elif cid in raw:expected_request=raw[cid]['exchange']['request_sha256']
        else:expected_request=request.request_sha256
        require(receipt['request_sha256']==expected_request,'adapter_request_digest_changed')
        require(record['status']==receipt['status'],'gateway_status_changed')
        for sid,sha in request.source_bindings.items():require(sid in sources and sources[sid].sha256==sha,'gateway_source_binding_changed')
        if cid not in inputs:
            require(receipt['status']!='ok' and receipt['send_state']=='not_sent','successful_model_call_missing_field_witness')
            gaps.append(dict(call_id=cid,gap='pre_send_field_witness_unavailable'));continue
        manifest=inputs[cid]
        require(all(manifest[k]==receipt[k] for k in ('agent_id','run_id','role')),'input_receipt_identity_binding')
        body=load_api_input_witness(events,by[manifest['input_witness_event_id']])
        caller=dict(messages=request.messages,tools=request.tools,response_schema=request.response_schema)
        require(json.loads(body['caller_json'])==caller,'actual_input_gateway_binding')
        for anchor in body['source_anchors']:
            sid=anchor['source_id']
            if sid in sources:
                require(anchor=={k:v for k,v in sources[sid].as_dict().items() if k!='text'},'independent_source_or_responsibility_changed')
            else:
                require(anchor['kind']=='derived' and anchor['uri'].startswith('host://model-input/'+cid+'/') and all(p in sources for p in anchor['parent_ids']),'unknown_field_source_ancestor')
                labels=set()
                for parent in anchor['parent_ids']:
                    record_source=sources[parent];labels.update(record_source.labels)
                    for key in ('purposes','recipients'):
                        if record_source.labels or getattr(record_source,key):require(set(anchor[key])<=set(getattr(record_source,key)),'field_restriction_expanded')
                require(labels<=set(anchor['labels']),'field_labels_lost')
        start=starts[cid]
        require(set(request.source_bindings)<=set(start['dependency_ids']),'call_sources_outside_held_dependency_set')
        if cid in outcomes:require(outcomes[cid]['status']==receipt['status'] and outcomes[cid]['send_state']==receipt['send_state'],'model_outcome_receipt_changed')
        reports.append(dict(call_id=cid,role=role,status=receipt['status'],send_state=receipt['send_state'],
            response_origin=receipt['response_origin'],final_fields=manifest['final_field_count'],
            caller_and_sources_verified=True,has_http_exchange=cid in raw))
    require(bool(records),'empty_run_cannot_certify_inputs')
    return dict(version='team3-sdk-audit-v1',native_byte_audit=native,model_calls=len(ids),calls=reports,gaps=gaps,
        complete_call_inventory=True,independent_task_sources_profiles_verified=True,
        host_byte_and_wire_verified=native['host_byte_evidence_verified'] and not gaps,
        provider_input_tokens_verified=False,generated_token_causality=False,
        grants_permission=False,isolation_receipt_ready=False)
