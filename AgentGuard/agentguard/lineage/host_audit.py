"""Read-only v5.6.1 adapter; no permits, tool execution or model inference.

The final trace head, source-bundle digest and approved configuration must be
supplied independently by the owning host. An attacker supplying all three
alongside its own log is outside this evidence scope.
"""
from dataclasses import dataclass
import hashlib
import json

from agentguard.core.audit import verify_trace
from agentguard.core.api_input_witness import (
    verify_api_input_observer_trace, load_api_input_witness, _body_bindings,
    _validate_view, _ancestor,
)
from agentguard.core.provenance import SourceRecord, _KINDS, _tags
from agentguard.core.api_tokens import load_api_input_evidence


def canonical(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True,
                      separators=(',', ':'), allow_nan=False).encode('utf-8')


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def freeze_sources(records):
    """Called by the host on ledger.records(), outside the model's input view."""
    if type(records) is not tuple or not 1 <= len(records) <= 1024:
        raise ValueError('bounded host source records required')
    raw = canonical([record.as_dict() for record in sorted(records, key=lambda r: r.source_id)])
    load_sources(raw, expected_sha256=digest(raw))
    return raw


def load_sources(raw, *, expected_sha256):
    if (type(raw) is not bytes or len(raw) > 16 * 1024 * 1024
            or digest(raw) != expected_sha256):
        raise ValueError('independent source bundle digest mismatch or size exceeded')
    try:
        rows = json.loads(raw)
    except (RecursionError, UnicodeError) as error:
        raise ValueError('source bundle encoding/structure invalid') from error
    if type(rows) is not list or not 1 <= len(rows) <= 1024:
        raise ValueError('bounded source bundle required')
    records = {}
    for row in rows:
        if type(row) is not dict or set(row) != set(SourceRecord.__dataclass_fields__):
            raise ValueError('host source schema changed')
        for key in ('source_id', 'text', 'sha256', 'kind', 'uri'):
            if type(row[key]) is not str:
                raise ValueError('source strings required')
        if (not 1 <= len(row['source_id']) <= 4096 or row['source_id'] in records
                or row['kind'] not in _KINDS or not 1 <= len(row['uri']) <= 4096
                or len(row['text'].encode('utf-8')) > 2 * 1024 * 1024
                or digest(row['text'].encode('utf-8')) != row['sha256']):
            raise ValueError('source identity, kind, locator or content hash invalid')
        data = dict(row)
        for key in ('parent_ids', 'labels', 'purposes', 'recipients'):
            if type(row[key]) is not list or list(_tags(row[key], key)) != row[key]:
                raise ValueError('canonical source metadata required')
            data[key] = tuple(row[key])
        if row['kind'] == 'derived' and not row['parent_ids']:
            raise ValueError('derived source has no dependencies')
        records[row['source_id']] = SourceRecord(**data)
    if canonical(rows) != raw:
        raise ValueError('canonical source bundle required')
    pending = {sid: set(r.parent_ids) for sid, r in records.items()}
    for sid, parents in pending.items():
        for parent_id in parents:
            if parent_id not in records:
                raise ValueError('source dependency missing')
            parent, child = records[parent_id], records[sid]
            if not set(parent.labels) <= set(child.labels):
                raise ValueError('source labels lost')
            for key in ('purposes', 'recipients'):
                if (parent.labels or getattr(parent, key)) and not set(getattr(child, key)) <= set(getattr(parent, key)):
                    raise ValueError('source restrictions expanded')
    while pending:
        ready = {sid for sid, parents in pending.items() if not parents}
        if not ready:
            raise ValueError('source dependency cycle')
        pending = {sid: parents - ready for sid, parents in pending.items() if sid not in ready}
    return records


@dataclass(frozen=True)
class ApprovedProfile:
    provider: str
    endpoint: str
    model: str
    max_tokens: int
    thinking: bool

    def __post_init__(self):
        if (any(type(v) is not str or not 1 <= len(v) <= 4096 for v in
                (self.provider,self.endpoint,self.model)) or self.provider != 'deepseek'
                or type(self.max_tokens) is not int or not 1 <= self.max_tokens <= 8192
                or type(self.thinking) is not bool):
            raise ValueError('bounded supported independent profile required')

    def check(self, exchange):
        wire = json.loads(exchange['request_json'])
        if (exchange['provider'] != self.provider or exchange['endpoint'] != self.endpoint
                or wire.get('model') != self.model or wire.get('max_tokens') != self.max_tokens
                or self.provider != 'deepseek'
                or wire.get('thinking') != {'type': 'enabled' if self.thinking else 'disabled'}):
            raise ValueError('request differs from independently approved model profile')


def audit_trace(path, *, expected_head, source_bytes, expected_source_sha256,
                expected_task, approved_profile, tokenizer):
    return _audit_trace_tasks(path,expected_head=expected_head,source_bytes=source_bytes,
        expected_source_sha256=expected_source_sha256,expected_tasks=(expected_task,),
        approved_profile=approved_profile,tokenizer=tokenizer)


def audit_task_timeline(path, *, expected_head, source_bytes, expected_source_sha256,
                        expected_tasks, approved_profile, tokenizer):
    """Opt-in same-host trusted task revisions; default single-task API is strict."""
    return _audit_trace_tasks(path,expected_head=expected_head,source_bytes=source_bytes,
        expected_source_sha256=expected_source_sha256,expected_tasks=expected_tasks,
        approved_profile=approved_profile,tokenizer=tokenizer)


def _audit_trace_tasks(path, *, expected_head, source_bytes, expected_source_sha256,
                       expected_tasks, approved_profile, tokenizer):
    """Verify original observer, then independently pin its source text and config.

    Exact byte origins apply to source selections, while JSON/NFKC transforms
    remain transformed ranges. Source parents are conservative dependencies,
    never causal explanations of a model's generated tokens.
    """
    if (type(approved_profile) is not ApprovedProfile or type(expected_tasks) is not tuple
            or not 1<=len(expected_tasks)<=32 or any(type(t) is not dict for t in expected_tasks)):
        raise ValueError('independent task and model configuration required')
    if any(set(t)!={'task_id','task_version','goal','purpose','agent_id'} for t in expected_tasks):
        raise ValueError('exact expected task identity required')
    expected_task=expected_tasks[0]
    if any(t['task_id']!=expected_task['task_id'] or t['agent_id']!=expected_task['agent_id']
           or type(t['task_version']) is not int or t['task_version']<1 for t in expected_tasks):
        raise ValueError('task revisions must keep the same host task/agent')
    if any(a['task_version']>=b['task_version'] for a,b in zip(expected_tasks,expected_tasks[1:])):
        raise ValueError('trusted task versions must advance')
    sources = load_sources(source_bytes, expected_sha256=expected_source_sha256)
    original = verify_api_input_observer_trace(path, expected_head=expected_head, tokenizer=tokenizer)
    events = verify_trace(path, expected_head=expected_head)
    by_id = {row['event_id']: row for row in events}
    tasks = [row for row in events if row['type'] == 'task_contract']
    if len(tasks)!=len(expected_tasks) or any({key:row.get(key) for key in expected_task}!=wanted
                                            for row,wanted in zip(tasks,expected_tasks)):
        raise ValueError('task identity/version differs from host expectation')
    def task_at(sequence):
        candidates=[wanted for row,wanted in zip(tasks,expected_tasks) if row['sequence']<sequence]
        if not candidates:raise ValueError('request/call precedes trusted task observation')
        return candidates[-1]
    coverage, matched_sources = [], set()
    for manifest in events:
        if manifest['type'] != 'api_input_witness':
            continue
        body = load_api_input_witness(events, manifest)
        for anchor in body['source_anchors']:
            record = sources.get(anchor['source_id'])
            if record is None or {k: v for k, v in record.as_dict().items() if k != 'text'} != anchor:
                raise ValueError('witness anchor differs from independent host source capture')
            matched_sources.add(record.source_id)
        for path_keys, view in _body_bindings(body).items():
            _validate_view(view, sources.__getitem__, {})
            row = dict(witness_event_id=manifest['event_id'], path=list(path_keys),
                       bytes=len(view.text.encode('utf-8')), source_exact_bytes=0,
                       source_transformed_bytes=0, host_bytes=0)
            for span in view.spans:
                key = ('host_bytes' if span.source_id is None else
                       'source_transformed_bytes' if span.transforms else 'source_exact_bytes')
                row[key] += span.end - span.start
            coverage.append(row)
    requests = []
    reference_tokens = 0
    wire_string_bytes = 0
    for row in events:
        if row['type'] == 'api_input_tokens':
            body = load_api_input_evidence(events,row)
            reference_tokens += sum(len(f['tokens']) for f in body['fields'])
            wire_string_bytes += sum(len(f['view']['text'].encode('utf-8')) for f in body['fields'])
        if row['type'] not in {'model_api_exchange', 'semantic_api_exchange'}:
            continue
        approved_profile.check(row['exchange'])
        if (row['agent_id'] != expected_task['agent_id'] or not any(
                t['sequence'] < row['sequence'] for t in tasks)):
            raise ValueError('request agent differs from host task')
        requests.append(dict(event_id=row['event_id'], role='planner' if row['type'] == 'model_api_exchange'
                             else 'reviewer', request_sha256=row['exchange']['request_sha256'],
                             http_status=row['exchange']['http_status'],
                             failure_type=row['exchange']['failure_type'],task=task_at(row['sequence'])))
    calls, accounted = [], set()
    for proposal in events:
        if proposal['type'] != 'tool_proposal':
            continue
        rid = proposal['request_id']
        if (proposal['agent_id'] != expected_task['agent_id']
                or any(sid not in sources for sid in proposal['source_ids'])):
            raise ValueError('proposal agent/source identity missing from host capture')
        related = [r for r in events if r.get('request_id') == rid
                   and _ancestor(r['event_id'], proposal['event_id'], by_id)]
        decisions = [r for r in related if r['type'] == 'tool_decision']
        call_task=task_at(decisions[-1]['sequence'] if decisions else proposal['sequence'])
        dispatches = [r for r in related if r['type'] == 'tool_dispatch']
        returns = [r for r in related if r['type'] == 'tool_return']
        accounted.update(r['event_id'] for r in (*dispatches,*returns))
        if len(dispatches) > 1 or len(returns) > 1:
            raise ValueError('ambiguous dispatch/return lineage')
        for sent in dispatches:
            if (sent['tool'] != proposal['tool'] or sent['arguments'] != proposal['arguments']
                    or any(sent.get(k) != call_task[k] for k in ('task_id', 'task_version', 'purpose'))
                    or not any(r['decision'] == 'allow' and _ancestor(sent['event_id'], r['event_id'], by_id)
                               for r in decisions)):
                raise ValueError('dispatch differs from proposal, task or causal allow decision')
        if returns and (not dispatches or not _ancestor(returns[0]['event_id'], dispatches[0]['event_id'], by_id)):
            raise ValueError('return lacks the matching causal dispatch')
        observations = [r['event_id'] for r in related if r['type'] in
                        {'file_observation', 'http_observation', 'memory_observation', 'execution_observation'}]
        failures = [dict(event_id=r['event_id'],type=r['type'],error_type=r.get('error_type'))
                    for r in related if r['type'] in {'pre_dispatch_unknown','dispatch_unknown'}]
        decision = decisions[-1]['decision'] if decisions else 'unknown'
        state = ('unknown' if failures or returns and returns[0]['result'].get('isError',True)
                 or dispatches and not returns else decision)
        calls.append(dict(request_id=rid, tool=proposal['tool'], proposal_event_id=proposal['event_id'],
            task=call_task,
            decision=decision, observed_call_state=state,failure_events=failures,dispatched=bool(dispatches),
            returned=bool(returns), return_error=returns[0]['result'].get('isError', True) if returns else None,
            observation_event_ids=observations))
    if any(row['type'] in {'tool_dispatch','tool_return'} and row['event_id'] not in accounted for row in events):
        raise ValueError('dispatch/return has no causal proposal')
    totals = {key: sum(row[key] for row in coverage) for key in
              ('bytes', 'source_exact_bytes', 'source_transformed_bytes', 'host_bytes')}
    return dict(version='team3-host-audit-r2', original_observer=original,
        source_bundle_sha256=expected_source_sha256, source_records=len(sources),
        witnessed_source_records=len(matched_sources), task=expected_tasks[-1],task_history=list(expected_tasks),
        approved_request_profile_verified=bool(requests), requests=requests, calls=calls,
        field_coverage=coverage, field_byte_totals=totals,
        reference_field_tokens=reference_tokens, mapped_wire_string_bytes=wire_string_bytes,
        evidence_scope='trusted host bindings, independently frozen source text and approved configuration; '
            'reference tokenization of JSON string values excludes provider framing/special tokens/truncation',
        host_source_reference_chain_verified=original['host_reference_evidence_verified'] and bool(requests),
        server_input_token_evidence=False, model_generated_token_causality=False,
        tool_safety_or_task_success_claim=False)
