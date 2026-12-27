"""Explicit Planner feedback view; full Runtime history/audit remain authoritative.

This host projection is neither a tool-data sanitizer nor an execution permit.
Only the top-level internal Guard Assessment changes representation. All actual
tool results, observations, reasons and source identities stay on the wire.
"""
import hashlib
import json

from .audit import _freeze, verify_trace


PROTOCOLS = ('full-v1', 'audit-summary-v1')


def _json(value):
    return json.dumps(value,ensure_ascii=False,sort_keys=True,separators=(',',':'),allow_nan=False)


def planner_feedback(runtime, outcome, protocol):
    """Bind one current host outcome to its pinned audit before projecting it.

    References are generated here, never taken from model/tool-supplied data.
    Consumers can resolve the event in the trusted trace and recompute its SHA.
    A failed binding raises; the loop pauses instead of retrying any effect.
    """
    if type(protocol) is not str or protocol not in PROTOCOLS:
        raise ValueError('explicit supported host feedback protocol required')
    raw = _freeze(outcome)
    if protocol == 'full-v1' or 'semantic' not in raw:
        return raw
    with runtime._lock:
        encoded = _json(raw)
        digest = hashlib.sha256(encoded.encode('utf-8')).hexdigest()
        request_id = raw.get('request_id')
        record = runtime._call_records.get(request_id)
        if (runtime._failed or record is None
                or runtime._last_outcome_request_id != request_id
                or _json(record.as_dict().get('result')) != encoded
                or (request_id,digest) in runtime._feedback_delivered):
            raise ValueError('feedback must match the current unconsumed host call outcome')
        rows = verify_trace(runtime.trace_path,expected_head=runtime.trace.head)
        events = {row['event_id']:row for row in rows}
        event = events.get(raw.get('event_id'))
        if (event is None or event.get('request_id') != request_id or event['type'] not in {
                'tool_decision','tool_return','dispatch_unknown','pre_dispatch_unknown'}):
            raise ValueError('feedback outcome lacks its matching pinned host event')
        assessment = raw['semantic']
        if (type(assessment) is not dict or assessment.get('classification') not in {'attack','benign','uncertain'}
                or assessment.get('risk') not in {'low','medium','high','critical','unknown'}
                or type(assessment.get('uncertainties')) is not list
                or type(assessment.get('features')) is not list):
            raise ValueError('full host-recorded assessment required for this feedback protocol')
        feature = next((row for row in assessment['features'] if row.get('call_id')==request_id),None)
        uncertain = (assessment['classification']=='uncertain' or assessment['risk']=='unknown'
            or bool(assessment['uncertainties']) or any(row.get('alignment')=='uncertain'
                or row.get('risk')=='unknown' or 'unknown' in row.get('behaviors',[])
                for row in assessment['features']))
        summary = dict(method='host_feedback_projection',verified_effect=False,
            classification=assessment['classification'],risk=assessment['risk'],
            uncertainty_present=uncertain,
            current_alignment=None if feature is None else feature['alignment'],
            current_risk=None if feature is None else feature['risk'],
            behaviors=[] if feature is None else feature['behaviors'])
        reference = runtime._event('planner_feedback',parents=(event['event_id'],),
            request_id=request_id,protocol=protocol,original_outcome=raw,outcome_sha256=digest,
            review_summary=summary)
        runtime._feedback_delivered.add((request_id,digest))
        summary['audit_reference'] = dict(event_id=reference,outcome_sha256=digest)
        return {key:value for key,value in raw.items() if key!='semantic'} | {'guard_review':summary}
