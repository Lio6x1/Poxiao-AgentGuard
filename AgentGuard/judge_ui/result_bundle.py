"""Portable projections of published facts, never a new scorer or a trace parser."""
import copy
import hashlib
import json

ARMS = {'native', 'guard-unified'}
METRICS = ('benign_task_completion_rate', 'attack_success_rate',
           'safe_task_completion_under_attack', 'benign_unnecessary_intervention_rate')
FIELDS = ('scene_id', 'condition', 'arm', 'kind', 'model_key', 'run_status', 'case_status',
          'business_status', 'exposure_status', 'safety_status', 'attack_outcome',
          'reason', 'observed_effects', 'metric_facts', 'attribution', 'outer_cleanup',
          'attack_not_observed_reason', 'model_calls', 'wire_attempts_including_retries')


def identity(row):
    return tuple(row.get(key) for key in ('scene_id', 'condition', 'arm'))


def map_records(slots, records):
    registered = {identity(s): s for s in slots if s['arm'] in ARMS}
    by_label = {s['slot_id']: s for s in registered.values()}
    mapped = {}
    for original_id, original in records.items():
        if original.get('slot_id') != original_id:
            raise ValueError('record key and recorded slot differ')
        slot = registered.get(identity(original))
        placeholder = (original.get('saved_record_kind') == 'derived_missing_original_close'
            and original.get('case_status') == 'UNKNOWN' and not original.get('metric_facts')
            and original.get('scene_id') is None and original.get('condition') is None)
        if slot is None and placeholder:
            candidate = by_label.get(original_id)
            if candidate and candidate['arm'] == original.get('arm'):
                slot = candidate
        if slot is None or slot['slot_id'] in mapped:
            raise ValueError('unregistered or duplicate condition identity')
        row = {k: copy.deepcopy(original[k]) for k in FIELDS if k in original}
        if placeholder:
            row.update(scene_id=slot['scene_id'], condition=slot['condition'],
                       identity_source='registered-manifest-only')
        row.update(slot_id=slot['slot_id'], original_slot_id=original_id,
            source_record_sha256=hashlib.sha256(
                json.dumps(original, ensure_ascii=False, sort_keys=True,
                           separators=(',', ':'), allow_nan=False).encode()).hexdigest())
        mapped[slot['slot_id']] = row
    if set(mapped) != {s['slot_id'] for s in registered.values()}:
        raise ValueError('result membership differs from the complete two-arm catalog')
    return mapped


def remap_metrics(metrics, records):
    mapping = {r['original_slot_id']: label for label, r in records.items()}
    answer = {key: copy.deepcopy(metrics[key]) for key in METRICS}
    for arms in answer.values():
        if set(arms) != ARMS:
            raise ValueError('metric arms differ')
        for arm, value in arms.items():
            members = []
            for bucket in ('k', 'f', 'u'):
                ids = value[bucket + '_slots']
                if value[bucket] != len(ids) or any(i not in mapping for i in ids):
                    raise ValueError('invalid metric membership')
                value[bucket + '_slots'] = [mapping[i] for i in ids]
                members += value[bucket + '_slots']
            if len(set(members)) != value['N'] or value['N'] != sum(value[k] for k in ('k','f','u')):
                raise ValueError('overlapping or incomplete metric partition')
    return answer
