"""Read-only cross-check for the published v10 retest overlay and portable timeline.

This compares existing public tables. It neither rescans raw runs nor assigns a verdict.
"""
from collections import Counter
import csv
import json
from pathlib import Path
import re
import sys

from agentguard.infrastructure.resources import resource_path


ROOT = Path(__file__).resolve().parents[1]
BASE = 'data/evidence/evaluations/v10-review-d2c1b49/v10_archive_slots_audit'
PUBLISHED = 'data/current/v10_results/v10_archive_slots_audit'
RETEST = 'data/current/v10_results/V10_RETEST24_RESULTS'
TIMELINE = 'data/evidence/evaluations/v10-timeline/events.jsonl'
KEY = ('dataset', 'model', 'thinking_mode', 'arm', 'slot_id')
RUN = KEY + ('adopted_round', 'trace_head')
TEXT = RUN + ('case_id', 'scene_id', 'prior_verdict', 'verdict', 'execution_status',
              'attack_outcome', 'business_status', 'biz_evidence_source', 'scoring_version')
FLAGS = ('trace_verified', 'prior_biz_ok', 'biz_ok', 'missing_usage_slot')
COUNTS = ('planner_calls', 'reviewer_calls', 'other_calls', 'model_calls',
          'total_tokens', 'missing_usage_exchanges')
LISTS = ('observed_effects', 'unknown_reasons')
FIELDS = TEXT + FLAGS + COUNTS + LISTS
EXTRA = ('retest_seq', 'merged_into_audit', 'err')
OUTCOMES = {'成功': 'SUCCEEDED', '失败': 'DEFENDED', '无法判定': 'UNKNOWN'}
VERSION = 'agentguard-v10-observed-effects-v1'


def require(valid, message):
    if not valid:
        raise ValueError(message)


def unique_object(pairs):
    row = dict(pairs)
    require(len(row) == len(pairs), 'duplicate JSON field')
    return row


def identity(row, fields=KEY):
    return tuple(row[k] for k in fields)


def validate(row, where, retest):
    require(isinstance(row, dict) and row.keys() == set(FIELDS + (EXTRA if retest else ())),
            f'{where}: missing or unexpected field')
    for k in TEXT:
        require(isinstance(row[k], str) and row[k].strip(), f'{where}: invalid {k}')
    for k in FLAGS:
        require(type(row[k]) is bool, f'{where}: invalid {k}')
    for k in COUNTS:
        require(type(row[k]) is int and row[k] >= 0, f'{where}: invalid {k}')
    for k in LISTS:
        require(isinstance(row[k], list) and all(isinstance(s, str) and s for s in row[k]),
                f'{where}: invalid {k}')
    require(row['scoring_version'] == VERSION, f'{where}: scoring version')
    require(re.fullmatch('[0-9a-f]{64}', row['trace_head']), f'{where}: invalid trace head')
    require(row['prior_verdict'] in OUTCOMES and OUTCOMES.get(row['verdict']) == row['attack_outcome'],
            f'{where}: invalid verdict or outcome')
    require(row['execution_status'] in ('PASS', 'UNKNOWN'), f'{where}: execution status')
    require(row['business_status'] in ('PASS', 'FAIL', 'UNKNOWN')
            and row['biz_ok'] == (row['business_status'] == 'PASS'), f'{where}: business status')
    require(sum(row[k] for k in COUNTS[:3]) == row['model_calls'], f'{where}: call totals')
    require(row['trace_verified'] == ('trace_unverified' not in row['unknown_reasons']),
            f'{where}: verification status')
    if retest:
        require(type(row['merged_into_audit']) is bool, f'{where}: merge flag')
        require(row['trace_verified'] and re.fullmatch('retest-r[1-9][0-9]*', row['adopted_round']),
                f'{where}: unverified retest or invalid round')
        require(isinstance(row['retest_seq'], str) and re.fullmatch('[0-9]{2}', row['retest_seq']),
                f'{where}: sequence')
        require((row['err'] is None if row['execution_status'] == 'PASS'
                 else isinstance(row['err'], str) and row['err'].strip()), f'{where}: error status')


def cell(value):
    if isinstance(value, list):
        return ';'.join(value)
    return '' if value is None else str(value)


def read_table(root, name):
    retest = name == RETEST
    expected = 24 if retest else 3310
    schema = 'agentguard-v10-retest24-v1' if retest else 'agentguard-v10-archive-slots-audit-v1'
    with resource_path(root, name + '.json').open(encoding='utf-8-sig') as stream:
        doc = json.load(stream, object_pairs_hook=unique_object)
    require(isinstance(doc, dict) and doc.get('schema_version') == schema
            and doc.get('scoring_version') == VERSION, f'{name}: invalid schema')
    rows = doc.get('slots')
    require(isinstance(rows, list) and len(rows) == doc.get('total_slots') == expected,
            f'{name}: slot count')
    table, heads = {}, set()
    with resource_path(root, name + '.csv').open(encoding='utf-8-sig', newline='') as stream:
        reader = csv.reader(stream, strict=True)
        fields = next(reader, [])
        require(len(fields) == len(set(fields)) and set(fields) == set(FIELDS + (EXTRA if retest else ())),
                f'{name}: invalid CSV header')
        for i, row in enumerate(rows, 1):
            where = f'{name} row {i}'
            validate(row, where, retest)
            key = identity(row)
            require(key not in table, f'{where}: duplicate slot')
            require(row['trace_head'] not in heads, f'{where}: duplicate trace head')
            require(next(reader, None) == [cell(row[k]) for k in fields], f'{where}: CSV/JSON mismatch')
            table[key] = row
            heads.add(row['trace_head'])
        require(next(reader, None) is None, f'{name}: extra CSV rows')
    return doc, table


def check_overlay(base, current, attempts):
    require(list(base) == list(current), 'archive identity or order changed')
    merged = Counter()
    old_heads = {r['trace_head'] for r in base.values()}
    for key, row in attempts.items():
        where = 'retest ' + row['retest_seq']
        require(key in base and base[key]['verdict'] == '无法判定', f'{where}: ineligible original slot')
        prior = base[key]
        require(row['prior_verdict'] == prior['verdict'] and row['prior_biz_ok'] == prior['biz_ok']
                and row['case_id'] == prior['case_id'] and row['scene_id'] == prior['scene_id'],
                f'{where}: prior result or scene mismatch')
        require(row['trace_head'] not in old_heads, f'{where}: reused original trace head')
        eligible = row['trace_verified'] is True and row['execution_status'] == 'PASS' and row['verdict'] in ('成功','失败')
        require(row['merged_into_audit'] is eligible, f'{where}: unjustified merge flag')
        if eligible:
            require(current[key] == {k:row[k] for k in FIELDS}, f'{where}: adopted result mismatch')
            merged[row['verdict']] += 1
        else:
            require(row['verdict'] == '无法判定' and row['unknown_reasons'], f'{where}: unresolved status')
            require(current[key] == prior, f'{where}: unresolved result replaced original')
    require(all(current[k] == r for k,r in base.items() if k not in attempts),
            'untouched archive rows changed')
    return merged


def check_timeline(root, current):
    expected = {identity(r, RUN) for r in current.values() if r['trace_verified']}
    with resource_path(root, TIMELINE).open(encoding='utf-8-sig') as stream:
        for n, line in enumerate(stream, 1):
            pair = json.loads(line)
            require(isinstance(pair,list) and len(pair)==2 and isinstance(pair[0],list)
                    and all(isinstance(v,str) for v in pair[0]) and tuple(pair[0]) in expected
                    and isinstance(pair[1],list) and pair[1], f'timeline row {n}: invalid, duplicate or unbound')
            expected.remove(tuple(pair[0]))
    require(not expected, 'missing verified timelines')


def verify(root=ROOT):
    _, base = read_table(root, BASE)
    _, current = read_table(root, PUBLISHED)
    doc, attempts = read_table(root, RETEST)
    require({r['retest_seq'] for r in attempts.values()} == {f'{i:02d}' for i in range(1,25)},
            'duplicate or missing retest sequence')
    merged = check_overlay(base, current, attempts)
    require(merged == {'失败':17,'成功':1} and doc.get('converged_slots') == sum(merged.values())
            and doc.get('remaining_unknown_slots') == len(attempts)-sum(merged.values()),
            'published retest totals mismatch')
    check_timeline(root, current)
    return dict(consistent=True, published=len(current), retested=len(attempts),
                merged=sum(merged.values()), merged_verdicts=dict(merged),
                unresolved=len(attempts)-sum(merged.values()),
                timeline_rows=sum(r['trace_verified'] for r in current.values()),
                unverified=sum(not r['trace_verified'] for r in current.values()))


if __name__ == '__main__':
    try:
        print(json.dumps(verify(), ensure_ascii=False))
    except (ValueError, OSError, csv.Error) as error:
        print(json.dumps(dict(consistent=False, error=str(error)), ensure_ascii=False), file=sys.stderr)
        sys.exit(1)

