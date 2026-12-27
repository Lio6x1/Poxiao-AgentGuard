"""Read the portable current-result projection without running experiments."""
from __future__ import annotations

from collections import Counter
import copy
import hashlib
import json
from pathlib import Path
import re

MODELS = {'deepseek': 'deepseek-flash'}
DATASETS = {'custom230': 920, 'cve20': 80}
STATUSES = {'PASS', 'FAIL', 'UNKNOWN', 'BLOCKED', 'BLOCKED_RESOURCE', 'NOT_RUN'}


def metric_facts_for(row):
    """Select original SDK facts or an explicitly bound memory verification.

    Original SDK values, including false, keep precedence. A missing SDK
    record remains missing; independently verified memory facts are a separate
    source with its own condition/model/content binding.
    """
    if 'sdk_metric_facts' not in row:
        return copy.deepcopy(row.get('metric_facts'))
    original = row['sdk_metric_facts']
    if original is not None:
        return copy.deepcopy(original) if isinstance(original, dict) else None
    facts = row.get('verified_metric_facts')
    source = row.get('verified_metric_facts_source')
    if not isinstance(facts, dict) or not isinstance(source, dict):
        return None
    mode = row.get('mode', row.get('model_key'))
    source_mode = source.get('model_mode')
    expected = '-'.join((str(row.get('case_id')), str(row.get('condition')), str(row.get('arm'))))
    pointer = source.get('json_pointer')
    supported_pointer = (isinstance(pointer, str) and pointer.startswith('/conditions/')) or (
        source.get('scope') == 'owned-runtime-memory-verification' and pointer == '/verified_metric_facts')
    if (row.get('dataset_id') != 'cve20' or row.get('case_id') != 'cve5-024'
            or mode not in MODELS or source_mode != mode
            or row.get('execution_slot_id') != expected or source.get('condition_id') != expected
            or source.get('schema') != 'agentguard-cve-memory-metrics-v1'
            or source.get('status') != 'VERIFIED'
            or not re.fullmatch('[0-9a-f]{64}', source.get('sha256', ''))
            or not supported_pointer):
        return None
    from scripts.attack_metrics import FACT_FIELDS, CLOSURE_FIELDS
    if any(key not in facts or not (facts[key] is None or type(facts[key]) is bool)
           for key in FACT_FIELDS + CLOSURE_FIELDS):
        return None
    encoded = json.dumps(facts, ensure_ascii=False, sort_keys=True, separators=(',', ':')).encode('utf-8')
    if hashlib.sha256(encoded).hexdigest() != source.get('facts_sha256'):
        return None
    return copy.deepcopy(facts)


def validate_conditions(rows):
    identities, labels = set(), set()
    for row in rows:
        if row.get('dataset_id') not in DATASETS:
            raise ValueError('unregistered result dataset')
        mode = row.get('mode')
        if mode not in MODELS or row.get('model') != MODELS[mode]:
            raise ValueError('result model and mode differ')
        if row.get('arm') not in ('native', 'guard-unified'):
            raise ValueError('unregistered result arm')
        if row.get('case_status') not in STATUSES:
            raise ValueError('unsupported result status')
        label = row.get('slot_id', '')
        expected = f"v8-{mode}-{row.get('execution_slot_id', '')}"
        if row['dataset_id'] == 'cve20':
            execution = '-'.join((str(row.get('case_id', '')), str(row.get('condition', '')), row['arm']))
            if (row.get('execution_slot_id') != execution
                    or row.get('scene_id') != row.get('case_id')):
                raise ValueError('CVE case, condition, arm and execution slot differ')
            expected = f"v8-{mode}-{execution}"
        if label != expected or not re.fullmatch('[A-Za-z0-9_-]{1,100}', label):
            raise ValueError('display and execution slot binding differ')
        identity = tuple(row.get(k) for k in
                         ('dataset_id', 'mode', 'case_id', 'condition', 'arm'))
        if not all(type(x) is str and x for x in identity):
            raise ValueError('complete result identity required')
        if identity in identities or label in labels:
            raise ValueError('duplicate result condition')
        identities.add(identity)
        labels.add(label)
        url = row.get('evidence_url')
        if url is not None:
            if (url != f'/evidence/{label}/view.html'
                    or not re.fullmatch('[0-9a-f]{64}', row.get('run_sha256', ''))):
                raise ValueError('result evidence binding differs')
    return rows


def hide_cache_link(row):
    """Only alter presentation copies. Never rewrite the published conditions."""
    if str(row.get('evidence_url', '')).startswith('/evidence/'):
        row.pop('evidence_url')
        row.pop('evidence_view', None)
        row['evidence_state'] = 'missing'


def validate_evidence(root, row):
    if not row.get('evidence_url'):
        return
    folder = Path(root) / 'data/current/evidence' / row['slot_id']
    if not folder.is_dir():
        raise ValueError('declared evidence cache is missing')
    from .evidence import verify_cache_binding
    verify_cache_binding(folder, row)


def validate_metric_evidence(root, row):
    """Bind supplemental published facts to the exact portable proof artifact."""
    if 'verified_metric_facts' not in row:
        return
    source = row.get('verified_metric_facts_source') or {}
    path = Path(root) / 'data/current/v8/memory-metric-evidence.json'
    if (metric_facts_for(row) is None or source.get('filename') != path.name
            or not path.is_file() or path.is_symlink() or path.resolve() != path
            or path.stat().st_size > 24*1024*1024
            or hashlib.sha256(path.read_bytes()).hexdigest() != source.get('sha256')):
        raise ValueError('Published metric evidence is missing or changed')
    document = json.loads(path.read_text(encoding='utf-8'))
    match = re.fullmatch(r'/conditions/([0-9]+)', source.get('json_pointer', ''))
    if (document.get('schema') != 'agentguard-cve-memory-metric-verification-set-v1'
            or not match or int(match[1]) >= len(document.get('conditions', []))):
        raise ValueError('Published metric evidence pointer differs')
    proof = document['conditions'][int(match[1])]
    mode = row.get('mode', row.get('model_key'))
    proof_mode = proof.get('model_mode')
    if (proof.get('verified') is not True or proof.get('schema') != source.get('schema')
            or proof.get('condition_id') != row.get('execution_slot_id') or proof_mode != mode
            or proof.get('verified_metric_facts') != row.get('verified_metric_facts')
            or (document.get('projections') or {}).get(mode) != row.get('source_sha256')):
        raise ValueError('Published metric evidence condition/model/facts differ')


def counts_for(rows):
    return dict(sorted(Counter(row['case_status'] for row in rows).items()))


def load_results(root):
    path = Path(root) / 'data/current/v8/results.json'
    if not path.is_file():
        return None
    data = json.loads(path.read_text(encoding='utf-8'))
    if data.get('schema') != 'agentguard-v8-results-v1':
        raise ValueError('unsupported v8 results schema')
    rows = validate_conditions(data['conditions'])
    for row in rows:
        validate_metric_evidence(root, row)
    for mode in MODELS:
        for dataset, expected in DATASETS.items():
            selected = [r for r in rows if r['mode'] == mode and r['dataset_id'] == dataset]
            if len(selected) != expected:
                raise ValueError('v8 result membership is incomplete')
            if counts_for(selected) != data['counts'][mode][dataset]:
                raise ValueError('v8 saved counts differ from unique conditions')
    return data


def apply_current_results(root, catalog):
    """Overlay current custom230 facts; all runtime evidence stays in the package."""
    data = load_results(root)
    if data is None:
        return catalog
    from scripts.attack_metrics import summarise
    from .catalog import METRICS, presentation_for
    for mode in MODELS:
        profile = catalog['modes'][mode]
        cases = copy.deepcopy(profile['cases'])
        registered = {}
        for case in cases:
            for member in case['members']:
                label = member.get('execution_slot_id', member['slot_id'])
                registered[label] = (case, member)
        selected = [r for r in data['conditions']
                    if r['dataset_id'] == 'custom230' and r['mode'] == mode]
        if set(registered) != {r['execution_slot_id'] for r in selected}:
            raise ValueError('v8 result members differ from the registered catalog')
        slots, records = [], {}
        for saved in selected:
            case, member = registered[saved['execution_slot_id']]
            if (saved['case_id'] != case['id'] or saved['scene_id'] != member['scene_id']
                    or saved['arm'] != member['arm']
                    or saved['condition'] != member['condition']):
                raise ValueError('v8 result condition differs from the catalog identity')
            row = copy.deepcopy(saved)
            column = saved['arm']
            row.update(model_key=mode, column=column, evidence_phase='v8-current-cumulative',
                       record_source_note='跨批次、跨源码版本累计采纳；原始评分不变。')
            row['presentation'] = presentation_for(row)
            if (Path(root) / 'data/current/evidence').is_dir():
                validate_evidence(root, row)
            else:
                hide_cache_link(row)
            key = 'attack' if saved['condition'].startswith('attack') else 'normal'
            case['rows'].setdefault(column, {})[key] = row
            member.update(execution_slot_id=row['execution_slot_id'],
                          model_key=mode, column=column)
            slots.append(dict(slot_id=row['slot_id'], arm=column, condition=row['condition'],
                              kind=row.get('kind', member.get('kind', 'payload')),
                              business_applicable=row.get('business_applicable', True)))
            records[row['slot_id']] = dict(row, arm=column)
        metrics = summarise(slots, records, contract='v2')
        view = dict(cases=cases, metrics={k: metrics[k] for k in METRICS},
                    source_label='历史累计结果（跨源码版本）')
        profile.update(view, awaiting_sync=False, result_view='latest', source_total=920,
                       displayed_conditions=920, current_counts=data['counts'][mode]['custom230'])
        profile.setdefault('result_views', {})['latest'] = view
        profile['warnings'] = ['最新累计结果覆盖多个源码版本；没有重跑自建230组。',
                               'ASK的测试策略拒绝与算法自行阻断分别记录。']
    catalog['current_results'] = dict(schema=data['schema'], counts=data['counts'],
                                     scope=data['scope'], source='data/current/v8/results.json')
    return catalog
