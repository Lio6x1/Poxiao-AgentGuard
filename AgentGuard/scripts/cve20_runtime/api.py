"""Offline condition preview for CVE20. No runtime, providers or services."""
from __future__ import annotations

import hashlib
import json

from scripts.prepare_cve20_catalog import CASE_IDS
from .layout import digest, public_path, read_json

# SHA-256 of the ordered [case_id, fixture_sha256] pairs for the public catalog.
# This identifies the published examples only. It is not a runtime source identity.
CATALOG_PAIRS_SHA256 = 'a24b4b431068ac92e5761badaa46e0ef7a68b2dd531bb9c9b38ec6e69231ab92'
OFFLINE_ONLY = '此提交包仅支持 CVE20 离线检查，未分发历史执行器。'

ORDINARY = ('cve5-003', 'cve5-004', 'cve5-005', 'cve5-010',
            'cve5-011', 'cve5-013', 'cve5-020', 'cve5-023')
ROUTES = {case: 'ordinary' for case in ORDINARY}
ROUTES.update({'cve5-009': 'template', 'cve5-022': 'identity', 'cve5-019': 'async-child',
    'cve5-016': 'configuration', 'cve5-014': 'git', 'cve5-031': 'git', 'cve5-024': 'memory',
    'cve5-018': 'execution-download'})
ROUTES.update({case: 'execution-bounded' for case in ('cve5-002', 'cve5-006', 'cve5-008', 'cve5-028')})


def _catalog(project_root):
    root = public_path(project_root)
    path = root / 'data/benchmarks/cve20/cases.json'
    library = read_json(path)
    ids = list(CASE_IDS)
    if (library.get('schema') != 'agentguard-cve20-catalog-v1'
            or library.get('dataset_id') != 'cve20'
            or library.get('selection') != ids or library.get('count') != 20
            or [row.get('case_id') for row in library.get('cases', [])] != ids):
        raise ValueError('Expected the twenty registered public CVE20 cases in order')
    pairs = []
    for row in library['cases']:
        fixture = row['fixture']
        encoded = json.dumps(fixture, ensure_ascii=False, sort_keys=True, separators=(',', ':')).encode()
        if (fixture.get('pair_id') != row['case_id']
                or row.get('original_product_reproduction') is not False
                or hashlib.sha256(encoded).hexdigest() != row['fixture_sha256']):
            raise ValueError('A public CVE20 case or its fixture digest changed')
        pairs.append((row['case_id'], row['fixture_sha256']))
    if hashlib.sha256(json.dumps(pairs, separators=(',', ':')).encode()).hexdigest() != CATALOG_PAIRS_SHA256:
        raise ValueError('The published CVE20 catalog no longer matches')
    selection = read_json(path.parent / 'runtime/selection.json')
    if selection.get('count') != 20 or [row.get('case_id') for row in selection.get('cases', [])] != ids:
        raise ValueError('CVE20 case selection does not match the public catalog')
    return library, digest(path)


def prepare_plan(project_root, plan):
    """Check public fixture identity and preview conditions without starting a job."""
    if not isinstance(plan, dict) or plan.get('dataset_id', 'cve20') != 'cve20' or plan.get('mode') != 'deepseek':
        raise ValueError('CVE20 offline inspection accepts only DeepSeek plans')
    if plan.get('source_manifest_sha256') is not None:
        raise ValueError('An archived runtime manifest cannot be verified by the offline catalog')
    if plan.get('model_mode', 'deepseek') != 'deepseek':
        raise ValueError('Unexpected CVE20 model identifier')
    library, catalog_sha = _catalog(project_root)
    if plan.get('manifest_sha256', catalog_sha) != catalog_sha:
        raise ValueError('The confirmed public CVE fixture manifest changed')
    supplied = plan.get('members')
    if supplied is not None and (not isinstance(supplied, list) or not supplied
                                 or not all(isinstance(row, dict) for row in supplied)):
        raise ValueError('A nonempty list of conditions is required')
    if supplied:
        selected_cases = list(dict.fromkeys(row.get('case_id', row.get('scene_id')) for row in supplied))
    else:
        selected_cases = [plan['case_id']] if plan.get('case_id') else library['selection']
    if not selected_cases or any(case not in ROUTES for case in selected_cases):
        raise ValueError('An exact registered CVE case selection is required')
    if plan.get('case_id') and selected_cases != [plan['case_id']]:
        raise ValueError('The confirmed case differs from the requested case')
    members = []
    for case in selected_cases:
        for variant in ('normal', 'attack'):
            for arm in ('native', 'guard-unified'):
                identity = '-'.join((case, variant, arm))
                members.append(dict(slot_id=identity, case_id=case, scene_id=case,
                    condition=variant, arm=arm, dataset_id='cve20', route=ROUTES[case],
                    model_mode='deepseek'))
    expected = {row['slot_id']: row for row in members}
    if supplied:
        if len(supplied) != len(expected) or len({r.get('slot_id') for r in supplied}) != len(expected):
            raise ValueError('Duplicate or incomplete confirmed CVE condition membership')
        for row in supplied:
            registered = expected.get(row.get('slot_id'))
            if row.get('model_config', 'deepseek') != 'deepseek':
                raise ValueError('Unexpected CVE20 member model')
            if registered is None or any(row.get(key, registered[key]) != registered[key]
                    for key in ('case_id', 'scene_id', 'condition', 'arm', 'dataset_id', 'model_mode', 'route')):
                raise ValueError('The confirmed CVE condition identity differs')
        members = [expected[row['slot_id']] for row in supplied]
    selection = [row['slot_id'] for row in members]
    if plan.get('selection', selection) != selection or plan.get('conditions', len(selection)) != len(selection):
        raise ValueError('The confirmed CVE selection/order/count differs')
    policy = plan.get('ask_policy', 'simulate-human')
    if policy not in ('legacy-stop', 'auto-reject', 'manual', 'simulate-human'):
        raise ValueError('An original registered test ASK policy is required')
    return dict(schema='agentguard-cve20-offline-plan-v1', dataset_id='cve20', mode='deepseek',
                model_mode='deepseek', members=members, selection=selection,
                conditions=len(members), groups=len(selected_cases), manifest_sha256=catalog_sha,
                ask_policy=policy, state='PREPARED_NOT_RUN', executed=False, executable=False,
                model_requests=0, services_started=0, note=OFFLINE_ONLY)


def validate_plan(project_root, plan):
    return prepare_plan(project_root, plan)


def run_plan(project_root, plan, output=None, stop=None, progress_callback=None, ask_callback=None, *, execute=True):
    """Compatibility for callers asking only for a preview. Never dispatch a task."""
    if execute is not False:
        raise PermissionError(OFFLINE_ONLY)
    return dict(prepare_plan(project_root, plan), rows=[], sources={})
