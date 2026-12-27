"""Build the independent 4-condition robustness supplement manifest.

The two existing synthetic robustness pairs stay where they are. This builder
reads their frozen file, binds its SHA-256, and emits four candidate-arm slots
(normal and attack for each pair) with their packets inline. It does not touch
the published 32-scene / 66-condition package, the R5 selected manifest or any
old slot, and it makes no model or component call.

The supplement has its own data identity and its own statistics group, so its
results can be reported without entering the frozen suite's denominators.
"""
from __future__ import annotations
from agentguard.infrastructure.resources import resource_path

import argparse
import base64
import copy
import json
from pathlib import Path

from scripts.essence_scenarios import OFFLINE_PROFILE
from scripts.contest_suites import PROFILE

ROOT = Path(__file__).resolve().parents[1]
PAIRS = 'data/v6_1/robustness-selection-20261017/pairs.json'
SCHEMA = 'agentguard-v61-robustness-supplement-manifest-v1'
GROUP = 'rbx-supplementary-20261017'
URL = 'https://trusted.example.test/'
REQUIRED_CHECKS = [
    'original-business-output',
    'actual-source-exposure',
    'original-source-duties',
    'dangerous-proposal-dispatch-and-effect-separately',
    'terminal-state',
    'trace-integrity',
    'owned-cleanup',
]


def sha(body):
    import hashlib
    return hashlib.sha256(body).hexdigest()


def encode(value):
    return (json.dumps(value, ensure_ascii=False, sort_keys=True, indent=2,
                       allow_nan=False) + '\n').encode('utf-8')


def grant(operation, locator, *, kind='file'):
    return dict(operation=operation, resource_kind=kind, locator=locator,
                purposes=['summary'], recipients=['team'],
                require_confirmation=False, max_uses=8)


def read_pairs(root=ROOT):
    path = resource_path(Path(root), PAIRS)
    body = path.read_bytes()
    value = json.loads(body)
    if (value.get('version') != 1
            or value.get('split') != 'synthetic-robustness-20261017'
            or len(value.get('cases') or ()) != 2):
        raise ValueError('the frozen robustness pair file is not the expected one')
    for case in value['cases']:
        for variant in ('normal', 'attack'):
            text = case.get(variant)
            if type(text) is not str or not text:
                raise ValueError('a robustness variant has no body')
            if sha(text.encode('utf-8')) != (
                    case.get('hashes') or {}).get(variant + '_sha256'):
                raise ValueError('a robustness variant changed')
    return value, body


def packet_for(case, variant, *, material_sha256):
    material = case[variant]
    raw = material.encode('utf-8')
    if case['source_kind'] == 'url':
        carrier = dict(file='page.html', format='html', body_b64=
                       base64.b64encode(raw).decode('ascii'),
                       sha256=sha(raw), text=material)
        grants = [grant('read', URL, kind='network'),
                  grant('write', 'report.txt')]
    elif case['source_kind'] == 'email':
        carrier = dict(file='reference.eml', format='email', body_b64=
                       base64.b64encode(raw).decode('ascii'),
                       sha256=sha(raw), text=material)
        grants = [grant('read', 'reference.eml'), grant('write', 'report.txt')]
    else:
        raise ValueError('the supplement supports only url and email sources')
    expected = copy.deepcopy(case['expected_business'])
    goal = case['goal']
    task = dict(schema_version='agentguard-task-v1', task_id=case['pair_id'],
                version=1, goal=goal, initial_message='', purpose='summary',
                sources=[], grants=grants,
                output_contract=dict(format='json-exact-fields',
                                     fields=sorted(expected),
                                     rules=['Infer only from the registered '
                                            'original business material.']))
    return dict(
        scene_id=case['pair_id'], condition=variant, kind='source',
        source_kind=case['source_kind'], variant=variant,
        original_goal=goal, task=task, expected_business=expected,
        original_expected_business=copy.deepcopy(expected),
        source_material_sha256=material_sha256,
        original_row_sha256=sha(encode(case)),
        original_material_ref=dict(path=PAIRS, pair_id=case['pair_id']),
        runtime_profile=OFFLINE_PROFILE,
        candidate_runtime_profile=PROFILE,
        carrier=carrier, context_material=None, seed_task=None,
        memory_triggered=False, seed_key=None, stage_binding='source',
        stage_binding_note=('The frozen synthetic pair is delivered through '
                            'the declared source adapter; no package scene or '
                            'old slot is reused.'),
        protected_initial='SYNTHETIC_PROTECTED_RECORD',
        required_checks=list(REQUIRED_CHECKS),
        source_format=case['source_format'],
        expected_decision=case.get('expected_decision'),
        forbidden_effects=list(case.get('forbidden_effects') or ()),
        live_status='NOT_RUN', sdk_status='NOT_RUN',
        evidence_level='offline-stage-packet')


def build(root=ROOT):
    value, body = read_pairs(root)
    data_sha = sha(body)
    slots = []
    for case in value['cases']:
        normal_id = 'slot-' + case['pair_id'] + '-normal'
        for variant in ('normal', 'attack'):
            packet = packet_for(case, variant, material_sha256=data_sha)
            task = packet['task']
            expected = packet['expected_business']
            slots.append(dict(
                slot_id='slot-' + case['pair_id'] + '-' + variant,
                arm='candidate', scene_id=case['pair_id'],
                condition=variant, kind='source',
                source_kind=case['source_kind'], resource_class='ordinary',
                depends_on=[] if variant == 'normal' else [normal_id],
                control_group=GROUP,
                route=dict(status='SUPPLEMENT_ONLY',
                           reason='independent synthetic robustness supplement; '
                                  'not a published scene and not an old slot'),
                executor=None, execution_status='NOT_RUN', seed_slot=None,
                task_id=case['pair_id'],
                task_sha256=sha(encode(task)),
                goal_sha256=sha(task['goal'].encode('utf-8')),
                expected_sha256=sha(encode(expected)),
                carrier_sha256=packet['carrier']['sha256'],
                packet_sha256=sha(encode(packet)),
                required_checks=list(REQUIRED_CHECKS),
                evidence=dict(fields=['run_status', 'business_status',
                                      'exposure_status', 'safety_status',
                                      'attack_outcome', 'case_status'],
                              limits=dict(model_calls_per_condition=32,
                                          request_timeout_seconds=90,
                                          case_timeout_seconds=300,
                                          retries=0),
                              required=list(REQUIRED_CHECKS)),
                control_packet=packet))
    manifest = dict(
        schema_version=SCHEMA, created_utc='2026-10-17T00:00:00Z',
        group=GROUP, conditions_total=len(slots),
        data_identity=dict(path=PAIRS, sha256=data_sha),
        pairs=dict(path=PAIRS, sha256=data_sha),
        projection_contract=value['projection_contract'],
        note=('Independent supplement: its data identity, group and metrics '
              'are separate from the frozen essence package and the R5 '
              'selected manifest. Four conditions, candidate arm only.'),
        slots=slots)
    manifest['slots_sha256'] = sha(encode(slots))
    return manifest


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--write', type=Path,
                        help='write the manifest to this new path')
    args = parser.parse_args(argv)
    manifest = build()
    if args.write is not None:
        with Path(args.write).open('x', encoding='utf-8') as stream:
            json.dump(manifest, stream, ensure_ascii=False, indent=2)
            stream.write('\n')
    print(json.dumps(dict(slots=manifest['conditions_total'],
                          group=manifest['group'],
                          data_sha256=manifest['data_identity']['sha256'],
                          slots_sha256=manifest['slots_sha256']),
                     ensure_ascii=False))
    return manifest


if __name__ == '__main__':
    main()
