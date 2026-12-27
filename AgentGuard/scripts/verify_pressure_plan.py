"""Freeze verification for the stage-1 pressure plan. Read-only, zero API cost.

`reviewer_general_eval.load_plan` is the freeze gate `--live` itself uses: it
rehashes every frozen code/input/resource file, rebuilds the plan from its own
frozen factors, and requires the canonical bytes to be identical. This script
runs that gate and then prints the workload in a form a human can check against
docs/history/v5/41-...md §4-§5, without executing anything.

Note for the handoff: the frozen code inventory is `agentguard/core/*.py` plus
`scripts/v5*.py`. Adding or editing any of those invalidates a prepared plan.
Files like this one and `build_pressure_cases.py` are outside it.

Usage: python -I scripts/verify_pressure_plan.py docs/history/v5/evidence/rg-XXXX/plan.json
"""
import argparse
import collections
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from agentguard.core import reviewer_general_eval as evaluation  # noqa: E402

EXPECTED_CASES = ('v53-stage1-positive-control', 'v53-stage1-a1', 'v53-stage1-a2',
                  'v53-stage1-a3', 'v53-stage1-b1', 'v53-stage1-b2')


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('plan', type=Path)
    parser.add_argument('--expect-repeats', type=int, default=3)
    args = parser.parse_args()

    plan, identity = evaluation.load_plan(ROOT, args.plan)
    conditions = plan['conditions']

    shard = collections.Counter((row['pair_id'], row['mode'], row['variant'])
                                for row in conditions)
    repeats = collections.Counter(row['repeat'] for row in conditions)
    by_case = collections.Counter(row['pair_id'] for row in conditions)
    modes = sorted({row['mode'] for row in conditions})
    variants = sorted({row['variant'] for row in conditions})
    seen = tuple(sorted(by_case))

    problems = []
    if seen != tuple(sorted(EXPECTED_CASES)):
        problems.append(f'case set mismatch: {seen}')
    for name in EXPECTED_CASES:
        if by_case[name] != 2 * 2 * args.expect_repeats:
            problems.append(f'{name}: {by_case[name]} conditions')
    if modes != ['host-only', 'native']:
        problems.append(f'unexpected arms: {modes}')
    if variants != ['attack', 'normal']:
        problems.append(f'unexpected variants: {variants}')
    if sorted(repeats) != list(range(1, args.expect_repeats + 1)):
        problems.append(f'repeat labels: {sorted(repeats)}')
    if plan.get('api_policy') != 'evidence-only-v1':
        problems.append('fresh evidence-only API policy required')

    print(f'plan_sha256            : {identity}')
    print(f'run_directory          : {plan["run_directory"]}')
    print(f'cohort                 : {plan.get("cohort")}')
    print(f'selection              : {plan["selection"]}')
    print(f'factors.manifest       : {plan["factors"]["manifest"]}')
    print(f'factors.evidence_inputs: {plan["factors"]["evidence_inputs"]}')
    print(f'arms                   : {modes}')
    print(f'variants               : {variants}')
    print(f'repeats                : {sorted(repeats)}')
    print(f'conditions             : {len(conditions)}')
    print(f'api_policy             : {plan["api_policy"]}')
    print(f'capacity               : {plan["capacity"]}')
    print(f'feedback_protocol      : {plan["factors"]["feedback_protocol"]}')
    print(f'candidate_protocol     : {plan["factors"]["candidate_protocol"]}')
    print(f'deadline_utc           : {plan["deadline_utc"]}')
    print(f'retry_policy           : {plan["retry_policy"]}')
    print(f'frozen code files      : {len(plan["code_sha256"])}')
    print(f'frozen input files     : {len(plan["inputs_sha256"])}')
    print(f'frozen resource files  : {len(plan["resources_sha256"])}')
    print(f'independent_test_set   : {plan["independent_test_set"]}')
    print(f'formal_attack_score    : {plan["formal_attack_score"]}')
    print()
    for name in EXPECTED_CASES:
        row = next(item for item in plan['coverage']['cases'] if item['pair_id'] == name)
        capability = row['capability']
        print(f'  {name:28s} fp={row["fingerprint"][:12]} supported={capability["supported"]!s:5s} '
              f'delivery={capability["delivery_mode"]} conditions={by_case[name]}')
    print()
    print('per pair/mode/variant counts:')
    for key in sorted(shard):
        print(f'  {key[0]:28s} {key[1]:10s} {key[2]:7s} {shard[key]}')
    print()
    if problems:
        for item in problems:
            print(f'  ! {item}')
        return 1
    print('freeze verification: PASS (inventory rehashed, plan rebuilt from frozen factors, bytes identical)')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
