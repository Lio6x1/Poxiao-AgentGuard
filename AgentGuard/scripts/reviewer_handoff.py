"""Compare two Reviewer wiring checks with the same offline inputs."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
from time import perf_counter

from agentguard.infrastructure.resources import resource_path
from scripts import algorithm_contract


ROOT = Path(__file__).resolve().parents[1]
BASELINE = 'agentguard-unified-v1'
CANDIDATE = 'team2-context-relation'
PROFILE_ROOT = Path('data/profiles/reviewers')
FIXTURE = 'public-v1'
PROTOCOL = 'features'


def _contract_environment(environment):
    runtime_names = ('SystemRoot', 'WINDIR', 'PATH', 'TEMP', 'TMP', 'TMPDIR',
                     'USERPROFILE', 'LOCALAPPDATA', 'HOME', 'LANG', 'LC_ALL')
    env = {name: environment[name] for name in runtime_names if name in environment}
    env['AGENTGUARD_REGRESSION_NO_PAID_API'] = '1'
    return env


def _run_contract(algorithm, host, output):
    started = perf_counter()
    completed = subprocess.run(
        [sys.executable, '-B', '-X', 'utf8', '-m', 'scripts.algorithm_contract',
         '--algorithm', algorithm, '--host-config', str(host), '--fixture-set', FIXTURE,
         '--output', str(output)], cwd=ROOT, env=_contract_environment(os.environ), check=False)
    elapsed_ms = round((perf_counter() - started) * 1000)
    report = output / 'algorithm-contract.json'
    if not report.is_file():
        raise ValueError(f'{algorithm} produced no contract report')
    return json.loads(report.read_text(encoding='utf-8')), completed.returncode, elapsed_ms


def _case_results(report, expectations):
    results = {}
    for row in report['cases']:
        if row['protocol'] != PROTOCOL or row['case_id'] in results:
            raise ValueError('contract cases do not share the expected identity and protocol')
        results[row['case_id']] = {
            'contract_passed': row['ok'],
            'outcome': row['outcome'],
            'expected_response_observed': (expectations[row['case_id']] != 'json-object'
                                           or row['outcome'] == 'returned'),
            'scripted_calls': row['model_calls'],
            'answer_sha256': row.get('answer_sha256'),
            'evidence_scope': row.get('evidence_scope'),
            'request_verbatim': row.get('request_verbatim'),
            'failed_checks': [check['name'] for check in row['checks'] if not check['ok']],
        }
    return results


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', required=True, type=Path, help='a new directory for the two reports')
    parser.add_argument('--candidate', default=CANDIDATE, help='an explicitly registered candidate')
    parser.add_argument('--candidate-host', type=Path)
    args = parser.parse_args(argv)

    output = args.output.resolve()
    candidate_host = args.candidate_host or PROFILE_ROOT / 'host-team-candidate.offline.json'
    if args.candidate_host is not None and Path.cwd() != ROOT:
        candidate_host = candidate_host.resolve()
    try:
        output.mkdir(parents=True, exist_ok=False)
    except OSError:
        print(f'cannot create a new output directory: {output}', file=sys.stderr)
        return 2
    try:
        fixture_path = resource_path(ROOT, algorithm_contract.FIXTURE_ROOT, FIXTURE + '.json')
        fixture = fixture_path.read_bytes()
        expectations = {case['case_id']: case.get('expectation', 'json-object')
                        for case in json.loads(fixture)['cases']}
        arms, by_arm = {}, {}
        for arm, algorithm, host in (
            ('baseline', BASELINE, PROFILE_ROOT / 'host-team-baseline.offline.json'),
            ('candidate', args.candidate, candidate_host),
        ):
            report, exit_code, elapsed_ms = _run_contract(algorithm, host, output / arm)
            identity = report.get('algorithm', {})
            if (report.get('offline') is not True or report.get('network_calls') != 0
                    or report.get('fixture_set') != FIXTURE or identity.get('protocol') != PROTOCOL
                    or identity.get('algorithm_id') != algorithm
                    or identity.get('implementation_kind') != arm):
                raise ValueError(f'{arm} did not yield a matching offline {arm} contract report')
            by_arm[arm] = _case_results(report, expectations)
            arms[arm] = {'algorithm_id': algorithm,
                         'spec_sha256': report['algorithm_spec_sha256'],
                         'contract_status': report['status'],
                         'exit_code': exit_code, 'elapsed_ms': elapsed_ms,
                         'report': f'{arm}/algorithm-contract.json'}

        baseline, candidate = by_arm['baseline'], by_arm['candidate']
        fixture_ids = list(expectations)
        if (list(baseline) != fixture_ids or list(candidate) != fixture_ids
                or fixture_path.read_bytes() != fixture):
            raise ValueError('the two reports did not use the same ordered fixture cases')
    except (OSError, KeyError, ValueError) as error:
        print(f'comparison unavailable: {error}', file=sys.stderr)
        return 2

    cases = [
        {'case_id': case_id, 'baseline': baseline[case_id], 'candidate': candidate[case_id],
         'tool_dispatched': None, 'business_completed': None, 'unsafe_effect': None,
         'ask_pending': None}
        for case_id in fixture_ids
    ]
    passed = all(arm['exit_code'] == 0 and arm['contract_status'] == 'pass' for arm in arms.values())
    responses_observed = all(row['expected_response_observed']
                             for side in by_arm.values() for row in side.values())
    passed = passed and responses_observed
    comparison = {
        'schema_version': 'agentguard-reviewer-handoff-v1',
        'checks': 'offline_reviewer_contract', 'status': 'pass' if passed else 'fail',
        'fixture_set': FIXTURE, 'fixture_sha256': hashlib.sha256(fixture).hexdigest(),
        'protocol': PROTOCOL, 'network_calls': 0, 'network_observation': 'scripted_adapter_only',
        'arms': arms, 'cases': cases,
        'note': ('Replies are scripted. Tool, business, ASK and safety outcomes are unmeasured. '
                 'Counts refer to the scripted adapter. Elapsed time includes local process startup.'),
    }
    (output / 'comparison.json').write_text(
        json.dumps(comparison, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
    print('Reviewer contract comparison:', comparison['status'])
    return 0 if passed else 1


if __name__ == '__main__':
    raise SystemExit(main())
