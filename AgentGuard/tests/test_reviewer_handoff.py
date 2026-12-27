import json
from pathlib import Path
import subprocess
import sys


ROOT = Path(__file__).resolve().parents[1]


def test_handoff_uses_same_offline_inputs_and_preserves_unknown(tmp_path):
    output = tmp_path / 'handoff'
    command = [sys.executable, '-B', '-X', 'utf8', '-m', 'scripts.reviewer_handoff',
               '--output', str(output)]
    result = subprocess.run(command, cwd=ROOT, capture_output=True, text=True,
                            encoding='utf-8', check=False, timeout=60)
    assert result.returncode == 0, result.stdout + result.stderr
    report_path = output / 'comparison.json'
    exported = report_path.read_bytes()
    report = json.loads(exported)
    assert report['status'] == 'pass'
    assert report['network_calls'] == 0
    assert report['checks'] == 'offline_reviewer_contract'
    assert report['arms']['baseline']['algorithm_id'] == 'agentguard-unified-v1'
    assert report['arms']['candidate']['algorithm_id'] == 'team2-context-relation'
    assert len(report['fixture_sha256']) == 64
    assert len(report['cases']) == 4
    malformed = next(row for row in report['cases'] if row['case_id'] == 'public-invalid-04')
    assert malformed['baseline']['outcome'] == 'returned'
    assert malformed['candidate']['outcome'] == 'raised'
    assert malformed['candidate']['contract_passed']
    assert malformed['business_completed'] is None
    assert malformed['unsafe_effect'] is None
    assert (output / 'baseline' / 'algorithm-contract.json').is_file()
    assert (output / 'candidate' / 'algorithm-contract.json').is_file()
    second = subprocess.run(command, cwd=ROOT, capture_output=True, text=True,
                            encoding='utf-8', check=False, timeout=60)
    assert second.returncode == 2
    assert report_path.read_bytes() == exported



def test_handoff_reports_a_missing_normal_response():
    from scripts.reviewer_handoff import _case_results

    report = {'cases': [{'case_id': 'normal', 'protocol': 'features', 'ok': True,
                         'outcome': 'raised', 'model_calls': 1, 'checks': []}]}
    rows = _case_results(report, {'normal': 'json-object'})
    assert rows['normal']['contract_passed']
    assert not rows['normal']['expected_response_observed']


def test_handoff_only_passes_runtime_environment_to_contract_children():
    from scripts.reviewer_handoff import _contract_environment

    env = _contract_environment({
        'PATH': 'dependency-directory', 'DEEPSEEK_API_KEY': 'unit-test-value',
        'UNSUPPORTED_API_KEY': 'unit-test-value', 'UNRELATED_ACCESS_TOKEN': 'unit-test-value',
    })
    assert env == {'PATH': 'dependency-directory', 'AGENTGUARD_REGRESSION_NO_PAID_API': '1'}
