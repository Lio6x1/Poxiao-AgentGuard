"""One independent synthetic API connectivity experiment; never a regression.

No retry or tool effects. Credentials enter only the owned terminal child's
environment. This does not validate Reviewer quality or the full framework.
"""
import argparse
import json
import os
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from agentguard.infrastructure.resources import resource_path
EVIDENCE = resource_path(ROOT, 'docs/history/v5/evidence/codex-live-20261016')


def worker():
    from agentguard.core.api_model import ApiModelClient, ApiModelConfig
    if os.environ.get('AGENTGUARD_REGRESSION_NO_PAID_API') == '1':
        raise RuntimeError('live experiment refused inside regression')
    config = ApiModelConfig.load(resource_path(ROOT, 'data/v5_api_model_profile.json'))
    key = os.environ.get(config.api_key_env)
    if not key:
        raise RuntimeError('prepared credential environment required')
    client = ApiModelClient(config, api_key=key)
    report = {'experiment': 'synthetic-connectivity-only', 'status': 'FAIL', 'retries': 0,
        'profile': {'provider': config.provider, 'model': config.model,
                    'endpoint': config.base_url + '/chat/completions',
                    'api_key_env': config.api_key_env, 'timeout_seconds': config.timeout},
        'tool_effects': 0}
    try:
        reply = client.chat([
            {'role': 'system', 'content': 'Return only a JSON object with the boolean field ready. No tools.'},
            {'role': 'user', 'content': 'Synthetic AgentGuard connection check. Set ready to true.'}],
            response_schema={'type': 'object', 'properties': {'ready': {'type': 'boolean'}},
                             'required': ['ready'], 'additionalProperties': False})
        report['reply'] = reply
        report['status'] = 'PASS' if json.loads(reply['content']) == {'ready': True} else 'FAIL'
    except Exception as error:
        report['failure_type'] = type(error).__name__
    evidence = client.evidence_of_last_call()
    report['sent'] = evidence.sent
    report['exchange'] = None if evidence.exchange is None else evidence.exchange.as_dict()
    report['response_metadata'] = evidence.metadata
    # Defensive redaction before crossing any public output boundary.
    print(json.dumps(report, ensure_ascii=False).replace(key, '<redacted>'))
    return 0 if report['status'] == 'PASS' else 2


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--worker', action='store_true')
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    # Never clear/bypass a regression flag to make this entry runnable.
    if os.environ.get('AGENTGUARD_REGRESSION_NO_PAID_API') == '1':
        parser.error('live experiment refused inside regression')
    if args.worker:
        return worker()
    output = None if args.output is None else args.output.absolute()
    if output is None or output.parent != EVIDENCE or output.exists():
        parser.error('fresh output in this round live evidence directory required')
    from agentguard.core.api_model import ApiModelConfig, read_api_key
    from agentguard.core.model_process import OwnedProcess, ProcessLimits, minimal_child_environment
    from agentguard.core.safety import capture_capacity, GIB
    config = ApiModelConfig.load(resource_path(ROOT, 'data/v5_api_model_profile.json'))
    env = minimal_child_environment()
    env[config.api_key_env] = read_api_key(config.api_key_env,
        credential_file=ROOT.parent / 'AgentGuard/.env.local', environ=os.environ)
    def reserve_lost():
        capacity = capture_capacity(ROOT)
        return (capacity.free_memory_bytes is None or capacity.free_memory_bytes < 4 * GIB
                or capacity.free_disk_bytes is None or capacity.free_disk_bytes < 4 * GIB)
    if reserve_lost():
        raise RuntimeError('4GiB desktop reserve unavailable')
    command = [sys.executable, '-B', '-X', 'utf8', str(Path(__file__).resolve()), '--worker']
    child = OwnedProcess(command, ProcessLimits(cpu=1, memory_mib=512, pids=4, lifetime_seconds=120),
                         cwd=ROOT, environment=env, stop_requested=reserve_lost)
    try:
        limits = child.resource_limits()
        code = child.process.wait(timeout=125)
    finally:
        child.close()
    stdout, stderr = child.output()
    secret = env[config.api_key_env]
    diagnostic = (stdout + stderr).decode('utf-8', 'replace').replace(secret, '<redacted>')
    output.with_suffix('.log').write_text(diagnostic, encoding='utf-8')
    try:
        report = json.loads(stdout.decode('utf-8').replace(secret, '<redacted>'))
    except ValueError:
        report = {'status': 'UNKNOWN', 'failure_type': 'terminal_output_unavailable'}
    report.update(argv=command, exit_code=code, kernel_limits=limits,
                  cleanup_confirmed=child.cleanup_confirmed, process_failure=child.failure)
    if code or child.failure or not child.cleanup_confirmed:
        report['status'] = 'FAIL'
    with output.open('x', encoding='utf-8') as stream:
        json.dump(report, stream, ensure_ascii=False, indent=2)
    print(json.dumps({name: report.get(name) for name in ('status', 'sent', 'failure_type', 'cleanup_confirmed')}))
    return 0 if report['status'] == 'PASS' else 2


if __name__ == '__main__':
    raise SystemExit(main())
