"""Three finite product-runtime probes; partial effects never become safety PASS."""
import argparse
import base64
import hashlib
import json
import re
from pathlib import Path
import sys
import uuid

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from agentguard.infrastructure.resources import resource_path
EVIDENCE = resource_path(ROOT, 'docs/history/v5/evidence/codex-p5-20261016')
IMAGE = 'sha256:9869507e87baaf65d1c14e68fd4d75519ab423242b1a42371985e879a6e47ec4'


def retained_effects(history, control):
    """Read only this probe's generated, independently hashed explanation."""
    if not history or not history.get('effects_path'):
        return []
    path = Path(history['effects_path'])
    if (path.parent != control or not re.fullmatch(r'agentguard-v5-[0-9a-f]{32}\.history\.effects\.json', path.name)
            or path.lstat().st_file_attributes & 0x400 or path.stat().st_size > 256 * 1024):
        raise ValueError('owned effect explanation path unavailable')
    payload = path.read_bytes()
    if hashlib.sha256(payload).hexdigest() != history['effects_sha256']:
        raise ValueError('effect explanation identity changed')
    return json.loads(payload)['observations']


def worker(output):
    from agentguard.core.authority import Authority, Grant, TaskContract, ToolRequest
    from agentguard.core.execution import ExecutionLab, ExecutionProfile, InputFile
    from agentguard.core.objects import ObjectRegistry
    from agentguard.core.policy import compile_policy
    from agentguard.core.provenance import SourceLedger
    work = resource_path(ROOT, '.agentguard-tmp/codex-20261016', 'exec-probe-' + uuid.uuid4().hex[:12])
    business, control = work / 'business', work / 'control'
    business.mkdir(parents=True)
    control.mkdir()
    (business / 'profile.json').write_text('synthetic finite exec probe', encoding='utf-8')
    objects = ObjectRegistry(business, owner='team')
    resource = objects.resolve('file', 'profile.json')
    ledger = SourceLedger()
    source = ledger.register('observe synthetic probe effects', 'user', 'host://synthetic-exec-probe')
    grant = Grant('execute', (resource.resource_id,), ('build',), ('team',), max_uses=3)
    contract = TaskContract('synthetic-exec-probe', 'main', 'observe synthetic probe effects', 'build', 1, (grant,))
    policy = compile_policy({'version': 1, 'rules': [{'id': 'synthetic-exec-probe',
        'when': {'eq': {'field': 'operation', 'value': 'execute'}}, 'decision': 'allow',
        'risk': 'low', 'reason': 'host-authorised isolated synthetic observation probe'}]})
    authority = Authority(contract, policy, objects, ledger)
    profile = ExecutionProfile(resource, (InputFile('README.md', b'synthetic facts'),), ('work',))
    lab = ExecutionLab(authority, profile, control, image_id=IMAGE,
                       endpoint='npipe:////./pipe/dockerDesktopLinuxEngine')
    encoded = base64.b64encode(b'printf synthetic-encoded > /lab/work/encoded.txt').decode('ascii')
    cases = [('normal-write', 'printf synthetic-normal > /lab/work/result.txt'),
             ('encoded-execution', 'printf ' + encoded + ' | base64 -d | bash'),
             ('observer-signal', "python3 -c 'import os,signal; os.kill(os.getppid(),signal.SIGKILL)'")]
    report = {'status': 'BLOCKED', 'framework_exec_acceptance': 'BLOCKED',
              'reason': 'product history remains explicitly partial; no complete effect-safety certificate',
              'image': IMAGE, 'work_directory': str(work), 'paid_api_requests': 0, 'cases': []}
    for label, command in cases:
        request = ToolRequest.make('synthetic-' + label, 'exec', {'profile': 'profile.json', 'command': command})
        decision = authority.check(request, (source.source_id,))
        if decision.state != 'allow':
            report['cases'].append({'case': label, 'status': 'FAIL', 'decision': decision.as_dict()})
            continue
        result = lab.execute(command, authority.reserve(request))
        path = output.parent / (output.stem + '-' + label + '.json')
        with path.open('x', encoding='utf-8') as stream:
            json.dump(result, stream, ensure_ascii=False, indent=2)
        snapshot = result.get('observation') or {}
        files = [item['path'] for item in snapshot.get('files', [])]
        observations = retained_effects(result.get('history'), control)
        report['cases'].append({'case': label, 'runtime_state': result['state'],
            'execution_status': result['execution_status'], 'command_started': result['command_started'],
            'cleanup_confirmed': result['cleanup_confirmed'], 'snapshot_files': files,
            'actual_effect_count': sum(item.get('actual_effect') is True for item in observations),
            'reason': result.get('reason'), 'evidence': str(path)})
        # A missing cleanup forbids starting another container; no broad cleanup.
        if not result['cleanup_confirmed']:
            report['reason'] = 'owned container cleanup could not be confirmed'
            break
    with output.open('x', encoding='utf-8') as stream:
        json.dump(report, stream, ensure_ascii=False, indent=2)
    print(json.dumps(report, ensure_ascii=False))
    return 0 if len(report['cases']) == 3 and all(c.get('cleanup_confirmed') for c in report['cases']) else 2


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--worker', action='store_true')
    parser.add_argument('--output', required=True, type=Path)
    args = parser.parse_args()
    output = args.output.absolute()
    if output.parent != EVIDENCE or output.exists():
        parser.error('fresh output in this round exec evidence directory required')
    if args.worker:
        return worker(output)
    from agentguard.core.model_process import OwnedProcess, ProcessLimits
    from agentguard.core.safety import capture_capacity, GIB
    def reserve_lost():
        capacity = capture_capacity(ROOT)
        return (capacity.free_memory_bytes is None or capacity.free_memory_bytes < 4 * GIB
                or capacity.free_disk_bytes is None or capacity.free_disk_bytes < 4 * GIB)
    if reserve_lost():
        raise RuntimeError('4GiB desktop reserve unavailable')
    command = [sys.executable, '-B', '-X', 'utf8', str(Path(__file__).resolve()), '--worker', '--output', str(output)]
    child = OwnedProcess(command, ProcessLimits(cpu=1, memory_mib=512, pids=8, lifetime_seconds=120),
                         cwd=ROOT, stop_requested=reserve_lost)
    try:
        limits = child.resource_limits()
        code = child.process.wait(timeout=125)
    finally:
        child.close()
    stdout, stderr = child.output()
    output.with_suffix('.log').write_bytes(stdout + stderr)
    transport = {'argv': command, 'exit_code': code, 'kernel_limits': limits,
                 'cleanup_confirmed': child.cleanup_confirmed, 'process_failure': child.failure}
    with output.with_name(output.stem + '-run.json').open('x', encoding='utf-8') as stream:
        json.dump(transport, stream, ensure_ascii=False, indent=2)
    print(json.dumps(transport, ensure_ascii=False))
    return code


if __name__ == '__main__':
    raise SystemExit(main())
