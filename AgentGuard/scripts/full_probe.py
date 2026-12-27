"""F0 read-only probe: environment inventory, SDK signatures and resource capacity.

This probe imports and inspects only. It never constructs a model client, never
sends a request and never starts a service or container. Every absence is
recorded by name together with the preparation step it needs, so a missing
dependency is never reported as already installed.

    python -B -X utf8 scripts/full_probe.py --output docs/history/v5/evidence/full/f0
"""
import argparse
import importlib
import inspect
import json
from pathlib import Path
import platform
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from agentguard.infrastructure.resources import resource_path

from agentguard.core.full_config import load_memory_profile  # noqa: E402
from agentguard.core.safety import capture_capacity  # noqa: E402

DIRECT_REQUIREMENTS = ('deepagents', 'langchain', 'langchain-core', 'langgraph',
                       'langgraph-checkpoint-postgres', 'psycopg', 'sentence-transformers',
                       'tokenizers', 'pypdf', 'pytest')

SDK_SYMBOLS = (
    ('deepagents', 'create_deep_agent'),
    ('deepagents', 'CompiledSubAgent'),
    ('deepagents.backends.protocol', 'BackendProtocol'),
    ('deepagents.backends', 'BackendProtocol'),
    ('deepagents.middleware.filesystem', 'FilesystemMiddleware'),
    ('deepagents.middleware.summarization', 'SummarizationMiddleware'),
    ('langgraph.checkpoint.postgres', 'PostgresSaver'),
    ('langgraph.store.postgres', 'PostgresStore'),
)

RESULT_SYMBOLS = ('ReadResult', 'WriteResult', 'EditResult', 'DeleteResult',
                  'LsResult', 'GrepResult', 'GlobResult')


def _distribution_version(name):
    try:
        from importlib import metadata
        return metadata.version(name)
    except Exception:
        return None


def dependency_inventory():
    inventory = {}
    for name in DIRECT_REQUIREMENTS:
        version = _distribution_version(name)
        module = name.replace('-', '_')
        importable = True
        detail = None
        try:
            importlib.import_module(module)
        except Exception as error:  # noqa: BLE001 - absence is data, not a crash
            importable = False
            detail = type(error).__name__
        inventory[name] = {'installed_version': version, 'importable': importable,
                           'import_error_type': detail}
    return inventory


def _signature(obj):
    try:
        return str(inspect.signature(obj))
    except (TypeError, ValueError):
        return None


def _describe(obj):
    entry = {'kind': type(obj).__name__, 'signature': _signature(obj)}
    if inspect.isclass(obj):
        entry['kind'] = 'class'
        methods = {}
        for name, member in sorted(vars(obj).items()):
            if name.startswith('__') and name not in {'__init__', '__call__'}:
                continue
            if callable(member) or isinstance(member, (staticmethod, classmethod)):
                methods[name] = _signature(getattr(obj, name, member))
        entry['methods'] = methods
    return entry


def sdk_signatures():
    report = {'symbols': {}, 'result_types': {}, 'missing': []}
    for module_name, symbol in SDK_SYMBOLS:
        key = module_name + '.' + symbol
        try:
            module = importlib.import_module(module_name)
        except Exception as error:  # noqa: BLE001
            report['missing'].append({'symbol': key, 'reason': type(error).__name__})
            continue
        obj = getattr(module, symbol, None)
        if obj is None:
            report['missing'].append({'symbol': key, 'reason': 'AttributeError'})
            continue
        report['symbols'][key] = _describe(obj)

    search_modules = ('deepagents.backends.protocol', 'deepagents.backends', 'deepagents')
    for name in RESULT_SYMBOLS:
        found = None
        for module_name in search_modules:
            try:
                module = importlib.import_module(module_name)
            except Exception:  # noqa: BLE001
                continue
            candidate = getattr(module, name, None)
            if candidate is not None:
                found = (module_name, candidate)
                break
        if found is None:
            report['missing'].append({'symbol': name, 'reason': 'not_exported'})
            continue
        module_name, candidate = found
        report['result_types'][name] = dict(_describe(candidate), module=module_name)
    return report


def docker_probe():
    result = {'docker_cli': None, 'server_version': None, 'os_type': None,
              'server_ready': False, 'server_memory_bytes': None, 'server_cpus': None,
              'error': None}
    cli = None
    for candidate in ('docker', 'docker.exe'):
        try:
            found = subprocess.run([candidate, '--version'], capture_output=True, timeout=30)
        except (OSError, subprocess.SubprocessError) as error:
            result['error'] = type(error).__name__
            continue
        if found.returncode == 0:
            cli = candidate
            result['docker_cli'] = found.stdout.decode('utf-8', 'replace').strip()
            break
    if cli is None:
        return result
    for argv, timeout in ((['version', '--format', '{{json .Server}}'], 60),
                          (['info', '--format', '{{json .}}'], 90)):
        try:
            completed = subprocess.run([cli] + argv, capture_output=True, timeout=timeout)
        except (OSError, subprocess.SubprocessError) as error:
            result['error'] = type(error).__name__
            return result
        if completed.returncode != 0:
            result['error'] = completed.stderr.decode('utf-8', 'replace').strip()[:512]
            return result
        try:
            payload = json.loads(completed.stdout.decode('utf-8', 'replace'))
        except ValueError:
            continue
        if 'Version' in payload or 'Os' in payload:
            result['server_version'] = payload.get('Version')
            result['os_type'] = payload.get('Os')
        if 'MemTotal' in payload:
            result['server_memory_bytes'] = payload.get('MemTotal')
            result['server_cpus'] = payload.get('NCPU')
            result['server_ready'] = bool(payload.get('ServerVersion'))
    return result


def resource_report(profile_path):
    profile = load_memory_profile(profile_path)
    capacity = capture_capacity(ROOT)
    planned_peak = sum(component['memory_mib'] for component in profile['components'].values()) * 1024 ** 2
    available = capacity.free_memory_bytes
    report = {
        'memory_profile_sha256': profile['document_sha256'],
        'host_reserve_bytes': profile['host_reserve_bytes'],
        'min_free_disk_bytes': profile['min_free_disk_bytes'],
        'max_concurrent_sessions': profile['max_concurrent_sessions'],
        'planned_component_peak_bytes': planned_peak,
        'free_memory_bytes': available,
        'free_disk_bytes': capacity.free_disk_bytes,
        'observation_source': capacity.source,
        'docker': docker_probe(),
        'services_started': [],
    }
    if available is None or capacity.free_disk_bytes is None:
        report['verdict'] = 'unknown_capacity_refuses_new_components'
    elif available < profile['host_reserve_bytes'] + planned_peak:
        report['verdict'] = 'insufficient_for_planned_growth'
    elif capacity.free_disk_bytes < profile['min_free_disk_bytes']:
        report['verdict'] = 'insufficient_disk'
    else:
        report['verdict'] = 'ready_to_prepare_components'
    report['verified_note'] = ('ready_to_prepare_components only means the machine may continue '
                               'preparing; it is not evidence that real SDK/DB/embedding peaks '
                               'have been measured.')
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', default='docs/history/v5/evidence/full/f0')
    parser.add_argument('--memory-profile', default='data/v5_agent_memory_profile.json')
    parser.add_argument('--skip-docker', action='store_true',
                        help='record Docker as not probed instead of querying the daemon')
    args = parser.parse_args(argv)
    output = (resource_path(ROOT, args.output)).resolve()
    output.mkdir(parents=True, exist_ok=True)

    probe = {
        'schema_version': 'agentguard-full-probe-v1',
        'stage': 'F0',
        'sent_model_requests': 0,
        'started_services': [],
        'python': {
            'version': platform.python_version(),
            'implementation': platform.python_implementation(),
            'executable': sys.executable,
            'maxsize_bits': 64 if sys.maxsize > 2 ** 32 else 32,
            'in_venv': sys.prefix != getattr(sys, 'base_prefix', sys.prefix),
        },
        'platform': {'system': platform.system(), 'release': platform.release(),
                     'machine': platform.machine()},
        'dependencies': dependency_inventory(),
    }
    resources = resource_report(resource_path(ROOT, args.memory_profile))
    if args.skip_docker:
        resources['docker'] = {'skipped': True, 'server_ready': False}
    signatures = sdk_signatures()

    (output / 'dependency-probe.json').write_text(
        json.dumps(probe, ensure_ascii=False, indent=1), encoding='utf-8')
    (output / 'resource-probe.json').write_text(
        json.dumps(resources, ensure_ascii=False, indent=1), encoding='utf-8')
    (output / 'sdk-signatures.json').write_text(
        json.dumps(signatures, ensure_ascii=False, indent=1), encoding='utf-8')

    missing = [name for name, item in probe['dependencies'].items()
               if item['installed_version'] is None]
    print('dependency-probe: installed=%d missing=%d'
          % (len(probe['dependencies']) - len(missing), len(missing)))
    for name in missing:
        print('  MISSING %s' % name)
    print('resource-probe: %s' % resources['verdict'])
    if resources['docker'].get('server_ready'):
        print('docker server: %s (%s), mem=%s cpus=%s'
              % (resources['docker']['server_version'], resources['docker']['os_type'],
                 resources['docker']['server_memory_bytes'], resources['docker']['server_cpus']))
    else:
        print('docker server: not ready (%s)'
              % (resources['docker'].get('error') or resources['docker'].get('skipped')))
    print('sdk-signatures: captured=%d missing=%d'
          % (len(signatures['symbols']) + len(signatures['result_types']),
             len(signatures['missing'])))
    print('evidence written to %s' % output)
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
