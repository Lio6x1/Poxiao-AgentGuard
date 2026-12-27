"""Thin, bounded launcher for this round's authorised synthetic resources.

Only readiness or fixed component selections. Secrets are environment-only;
this is not a general job runner and readiness sends no model request.
"""
from __future__ import annotations

import argparse
import ctypes
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from agentguard.infrastructure.resources import resource_path
from agentguard.core.api_model import read_api_key
from scripts.startup_preflight import StartupRefused, child_presence, inspect_startup

ROUND = 'codex-20261016'
EVIDENCE = resource_path(ROOT, 'docs/history/v5/evidence/codex-startup-20261016')
PRIVATE = resource_path(ROOT, '.agentguard-private', ROUND)
IMAGE = 'sha256:7b822b0aac60967beb1ea5e576b8602c94c300a157d187f385ae3e0da199b90a'
NODES = {
    'checkpoint': ['tests/test_full_sdk_resume.py::test_postgres_saver_three_process_resume'],
    'embedding': ['tests/test_full_sdk_memory.py::WorkerMemoryRulesTests::test_memory_survives_process_restart_with_source_obligations'],
    'memory': ['tests/test_full_sdk_memory.py::PostgresMemoryRulesTests::test_the_database_is_not_a_cache_of_the_double'],
    'memory-dialog': ['tests/test_memory_new_dialog.py::test_real_new_dialog_retains_obligations_and_isolates_user_project'],
    'memory-rules': ['tests/test_full_sdk_memory.py::PostgresMemoryRulesTests'],
    'embedding-rules': ['tests/test_full_sdk_memory.py::WorkerMemoryRulesTests'],
}


def resource_contract(cid, nonce):
    if not re.fullmatch(r'[0-9a-f]{64}', cid) or not re.fullmatch(r'[0-9a-f]{32}', nonce):
        raise StartupRefused('complete owned resource identity required')
    return dict(container_id=cid, owner_nonce=nonce, round=ROUND, image=IMAGE,
                container_name='agentguard-codex-pg-20261016',
                volume='agentguard-codex-pgdata-20261016',
                network='agentguard-codex-dbaccess-20261016',
                initial_network='agentguard-codex-dbnet-20261016', host='127.0.0.1', port=55433,
                database='agentguard_codex_test', user='agcodex', schema='public')


def expected_container(manifest):
    """Required projection; acceptance always compares independently inspected data."""
    return dict(Id=manifest['container_id'], Image=IMAGE,
                Name='/' + manifest['container_name'], State={'Running': True},
                Config={'Labels': {'agentguard.core.round': ROUND,
                                    'agentguard.core.owner_nonce': manifest['owner_nonce']}},
                HostConfig={'Memory': 536870912, 'MemorySwap': 536870912,
                            'NanoCpus': 1000000000, 'PidsLimit': 128,
                            'ShmSize': 134217728, 'Privileged': False,
                            'CapAdd': None, 'NetworkMode': manifest['initial_network'],
                            'SecurityOpt': ['no-new-privileges:true'],
                            'PortBindings': {'5432/tcp': [{'HostIp': '127.0.0.1', 'HostPort': str(manifest['port'])}]}},
                NetworkSettings={'Ports': {'5432/tcp': [{'HostIp': '127.0.0.1', 'HostPort': str(manifest['port'])}]},
                                 'Networks': {manifest['network']: {}}},
                Mounts=[{'Type': 'volume', 'Name': manifest['volume'],
                         'Destination': '/var/lib/postgresql/data', 'RW': True}])


def validate_container(manifest, proof):
    try:
        from agentguard.core.local_pg import manifest_contract
        manifest = manifest_contract(manifest)
        expected = expected_container(manifest)
        for name in ('Id', 'Image', 'Name'):
            if proof[name] != expected[name]:
                raise ValueError
        if proof['State']['Running'] is not True:
            raise ValueError
        for key, value in expected['Config']['Labels'].items():
            if proof['Config']['Labels'].get(key) != value:
                raise ValueError
        for key, value in expected['HostConfig'].items():
            if proof['HostConfig'].get(key) != value:
                raise ValueError
        mounts = [{key: mount.get(key) for key in ('Type', 'Name', 'Destination', 'RW')}
                  for mount in proof['Mounts']]
        if mounts != expected['Mounts']:
            raise ValueError
        if (proof['NetworkSettings']['Ports'] != expected['NetworkSettings']['Ports']
                or set(proof['NetworkSettings']['Networks']) != {manifest['network']}):
            raise ValueError
    except (ValueError, TypeError, KeyError):
        raise StartupRefused('owned container identity or limits mismatch') from None


def owned_resource_paths():
    from agentguard.core.local_components import CONFIG_ENV, load_components
    selected = os.environ.get(CONFIG_ENV)
    if selected:
        config = load_components(selected)
        return config['pg_resource_manifest'], config['pg_credential_file']
    return EVIDENCE / 'real-resources-v2.json', PRIVATE / 'test-postgres.dpapi'


def verified_resources():
    path, _credential = owned_resource_paths()
    manifest = json.loads(path.read_text(encoding='utf-8-sig'))
    from agentguard.core.local_pg import manifest_contract, VERSION, validate_local_network, validate_local_volume
    required = manifest_contract(manifest)
    # Never inspect Config.Env or Docker's personal credential configuration.
    projection = ('{"Id":{{json .Id}},"Image":{{json .Image}},"Name":{{json .Name}},'
                  '"State":{"Running":{{json .State.Running}}},'
                  '"Config":{"Labels":{{json .Config.Labels}}},'
                  '"HostConfig":{{json .HostConfig}},"Mounts":{{json .Mounts}},'
                  '"NetworkSettings":{{json .NetworkSettings}}}')
    completed = subprocess.run(['docker', '--config', str(resource_path(ROOT, '.tmp/codex-startup-empty-docker-config')),
                                'inspect', '--format', projection, required['container_id']],
                               timeout=15, capture_output=True, check=False)
    if completed.returncode or len(completed.stdout) > 65536:
        raise StartupRefused('owned Docker identity inspection unavailable')
    validate_container(required, json.loads(completed.stdout))
    network_projection = ('{"Id":{{json .Id}},"Name":{{json .Name}},"Internal":{{json .Internal}},'
                          '"Driver":{{json .Driver}},"Labels":{{json .Labels}},'
                          '"IPAM":{{json .IPAM.Config}},"Options":{{json .Options}}}')
    completed = subprocess.run(['docker', '--config', str(resource_path(ROOT, '.tmp/codex-startup-empty-docker-config')),
                                'network', 'inspect', '--format', network_projection, required['network']],
                               timeout=15, capture_output=True, check=False)
    if completed.returncode or len(completed.stdout) > 8192:
        raise StartupRefused('owned network inspection unavailable')
    network = json.loads(completed.stdout)
    if required.get('schema_version') == VERSION:
        validate_local_network(required, network)
        completed = subprocess.run(['docker', '--config', str(resource_path(ROOT, '.tmp/codex-startup-empty-docker-config')),
            'volume','inspect','--format','{"Name":{{json .Name}},"Driver":{{json .Driver}},"Labels":{{json .Labels}}}',
            required['volume']], timeout=15,capture_output=True,check=False)
        if completed.returncode or len(completed.stdout)>8192:
            raise StartupRefused('owned volume inspection unavailable')
        validate_local_volume(required,json.loads(completed.stdout))
        return required
    if (network.get('Name') != required['network'] or network.get('Internal') is not False
            or network.get('Driver') != 'bridge'
            or network.get('Labels', {}).get('agentguard.core.owner_nonce') != required['owner_nonce']
            or network.get('Labels', {}).get('agentguard.core.round') != ROUND
            or network.get('IPAM') != [{'Subnet': '10.78.18.0/28', 'Gateway': '10.78.18.1'}]
            or network.get('Options', {}).get('com.docker.network.bridge.host_binding_ipv4') != '127.0.0.1'):
        raise StartupRefused('owned DB access network mismatch')
    return required


def decrypt_password():
    if os.name != 'nt':
        raise StartupRefused('current-user DPAPI requires Windows')
    class Blob(ctypes.Structure):
        _fields_ = [('size', ctypes.c_uint32), ('data', ctypes.POINTER(ctypes.c_ubyte))]
    _manifest, path = owned_resource_paths()
    # This one new encrypted test credential is authorised; never hashed/copied.
    if (any(part.lstat().st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT
            for part in (path, path.parent, path.parent.parent))
            or not stat.S_ISREG(path.lstat().st_mode) or path.stat().st_size > 4096):
        raise StartupRefused('invalid owned credential object')
    encrypted = path.read_bytes()
    buf = (ctypes.c_ubyte * len(encrypted)).from_buffer_copy(encrypted)
    source, target = Blob(len(encrypted), buf), Blob()
    crypt = ctypes.WinDLL('crypt32', use_last_error=True)
    kernel = ctypes.WinDLL('kernel32', use_last_error=True)
    crypt.CryptUnprotectData.argtypes = [ctypes.POINTER(Blob), ctypes.c_void_p,
                                         ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p,
                                         ctypes.c_uint32, ctypes.POINTER(Blob)]
    crypt.CryptUnprotectData.restype = ctypes.c_int
    kernel.LocalFree.argtypes = [ctypes.c_void_p]
    kernel.LocalFree.restype = ctypes.c_void_p
    if not crypt.CryptUnprotectData(ctypes.byref(source), None, None, None, None, 1,
                                   ctypes.byref(target)):
        raise StartupRefused('owned credential decryption unavailable')
    try:
        password = ctypes.string_at(target.data, target.size).decode('utf-8')
        if not re.fullmatch(r'[A-Za-z0-9_-]{43}', password):
            raise StartupRefused('invalid owned credential format')
        return password
    finally:
        ctypes.memset(target.data, 0, target.size)
        kernel.LocalFree(target.data)


def prepared_environment(mode, inherited=None):
    if mode not in {'readiness', 'components'}:
        raise StartupRefused('unsupported startup mode')
    manifest = verified_resources()  # Prove destination before decrypting.
    password = decrypt_password()
    source = os.environ if inherited is None else inherited
    os_names = ('SystemRoot', 'WINDIR', 'PATH', 'TEMP', 'TMP', 'USERPROFILE', 'LOCALAPPDATA')
    env = {name: source[name] for name in os_names if name in source}
    for name in ('DEEPSEEK_API_KEY', 'AGENTGUARD_PROBE_DSN', 'AGENTGUARD_PROBE_CONTAINER_ID',
                 'AGENTGUARD_PROBE_ISOLATION'):
        env.pop(name, None)
    env['AGENTGUARD_REGRESSION_NO_PAID_API'] = '1'
    env['AGENTGUARD_OWNED_TEST_ROUND'] = ROUND
    env['AGENTGUARD_EMBEDDING_MODEL_DIR'] = str(resource_path(ROOT, '.agentguard-models/paraphrase-multilingual-MiniLM-L12-v2'))
    from agentguard.core.local_components import CONFIG_ENV, component_environment
    if source.get(CONFIG_ENV):
        env.update(component_environment(source[CONFIG_ENV]))
    dsn = ('host=127.0.0.1 port=' + str(manifest.get('port',55433)) + ' dbname=agentguard_codex_test user=agcodex '
           'password=' + password + ' connect_timeout=5')
    for name in ('AGENTGUARD_MEMORY_DSN', 'AGENTGUARD_CHECKPOINT_DSN'):
        env[name] = dsn
    env['PGCONNECT_TIMEOUT'] = '5'
    env['PGOPTIONS'] = '-c statement_timeout=15000 -c lock_timeout=5000'
    env.update({name: '1' for name in ('OMP_NUM_THREADS', 'MKL_NUM_THREADS',
                                      'OPENBLAS_NUM_THREADS', 'NUMEXPR_NUM_THREADS')})
    if mode == 'readiness':
        env['DEEPSEEK_API_KEY'] = read_api_key('DEEPSEEK_API_KEY',
                      credential_file=ROOT.parent / 'AgentGuard/.env.local', environ=os.environ)
    return env, dict(target=manifest, paid_api_requests=0,
                     credential_channel='environment only', mode=mode)


def require_database_identity(connection):
    with connection.cursor() as cursor:
        cursor.execute('SELECT current_database(), current_user')
        row = cursor.fetchone()
        if type(row) is dict:
            if set(row) != {'current_database', 'current_user'}:
                raise StartupRefused('SQL owned target identity unavailable')
            row = (row['current_database'], row['current_user'])
        if not isinstance(row, (tuple, list)) or tuple(row) != ('agentguard_codex_test', 'agcodex'):
            raise StartupRefused('SQL owned target identity mismatch')


def validate_owned_dsn(value):
    from psycopg.conninfo import conninfo_to_dict
    manifest = verified_resources()
    try:
        fields = conninfo_to_dict(value)
        if (set(fields) != {'host', 'port', 'dbname', 'user', 'password', 'connect_timeout'}
                or any(fields[k] != v for k, v in {
                    'host': manifest['host'], 'port': str(manifest['port']),
                    'dbname': manifest['database'], 'user': manifest['user'],
                    'connect_timeout': '5'}.items()) or not fields['password']):
            raise ValueError
    except Exception:
        raise StartupRefused('owned test DSN target mismatch') from None
    return value


def redact(payload, env):
    for name in ('DEEPSEEK_API_KEY', 'AGENTGUARD_MEMORY_DSN', 'AGENTGUARD_CHECKPOINT_DSN'):
        value = env.get(name)
        if value:
            payload = payload.replace(value, '<redacted>')
    password = env.get('AGENTGUARD_MEMORY_DSN', '').split('password=')[-1].split(' ')[0]
    if password:
        payload = payload.replace(password, '<redacted>')
    return payload


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('mode', choices=('readiness', 'components'))
    parser.add_argument('--component', choices=tuple(NODES))
    parser.add_argument('--output', required=True, type=Path)
    args = parser.parse_args(argv)
    output = args.output.absolute()
    if output.parent != EVIDENCE or output.exists():
        parser.error('a fresh file in this round evidence directory is required')
    report = dict(status='BLOCKED', mode=args.mode, paid_api_requests=0)
    try:
        env, prepared = prepared_environment(args.mode)
        report.update(prepared)
        if args.mode == 'readiness':
            old = dict(os.environ)
            try:
                os.environ.clear()
                os.environ.update(env)
                report['child'] = child_presence(['DEEPSEEK_API_KEY', 'AGENTGUARD_MEMORY_DSN',
                                                'AGENTGUARD_CHECKPOINT_DSN'])
            finally:
                os.environ.clear()
                os.environ.update(old)
            import psycopg
            with psycopg.connect(env['AGENTGUARD_MEMORY_DSN']) as connection:
                require_database_identity(connection)
            report.update(status='PASS', evidence_scope='authentication, SQL identity and terminal child inheritance only',
                          model_requests=0, embedding_loaded=False, database_objects_created=False)
            report['config'] = inspect_startup(ROOT, 'data/v5_agent_host.codex.json', environ=env)
        else:
            if not args.component:
                raise StartupRefused('one bounded component selection required')
            from agentguard.core.model_process import OwnedProcess, ProcessLimits
            from agentguard.core.safety import capture_capacity, GIB
            def margin_exhausted():
                capacity = capture_capacity(ROOT)
                return (capacity.free_memory_bytes is None or capacity.free_memory_bytes < 4 * GIB
                        or capacity.free_disk_bytes is None or capacity.free_disk_bytes < 4 * GIB)
            if margin_exhausted():
                raise StartupRefused('4GiB desktop reserve unavailable')
            # Each invocation owns a fresh short path; pytest cannot prune a
            # previous invocation's scene through its automatic temp retention.
            temporary = Path(tempfile.mkdtemp(prefix='cx-', dir=resource_path(ROOT, '.tmp')))
            report['retained_test_directory'] = str(temporary)
            command = [sys.executable, '-B', '-X', 'utf8', '-m', 'pytest', '-v', '--tb=short',
                       '--basetemp', str(temporary),
                       '--agentguard-components', '--agentguard-allow-postgres', *NODES[args.component]]
            child = OwnedProcess(command, ProcessLimits(memory_mib=3072, pids=8, lifetime_seconds=300),
                                 cwd=ROOT, environment=env, stop_requested=margin_exhausted)
            try:
                report['kernel_limits'] = child.resource_limits()
                code = child.process.wait(timeout=305)
            finally:
                child.close()
            stdout, stderr = child.output()
            log = redact((stdout + stderr).decode('utf-8', 'replace'), env)
            with output.with_suffix('.log').open('x', encoding='utf-8') as stream:
                stream.write(log)
            report.update(argv=command, nodes=NODES[args.component], exit_code=code,
                          cleanup_confirmed=child.cleanup_confirmed, process_failure=child.failure,
                          status='PASS' if code == 0 and not child.failure and child.cleanup_confirmed
                                 and ' PASSED' in log and ' SKIPPED' not in log else 'FAIL')
    except Exception as error:
        # A driver exception may contain credentials. Its type is enough here.
        report.update(status='BLOCKED', failure_type=type(error).__name__)
    with output.open('x', encoding='utf-8') as stream:
        json.dump(report, stream, ensure_ascii=False, indent=2)
    print(json.dumps({k: report[k] for k in ('status', 'mode', 'paid_api_requests')}))
    return 0 if report['status'] == 'PASS' else 2


if __name__ == '__main__':
    raise SystemExit(main())
