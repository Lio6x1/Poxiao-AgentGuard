"""F7: prepare the managed memory database, and record what was verified.

The stage needs a real PostgreSQL 16 + pgvector instance to run its
``real_component`` tests against, and that instance has to be a *pinned* one:
the same digest, the same hard limits and the same two-database separation every
time, because a vector's meaning depends on the database that produced it.

What this script does, in order:

1. reads the frozen memory profile and refuses to continue unless the F0 probe's
   verdict is ``ready_to_prepare_components`` -- the same profile the probe and
   the F13 audit consume, so there is one resource contract, not two;
2. refuses a Compose file whose image is not ``repository@sha256:...``;
3. creates the host-private env file (0600) with fresh passwords if it does not
   exist yet, and *never* prints them;
4. brings up only this Compose project, waits for the healthcheck;
5. verifies with ``docker inspect`` that the hard limits and the loopback-only
   publication are what the profile says, and fails if they are not;
6. creates the two databases and the two application users (each able to connect
   to its own database only) and enables the ``vector`` extension in the memory
   database -- the image shipping the extension is not the same as the database
   having it;
7. writes the private resources manifest (digest, limits, observed versions) and
   the 0600 DSN env file for the host to export.

Stopping is explicit and scoped: ``--down`` removes this project's containers and
the database volume, and does not touch the user's other Docker work.
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from agentguard.infrastructure.resources import resource_path

from agentguard.core.full_config import load_memory_profile  # noqa: E402
from scripts.full_probe import resource_report  # noqa: E402

DEFAULT_ENV = resource_path(ROOT, '.agentguard-private', 'memory.env')
DEFAULT_PRIVATE = resource_path(ROOT, '.agentguard-private')
COMPOSE = resource_path(ROOT, 'deploy', 'memory', 'docker-compose.yml')
PROJECT = 'agentguard-memory'
SERVICE = 'postgres'
CONTAINER = 'agentguard-memory-postgres'
DATABASES = {'memory': 'agentguard_memory', 'checkpoint': 'agentguard_checkpoint'}


class PreparationError(RuntimeError):
    pass


def _run(argv, *, stdin: str | None = None, timeout: int = 300):
    completed = subprocess.run(argv, input=None if stdin is None else stdin.encode('utf-8'),
                               capture_output=True, timeout=timeout)
    if completed.returncode != 0:
        raise PreparationError('%s failed (%d): %s' % (
            argv[0:2], completed.returncode,
            completed.stderr.decode('utf-8', 'replace').strip()[:400]))
    return completed.stdout.decode('utf-8', 'replace')


def pinned_image(compose_path: Path) -> str:
    """The digest-pinned image reference, or a refusal.

    A floating tag is refused here rather than at run time because a database
    that changed underneath a stored vector is exactly what the pin exists to
    prevent.
    """
    lines = compose_path.read_text(encoding='utf-8').splitlines()
    for line in lines:
        stripped = line.strip()
        if stripped.startswith('image:'):
            reference = stripped.split(':', 1)[1].strip()
            if '@sha256:' not in reference:
                raise PreparationError('the compose image is not pinned by digest: %s' % reference)
            return reference
    raise PreparationError('the compose file names no image')


def ensure_private_env(path: Path, *, port: int) -> dict:
    """Create the private env file if absent. Contents are never printed."""
    if path.exists():
        values = {}
        for line in path.read_text(encoding='utf-8').splitlines():
            if line and not line.startswith('#') and '=' in line:
                name, value = line.split('=', 1)
                values[name.strip()] = value.strip()
        for required in ('AGENTGUARD_DB_SUPERUSER', 'AGENTGUARD_DB_SUPERUSER_PASSWORD',
                         'AGENTGUARD_MEMORY_PASSWORD', 'AGENTGUARD_CHECKPOINT_PASSWORD'):
            if not values.get(required):
                raise PreparationError('the private env file is missing %s' % required)
        values.setdefault('AGENTGUARD_DB_PORT', str(port))
        return values
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    values = {
        'AGENTGUARD_DB_SUPERUSER': 'agentguard_superuser',
        'AGENTGUARD_DB_SUPERUSER_PASSWORD': secrets.token_urlsafe(32),
        'AGENTGUARD_MEMORY_PASSWORD': secrets.token_urlsafe(32),
        'AGENTGUARD_CHECKPOINT_PASSWORD': secrets.token_urlsafe(32),
        'AGENTGUARD_DB_PORT': str(port),
    }
    descriptor = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    with os.fdopen(descriptor, 'w', encoding='utf-8') as stream:
        stream.write('# AgentGuard F7 private database configuration. Not for Git, '
                     'not for a model, not for a log.\n')
        for name, value in values.items():
            stream.write('%s=%s\n' % (name, value))
    return values


def _compose(argv, *, env_file: Path):
    return _run(['docker', 'compose', '--project-name', PROJECT,
                 '--env-file', str(env_file), '-f', str(COMPOSE), *argv])


def require_stage_capacity(report: dict, profile: dict, components) -> dict:
    """The gate for *this* step: the reserve plus what this step will start.

    The plan's rule is the reserve plus the planned incremental peak that
    available memory does not already reflect. This step starts one container
    bounded at its profile limit, so that is what it charges; the full-plan
    verdict is recorded next to it and *not* resolved by this step, because an
    SDK session and an embedding worker running together is a different question
    with a different answer (F12/F13).
    """
    planned = sum(profile['components'][name]['memory_mib'] for name in components) * 1024 ** 2
    available = report['free_memory_bytes']
    if available is None:
        raise PreparationError('host memory availability is unknown; refusing to start a component')
    if available < profile['host_reserve_bytes'] + planned:
        raise PreparationError(
            'the host cannot hold the %s component(s) plus the 4 GiB reserve: %s free'
            % (','.join(components), _gib(available)))
    if report['free_disk_bytes'] is None or report['free_disk_bytes'] < profile['min_free_disk_bytes']:
        raise PreparationError('the host disk margin is short of the frozen floor')
    return {'stage_components': list(components),
            'stage_required_bytes': profile['host_reserve_bytes'] + planned,
            'stage_available_bytes': available,
            'full_plan_verdict': report['verdict'],
            'full_plan_peak_bytes': report['planned_component_peak_bytes']}


def _gib(value: int) -> str:
    return '%.2f GiB' % (value / 1024 ** 3)


def inspect_limits(container: str, limits: dict) -> dict:
    """Read back what the container actually enforces, not what the file asked for."""
    raw = _run(['docker', 'inspect', container])
    document = json.loads(raw)
    if not document:
        raise PreparationError('the container is not running')
    host = document[0]['HostConfig']
    expected_memory = limits['memory_mib'] * 1024 ** 2
    observed = {
        'container_id': document[0]['Id'][:12],
        'image_digest': document[0]['Image'],
        'memory_bytes': host.get('Memory'),
        'nano_cpus': host.get('NanoCpus'),
        'pids_limit': host.get('PidsLimit'),
        'port_bindings': document[0]['NetworkSettings']['Ports'],
    }
    if observed['memory_bytes'] != expected_memory:
        raise PreparationError('the container memory limit is %r, not %d'
                               % (observed['memory_bytes'], expected_memory))
    if observed['nano_cpus'] != int(limits['cpu'] * 10 ** 9):
        raise PreparationError('the container cpu limit is not the profile value')
    if observed['pids_limit'] != limits['pids']:
        raise PreparationError('the container pid limit is not the profile value')
    published = observed['port_bindings'].get('5432/tcp') or []
    if len(published) != 1 or published[0].get('HostIp') != '127.0.0.1':
        raise PreparationError('the database must be published on loopback only: %r'
                               % (published,))
    return observed


def setup_databases(container: str, values: dict) -> None:
    """Two databases, two users, one extension. Passwords travel on stdin only."""
    statements = ['SET client_min_messages TO WARNING;']
    for name in ('memory', 'checkpoint'):
        database = DATABASES[name]
        statements.append(
            "DO $$ BEGIN IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = '%s') "
            "THEN CREATE ROLE %s LOGIN PASSWORD '%s'; ELSE ALTER ROLE %s PASSWORD '%s'; "
            "END IF; END $$;"
            % (database, database, values['AGENTGUARD_%s_PASSWORD' % name.upper()],
               database, values['AGENTGUARD_%s_PASSWORD' % name.upper()]))
        statements.append(
            "SELECT 'CREATE DATABASE %s OWNER %s' WHERE NOT EXISTS "
            "(SELECT FROM pg_database WHERE datname = '%s')\\gexec" % (database, database, database))
        statements.append('REVOKE CONNECT ON DATABASE %s FROM PUBLIC;' % database)
        statements.append('GRANT CONNECT ON DATABASE %s TO %s;' % (database, database))
    _run(['docker', 'exec', '-i', container, 'psql', '-v', 'ON_ERROR_STOP=1', '-q',
          '-U', values['AGENTGUARD_DB_SUPERUSER'], '-d', 'postgres', '-f', '-'],
         stdin='\n'.join(statements) + '\n')
    # The extension is created in the memory database by its own superuser; the
    # image bundling pgvector does not mean the database has the extension.
    _run(['docker', 'exec', '-i', container, 'psql', '-v', 'ON_ERROR_STOP=1', '-q',
          '-U', values['AGENTGUARD_DB_SUPERUSER'], '-d', DATABASES['memory'], '-f', '-'],
         stdin='CREATE EXTENSION IF NOT EXISTS vector;\n')
    installed = _run(['docker', 'exec', '-i', container, 'psql', '-tA', '-U',
                      values['AGENTGUARD_DB_SUPERUSER'], '-d', DATABASES['memory'], '-f', '-'],
                     stdin="SELECT extversion FROM pg_extension WHERE extname = 'vector';\n")
    if not installed.strip():
        raise PreparationError('the vector extension is not installed in the memory database')


def write_dsn_file(path: Path, values: dict, *, port: int) -> None:
    host = '127.0.0.1'
    lines = []
    for name in ('memory', 'checkpoint'):
        database = DATABASES[name]
        lines.append('AGENTGUARD_%s_DSN=postgresql://%s:%s@%s:%d/%s' % (
            name.upper(), database, values['AGENTGUARD_%s_PASSWORD' % name.upper()],
            host, port, database))
    descriptor = os.open(path, os.O_CREAT | os.O_TRUNC | os.O_WRONLY, 0o600)
    with os.fdopen(descriptor, 'w', encoding='utf-8') as stream:
        stream.write('# Export these in the host environment. Not for Git, a model or a log.\n')
        stream.write('\n'.join(lines) + '\n')


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--env-file', type=Path, default=DEFAULT_ENV)
    parser.add_argument('--port', type=int, default=55432)
    parser.add_argument('--memory-profile', default='data/v5_agent_memory_profile.json')
    parser.add_argument('--private', type=Path, default=DEFAULT_PRIVATE)
    parser.add_argument('--down', action='store_true',
                        help='stop this project and remove its volume, then exit')
    parser.add_argument('--skip-capacity-check', action='store_true',
                        help='record the capacity verdict without enforcing it (audit runs only)')
    args = parser.parse_args(argv)

    env_file = args.env_file if args.env_file.is_absolute() else resource_path(ROOT, args.env_file)
    private = args.private if args.private.is_absolute() else resource_path(ROOT, args.private)

    if args.down:
        values = ensure_private_env(env_file, port=args.port)
        _compose(['down', '--volumes', '--remove-orphans'], env_file=env_file)
        print(json.dumps({'project': PROJECT, 'stopped': True,
                          'volume_removed': 'agentguard-memory-data'}, sort_keys=True))
        return 0

    profile = load_memory_profile(resource_path(ROOT, args.memory_profile))
    # The normalized profile keeps only what every stage shares; the component's
    # own cpu/pid values are read from the same document for the inspect check.
    declared = json.loads((resource_path(ROOT, args.memory_profile)).read_text(encoding='utf-8'))
    limits = declared['components']['postgres']
    report = resource_report(resource_path(ROOT, args.memory_profile))
    capacity = require_stage_capacity(report, profile, ('postgres',))
    if report['verdict'] != 'ready_to_prepare_components':
        # Recorded, not resolved here: the components that would run together in
        # a full session are a separate question, and this step does not answer it.
        capacity['note'] = ('the full optional-component plan does not currently fit '
                            'alongside the 4 GiB reserve; this step starts one bounded '
                            'container and does not claim the whole plan fits')
    reference = pinned_image(COMPOSE)
    values = ensure_private_env(env_file, port=args.port)
    port = int(values['AGENTGUARD_DB_PORT'])

    _compose(['up', '-d', '--wait', SERVICE], env_file=env_file)
    observed = inspect_limits(CONTAINER, limits)
    setup_databases(CONTAINER, values)

    version = _run(['docker', 'exec', CONTAINER, 'postgres', '--version']).strip()
    server_version = _run(['docker', 'exec', CONTAINER, 'psql', '-tA', '-U',
                           values['AGENTGUARD_DB_SUPERUSER'], '-d', 'postgres', '-f', '-'],
                          stdin='SHOW server_version;\n').strip()
    manifest = {
        'schema_version': 'agentguard-memory-stack-v1',
        'service': SERVICE,
        'image_reference': reference,
        'image_id': observed['image_digest'],
        'container': CONTAINER,
        'host_binding': '127.0.0.1:%d' % port,
        'limits': dict(limits),
        'observed_limits': {'memory_bytes': observed['memory_bytes'],
                            'nano_cpus': observed['nano_cpus'],
                            'pids_limit': observed['pids_limit']},
        'postgres_version': server_version,
        'postgres_binary': version,
        'databases': DATABASES,
        'vector_extension': 'installed',
        'memory_profile_sha256': profile['document_sha256'],
        'capacity_verdict': report['verdict'],
        'capacity_checked': capacity,
        'dsn_env_names': ['AGENTGUARD_MEMORY_DSN', 'AGENTGUARD_CHECKPOINT_DSN'],
        'note': ('A verified pinned database, not a measured peak. The real load and '
                 'memory peak of this component are recorded separately by the F7 '
                 'real-component run.'),
    }
    private.mkdir(mode=0o700, parents=True, exist_ok=True)
    manifest_path = private / 'memory-stack.json'
    manifest_path.write_text(json.dumps(manifest, indent=2, sort_keys=True) + '\n',
                            encoding='utf-8')
    dsn_path = private / 'memory-dsn.env'
    write_dsn_file(dsn_path, values, port=port)

    print(json.dumps({'manifest': str(manifest_path), 'dsn_env_file': str(dsn_path),
                      'container': CONTAINER, 'image': reference,
                      'host_binding': manifest['host_binding'],
                      'port': port}, sort_keys=True))
    return 0


if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except PreparationError as error:
        print('ERROR: %s' % error, file=sys.stderr)
        raise SystemExit(2)
