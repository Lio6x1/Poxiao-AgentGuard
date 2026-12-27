"""Inspect existing JSON configuration; never authorise or start real resources.

No client, credential-file fallback, DB/Docker connection or embedding load.
The optional child only reports environment presence and immediately exits.
"""
from __future__ import annotations

import argparse
from dataclasses import asdict
from importlib import metadata
import json
import os
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
from agentguard.infrastructure.resources import resource_path

from agentguard.core import full_config
from agentguard.core.api_model import ApiModelConfig

EXCLUDED_NAMES = {'reviewer-holdout-20261012.json', 'reviewer-holdout-20261012-seal.json'}
PRIVATE_PARTS = {'.agentguard-private', '.env', '.env.local', 'memory-dsn.env'}
HOST_PATHS = ('model_routes_path', 'resources_manifest_path', 'policy_path',
              'security_resources_path', 'tool_catalog_path', 'delegation_templates_path')
DEPENDENCIES = ('deepagents', 'langgraph', 'langgraph-checkpoint-postgres',
                'psycopg', 'sentence-transformers', 'pytest')
PROBE_ENV = ('AGENTGUARD_PROBE_DSN', 'AGENTGUARD_PROBE_CONTAINER_ID',
             'AGENTGUARD_PROBE_ISOLATION')


class StartupRefused(ValueError):
    """Fixed diagnostic codes only: no external contents or secret values."""


def _checked(root, value):
    if not isinstance(value, (str, Path)):
        raise StartupRefused('invalid configuration path')
    lexical = Path(os.path.abspath(resource_path(root, value)))
    # Filter before lstat, open or hash, including names reached by references.
    if any(p.lower() in PRIVATE_PARTS for p in lexical.parts) or (
            lexical.name.lower() in EXCLUDED_NAMES or
            lexical.suffix.lower() == '.json' and
            ('holdout' in lexical.name.lower() or 'seal' in lexical.name.lower())):
        raise StartupRefused('excluded configuration path')
    if not lexical.is_relative_to(root):
        raise StartupRefused('configuration path outside work root')
    path = full_config.resolve_host_path(root, str(lexical), 'startup path')
    if path != lexical:
        raise StartupRefused('configuration path must not use links')
    return path


def _name(value):
    if type(value) is not str or not re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]{0,127}', value):
        raise StartupRefused('invalid environment variable name')
    return value


def presence(names, environ=None):
    env = os.environ if environ is None else environ
    if not 1 <= len(names) <= 16:
        raise StartupRefused('bounded variable list required')
    return {_name(n): bool(env.get(n)) for n in sorted(set(names))}


def child_presence(names):
    presence(names, {})  # Validate names without reading an environment value.
    result = subprocess.run(
        [sys.executable, '-B', '-X', 'utf8', str(Path(__file__).resolve()),
         '--child-presence', *names],
        cwd=ROOT, capture_output=True, timeout=15, check=False)
    if result.returncode or len(result.stdout) > 4096:
        raise StartupRefused('child presence check failed')
    try:
        report = json.loads(result.stdout)
        if (set(report) != {'pid', 'presence', 'children_started'} or
                report['children_started'] != 0 or
                set(report['presence']) != set(names) or
                any(type(v) is not bool for v in report['presence'].values())):
            raise ValueError
    except (ValueError, TypeError, KeyError):
        raise StartupRefused('invalid child presence report') from None
    return report


def embedding_metadata(root, environ):
    env = os.environ if environ is None else environ
    directory = _checked(root, env.get('AGENTGUARD_EMBEDDING_MODEL_DIR') or
                         '.agentguard-models/paraphrase-multilingual-MiniLM-L12-v2')
    manifest = _checked(root, directory / 'model-manifest.json')
    if not manifest.is_file():
        return {'directory': str(directory), 'status': 'BLOCKED',
                'verification': 'manifest-absent', 'weights_loaded': False}
    from agentguard.core.embedding_provider import load_resource_manifest
    document = load_resource_manifest(directory)
    if len(document['files']) > 64:
        raise StartupRefused('bounded embedding manifest required')
    present = True
    for row in document['files']:
        path = _checked(root, directory / row['path'])
        if not path.is_relative_to(directory):
            raise StartupRefused('embedding file outside declared directory')
        present = present and path.is_file() and path.stat().st_size == row['size']
    return {'directory': str(directory), 'status': 'NOT_RUN',
            'verification': 'manifest-metadata-only', 'weights_loaded': False,
            'resource_id': document['resource_id'], 'revision': document['revision'],
            'repository': document.get('repository'), 'dimensions': document['dimensions'],
            'declared_total_bytes': document.get('total_bytes'),
            'file_sizes_present': present,
            'weight_hashes': {row['path']: row['sha256'] for row in document['files']
                              if row['path'].endswith(('.safetensors', '.bin'))}}


def inspect_startup(root, config, *, models=None, environ=None):
    root = Path(root).resolve(strict=True)
    try:
        config_path = _checked(root, config)
        document = full_config.load_json_document(config_path)
        for name in HOST_PATHS:
            if document.get(name) is not None:
                _checked(root, document[name])
        for name in ('business_root', 'control_root'):
            _checked(root, document.get(name))
        parameters = document.get('algorithm', {}).get('parameters_path')
        if parameters is not None:
            _checked(root, parameters)
        routes_path = _checked(root, document.get('model_routes_path'))
        if models is not None and _checked(root, models) != routes_path:
            raise StartupRefused('conflicting model routes')
        raw_routes = full_config.load_json_document(routes_path)
        # Validate every referenced path/API profile BEFORE existing loaders hash them.
        profiles = {}
        for profile_id, route in raw_routes.get('profiles', {}).items():
            profile_path = _checked(root, route.get('config_path'))
            if route.get('adapter') == 'existing-api-v1':
                cfg = ApiModelConfig.load(profile_path)
                profiles[profile_id] = dict(asdict(cfg),
                    endpoint=cfg.base_url.rstrip('/') + '/chat/completions',
                    config_path=str(profile_path), credentials='environment-only')
            else:
                profiles[profile_id] = {'adapter': route.get('adapter'),
                                         'config_path': str(profile_path)}
        host = full_config.load_host_config(config_path, root=root)
        routes = full_config.load_model_routes(routes_path, root=root)
        full_config.assert_execution_kind_matches(routes, host['execution_kind'])
        names = [_name(host['memory']['dsn_env']), _name(host['checkpoint']['dsn_env']),
                 *PROBE_ENV]
        names += [_name(p['api_key_env']) for p in profiles.values() if 'api_key_env' in p]
        environment = presence(names, environ)
        dependencies = {}
        for dependency in DEPENDENCIES:
            try:
                dependencies[dependency] = metadata.version(dependency)
            except metadata.PackageNotFoundError:
                dependencies[dependency] = None
        from agentguard.infrastructure.probe_isolation import describe_probe_target
        from agentguard.core.safety import capture_capacity
        capacity = capture_capacity(root)
        return {'schema_version': 'agentguard-startup-inspection-v1',
                'root': str(root), 'config': str(config_path),
                'model_routes': str(routes_path), 'routes': routes['routes'],
                'model_profiles': profiles, 'host': host,
                'environment': environment, 'dependencies': dependencies,
                'probe_target_contract': describe_probe_target(),
                'embedding': embedding_metadata(root, environ),
                'capacity_snapshot': asdict(capacity),
                'config_status': 'PASS', 'real_readiness': 'BLOCKED',
                'resources_started': 0,
                'blockers': ['real resource authorisation is external to this inspection',
                             *['missing environment: ' + n for n, p in environment.items() if not p]],
                'evidence_scope': 'configuration validation and presence only; no connection/load'}
    except StartupRefused:
        raise
    except Exception as error:
        raise StartupRefused('invalid startup configuration: ' + type(error).__name__) from None


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--config', default='data/v5_agent_host.example.json')
    parser.add_argument('--models')
    parser.add_argument('--check-child', action='store_true')
    parser.add_argument('--child-presence', nargs='+', help=argparse.SUPPRESS)
    parser.add_argument('--output', type=Path)
    args = parser.parse_args(argv)
    try:
        if args.child_presence is not None:
            # Explicit terminal mode. It can never launch a child itself.
            print(json.dumps({'pid': os.getpid(), 'presence': presence(args.child_presence),
                              'children_started': 0}, sort_keys=True))
            return 0
        report = inspect_startup(ROOT, args.config, models=args.models)
        if args.check_child:
            report['child'] = child_presence(list(report['environment']))
            report['inheritance_status'] = (
                'PASS' if report['child']['presence'] == report['environment'] else 'FAIL')
        payload = json.dumps(report, ensure_ascii=False, indent=2) + '\n'
        if args.output is not None:
            output = _checked(ROOT, args.output)
            # Do not overwrite source, configs or historical evidence.
            with output.open('x', encoding='utf-8') as stream:
                stream.write(payload)
        else:
            print(payload, end='')
        return 0  # Successful INSPECTION, never a real-resource PASS.
    except (StartupRefused, OSError, subprocess.SubprocessError) as error:
        print(json.dumps({'config_status': 'FAIL', 'reason_type': type(error).__name__,
                          'resources_started': 0}))
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
