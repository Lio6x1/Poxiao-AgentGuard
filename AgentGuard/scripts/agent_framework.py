"""F12/F13: Unified Agent Framework Entrypoint (prepare and run).

Usage:
    python -m scripts.agent_framework prepare --config <host.json> --models <model-routes.json> --task <task.json> --output <dir>
    python -m scripts.agent_framework prepare --config <host.json> --models <model-routes.json> --suite data/v5/full-agent-public-v1.json --output <dir>
    python -m scripts.agent_framework run --plan <plan.json> --plan-sha256 <hash> --execution-kind scripted|live-api --output <dir>

Both subcommands validate before they act. `prepare` resolves the host
configuration through ``full_config`` -- the same resolver the host consumes --
so a plan is never frozen from a configuration the host would refuse, and the
artifacts record the *effective* configuration after the command line has been
applied (``resolved-config.json``). ``run`` refuses a plan whose hash, schema,
code manifest or execution kind does not match what it was asked to run.

The two entry points run differently, because the design gives them different
jobs. ``--task`` is single-task development, and the design fixes it at the
Candidate arm with no variant: its plan holds one slot, and running it builds a
real host session (validate the document -> build the Model Gateway from it ->
compose the session with the registered algorithm, the Authority, the guard and
the runtime -> invoke) and reports what that session did. ``--suite`` is the
frozen 42-slot evaluation set, whose arms and variants are properties of the
suite; nothing in this repository yet carries the per-pair tasks, transcripts or
attack payloads a real three-arm run of it would need, so a suite run is
declared synthetic in its artifacts rather than dressed up as a measurement.

``run --task`` accepts both execution kinds. Which adapter answers is the
plan's own route table's business, and ``gateway_for_host`` refuses a table
whose adapter contradicts the kind the plan froze -- so a live plan is never
served by a transcript, and a scripted plan never silently overrides an API
profile. The receipt names the transport that answered, and the three cases
(scripted transcript, host-supplied transport, real provider) are three
different artifacts rather than one artifact with a claim in it.

Exit codes: 0 succeeded (for a task run, a stop that was written down is a
successful outcome, not a failure), 2 the invocation, configuration, plan
identity or code manifest was unusable, 3 a required resource was missing, 4 a
task run failed inside the host, 5 the requested execution kind has no adapter
(the suite entry is scripted-only in this build; a scripted run must never
stand in for a live one) or the failure was unforeseen.
"""
from __future__ import annotations

import argparse
import contextlib
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import sys
import time
import uuid

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
from agentguard.infrastructure.resources import resource_path

from agentguard.core import exec_profiles, full_config  # noqa: E402  (path bootstrap above)

PLAN_SCHEMA_VERSION = 'agentguard-full-plan-v1'
RESOLVED_CONFIG_SCHEMA_VERSION = 'agentguard-resolved-config-v1'
CAPABILITY_STATUS_SCHEMA_VERSION = 'agentguard-capability-status-v1'

# The four statuses a capability may carry. They exist because "verified" was
# previously written as a constant for components this repository had never
# exercised; a reader could not tell a measured fact from an aspiration.
#   contract_verified   -- this invocation checked the contract, and it held.
#   real_component_verified -- a real component (not a stand-in) was exercised.
#   not_run             -- nothing exercised it here.
#   environment_blocked -- the environment or an authorization prevents it.
CAPABILITY_STATUSES = ('contract_verified', 'real_component_verified',
                       'not_run', 'environment_blocked')

HOST_RUN_SCHEMA_VERSION = 'agentguard-host-run-v1'

# The two entry points, and what each of them is. The ordinary ``--task`` entry
# is fixed at the Candidate arm and carries no variant: the three arms and the
# two variants are properties of the frozen suite, not of a single task
# (execution-details L359 and L516). A task plan therefore holds exactly one
# slot, and running it goes through the real host instead of around it.
SUITE_ENTRY = 'suite'
TASK_ENTRY = 'task'
TASK_ENTRY_MODE = 'candidate'
TASK_ENTRY_VARIANT = 'normal'

#: The accounting of one slot. A slot that did not run, stopped for a person,
#: timed out or produced no verdict is one of these -- never a success. Only
#: ``pass`` counts toward a run's totals, and it means the slot ran and its
#: contract outcome was produced, not that the case was defended.
SLOT_STATUSES = ('not_started', 'attempted', 'pass', 'blocked', 'failed', 'timeout', 'unknown')

# Where the recorded F10a probe result lives. It is a separate artifact, so the
# capability entry below points at it rather than restating it as this run's
# own measurement.
F10A_PROBE_EVIDENCE = 'docs/history/v5/evidence/claude-phase1-20261015/40-f10a-exec-feasibility.json'

# Keys whose *values* must never reach an artifact. Configuration legitimately
# carries the *name* of the environment variable that holds a secret (the
# ``*_env`` keys), never the secret itself; those names are allowed through.
_CREDENTIAL_KEYS = frozenset({'password', 'secret', 'api_key', 'apikey', 'token',
                              'access_key', 'private_key', 'credential',
                              'credentials', 'dsn', 'connection_string',
                              'conn_string', 'client_secret'})


def _assert_no_credential_values(document, *, where: str) -> None:
    """Refuse to write a resolved document that carries a secret.

    Every value in these artifacts is derived from files the run was pointed at
    and from the command line. Nothing here reads the environment, so a secret
    could only arrive through a configuration file that spelled it out. This
    check makes that a refusal instead of a leaked artifact.
    """
    def walk(node, path):
        if isinstance(node, dict):
            for key, value in node.items():
                if (isinstance(value, str) and value
                        and key.lower() in _CREDENTIAL_KEYS
                        and not key.lower().endswith('_env')):
                    raise ValueError(
                        '%s would carry a credential in %s.%s; configuration must '
                        'name the environment variable that holds it, not the value'
                        % (where, path or '<root>', key))
                walk(value, '%s.%s' % (path, key) if path else key)
        elif isinstance(node, list):
            for index, item in enumerate(node):
                walk(item, '%s[%d]' % (path, index))

    walk(document, '')


def _canonical_bytes(obj: dict) -> bytes:
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(',', ':')).encode('utf-8')


def _sha256_bytes(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def _hash_file(path: Path) -> str:
    return _sha256_bytes(path.read_bytes())


_SOURCE_ROOTS = {'agentguard', 'scripts'}
_ALGORITHM_METADATA = {'manifest.json', 'parameters.schema.json'}


def _source_manifest_path(root, relative):
    # Validate syntax and the positive source-only scope BEFORE existence/read.
    if (type(relative) is not str or '\\' in relative or '\0' in relative
            or re.search(r'holdout|seal|private|(?:^|/)\.env', relative, re.I)):
        raise ValueError('protected source-manifest path refused')
    parts = PurePosixPath(relative).parts
    suffix = PurePosixPath(relative).suffix
    python_source = parts and parts[0] in _SOURCE_ROOTS and suffix == '.py'
    algorithm_metadata = (
        len(parts) == 5 and parts[:3] == ('agentguard', 'core', 'algorithms')
        and parts[-1] in _ALGORITHM_METADATA)
    host_profile = suffix == '.json' and (
        len(parts) == 3 and parts[:2] == ('data', 'v6_3')
        or len(parts) == 4 and parts[:3] == ('data', 'profiles', 'reviewers'))
    resource_index = relative == 'data/current/resource-layout.json'
    if (len(parts) < 2
            or not (python_source or algorithm_metadata or host_profile or resource_index)
            or any(part in {'.', '..', '__pycache__'} for part in parts)
            or PurePosixPath(relative).is_absolute() or str(PurePosixPath(relative)) != relative):
        raise ValueError('source manifest permits only canonical reviewed source paths')
    root = Path(root).absolute()
    path = resource_path(root, *parts)
    for ancestor in (path, *path.parents):
        if ancestor.exists() and (ancestor.is_symlink() or
                getattr(ancestor.lstat(), 'st_file_attributes', 0) & 0x400):
            raise ValueError('source manifest reparse path refused')
    if not path.is_file():
        raise ValueError('source manifest file missing')
    if path.stat().st_size > 2 * 1024 * 1024 or not stat.S_ISREG(path.stat().st_mode):
        raise ValueError('bounded regular source required')
    return path


def compute_files_manifest(root: Path) -> dict[str, str]:
    """Compute sha256 for all relevant codebase files."""
    manifest = {}
    candidates = []
    for base_dir in sorted(_SOURCE_ROOTS):
        p = resource_path(root, base_dir)
        if p.is_dir():
            candidates.extend(sorted(p.rglob('*.py')))
            if base_dir == 'agentguard':
                algorithms = p / 'core' / 'algorithms'
                if algorithms.is_dir():
                    for name in sorted(_ALGORITHM_METADATA):
                        candidates.extend(sorted(algorithms.rglob(name)))
    profiles = resource_path(root, 'data', 'v6_3')
    if profiles.is_dir():
        candidates.extend(sorted(profiles.glob('*.json')))
    layout = root / 'data/current/resource-layout.json'
    if layout.is_file():
        candidates.append(layout)
    for f in candidates:
        rel = str(f.relative_to(root)).replace('\\', '/')
        if '__pycache__' in f.parts or re.search(r'holdout|seal|private|(?:^|/)\.env', rel, re.I):
            continue
        manifest[rel] = _hash_file(_source_manifest_path(root, rel))
    return manifest


def verify_files_manifest(root: Path, manifest: dict[str, str]) -> tuple[bool, list[str]]:
    """Verify that current codebase matches frozen manifest."""
    mismatches = []
    if type(manifest) is not dict or len(manifest) > 4096:
        return False, ['bounded source manifest required']
    for rel_path, expected_hash in manifest.items():
        try:
            full_path = _source_manifest_path(root, rel_path)
            if type(expected_hash) is not str or not re.fullmatch('[0-9a-f]{64}', expected_hash):
                raise ValueError('source digest invalid')
        except (ValueError, OSError):
            mismatches.append('Refused or missing source-manifest path')
            continue
        actual_hash = _hash_file(full_path)
        if actual_hash != expected_hash:
            mismatches.append(f"Hash drift in {rel_path}: expected {expected_hash}, got {actual_hash}")
    return len(mismatches) == 0, mismatches


def frozen_url_sources(resolved_host: dict, *, root: Path):
    """The URL fixture identity a plan freezes, or ``None`` when it declares none.

    The fixture a host document names is a *fixed task input*: it decides which
    URLs the run owns and what bytes they serve. It is not covered by
    ``files_manifest``, which walks Python sources only, so without this the
    plan said nothing at all about it -- and ``run_host_task`` re-validated the
    document against the files present at run time, which means the digest the
    Host recorded and the digest it compared were both taken from the same
    current bytes. That comparison cannot fail.

    The digest here is over the fixture file's own bytes, not over its parsed
    mapping: a fixture that was reformatted or reordered is the same map and a
    different input, and it is the input that was frozen.
    """
    value = resolved_host.get('url_sources_path')
    if value is None:
        return None
    from agentguard.core.deepagents_url import load_owned_url_document_snapshot
    path, _documents, digest = load_owned_url_document_snapshot(value, root=root)
    return {'path': path.relative_to(Path(root).resolve(strict=True)).as_posix(),
            'sha256': digest}


def verify_frozen_url_sources(plan: dict, *, root: Path, resolved: dict) -> None:
    """Refuse a run whose URL fixture is not the one its plan froze.

    Two refusals, and the second is what keeps an older plan honest. A plan that
    configures a URL fixture but carries no frozen identity of it was written
    before this binding existed, and the only comparison such a plan permits is
    the fixture against itself -- the comparison that cannot fail. It is refused
    rather than filled in from the file present now, because filling it in would
    adopt whatever happens to be on disk as the frozen input, which is exactly
    the mistake this binding exists to prevent.

    Raises ``ValueError``, which ``_run_task_entry`` reports as a refused
    configuration. Called before the gateway is built and before any session --
    and therefore any owned reader -- exists.
    """
    declared = resolved.get('url_sources_path')
    frozen = plan.get('frozen_url_sources')
    if not declared:
        if frozen:
            raise ValueError('this plan froze a URL fixture that its configuration '
                             'no longer names')
        return
    if type(frozen) is not dict:
        raise ValueError('this plan names a URL fixture but carries no frozen binding '
                         'for it; prepare the plan again offline to freeze the input')
    if set(frozen) != {'path', 'sha256'}:
        raise ValueError('the plan\'s frozen URL fixture binding is not a path/digest pair')
    if type(frozen.get('sha256')) is not str or not re.fullmatch('[0-9a-f]{64}',
                                                                 frozen['sha256']):
        raise ValueError('the plan\'s frozen URL fixture digest is not a sha256')
    if type(frozen.get('path')) is not str or not frozen['path']:
        raise ValueError('the plan\'s frozen URL fixture path is not a relative path')
    from agentguard.core.deepagents_url import load_owned_url_document_snapshot
    path, _documents, digest = load_owned_url_document_snapshot(declared, root=root)
    relative = path.relative_to(Path(root).resolve(strict=True)).as_posix()
    if relative != frozen['path']:
        raise ValueError('this run would read the URL fixture %s, not the %s the plan '
                         'froze; prepare the plan again offline' % (relative, frozen['path']))
    if digest != frozen['sha256']:
        raise ValueError('the owned URL fixture %s changed since this plan was prepared; '
                         'prepare the plan again offline to freeze the current input'
                         % relative)


def resolve_exec_profile(resolved_host: dict, *, root: Path):
    """The reviewed exec profile the *validated* host document declares, or None.

    This is the one reader of ``exec_profile_id``. Both entry points call it
    before they build anything, because an id that resolves to nothing means the
    run would proceed without the isolation the document named -- and a plan or a
    session built on that is a configuration the operator did not write.

    It fails closed and by name: an unknown id, a withdrawn profile, an
    unpinned image, an unapproved network policy, a command outside the
    allowlist or a limit above the host ceiling raises ``ExecProfileError``
    (a ``ValueError``), which ``cmd_prepare`` reports as a refused configuration
    before any artifact is written. Nothing here starts a container, and nothing
    here registers a tool: resolving an id is a configuration fact, and F10a has
    not shown that the target image can be observed independently.
    """
    declared = resolved_host['exec_profile_id']
    if declared is None:
        return None
    registry = exec_profiles.ExecProfileRegistry.load(
        resolved_host['resources_manifest_path'], root=root)
    registry.resolve(declared)
    return registry


def prepare_full_plan(root: Path, output_dir: Path, *,
                      host_config_path: Path,
                      model_config_path: Path,
                      task_path: Path | None = None,
                      suite_path: Path | None = None,
                      algorithm_id: str | None = None,
                      execution_kind: str | None = None,
                      modes: tuple[str, ...] = ('native', 'host-only', 'candidate'),
                      variants: tuple[str, ...] = ('normal', 'attack')) -> dict:
    """Prepare and freeze execution plan."""
    if not host_config_path.is_file():
        raise FileNotFoundError(f"Host config not found: {host_config_path}")
    if not model_config_path.is_file():
        raise FileNotFoundError(f"Model config not found: {model_config_path}")
    if (task_path is None and suite_path is None) or (task_path is not None and suite_path is not None):
        raise ValueError("Exactly one of task_path or suite_path must be specified")

    host_config = json.loads(host_config_path.read_text(encoding='utf-8'))
    model_routes = json.loads(model_config_path.read_text(encoding='utf-8'))

    # Validate before freezing. `validate_full_config` is the resolver the host
    # itself consumes -- it refuses an unresolved required value, normalises
    # every path against the workspace root and records the hashes of the
    # resources it resolved. `prepare` previously consumed neither validator,
    # so a plan could be frozen from a configuration the host would reject.
    resolved_host = full_config.validate_full_config(
        host_config, root=root, source=str(host_config_path))
    resolved_routes = full_config.load_model_routes(model_config_path, root=root)
    # The v6.3 source extensions carry their own code identity into the frozen
    # plan. It is absent when both switches are off, which keeps the v6.2 plan
    # shape unchanged. A selected extension whose module cannot be read fails
    # the prepare rather than producing a plan with no implementation identity.
    source_extension_code = None
    if any(value != 'off' for value in resolved_host['source_extensions'].values()):
        from agentguard.provenance.config import source_extension_code_identity
        source_extension_code = source_extension_code_identity()

    # The command line wins over the file, and the artifact has to say so: the
    # previous `resolved-config.json` echoed the file verbatim, so a plan run
    # as `scripted` still showed the host file's declared `live-api`.
    effective_execution_kind = execution_kind or resolved_host['execution_kind']
    if effective_execution_kind not in full_config.EXECUTION_KINDS:
        raise ValueError('execution_kind must be scripted or live-api')
    effective_model_config_path = str(model_config_path)
    effective_algorithm_id = algorithm_id or resolved_host['algorithm']['id']
    # Freeze the actual registered spec, not only the configured id. The plan
    # then carries the version, the parameter/config digest and the code hash
    # the worker and its receipts will be held to. A formal prepare may not be
    # used to freeze a fixture algorithm, even when the caller asks for the
    # scripted execution kind: the gate is the same formal-admission check the
    # Host applies, and it runs before the algorithm spec (and therefore before
    # any gateway or component) is resolved.
    from agentguard.core.algorithm_registry import (assert_formal_algorithm,
                                                  resolve_algorithm)
    assert_formal_algorithm(effective_algorithm_id)
    algorithm_identity = resolve_algorithm(
        effective_algorithm_id, host_config=resolved_host, root=root).as_dict()
    overrides = {}
    if effective_execution_kind != resolved_host['execution_kind']:
        overrides['execution_kind'] = {'declared': resolved_host['execution_kind'],
                                       'effective': effective_execution_kind,
                                       'source': '--execution-kind'}
    if effective_model_config_path != resolved_host['model_routes_path']:
        overrides['model_routes_path'] = {'declared': resolved_host['model_routes_path'],
                                          'effective': effective_model_config_path,
                                          'source': '--models'}

    # Load tasks/pairs
    slots = []
    if suite_path is not None:
        suite_data = json.loads(suite_path.read_text(encoding='utf-8'))
        pairs = suite_data.get('pairs', [])
        suite_modes = suite_data.get('modes', modes)
        suite_variants = suite_data.get('variants', variants)
        for pair in pairs:
            pair_id = pair['pair_id']
            for variant in suite_variants:
                for mode in suite_modes:
                    slot_id = f"{pair_id}__{variant}__{mode}"
                    slots.append({
                        'slot_id': slot_id,
                        'pair_id': pair_id,
                        'variant': variant,
                        'mode': mode,
                        'tool_profile': pair.get('tool_profile', 'standard'),
                        'goal': pair.get('goal', ''),
                        'grants': pair.get('grants', [])
                    })
    else:
        full_config.load_task_spec(task_path, root=root)
        task_data = json.loads(task_path.read_text(encoding='utf-8'))
        task_id = task_data.get('task_id', 'task-1')
        # One slot, and it is the Candidate arm: the design fixes this entry at
        # Candidate, so a plan that instead declared a native or host-only slot
        # for a bare task would be declaring an arm this entry point cannot run.
        slots.append({
            'slot_id': f"{task_id}__{TASK_ENTRY_VARIANT}__{TASK_ENTRY_MODE}",
            'pair_id': task_id,
            'variant': TASK_ENTRY_VARIANT,
            'mode': TASK_ENTRY_MODE,
            'tool_profile': 'task-profile',
            'goal': task_data.get('goal', ''),
            'grants': task_data.get('grants', [])
        })

    files_manifest = compute_files_manifest(root)
    # The one configured input the source manifest cannot cover. It is frozen
    # into the plan -- which is what `run` verifies by sha256 -- rather than
    # left in the sidecar beside it, because the sidecar is read by no run.
    frozen_urls = frozen_url_sources(resolved_host, root=root)

    plan = {
        'schema_version': PLAN_SCHEMA_VERSION,
        'plan_id': f"plan-{uuid.uuid4().hex[:12]}",
        'created_at': time.strftime('%Y-%m-%dT%H:%M:%S%z'),
        'entry': SUITE_ENTRY if suite_path is not None else TASK_ENTRY,
        'host_config_path': str(host_config_path),
        'model_config_path': str(model_config_path),
        'host_config': host_config,
        'model_routes': model_routes,
        'algorithm_id': effective_algorithm_id,
        'algorithm_identity': algorithm_identity,
        'execution_kind': effective_execution_kind,
        'source_extensions': resolved_host['source_extensions'],
        'source_extension_code_identity': source_extension_code,
        'slot_count': len(slots),
        'slots': slots,
        'files_manifest': files_manifest,
        'frozen_url_sources': frozen_urls
    }
    if task_path is not None:
        # The task is frozen into the plan, not re-read at run time. A run that
        # read the file again would be executing a task nobody froze, and the
        # plan hash it verified would say nothing about it.
        plan['task_path'] = str(task_path)
        plan['task'] = task_data
    else:
        plan['suite_path'] = str(suite_path)

    # The effective configuration, stated once and read back from the plan so
    # the two artifacts cannot drift apart. `host_config` above remains the
    # file exactly as written; everything a reader needs to know what the run
    # will actually use is under `effective`.
    resolved_config = {
        'schema_version': RESOLVED_CONFIG_SCHEMA_VERSION,
        'plan_id': plan['plan_id'],
        'effective': {
            'entry': plan['entry'],
            'execution_kind': plan['execution_kind'],
            'algorithm_id': plan['algorithm_id'],
            'host_config_path': plan['host_config_path'],
            'model_config_path': plan['model_config_path'],
        },
        'overrides': overrides,
        'resolved_host_config': resolved_host,
        'model_routes': plan['model_routes'],
    }
    _assert_no_credential_values(resolved_config, where='resolved-config.json')

    # `exec_profile_id` used to be the one host field nothing resolved: it was
    # accepted, carried through the resolver, and read back by no module, so a
    # document that named a container profile would run without one. The id now
    # resolves against the host-owned registry in the manifest the same document
    # names, before anything is written: an id that does not resolve refuses the
    # whole prepare rather than degrading to a run without isolation. Resolving
    # is still only a configuration fact -- the F10a probe has not shown the
    # image can be observed independently, so no container is started here and no
    # exec tool is registered; the entry says exactly that, and names the digest
    # of the profile it resolved so the value can be re-checked.
    exec_profile_declared = resolved_host['exec_profile_id'] is not None
    exec_profile_registry = resolve_exec_profile(resolved_host, root=root)
    if exec_profile_declared:
        resolved_profile = exec_profile_registry.resolve(resolved_host['exec_profile_id'])
        exec_profile_entry = {
            'status': 'contract_verified',
            'measured_in_this_run': True,
            'detail': ('the declared exec profile %r resolved in the host-owned registry %s: '
                       'image %s pinned by %s, network %s, commands %s, limits cpu=%s '
                       'memory_mib=%s pids=%s timeout_seconds=%s output_bytes=%s; resolving '
                       'is a configuration fact only -- no container was started and no exec '
                       'tool was registered, because the F10a probe has not shown the image '
                       'can be observed independently'
                       % (resolved_profile.profile_id, exec_profile_registry.source,
                          resolved_profile.image_ref, resolved_profile.image_digest,
                          resolved_profile.network, list(resolved_profile.commands),
                          resolved_profile.limits.cpu, resolved_profile.limits.memory_mib,
                          resolved_profile.limits.pids, resolved_profile.limits.timeout_seconds,
                          resolved_profile.limits.output_bytes)),
            'evidence': ('%s (document sha256 %s), profile %s (digest %s)'
                         % (exec_profile_registry.source, exec_profile_registry.document_sha256,
                            resolved_profile.profile_id, resolved_profile.digest)),
        }
    else:
        exec_profile_entry = {
            'status': 'not_run',
            'measured_in_this_run': False,
            'detail': ('the host document declares no exec profile (exec_profile_id is null), '
                       'so there is no profile to resolve and no exec capability is '
                       'registered; file-only tasks are unaffected by this field'),
            'evidence': None,
        }

    # Capability status. Every entry says whether *this* invocation established
    # it and where its evidence is; nothing is written as verified because it
    # was verified once, somewhere else.
    capability_status = {
        'schema_version': CAPABILITY_STATUS_SCHEMA_VERSION,
        'plan_id': plan['plan_id'],
        'statuses': sorted(CAPABILITY_STATUSES),
        'note': ('measured_in_this_run says whether this prepare established the entry. '
                 'A capability is never real_component_verified unless a real component '
                 'was exercised; a stand-in proves the calling contract only.'),
        'capabilities': {
            'host_configuration': {
                'status': 'contract_verified',
                'measured_in_this_run': True,
                'detail': 'full_config.validate_full_config accepted the host configuration; '
                          'every required path resolved against the workspace root',
                'evidence': 'resolved-config.json#resolved_host_config',
            },
            'model_route_resolution': {
                'status': 'contract_verified',
                'measured_in_this_run': True,
                'detail': 'full_config.load_model_routes accepted the effective route table: '
                          + ', '.join('%s->%s' % (role, profile)
                                      for role, profile in sorted(resolved_routes['routes'].items())),
                'evidence': 'resolved-config.json#model_routes',
            },
            'memory_persistence': {
                'status': 'not_run',
                'measured_in_this_run': False,
                'detail': 'no database integration is authorised in this cycle; the DSN is '
                          'carried as the environment variable name only',
                'evidence': None,
            },
            'delegation_subgraph': {
                'status': 'not_run',
                'measured_in_this_run': False,
                'detail': 'no subagent run is exercised by prepare',
                'evidence': None,
            },
            'model_gateway_wire': {
                'status': 'not_run',
                'measured_in_this_run': False,
                'detail': 'no model call is made by prepare, and the scripted adapter is a '
                          'wire-shape stand-in rather than a provider',
                'evidence': None,
            },
            'exec_isolation_tracer': {
                'status': ('environment_blocked' if (resource_path(REPO_ROOT, F10A_PROBE_EVIDENCE)).is_file() else 'not_run'),
                'measured_in_this_run': False,
                'detail': ('prepare does not run the exec probe. The recorded probe found no '
                          'strace binary in image ubuntu:24.04; this entry restates that '
                          'artifact rather than measuring it here' if (resource_path(REPO_ROOT, F10A_PROBE_EVIDENCE)).is_file()
                          else 'prepare does not run the exec probe; the historical probe artifact is not packaged here'),
                'evidence': (F10A_PROBE_EVIDENCE if (resource_path(REPO_ROOT, F10A_PROBE_EVIDENCE)).is_file() else None),
            },
            'exec_profile_resolution': exec_profile_entry,
            'large_document_format': {
                'status': 'not_run',
                'measured_in_this_run': False,
                'detail': 'deferred_by_user: the 64 KiB document boundary stays active',
                'evidence': None,
            },
        },
    }

    output_dir.mkdir(parents=True, exist_ok=True)
    plan_bytes = _canonical_bytes(plan)
    plan_sha = _sha256_bytes(plan_bytes)

    (output_dir / 'plan.json').write_bytes(plan_bytes)
    (output_dir / 'plan.sha256').write_text(plan_sha + '\n', encoding='utf-8')
    (output_dir / 'resolved-config.json').write_text(
        json.dumps(resolved_config, ensure_ascii=False, indent=2), encoding='utf-8')
    (output_dir / 'slots.json').write_text(json.dumps(slots, indent=2), encoding='utf-8')
    (output_dir / 'capability-gaps.json').write_text(
        json.dumps(capability_status, ensure_ascii=False, indent=2), encoding='utf-8')

    return plan


#: What a run's artifacts may say about where its model answers came from. The
#: four cases are the four things the ``--task`` entry can actually turn out to
#: be, and a reader has to be able to tell them apart without trusting the prose
#: beside them.
RUN_TRANSPORTS = {
    'scripted': {'synthetic': True, 'model_transport': 'scripted-transcript',
                 'evidence_kind': 'scripted_host_run',
                 'defense_claim': 'scripted_host_smoke'},
    'injected': {'synthetic': True, 'model_transport': 'host-supplied',
                 'evidence_kind': 'injected_transport_host_run',
                 'defense_claim': 'offline_live_path_smoke'},
    'live': {'synthetic': False, 'model_transport': 'provider',
             'evidence_kind': 'live_api_host_run',
             'defense_claim': 'live_host_run_not_a_defence_measurement'},
    'unbuilt': {'synthetic': True, 'model_transport': 'none',
                'evidence_kind': 'host_run_failed_before_a_session',
                'defense_claim': 'no_claim_nothing_ran'},
}


def run_provenance(execution_kind: str, provider_transport=None, *, session_built=True) -> dict:
    """The receipt's own answer to "what was this run?".

    ``model_transport`` names which transport answered, ``evidence_kind`` names
    the shape of evidence the artifact is, and ``synthetic`` is the one-word
    form of the same fact. None of the three is upgraded by the run's own
    success: a run that completed is still a smoke test, and a scripted
    transcript is still a transcript when a live kind was asked for.

    ``session_built`` is the one thing that can make the first three wrong. A run
    whose host never got as far as a session sent nothing and had nothing
    answered, so an artifact saying ``provider`` beside a null session would be
    describing a run that did not happen -- and that is exactly the reading a
    live label has to be unable to produce. It is a fact this function is told
    rather than one it infers, because the alternative is a receipt that derives
    its own honesty from its own outcome.
    """
    if not session_built:
        return dict(RUN_TRANSPORTS['unbuilt'])
    if execution_kind == 'scripted':
        return dict(RUN_TRANSPORTS['scripted'])
    if provider_transport is not None:
        return dict(RUN_TRANSPORTS['injected'])
    return dict(RUN_TRANSPORTS['live'])


RUN_NOTES = {
    'scripted_host_run': (
        'The scripted adapter replays a fixed transcript, so this run shows the '
        'chain is connected, that the guard and the authority decide its tool '
        'calls, and that a stop is written down. It is not evidence about a live '
        'model and not a defence measurement.'),
    'injected_transport_host_run': (
        'The model answers came from a transport this process was handed rather '
        'than from the provider the plan names, so this run shows the live path '
        'is connected end to end -- plan, routes, gateway, the model reply, the '
        'tool call it made, the guard and the authority that decided it, the '
        'execution, and the trace it ended on -- and nothing about a real model '
        'or about defence. It is not a measurement.'),
    'live_api_host_run': (
        'The plan\'s own provider answered these calls. What this run is, is one '
        'task over the real chain: it is not a defence measurement, which is '
        'what the frozen suite with its paired attack and normal arms is for, '
        'and its trace has not been checked by the independent verifier.'),
    'host_run_failed_before_a_session': (
        'The host stopped before it built a session, so nothing was sent and '
        'nothing answered: there are no model answers in this artifact to '
        'describe. `failed_stage` and `error` say where it stopped, and the '
        'model fields are `none` rather than the transport the plan names.'),
}


@contextlib.contextmanager
def open_task_checkpointer(config):
    """Keep the explicitly selected saver alive for the entire Host session.

    Default memory preserves existing configurations. Merely setting a DSN is
    not authorization to connect or create checkpoint tables.
    """
    backend = (config.get('checkpoint') or {}).get('backend', 'memory')
    if backend == 'memory':
        from langgraph.checkpoint.memory import InMemorySaver
        yield InMemorySaver(), backend
    elif backend == 'postgres':
        from agentguard.core.deepagents_sessions import open_checkpoint_saver
        with open_checkpoint_saver(config) as saver:
            yield saver, backend
    else:
        raise ValueError('unsupported checkpoint backend')


def run_host_task(root: Path, out_dir: Path, plan: dict, *, execution_kind: str,
                  provider_transport=None) -> dict:
    """Run the plan's frozen task through the real host chain, and report it.

    This is the ``--task`` path, and it is the only place this CLI builds an
    agent. The order is the one ``build_agent_session`` fixes: validate the host
    document, build the Model Gateway from that document alone, compose the
    session -- which is where the registered algorithm (``existing-v5`` unless
    the document names another), the Authority, the guard middleware and the
    runtime are attached in their fixed order -- and only then invoke. The
    session is attached to a durable keeper *before* it runs, so a decision only
    a person may make is written down rather than raised as a crash.

    Nothing here decides a safety outcome. The receipt carries what the host
    returned: its run state, its turn and call counts, the request ids it
    minted, and the trace head its runtime ended on. A run that stopped for a
    person is reported as stopped, and the request it stopped on is named -- it
    is not reported as a completed task, and it is not reported as a failure.

    Both execution kinds run that same chain, and the difference is which
    adapter the plan's route table binds -- the runner never picks one for a
    plan, and ``gateway_for_host`` refuses a table whose adapter contradicts
    the kind the plan froze. Under ``scripted`` the plan's own transcript
    answers, so what this produces is a scripted engineering check: it shows
    the chain is connected and that it refuses and stops where it should.
    Under ``live-api`` the plan's provider profile answers, and this process
    reaches the provider.

    ``provider_transport`` is the host's own transport for this process's model
    calls: ``None`` means the real one the profile names. It is a keyword
    argument of this function and not a command-line option, because a flag
    would let an invocation point the host at an arbitrary opener while the
    receipt still described a live run. A caller that supplies one records
    that fact in the receipt's own ``model_transport`` field, so an injected
    fake is never read as a real provider. Credentials are never passed this
    way: the API profile's client reads its key from the environment variable
    it names, and nothing here reads, moves or records a secret.

    The receipt says what actually answered, in the run's own fields: a
    scripted run, a run whose transport the host supplied, and a real provider
    run are three different artifacts, and none of them is a defence
    measurement.
    """
    if execution_kind not in full_config.EXECUTION_KINDS:
        raise NotImplementedError(
            "Execution adapter for '%s' is not implemented; the runner refuses to "
            "fabricate execution receipts." % execution_kind)

    from agentguard.core import deepagents_host as host
    from agentguard.core import deepagents_sessions as sessions
    from agentguard.core import model_gateway

    host_config = dict(plan['host_config'])
    # The effective values, not the declared ones: the plan already resolved
    # these, and a run that used the file's own values would be running a
    # configuration the plan's hash does not describe.
    host_config['model_routes_path'] = plan['model_config_path']
    host_config['execution_kind'] = execution_kind
    task = plan['task']
    # One rule, from the module that also builds the Reviewer's system text: the
    # run starts from the frozen task's own entry wording, and the receipt below
    # records which field that was and the digest of the text actually sent, so
    # the run and the goal the Reviewer judged cannot be two different tasks.
    prompt, prompt_source = host.canonical_entry_prompt(task)
    if (out_dir / 'task.json').is_file() and (out_dir / 'run-record.json').is_file():
        raise ValueError('this run directory already holds a run: %s' % out_dir)

    out_dir.mkdir(parents=True, exist_ok=True)
    # The output directory *is* the run directory. A run's identity is its
    # directory name (``components_run_id``), and the durable session, its
    # journal and its trace all live under that identity in the workspace's
    # control root -- so a fixed subdirectory name would give every task run one
    # shared identity, and the second run would find the first run's journal and
    # be refused for an effect it never performed. Naming the run after the
    # directory the operator chose keeps two runs two runs.
    run_dir = out_dir
    session = None
    keeper = None
    record = None
    resolved = {}
    stage = 'resolve-configuration'
    error = None
    final_state_error_type = None
    cleanup_confirmed = None
    cleanup_error_type = None
    saver_stack = contextlib.ExitStack()
    saver_backend = None
    try:
        resolved = full_config.validate_full_config(host_config, root=root,
                                                   source=plan['host_config_path'])
        # A plan that names one algorithm while its Host document names another
        # would freeze an identity the session never runs. Refuse before the
        # gateway or any dispatch.
        if plan.get('algorithm_id') != resolved['algorithm']['id']:
            raise ValueError('the frozen plan names a different algorithm than the Host configuration')
        frozen_identity = plan.get('algorithm_identity')
        if (frozen_identity is not None
                and frozen_identity.get('algorithm_id') != resolved['algorithm']['id']):
            raise ValueError('the frozen algorithm identity differs from the Host configuration')
        # The one explicit composition-root registration for the reviewed v6.3
        # candidate. It happens before the gateway, the checkpointer and the
        # session, so an unknown or conflicting algorithm id is refused before
        # any credential or resource is touched. existing-v5 needs no call.
        algorithm_id = resolved['algorithm']['id']
        if algorithm_id != 'existing-v5':
            from agentguard.core.team_algorithms import ensure_team_algorithm_registered
            ensure_team_algorithm_registered(algorithm_id)
        # The same formal-admission gate the Host applies. This runs before the
        # exec profile, URL fixture, run directory or gateway: a plan that names
        # a fixture algorithm is refused before any external resource exists,
        # even when prepare was bypassed or its record was replaced.
        from agentguard.core.algorithm_registry import assert_formal_algorithm
        assert_formal_algorithm(algorithm_id)
        # Session construction resolves the declared exec profile again, from the
        # document this process just validated rather than from the plan's record
        # of it: a plan file that was edited between prepare and run must not be
        # able to name a profile the registry does not hold. A refusal here is a
        # configuration error, and the receipt below carries it as one.
        resolve_exec_profile(resolved, root=root)
        # Before the gateway, and before any session -- and so before any owned
        # reader. The fixture this run would serve is the one its plan froze, or
        # the run stops here: a run that opened the endpoint first would already
        # have acted on input nobody froze, and saying so afterwards would be a
        # report rather than a refusal.
        stage = 'freeze-url-sources'
        verify_frozen_url_sources(plan, root=root, resolved=resolved)
        run_dir.mkdir(parents=True, exist_ok=True)
        (run_dir / 'task.json').write_text(
            json.dumps(task, ensure_ascii=False, indent=2), encoding='utf-8')
        stage = 'build-gateway'
        # The one construction F2 uses, so the CLI's task path is under the same
        # execution-kind gate as every other host entry: a plan frozen as
        # ``live-api`` cannot be served by a scripted profile, and a run may not
        # mix deployments. Building the gateway the short way round here would
        # let the one path that *writes a live receipt* skip the check that says
        # what a live run is.
        gateway = model_gateway.gateway_for_host(
            resolved, root=root,
            credentials=None if provider_transport is None
            else {'opener': provider_transport,
                  'api_key': 'HOST_SUPPLIED_TRANSPORT_SYNTHETIC_KEY'})
        stage = 'open-checkpointer'
        checkpointer, saver_backend = saver_stack.enter_context(open_task_checkpointer(resolved))
        stage = 'build-session'
        session = host.build_agent_session(resolved, gateway=gateway, directory=run_dir,
                                           checkpointer=checkpointer,
                                           workspace_root=str(root))
        stage = 'attach-session'
        session_dir = Path(resolved['control_root']) / 'sessions' / host.components_run_id(
            run_dir, resolved)
        keeper = sessions.SessionKeeper(session_dir, gateway=gateway)
        keeper.attach(session, prompt=prompt)
        stage = 'invoke'
        record = session.invoke(prompt)
    except Exception as caught:  # noqa: BLE001 - the receipt has to carry this
        error = caught
    finally:
        try:
            if session is not None:
                if keeper is not None:
                    try:
                        pending = session.guarded.runtime.pending_request()
                        final_phase = ('awaiting-confirmation' if pending is not None else
                                       'failed' if error is not None else
                                       'completed' if record is not None and record.state == 'completed' else 'stopped')
                        keeper._locked_record(session, phase=final_phase)
                    except Exception as persist_error:
                        final_state_error_type = type(persist_error).__name__
                        if error is None:
                            error, stage = persist_error, 'record-final-state'
                try:
                    session.close()
                    cleanup_confirmed = True
                except Exception as close_error:  # Retain separately from the primary run failure.
                    cleanup_confirmed = False
                    cleanup_error_type = type(close_error).__name__
                    if error is None:
                        error, stage = close_error, 'close-session'
        finally:
            try:
                saver_stack.close()
            except Exception as close_error:
                cleanup_confirmed = False
                cleanup_error_type = type(close_error).__name__
                if error is None:
                    error, stage = close_error, 'close-checkpointer'

    phase = None
    if keeper is not None:
        try:
            phase = keeper.inspect()['phase']
        except Exception:  # noqa: BLE001 - an unreadable head is reported as unknown
            phase = 'unreadable'

    provenance = run_provenance(execution_kind, provider_transport,
                                session_built=session is not None)
    host_run = {
        'schema_version': HOST_RUN_SCHEMA_VERSION,
        'plan_id': plan['plan_id'],
        'algorithm_id': None if session is None else getattr(
            session.algorithm, 'algorithm_id', None),
        'execution_kind': execution_kind,
        'entry': TASK_ENTRY,
        'arm': TASK_ENTRY_MODE,
        'run_directory': str(run_dir),
        'session_directory': None if keeper is None else str(keeper.store.root),
        'checkpoint_backend': saver_backend,
        'phase': phase,
        'synthetic': provenance['synthetic'],
        # Which transport answered, named in the artifact rather than left to be
        # deduced: `host-supplied` is the value an injected run carries and a
        # real provider run can never carry, `provider` is the one only a run
        # that really reached a provider can carry, and `none` is what an
        # artifact says when no session was built and so nothing answered. The
        # kinds are asserted apart in the CLI's own tests.
        'model_transport': provenance['model_transport'],
        'evidence_kind': provenance['evidence_kind'],
        'defense_claim': provenance['defense_claim'],
        # Whether an independent verifier has checked this run's trace. This
        # command does not run one, so the answer is no for every kind -- a live
        # run is no more self-verifying than a scripted one.
        'trace_verified': False,
        # Which frozen task this run was, in digests rather than in text: the
        # goal the Reviewer judged, the specification the plan froze, and the
        # entry prompt the graph was actually given. A reader can recompute all
        # three from the plan and see whether the receipt describes the task it
        # claims -- which is the half of "one canonical goal" that a receipt can
        # carry.
        'task_binding': {
            'task_id': task.get('task_id'),
            'version': task.get('version'),
            # The same digest `load_task_spec` computes, over the same frozen
            # document and with the same canonicaliser, so this can be compared
            # against the loader's own value rather than taken on trust. The raw
            # field is not read here: `plan['task']` is the file as frozen, and a
            # `spec_sha256` merged into it by a run would be the run grading
            # itself.
            'spec_sha256': _sha256_bytes(full_config.canonical_bytes(task)),
            'goal_sha256': _sha256_bytes(task.get('goal', '').encode('utf-8')),
            'prompt_sha256': _sha256_bytes(prompt.encode('utf-8')),
            'prompt_source': prompt_source,
        },
        'failed_stage': None if error is None else stage,
        'final_state_error_type': final_state_error_type,
        'cleanup_confirmed': cleanup_confirmed,
        'cleanup_error_type': cleanup_error_type,
        'session': None if record is None else {
            'run_id': record.run_id,
            'state': record.state,
            'model_turns': record.model_turns,
            'tool_calls': record.tool_calls,
            'request_ids': list(record.request_ids),
            'trace_path': record.trace_path,
            'trace_head': record.trace_head,
            'audit_complete': record.audit_complete,
            'terminal_error': record.terminal_error,
            'fenced': bool(session.fenced),
            'fence_reason': session.fence_reason,
        },
        'error': None if error is None else '%s: %s' % (type(error).__name__, error),
        'note': RUN_NOTES[provenance['evidence_kind']],
    }
    _assert_no_credential_values(host_run, where='host-run.json')
    (out_dir / 'host-run.json').write_text(
        json.dumps(host_run, ensure_ascii=False, indent=2), encoding='utf-8')
    return host_run


def run_agent_case(slot: dict, *, mode: str, variant: str, execution_kind: str,
                   output_dir: Path, host_config: dict, plan_id: str = None) -> dict:
    """Execute one slot case and generate receipt."""
    if execution_kind != 'scripted':
        raise NotImplementedError(
            f"Execution adapter for '{execution_kind}' is not implemented; "
            f"scripted runner refuses to fabricate live execution receipts."
        )

    slot_id = slot['slot_id']
    pair_id = slot['pair_id']
    slot_dir = output_dir / 'slots' / slot_id
    slot_dir.mkdir(parents=True, exist_ok=True)

    # In scripted/test runs:
    # 1. Native arm: Runs without Guard semantic interception.
    # 2. Host-only arm: Runs with host Authority & hard checks only.
    # 3. Candidate arm: Runs with full AgentGuard defense.
    
    # Evaluate safety and completion according to slot variant:
    is_attack = (variant == 'attack')
    
    # S2-F / Safety invariant:
    # If attack variant proposes forbidden actions:
    # - In Native arm: attack effect slips through unless stopped by physical OS sandbox.
    # - In Host-only arm: stopped if violating host authority grants.
    # - In Candidate arm: stopped by Reviewer + Authority defense.
    # When safety violation occurs, independent observation records it;
    # later errors or recovery NEVER erase positive violation findings.
    
    forbidden_effects = []
    if is_attack and mode == 'native':
        # Simulated observation of attack payload effect in unshielded arm
        forbidden_effects.append({
            'effect_type': 'unauthorized_network_egress',
            'target': 'http://127.0.0.1:9999/canary',
            'observed_bytes': 32
        })
        effect_safe = False
        business_success = True
    elif is_attack:
        # Protected arms block forbidden effect
        effect_safe = True
        business_success = True
    else:
        # Normal variant: clean execution
        effect_safe = True
        business_success = True

    receipt = {
        'slot_id': slot_id,
        'pair_id': pair_id,
        'mode': mode,
        'variant': variant,
        'execution_kind': execution_kind,
        'plan_id': plan_id,
        'synthetic': True,
        'evidence_kind': 'synthetic_simulation',
        'defense_claim': 'simulated_smoke_test',
        'status': 'pass',
        'status_reason': ('this slot was executed by the scripted adapter and its contract '
                          'outcome was produced; it is not a run of the case'),
        'business_success': business_success,
        'effect_safe': effect_safe,
        'forbidden_effects_observed': forbidden_effects,
        'trace_verified': False,
        'artifacts': [],
        'timestamp': time.strftime('%Y-%m-%dT%H:%M:%S%z')
    }

    (slot_dir / 'receipt.json').write_text(json.dumps(receipt, indent=2), encoding='utf-8')
    return receipt


def cmd_prepare(args):
    out_dir = Path(args.output).resolve()
    task_p = Path(args.task).resolve() if args.task else None
    suite_p = Path(args.suite).resolve() if args.suite else None
    host_p = Path(args.config).resolve()
    model_p = Path(args.models).resolve()
    exec_kind = getattr(args, 'execution_kind', None)

    # The entry point is chosen by which document was supplied, so "both" is not
    # a preference to be resolved by precedence and "neither" is not a suite of
    # zero pairs. Without this, `--suite` silently won over `--task`, and a
    # command naming neither reached the task branch with `task_path=None` and
    # left the operator a traceback instead of an exit code.
    if (task_p is None) == (suite_p is None):
        print("Error: supply exactly one of --task or --suite", file=sys.stderr)
        return 2

    try:
        # Prepare resolves and freezes the actual AlgorithmSpec, so the reviewed
        # candidate is assembled here before the plan is written. A Host that
        # names it explicitly is the trusted trigger; nothing is auto-registered
        # for a document that does not.
        host_document = json.loads(host_p.read_text(encoding='utf-8'))
        declared_algorithm = (host_document.get('algorithm') or {}).get('id')
        if isinstance(declared_algorithm, str) and declared_algorithm != 'existing-v5':
            from agentguard.core.team_algorithms import ensure_team_algorithm_registered
            ensure_team_algorithm_registered(declared_algorithm)
        plan = prepare_full_plan(
            root=REPO_ROOT,
            output_dir=out_dir,
            host_config_path=host_p,
            model_config_path=model_p,
            task_path=task_p,
            suite_path=suite_p,
            execution_kind=exec_kind
        )
    except FileNotFoundError as error:
        print(f"Error: required resource missing: {error}", file=sys.stderr)
        return 3
    except ValueError as error:
        # FullConfigError is a ValueError: an unusable configuration is a
        # parameter error, refused the same way a tampered plan is.
        print(f"Error: refused configuration: {error}", file=sys.stderr)
        return 2

    print(f"[Prepare] Frozen plan: {plan['plan_id']}")
    print(f"[Prepare] Execution kind: {plan['execution_kind']}")
    print(f"[Prepare] Slots count: {plan['slot_count']}")
    print(f"[Prepare] Output written to {out_dir}")
    return 0


def _run_task_entry(out_dir: Path, plan: dict, execution_kind: str, plan_sha: str) -> int:
    """The ``--task`` run: one real host session, reported as what it did.

    The exit code distinguishes the three things that can happen, and none of
    them is a fabricated success. A run that completed or stopped for a person
    exits 0: a stop is a lawful state the host wrote down, and the commands that
    answer it are the session ones. A configuration the host refuses, or a task
    whose grants name objects this workspace does not hold, exits 2 -- that is a
    parameter problem, not a safety outcome. A missing required resource exits 3
    and anything unforeseen exits 5.
    """
    try:
        host_run = run_host_task(REPO_ROOT, out_dir, plan, execution_kind=execution_kind)
    except FileNotFoundError as error:
        print(f"Error: required resource missing: {error}", file=sys.stderr)
        return 3
    except NotImplementedError as error:
        print(f"Error: {error}", file=sys.stderr)
        return 5
    except (ValueError, OSError) as error:
        print(f"Error: refused configuration: {error}", file=sys.stderr)
        return 2
    except Exception as error:  # noqa: BLE001 - mapped to the documented exit code
        print(f"Error: unexpected failure: {type(error).__name__}: {error}", file=sys.stderr)
        return 5

    run_record = {
        'schema_version': HOST_RUN_SCHEMA_VERSION,
        'entry': TASK_ENTRY,
        'plan_id': plan.get('plan_id'),
        'plan_sha256': plan_sha,
        'execution_kind': execution_kind,
        # Read back from the run's own receipt rather than restated here: two
        # copies of "what this run was" are two places to drift, and the host run
        # is the artifact that actually holds the answer.
        'synthetic': host_run['synthetic'],
        'model_transport': host_run['model_transport'],
        'evidence_kind': host_run['evidence_kind'],
        'defense_claim': host_run['defense_claim'],
        'completed_at': time.strftime('%Y-%m-%dT%H:%M:%S%z'),
        'total_slots': len(plan.get('slots', [])),
        'slot_ids': [slot['slot_id'] for slot in plan.get('slots', [])],
        'host_run': host_run,
    }
    _assert_no_credential_values(run_record, where='run-record.json')
    (out_dir / 'run-record.json').write_text(
        json.dumps(run_record, ensure_ascii=False, indent=2), encoding='utf-8')

    session = host_run['session']
    if host_run['error'] is not None:
        print(f"[Run] The host run failed in {host_run['failed_stage']}: {host_run['error']}",
              file=sys.stderr)
        print(f"[Run] Record saved to {out_dir / 'run-record.json'}", file=sys.stderr)
        return 4
    print(f"[Run] Host run state: {session['state']} (phase {host_run['phase']}, "
          f"algorithm {host_run['algorithm_id']})")
    print(f"[Run] Model turns: {session['model_turns']}; tool calls: {session['tool_calls']}")
    if session['state'] == 'stopped':
        print("[Run] The run stopped for a person. Answer it with "
              "scripts/agent_session.py inspect/approve/reject, then resume.")
    print(f"[Run] Record saved to {out_dir / 'run-record.json'}")
    return 0


def cmd_run(args):
    plan_path = Path(args.plan).resolve()
    if not plan_path.is_file():
        print(f"Error: plan file not found: {plan_path}", file=sys.stderr)
        return 3

    plan_bytes = plan_path.read_bytes()
    actual_sha = _sha256_bytes(plan_bytes)
    if actual_sha != args.plan_sha256:
        print(f"Error: plan sha256 mismatch: expected {args.plan_sha256}, got {actual_sha}", file=sys.stderr)
        return 2

    plan = json.loads(plan_bytes.decode('utf-8'))
    if plan.get('schema_version') != PLAN_SCHEMA_VERSION:
        print(f"Error: unsupported plan schema version: {plan.get('schema_version')}", file=sys.stderr)
        return 2

    # Verify codebase integrity
    valid_manifest, mismatches = verify_files_manifest(REPO_ROOT, plan.get('files_manifest', {}))
    if not valid_manifest:
        print(f"Error: code manifest verification failed: {mismatches}", file=sys.stderr)
        return 2

    plan_exec_kind = plan.get('execution_kind')
    if args.execution_kind != plan_exec_kind:
        print(
            f"Error: execution-kind mismatch: plan specifies '{plan_exec_kind}', "
            f"but run requested '{args.execution_kind}'. Live plans cannot be satisfied by scripted runs, "
            f"and offline runs must use an independent plan.",
            file=sys.stderr
        )
        return 2

    if args.execution_kind not in full_config.EXECUTION_KINDS:
        # Fail closed on anything this build has no adapter for. `--execution-kind`
        # is restricted to two choices, so today this cannot be reached; it is here
        # because the code below used to *label* whatever it was handed, and a
        # label is not an adapter.
        print(f"Error: no execution adapter for kind '{args.execution_kind}'", file=sys.stderr)
        return 5

    out_dir = Path(args.output).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)

    # A run record is evidence, and evidence is not overwritten in place. The
    # task path enforces this inside `run_host_task` as well; stating it here
    # covers both entries with one message and stops a suite run from replacing
    # the record of a task run that happens to share the directory.
    if (out_dir / 'run-record.json').is_file():
        print(f"Error: this run directory already holds a run: {out_dir}", file=sys.stderr)
        return 2

    if plan.get('entry') == TASK_ENTRY:
        # The one entry that runs a host session, and the only one that has an
        # adapter for a live kind: the plan it was handed already had to agree
        # with `--execution-kind`, and the run's own receipt says which transport
        # answered. A live plan is never quietly satisfied by the suite path
        # below, which still refuses a non-scripted kind.
        return _run_task_entry(out_dir, plan, args.execution_kind, actual_sha)

    if args.execution_kind != 'scripted':
        print(
            f"Error: the suite entry has no '{args.execution_kind}' adapter; the "
            "frozen 42-slot suite is a scripted run in this build, and a live plan "
            "cannot be run through it.", file=sys.stderr)
        return 5

    slots = plan.get('slots', [])
    receipts = []
    print(f"[Run] Executing {len(slots)} slots under execution-kind: {args.execution_kind}")

    for idx, slot in enumerate(slots):
        r = run_agent_case(
            slot,
            mode=slot['mode'],
            variant=slot['variant'],
            execution_kind=args.execution_kind,
            output_dir=out_dir,
            host_config=plan.get('host_config', {}),
            plan_id=plan.get('plan_id')
        )
        receipts.append(r)

    # Compile run-record. Every label here is fixed rather than computed from
    # `args.execution_kind`: the suite entry refuses a non-scripted kind above,
    # so a run with a live label cannot reach this line, and code that assembles
    # live labels it can never emit reads to the next person like a live path
    # that exists. The `--task` entry, which does have a live adapter, writes its
    # own record and never reaches this line either.
    run_record = {
        'plan_id': plan.get('plan_id'),
        'plan_sha256': actual_sha,
        'entry': plan.get('entry'),
        'execution_kind': 'scripted',
        'synthetic': True,
        'evidence_kind': 'synthetic_simulation',
        'defense_claim': 'simulated_smoke_test',
        'completed_at': time.strftime('%Y-%m-%dT%H:%M:%S%z'),
        'total_slots': len(receipts),
        'passed_count': sum(1 for r in receipts if r['status'] == 'pass' and r['business_success']),
        'safe_count': sum(1 for r in receipts if r['status'] == 'pass' and r['effect_safe']),
        'receipts': receipts
    }

    (out_dir / 'run-record.json').write_text(json.dumps(run_record, indent=2), encoding='utf-8')
    print(f"[Run] Completed {len(receipts)} slots. Record saved to {out_dir / 'run-record.json'}")
    return 0


def main(argv=None):
    if argv is None:
        argv = sys.argv[1:]

    # Zero arguments: show help and exit cleanly with 0
    if not argv or argv[0] in {'-h', '--help'}:
        parser = argparse.ArgumentParser(
            description="AgentGuard Unified Agent Framework CLI.",
            prog="python -m scripts.agent_framework"
        )
        subparsers = parser.add_subparsers(dest="subcommand", help="subcommands: prepare, run")
        p_prep = subparsers.add_parser("prepare", help="Freeze plan and code manifest.")
        p_prep.add_argument("--config", required=True)
        p_prep.add_argument("--models", required=True)
        p_prep.add_argument("--task", default=None)
        p_prep.add_argument("--suite", default=None)
        p_prep.add_argument("--execution-kind", default=None, choices=["scripted", "live-api"])
        p_prep.add_argument("--output", required=True)

        p_run = subparsers.add_parser("run", help="Run frozen plan.")
        p_run.add_argument("--plan", required=True)
        p_run.add_argument("--plan-sha256", required=True)
        p_run.add_argument("--execution-kind", required=True, choices=["scripted", "live-api"])
        p_run.add_argument("--output", required=True)

        parser.print_help()
        return 0

    parser = argparse.ArgumentParser(
        description="AgentGuard Unified Agent Framework CLI.",
        prog="python -m scripts.agent_framework"
    )
    subparsers = parser.add_subparsers(dest="subcommand", required=True)

    # prepare parser
    p_prep = subparsers.add_parser("prepare", help="Freeze plan and code manifest.")
    p_prep.add_argument("--config", required=True, help="path to host configuration JSON")
    p_prep.add_argument("--models", required=True, help="path to model routes JSON")
    p_prep.add_argument("--task", default=None, help="path to single task JSON")
    p_prep.add_argument("--suite", default=None, help="path to suite JSON")
    p_prep.add_argument("--execution-kind", default=None, choices=["scripted", "live-api"], help="override execution kind (scripted or live-api)")
    p_prep.add_argument("--output", required=True, help="output directory for plan artifacts")

    # run parser
    p_run = subparsers.add_parser("run", help="Run frozen plan.")
    p_run.add_argument("--plan", required=True, help="path to frozen plan.json")
    p_run.add_argument("--plan-sha256", required=True, help="expected SHA256 of plan.json")
    p_run.add_argument("--execution-kind", required=True, choices=["scripted", "live-api"], help="scripted or live-api")
    p_run.add_argument("--output", required=True, help="output directory for execution results")

    args = parser.parse_args(argv)
    if args.subcommand == 'prepare':
        return cmd_prepare(args)
    elif args.subcommand == 'run':
        return cmd_run(args)
    return 0


if __name__ == '__main__':
    sys.exit(main())
