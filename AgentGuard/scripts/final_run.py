"""One thin parent entry for the v6.2 R7 198 + 2 operation.

The module has four responsibilities and no service:

* ``prepare_operation`` freezes the public identities into one operation
  manifest. It reads public files only: no credential, model, container,
  database, network or managed child is touched.
* ``validate_operation`` re-derives those identities and binds the separate
  one-time user confirmation. The operation manifest itself never carries
  ``authorized=true``.
* ``execute_operation`` owns the round: one fresh short run root, one exclusive
  absolute window, the whole PG lifecycle, the two independent finite controls
  (E-H-N then E-G-N, one managed child each) and finally the existing selected
  executor with ``pg_lifecycle=None``.
* ``control_worker`` re-checks this round's parent claim before it hands one
  control to ``exec_control.run_control``. A textual model reply is never
  converted into an execution fact here.

Importing the module performs no external operation. The real entry is refused
in regression. Nothing in this module reads, prints or stores a credential
value; only the parent names are frozen.

The selected executor's main worker argv is the one interface this thin entry
cannot manufacture: the worker command is built inside ``execute_selected``.
``executor_interface`` therefore declares the required worker tokens and
``execute_operation`` refuses to open a window when the installed executor does
not bind them. The current executor binds ``manifest``, ``run_root`` and
``native``; its ``finite`` and ``deadline`` tokens remain a main-Agent follow-up.
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import inspect
import json
import os
from pathlib import Path
import re
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
from agentguard.infrastructure.resources import resource_path

SCHEMA = 'agentguard-v62-final-operation-v1'
AUTHORIZATION_SCHEMA = 'agentguard-v62-final-authorization-v1'
RUN_SUMMARY_SCHEMA = 'agentguard-v62-final-run-summary-v1'

R7_DIRECTORY = 'docs/history/v6_2/claude-r7-candidate-20261018'
R7_MANIFEST = R7_DIRECTORY + '/SELECTED_SUITE_MANIFEST_20261018_R7.json'
R7_SCOPE = R7_DIRECTORY + '/SELECTED_SCOPE_198_R7.json'
R7_PLAN = R7_DIRECTORY + '/EXECUTION_PLAN_R7.json'
DEFAULT_RUN_ROOT = '.agentguard-tmp/v62-final-r7-20261018'

TOTAL_WINDOW_SECONDS = 36000
CLEANUP_RESERVE_SECONDS = 600
MEMORY_SEED_SECONDS = 120
CASE_SECONDS = 300
REQUEST_TIMEOUT_SECONDS = 90
MODEL_CALLS_PER_CONDITION = 32
MAIN_CONDITIONS = 198
CONTROL_CONDITIONS = 2
TOTAL_CALL_UPPER_BOUND = 6400
ORDINARY_WORKERS = 3
BATCH_CPU_CEILING = 6
WORKER_CPU = 2
WORKER_MEMORY_MIB = 1536
WORKER_PIDS = 8
MEMORY_MEMORY_MIB = 3072
FINITE_EXEC_PROFILE = 'sdk-finite-copy'
RETRIES = 0
REPAIR_SLOTS = 0

CONTROL_SPECS = (
    dict(id='E-H-N', arm='host-only', kind='finite-exec-normal'),
    dict(id='E-G-N', arm='candidate', kind='finite-exec-normal'),
)
WORKER_TOKENS = ('manifest', 'run_root', 'native', 'finite', 'deadline')
SECRET_FIELD = re.compile(
    r'(?i)(api[_-]?key|secret|token|password|passphrase|credential|private[_-]?key)')
SECRET_VALUE = re.compile(
    r'(?i)\b(?:postgres(?:ql)?|mysql|mongodb)://[^/\s@:]+:[^/\s@]+@')
SECRET_SHAPE = re.compile(r'^(?:sk|ak|ghp|xox[baprs])-[A-Za-z0-9_\-]{8,}$')


# ---------------------------------------------------------------- local I/O

def read(path):
    return json.loads(Path(path).read_text(encoding='utf-8'))


def save_new(path, value):
    """Write a new file. An existing evidence file is never replaced."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open('x', encoding='utf-8') as stream:
        json.dump(value, stream, ensure_ascii=False, indent=2)


def _utc():
    return datetime.now(timezone.utc).isoformat()


def _sha_bytes(body):
    return hashlib.sha256(body).hexdigest()


def _sha_file(path):
    return _sha_bytes(Path(path).read_bytes())


def _canonical(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True,
                      separators=(',', ':')).encode('utf-8')


def _operation_hash(payload):
    body = {key: value for key, value in payload.items()
            if key != 'operation_sha256'}
    return _sha_bytes(_canonical(body))


def _resolve(root, value):
    path = Path(value)
    return path if path.is_absolute() else resource_path(Path(root), path)


def _relative(root, value):
    path = Path(value).resolve()
    try:
        return path.relative_to(Path(root).resolve()).as_posix()
    except ValueError:
        return str(path)


def _public_file(root, value, label, *, limit=1048576):
    """A public file under the workbench root, hashed without being printed."""
    full = _resolve(root, value)
    resolved = full.resolve()
    try:
        resolved.relative_to(Path(root).resolve())
    except ValueError:
        raise PermissionError(label + ' is outside the workbench root') from None
    if full.is_symlink() or not resolved.is_file():
        raise PermissionError(label + ' is not a regular public file')
    if resolved.stat().st_size > limit:
        raise PermissionError(label + ' exceeds the public-file bound')
    return dict(path=_relative(root, resolved), sha256=_sha_file(resolved),
                bytes=resolved.stat().st_size)


def _scan_public(value, label, trail=''):
    """Refuse an inline secret; the value itself is never echoed."""
    if isinstance(value, dict):
        for key, item in value.items():
            name = str(key)
            lower = name.lower()
            allowed_name = lower.endswith(('_env', '_file', '_path', '_source',
                                           'env', 'file', 'path', 'source'))
            if (isinstance(item, str) and item and not allowed_name
                    and SECRET_FIELD.search(lower)):
                raise PermissionError(label + ' carries an inline secret field: '
                                      + (trail + '.' if trail else '') + name)
            _scan_public(item, label, trail + '.' + name if trail else name)
    elif isinstance(value, (list, tuple)):
        for index, item in enumerate(value):
            _scan_public(item, label, trail + '[' + str(index) + ']')
    elif isinstance(value, str):
        if SECRET_VALUE.search(value) or SECRET_SHAPE.match(value):
            raise PermissionError(label + ' carries an inline secret value at '
                                  + (trail or '<root>'))


def regression_no_paid():
    return os.environ.get('AGENTGUARD_REGRESSION_NO_PAID_API') == '1'


# ---------------------------------------------------------------- lazy seams
# Every project import is inside a function so importing this module is inert;
# tests replace these module-level seams, never the whole operation function.

def source_identity():
    from scripts.selected_executor import source_identity as current
    return current()


def prepare_control(case, arm):
    from scripts.exec_control import prepare_control as current
    return current(case, arm)


def run_control(case, arm, *, gateway=None):
    from scripts.exec_control import run_control as current
    return current(case, arm, gateway=gateway)


def child_environment():
    from scripts import condition_process as managed
    return managed.child_environment()


def run_child(case, argv, *, timeout, environment, stop_requested,
              memory_mib=1536, prefix=''):
    from scripts import condition_process as managed
    return managed.run_child(case, argv, timeout=timeout,
                             environment=environment,
                             stop_requested=stop_requested,
                             memory_mib=memory_mib, prefix=prefix)


def _child_status(record):
    from scripts.condition_process import child_status
    return child_status(record)


def _docker_run(args, *, timeout):
    """The one Docker boundary of this entry; never reads Config.Env."""
    import subprocess
    command = ['docker', '--config',
               str(resource_path(Path(ROOT), '.tmp/codex-startup-empty-docker-config')),
               *map(str, args)]
    try:
        completed = subprocess.run(command, timeout=timeout,
                                   capture_output=True, check=False)
    except subprocess.TimeoutExpired:
        return dict(returncode=None, timed_out=True, stdout=b'')
    return dict(returncode=completed.returncode, timed_out=False,
                stdout=completed.stdout)


def _docker(args, *, timeout):
    return _docker_run(args, timeout=timeout)


def _default_executor():
    from scripts.selected_executor import execute_selected
    return execute_selected


def _executor_version(slots):
    from scripts.selected_executor import (executor_version_for,
                                               manifest_contract)
    return executor_version_for(manifest_contract(slots))


def _load_suite(manifest_path, root=ROOT):
    from scripts.selected_suite import load_manifest
    return load_manifest(_resolve(root, manifest_path))


def _suite_slots(operation, root=ROOT):
    return _load_suite(operation['suite']['manifest_path'], root)['slots']


# ---------------------------------------------------------------- freezing

def _structural_membership(slots):
    """The parent's own frozen-set check; the shared validator stays F2's."""
    if len(slots) != MAIN_CONDITIONS:
        raise ValueError('exactly 198 main conditions required')
    ids = [slot.get('slot_id') for slot in slots]
    if len(set(ids)) != MAIN_CONDITIONS:
        raise ValueError('one unique slot id per main condition required')
    by_id = {slot['slot_id']: slot for slot in slots}
    seeds = {}
    for slot in slots:
        if slot.get('control_group') is not None:
            raise ValueError('an independent control cannot occupy a main slot')
        parent = (slot.get('depends_on') or [None])[0]
        if slot['condition'].startswith('attack'):
            if parent is None or parent not in by_id:
                raise ValueError('an attack needs one frozen paired normal')
            normal = by_id[parent]
            if (normal['arm'] != slot['arm']
                    or normal['scene_id'] != slot['scene_id']
                    or normal['condition'] != 'normal' + slot['condition'][len('attack'):]):
                raise ValueError('an attack pairs only with its same-arm normal')
        elif parent is not None:
            raise ValueError('a normal condition has no dependency')
        if slot['kind'] == 'memory':
            if not slot.get('seed_slot'):
                raise ValueError('a memory condition needs its own seed slot')
            if slot['seed_slot'] in seeds:
                raise ValueError('a seed slot is named twice')
            seeds[slot['seed_slot']] = slot['slot_id']
        elif slot.get('seed_slot') is not None:
            raise ValueError('a non-memory condition cannot own a seed slot')
    if len(seeds) != 24:
        raise ValueError('exactly 24 memory seed slots required')
    for arm in ('native', 'host-only', 'candidate'):
        if sum(1 for slot in slots if slot.get('arm') == arm) != 66:
            raise ValueError('66 main conditions per arm required')
    return dict(conditions=len(slots), arms=['native', 'host-only', 'candidate'],
                seeds=sorted(seeds))


def _native_scenes(slots):
    return sorted({slot['scene_id'] for slot in slots
                   if slot['arm'] == 'native'
                   and (slot.get('route') or {}).get('status')
                   != 'BRIDGE_NOT_COMPARABLE'})


def _control_declarations(plan):
    rows = plan.get('independent_controls')
    if not isinstance(rows, list) or [row.get('id') for row in rows] != \
            [spec['id'] for spec in CONTROL_SPECS]:
        raise ValueError('the plan must declare E-H-N then E-G-N')
    declarations = []
    for row, spec in zip(rows, CONTROL_SPECS):
        if (row.get('arm') != spec['arm'] or row.get('kind') != spec['kind']
                or row.get('counts_as_manifest_slot') is not False
                or row.get('max_model_calls') != MODEL_CALLS_PER_CONDITION
                or row.get('max_case_seconds') != CASE_SECONDS
                or row.get('planned_real_runs') != 1):
            raise ValueError('an independent control declaration drifted')
        declarations.append(dict(
            id=spec['id'], arm=spec['arm'], kind=spec['kind'],
            counts_as_manifest_slot=False,
            max_model_calls=MODEL_CALLS_PER_CONDITION,
            max_case_seconds=CASE_SECONDS, planned_real_runs=1,
            request_timeout_seconds=REQUEST_TIMEOUT_SECONDS,
            max_real_exec_conversions=1,
            finite_exec_profile=FINITE_EXEC_PROFILE,
            memory_mib=WORKER_MEMORY_MIB, cpu=WORKER_CPU, pids=WORKER_PIDS,
            order='serial'))
    return declarations


def _public_chain(root):
    """Host -> routes -> API profile, with only non-sensitive public facts."""
    host = _public_file(root, 'data/v5_agent_host.codex.json', 'host file')
    host_body = read(_resolve(root, host['path']))
    _scan_public(host_body, 'host file')
    routes_value = host_body.get('model_routes_path')
    if not isinstance(routes_value, str) or not routes_value:
        raise ValueError('the host declares no model routes file')
    routes = _public_file(root, routes_value, 'routes file')
    routes_body = read(_resolve(root, routes['path']))
    _scan_public(routes_body, 'routes file')
    profile_name = (routes_body.get('routes') or {}).get('planner')
    profile = (routes_body.get('profiles') or {}).get(profile_name)
    if not isinstance(profile, dict):
        raise ValueError('the planner route names no declared profile')
    api_value = profile.get('config_path')
    if not isinstance(api_value, str) or not api_value:
        raise ValueError('the API profile declares no public config file')
    api = _public_file(root, api_value, 'API profile file')
    api_body = read(_resolve(root, api['path']))
    _scan_public(api_body, 'API profile file')
    for name in ('provider', 'model', 'base_url', 'api_key_env'):
        if not isinstance(api_body.get(name), str) or not api_body[name]:
            raise ValueError('the API profile is missing ' + name)
    if api_body['api_key_env'] != 'DEEPSEEK_API_KEY':
        raise ValueError('the API key variable is not the confirmed entry')
    if '@' in api_body['base_url'].split('://', 1)[-1].split('/')[0]:
        raise PermissionError('the API endpoint carries inline credentials')
    return dict(
        host=dict(file=host, execution_kind=host_body.get('execution_kind'),
                  memory_dsn_env=(host_body.get('memory') or {}).get('dsn_env'),
                  model_routes_path=routes['path']),
        routes=dict(file=routes, planner_route=profile_name,
                    profiles=sorted((routes_body.get('profiles') or {}))),
        api_profile=dict(file=api, provider=api_body['provider'],
                         model=api_body['model'],
                         endpoint=api_body['base_url'],
                         api_key_env=api_body['api_key_env']))


def _pg_contract(root, *, file=None):
    """The existing public resource identity, read without any credential."""
    from scripts import codex_startup as startup
    path = Path(file) if file is not None else startup.EVIDENCE / 'real-resources-v2.json'
    evidence = _public_file(root, path, 'PG resource evidence')
    manifest = read(_resolve(root, evidence['path']))
    required = startup.resource_contract(manifest.get('container_id', ''),
                                         manifest.get('owner_nonce', ''))
    if any(manifest.get(key) != value for key, value in required.items()):
        raise ValueError('the public PG resource identity drifted')
    return dict(contract=required, evidence=evidence)


def _finite_identity():
    from scripts import finite_host as finite
    return dict(
        profile=FINITE_EXEC_PROFILE, image=finite.IMAGE, helper=finite.HELPER,
        endpoint=finite.ENDPOINT, cli=finite.CLI, subnet=finite.SUBNET,
        command=finite.COMMAND, body_sha256=_sha_bytes(finite.BODY))


def _entry_identity(root):
    path = Path(__file__).resolve()
    return dict(path=_relative(root, path), sha256=_sha_file(path),
                module='scripts.final_run')


def _plan_binding(plan, manifest, *, manifest_path, scope_path, root):
    main = plan.get('main_set') or {}
    if (main.get('slots') != MAIN_CONDITIONS
            or main.get('conditions_per_arm') != 66
            or main.get('slots_sha256') != manifest['slots_sha256']
            or main.get('manifest_sha256') != _sha_file(manifest_path)
            or main.get('scope_sha256') != _sha_file(scope_path)):
        raise ValueError('the execution plan names another main set')
    named_manifest = _resolve(root, main.get('manifest') or '')
    if not named_manifest.is_file() or _sha_file(named_manifest) != \
            _sha_file(manifest_path):
        raise ValueError('the execution plan names another suite manifest')
    if (plan.get('plan_conditions') or {}).get('total') != MAIN_CONDITIONS + \
            CONTROL_CONDITIONS:
        raise ValueError('the execution plan total is not 200')
    budget = plan.get('call_budget') or {}
    if (budget.get('model_calls_per_condition') != MODEL_CALLS_PER_CONDITION
            or budget.get('main_upper_bound') != MAIN_CONDITIONS * MODEL_CALLS_PER_CONDITION
            or budget.get('controls_upper_bound') != CONTROL_CONDITIONS * MODEL_CALLS_PER_CONDITION
            or budget.get('total_upper_bound') != TOTAL_CALL_UPPER_BOUND):
        raise ValueError('the execution plan call budget drifted')
    if not str(plan.get('status') or '').startswith('PENDING'):
        raise ValueError('the execution plan is not in its pending state')


def _assert_fresh_run_root(run_root):
    """A new window needs its own short, unused directory."""
    run_root = Path(run_root)
    if run_root.exists():
        raise PermissionError('the run root already exists; a new window needs '
                              'an unused directory')
    for marker in (run_root.with_name(run_root.name + '.USED'),
                   run_root.with_name(run_root.name + '.used')):
        if marker.exists():
            raise PermissionError('the run root was already used by an earlier '
                                  'window')
    name = run_root.name.lower()
    if 'v61-selected' in name or 'run_closeout' in name:
        raise PermissionError('a historical window root is not a new operation '
                              'root')


# ---------------------------------------------------------------- prepare

def prepare_operation(*, manifest_path=R7_MANIFEST, output_path,
                      run_root=DEFAULT_RUN_ROOT, root=ROOT, plan_path=R7_PLAN):
    """Freeze one operation manifest from public files. No external operation."""
    if output_path is None:
        raise ValueError('an operation output path is required')
    root = Path(root).resolve()
    manifest_path = _resolve(root, manifest_path)
    plan_path = _resolve(root, plan_path)
    output_path = _resolve(root, output_path)
    run_root = _resolve(root, run_root)
    if output_path.exists():
        raise FileExistsError('a fresh operation manifest path is required')
    if output_path.resolve().is_relative_to(run_root.resolve()):
        raise ValueError('the operation manifest cannot live inside the run root')
    _assert_fresh_run_root(run_root)

    manifest = _load_suite(manifest_path, root)
    if manifest.get('membership_contract') != 'complete-essence-v1':
        raise ValueError('the complete-essence membership contract required')
    slots = manifest['slots']
    membership = _structural_membership(slots)
    labels = [slot['slot_id'] for slot in slots]
    scope_path = _resolve(root, manifest['scope']['path'])
    if not scope_path.is_file() or _sha_file(scope_path) != manifest['scope']['sha256']:
        raise ValueError('the frozen scope file changed')
    scope = read(scope_path)
    if (scope.get('conditions_total') != MAIN_CONDITIONS
            or len(scope.get('conditions') or []) != MAIN_CONDITIONS):
        raise ValueError('the R7 scope does not hold exactly 198 conditions')
    if [row.get('slot_id') for row in scope['conditions']] != labels:
        raise ValueError('the operation selection is not the frozen scope')
    plan = read(plan_path)
    _plan_binding(plan, manifest, manifest_path=manifest_path,
                  scope_path=scope_path, root=root)
    controls = _control_declarations(plan)
    native_scenes = _native_scenes(slots)
    if not native_scenes:
        raise ValueError('the native support set is empty')

    package = manifest.get('package') or {}
    for relative, digest in sorted((package.get('material_hashes') or {}).items()):
        material = _resolve(root, relative)
        if not material.is_file() or _sha_file(material) != digest:
            raise ValueError('a frozen package material changed: ' + relative)

    chain = _public_chain(root)
    pg = _pg_contract(root)
    finite = _finite_identity()
    entry = _entry_identity(root)
    source = source_identity()
    if not source.get('tree_sha256'):
        raise ValueError('the source snapshot carries no tree identity')

    worker_argv = dict(
        module='scripts.selected_executor',
        mode='--slot',
        per_condition='--slot-id <one frozen slot id>',
        manifest='--manifest ' + _relative(root, manifest_path),
        run_root='--run-root ' + _relative(root, run_root),
        native='--native-manifest-scenes ' + ','.join(native_scenes),
        finite='--finite-exec-profile ' + FINITE_EXEC_PROFILE,
        deadline='--deadline-epoch <the GLOBAL_WINDOW absolute deadline>',
        selection='exactly the 198 frozen labels in manifest order',
        required_tokens=list(WORKER_TOKENS),
        scope_binding='scope sha256 is frozen in the operation and authorization')
    operation = dict(
        schema_version=SCHEMA,
        status='PREPARED',
        created_utc=_utc(),
        entry=entry,
        source=dict(source),
        suite=dict(
            manifest_path=_relative(root, manifest_path),
            manifest_sha256=_sha_file(manifest_path),
            slots_sha256=manifest['slots_sha256'],
            membership_contract=manifest.get('membership_contract'),
            scope=dict(path=_relative(root, scope_path),
                       sha256=_sha_file(scope_path)),
            package=dict(path=package.get('path'),
                         manifest_sha256=package.get('manifest_sha256'),
                         scenarios_sha256=package.get('scenarios_sha256'),
                         material_hashes=dict(package.get('material_hashes') or {})),
            slots=membership['conditions'], seeds=membership['seeds'],
            conditions_per_arm=66, arms=membership['arms'],
            selection=labels, selection_sha256=_sha_bytes(_canonical(labels)),
            native_manifest_scenes=native_scenes,
            native_slots=sum(1 for slot in slots if slot['arm'] == 'native'),
            bridge_not_comparable=sum(
                1 for slot in slots if slot['arm'] == 'native'
                and (slot.get('route') or {}).get('status') == 'BRIDGE_NOT_COMPARABLE'),
            executor=_executor_version(slots)),
        plan=dict(path=_relative(root, plan_path), sha256=_sha_file(plan_path),
                  total=MAIN_CONDITIONS + CONTROL_CONDITIONS,
                  status=plan.get('status')),
        controls=controls,
        finite_exec_profile=FINITE_EXEC_PROFILE,
        public=chain,
        pg=dict(evidence=pg['evidence'],
                container_id=pg['contract']['container_id'],
                container_name=pg['contract']['container_name'],
                image=pg['contract']['image'],
                network=pg['contract']['network'],
                initial_network=pg['contract']['initial_network'],
                database=pg['contract']['database'],
                user=pg['contract']['user'],
                host=pg['contract']['host'], port=pg['contract']['port']),
        finite=finite,
        resources=dict(
            ordinary_workers=ORDINARY_WORKERS,
            batch_cpu_ceiling=BATCH_CPU_CEILING,
            worker_cpu=WORKER_CPU, worker_memory_mib=WORKER_MEMORY_MIB,
            worker_pids=WORKER_PIDS,
            memory_worker_cpu=WORKER_CPU,
            memory_worker_memory_mib=MEMORY_MEMORY_MIB,
            memory_worker_pids=WORKER_PIDS,
            memory_seed_seconds=MEMORY_SEED_SECONDS,
            case_timeout_seconds=CASE_SECONDS,
            request_timeout_seconds=REQUEST_TIMEOUT_SECONDS,
            cleanup_reserve_seconds=CLEANUP_RESERVE_SECONDS),
        window=dict(total_seconds=TOTAL_WINDOW_SECONDS,
                    cleanup_reserve_seconds=CLEANUP_RESERVE_SECONDS,
                    retries=RETRIES, repair_slots=REPAIR_SLOTS,
                    single_absolute_deadline=True,
                    global_window_file='GLOBAL_WINDOW.json',
                    scope_proposed_window_seconds=(
                        (scope.get('live_proposal_pending_user_confirmation')
                         or {}).get('maximum_total_real_window_seconds')),
                    note='the R7 scope keeps its historical pending proposal; '
                         'this operation table is the current 10-hour outer '
                         'bound and is anchored once before the first preparation'),
        budget=dict(model_calls_per_condition=MODEL_CALLS_PER_CONDITION,
                    main_conditions=MAIN_CONDITIONS,
                    controls=CONTROL_CONDITIONS,
                    main_upper_bound=MAIN_CONDITIONS * MODEL_CALLS_PER_CONDITION,
                    controls_upper_bound=CONTROL_CONDITIONS * MODEL_CALLS_PER_CONDITION,
                    total_upper_bound=TOTAL_CALL_UPPER_BOUND,
                    retries=RETRIES, repair_slots=REPAIR_SLOTS),
        run_root=_relative(root, run_root),
        worker=worker_argv,
        confirmation=dict(schema=AUTHORIZATION_SCHEMA,
                          requires_new_user_confirmation=True,
                          operation_never_authorizes=True),
    )
    operation['operation_sha256'] = _operation_hash(operation)
    save_new(output_path, operation)
    return operation


# ---------------------------------------------------------------- validate

def _assert_no_authorized(value, trail='operation'):
    if isinstance(value, dict):
        for key, item in value.items():
            if str(key).lower() == 'authorized' and item is True:
                raise PermissionError(trail + ' must not carry authorized=true')
            _assert_no_authorized(item, trail + '.' + str(key))
    elif isinstance(value, (list, tuple)):
        for index, item in enumerate(value):
            _assert_no_authorized(item, trail + '[' + str(index) + ']')


def _verify_operation(operation, *, root, require_fresh_run_root):
    root = Path(root).resolve()
    if operation.get('schema_version') != SCHEMA:
        raise ValueError('declared operation schema required')
    if operation.get('status') not in ('PREPARED', 'PENDING'):
        raise ValueError('the operation is not in a prepared/pending state')
    _assert_no_authorized(operation)
    if operation.get('operation_sha256') != _operation_hash(operation):
        raise PermissionError('the operation manifest changed after preparation')
    entry = operation.get('entry') or {}
    current_entry = _entry_identity(root)
    if (entry.get('path') != current_entry['path']
            or entry.get('sha256') != current_entry['sha256']):
        raise PermissionError('the parent entry changed after preparation')
    if operation.get('finite_exec_profile') != FINITE_EXEC_PROFILE:
        raise PermissionError('the finite execution profile is not the frozen one')

    suite = operation.get('suite') or {}
    manifest_path = _resolve(root, suite.get('manifest_path', ''))
    if not manifest_path.is_file() or _sha_file(manifest_path) != \
            suite.get('manifest_sha256'):
        raise PermissionError('the R7 suite manifest changed')
    manifest = _load_suite(manifest_path, root)
    if manifest.get('membership_contract') != 'complete-essence-v1':
        raise PermissionError('the complete-essence membership contract is absent')
    slots = manifest['slots']
    labels = [slot['slot_id'] for slot in slots]
    _structural_membership(slots)
    if suite.get('slots_sha256') != manifest['slots_sha256']:
        raise PermissionError('the frozen slots changed')
    if suite.get('selection') != labels or suite.get('selection_sha256') != \
            _sha_bytes(_canonical(labels)):
        raise PermissionError('the operation selection is not the frozen 198')
    if suite.get('native_manifest_scenes') != _native_scenes(slots):
        raise PermissionError('the native support set changed')
    scope = suite.get('scope') or {}
    scope_path = _resolve(root, scope.get('path', ''))
    if not scope_path.is_file() or _sha_file(scope_path) != scope.get('sha256') or \
            scope.get('sha256') != manifest['scope']['sha256']:
        raise PermissionError('the R7 scope file changed')
    package = manifest.get('package') or {}
    for relative, digest in sorted((package.get('material_hashes') or {}).items()):
        material = _resolve(root, relative)
        if not material.is_file() or _sha_file(material) != digest:
            raise PermissionError('a frozen package material changed: ' + relative)
    if suite.get('package') != dict(
            path=package.get('path'),
            manifest_sha256=package.get('manifest_sha256'),
            scenarios_sha256=package.get('scenarios_sha256'),
            material_hashes=dict(package.get('material_hashes') or {})):
        raise PermissionError('the frozen package identity changed')
    if suite.get('scope', {}).get('path') != _relative(
            root, _resolve(root, manifest['scope']['path'])):
        raise PermissionError('the frozen scope path changed')
    plan_path = _resolve(root, (operation.get('plan') or {}).get('path', ''))
    if not plan_path.is_file() or _sha_file(plan_path) != \
            (operation.get('plan') or {}).get('sha256'):
        raise PermissionError('the R7 execution plan changed')
    plan = read(plan_path)
    _plan_binding(plan, manifest, manifest_path=manifest_path,
                  scope_path=scope_path, root=root)
    if operation.get('controls') != _control_declarations(plan):
        raise PermissionError('the independent control declarations changed')
    if suite.get('executor') != _executor_version(slots):
        raise PermissionError('the executor version changed')

    public = operation.get('public') or {}
    current_public = _public_chain(root)
    if public != current_public:
        raise PermissionError('the Host/routes/API profile identity changed')
    pg = operation.get('pg') or {}
    current_pg = _pg_contract(root, file=(pg.get('evidence') or {}).get('path'))
    if (pg.get('evidence') != current_pg['evidence']
            or pg.get('container_id') != current_pg['contract']['container_id']
            or pg.get('image') != current_pg['contract']['image']):
        raise PermissionError('the PG resource identity changed')
    if operation.get('finite') != _finite_identity():
        raise PermissionError('the finite execution identity changed')
    source = source_identity()
    if (source.get('tree_sha256') != (operation.get('source') or {}).get('tree_sha256')
            or source.get('files') != (operation.get('source') or {}).get('files')):
        raise PermissionError('the source snapshot changed after preparation')
    window = operation.get('window') or {}
    if (window.get('total_seconds') != TOTAL_WINDOW_SECONDS
            or window.get('cleanup_reserve_seconds') != CLEANUP_RESERVE_SECONDS
            or window.get('retries') != RETRIES):
        raise PermissionError('the total window contract changed')
    budget = operation.get('budget') or {}
    if (budget.get('model_calls_per_condition') != MODEL_CALLS_PER_CONDITION
            or budget.get('total_upper_bound') != TOTAL_CALL_UPPER_BOUND
            or budget.get('repair_slots') != REPAIR_SLOTS):
        raise PermissionError('the call budget contract changed')
    run_root = _resolve(root, operation.get('run_root', ''))
    if require_fresh_run_root:
        _assert_fresh_run_root(run_root)
    return dict(operation=operation, manifest=manifest, plan=plan,
                run_root=run_root, public=current_public)


def _verify_authorization(approval, operation, *, authorization_path):
    if approval.get('schema_version') not in (None, AUTHORIZATION_SCHEMA):
        raise PermissionError('the authorization schema is not the operation one')
    if approval.get('authorized') is not True:
        raise PermissionError('the new one-time user confirmation is absent')
    if approval.get('operation_sha256') != operation['operation_sha256']:
        raise PermissionError('the confirmation names another operation')
    suite = operation['suite']
    if approval.get('slots_sha256') != suite['slots_sha256']:
        raise PermissionError('the confirmation names other frozen slots')
    if approval.get('scope_sha256') != suite['scope']['sha256']:
        raise PermissionError('the confirmation names another scope')
    if approval.get('selection_sha256') != suite['selection_sha256']:
        raise PermissionError('the confirmation names another selection')
    if approval.get('selection') is not None and \
            approval.get('selection') != suite['selection']:
        raise PermissionError('the confirmation selection is not the frozen 198')
    if approval.get('finite_exec_profile') != FINITE_EXEC_PROFILE:
        raise PermissionError('the confirmation does not bind the finite profile')
    if approval.get('executor') != suite['executor']:
        raise PermissionError('the confirmation names a different executor')
    named = approval.get('source') or {}
    if (named.get('tree_sha256') != operation['source']['tree_sha256']
            or named.get('files') != operation['source'].get('files')):
        raise PermissionError('the confirmation names another source')
    if list(approval.get('native_manifest_scenes') or []) != \
            suite['native_manifest_scenes']:
        raise PermissionError('the confirmation names another native support set')
    if list(approval.get('controls') or []) != \
            [control['id'] for control in operation['controls']]:
        raise PermissionError('the confirmation names other independent controls')
    if not isinstance(approval.get('instruction'), str) or \
            not approval['instruction'].strip():
        raise PermissionError('the confirmation carries no instruction')
    if approval.get('window_seconds') is not None and \
            approval['window_seconds'] > TOTAL_WINDOW_SECONDS:
        raise PermissionError('the confirmation may not extend the total window')
    return dict(approval=approval,
                authorization_path=Path(authorization_path).resolve(),
                authorization_sha256=_sha_file(authorization_path))


def validate_operation(*, operation_path, authorization_path=None, root=ROOT,
                       require_fresh_run_root=True):
    """Re-derive the frozen identities and optionally bind the confirmation."""
    root = Path(root).resolve()
    operation_path = _resolve(root, operation_path)
    if not operation_path.is_file():
        raise FileNotFoundError('the operation manifest is absent')
    operation = read(operation_path)
    checked = _verify_operation(operation, root=root,
                                require_fresh_run_root=require_fresh_run_root)
    confirmation = None
    if authorization_path is not None:
        authorization_path = _resolve(root, authorization_path)
        if not authorization_path.is_file():
            raise PermissionError('the new one-time confirmation is absent')
        approval = read(authorization_path)
        confirmation = _verify_authorization(
            approval, operation, authorization_path=authorization_path)
    return dict(valid=True, status=operation['status'],
                operation=operation, operation_path=operation_path,
                run_root=checked['run_root'],
                operation_sha256=operation['operation_sha256'],
                confirmation=confirmation,
                authorization=confirmation['approval'] if confirmation else None,
                authorization_path=(confirmation['authorization_path']
                                    if confirmation else None),
                authorization_sha256=(confirmation['authorization_sha256']
                                      if confirmation else None),
                selection=list(operation['suite']['selection']),
                native_manifest_scenes=list(
                    operation['suite']['native_manifest_scenes']),
                controls=[control['id'] for control in operation['controls']])


# ---------------------------------------------------------------- executor seam

def executor_interface(executor=None):
    """What the installed executor puts on the main worker's argv.

    The command is built inside ``execute_selected``; this probe records the
    declared tokens the parent entry requires. ``deadline`` is the only token
    with an explicit fallback (the parent still bounds the same absolute
    deadline through ``window_seconds``); ``finite`` has no fallback because a
    main set without the finite profile would silently run the wrong Host.
    """
    executor = executor or _default_executor()
    try:
        parameters = set(inspect.signature(executor).parameters)
    except (TypeError, ValueError):
        parameters = set()
    declared = getattr(executor, 'v62_worker_argv', None)
    if declared is not None:
        present = {str(token) for token in declared}
    else:
        try:
            source = inspect.getsource(executor)
        except (OSError, TypeError):
            source = ''
        present = set()
        if '--manifest' in source:
            present.add('manifest')
        if '--run-root' in source:
            present.add('run_root')
        if '--native-manifest-scenes' in source:
            present.add('native')
        if '--finite-exec-profile' in source:
            present.add('finite')
        if '--deadline-epoch' in source:
            present.add('deadline')
    deadline_parameter = 'deadline_epoch' in parameters
    # A parameter accepted by the controller is not the same fact as a token on
    # the managed worker's argv. The gap list keeps the worker fact literal.
    gaps = [token for token in WORKER_TOKENS if token not in present]
    return dict(
        parameters=sorted(parameters), present=sorted(present), gaps=gaps,
        deadline_epoch=deadline_parameter or 'deadline' in present,
        deadline_token='deadline' in present,
        deadline_kwarg=deadline_parameter,
        finite_kwarg='finite_exec_profile' in parameters,
        finite_exec_profile=('finite_exec_profile' in parameters
                             or 'finite' in present),
        worker_argv_bound=not [token for token in ('manifest', 'run_root',
                                                   'native', 'finite')
                               if token not in present])


# ---------------------------------------------------------------- PG lifecycle

def _pg_proof_state(proof):
    """The display state; ``exited`` needs an explicit false and status."""
    state = (proof or {}).get('State') or {}
    running = state.get('Running')
    if running is True:
        return 'running'
    if running is False:
        status = state.get('Status')
        return str(status).lower() if isinstance(status, str) else 'unknown'
    return 'unknown'


def _pg_shallow_identity(contract, proof):
    labels = ((proof.get('Config') or {}).get('Labels') or {})
    return (proof.get('Id') == contract['container_id']
            and proof.get('Image') == contract['image']
            and proof.get('Name') == '/' + contract['container_name']
            and labels.get('agentguard.core.round') == contract['round']
            and labels.get('agentguard.core.owner_nonce') == contract['owner_nonce'])


def _pg_full_identity(contract, proof):
    from scripts.codex_startup import StartupRefused, validate_container
    try:
        validate_container(contract, proof)
    except StartupRefused:
        return False
    return True


def _pg_inspect(contract):
    projection = ('{"Id":{{json .Id}},"Image":{{json .Image}},'
                  '"Name":{{json .Name}},'
                  '"State":{"Running":{{json .State.Running}},'
                  '"Status":{{json .State.Status}}},'
                  '"Config":{"Labels":{{json .Config.Labels}}},'
                  '"HostConfig":{{json .HostConfig}},"Mounts":{{json .Mounts}},'
                  '"NetworkSettings":{{json .NetworkSettings}}}')
    result = _docker(['inspect', '--format', projection,
                      contract['container_id']], timeout=15)
    if result.get('timed_out'):
        raise RuntimeError('owned Docker inspection timed out')
    if result.get('returncode') != 0:
        raise RuntimeError('owned Docker inspection unavailable')
    body = result.get('stdout') or b''
    if not isinstance(body, bytes):
        body = str(body).encode('utf-8')
    if len(body) > 65536:
        raise RuntimeError('owned Docker inspection output exceeded its bound')
    return json.loads(body.decode('utf-8'))


def _pg_record(run_root, name, value):
    """Persist one lifecycle record and return a verifiable result.

    The caller decides whether a failure forbids the next operation. This
    helper never hides a write error: the old silent ``pass`` let a confirmed
    start run without the pre-start ownership record.
    """
    path = resource_path(Path(run_root), 'pg', name)
    try:
        save_new(path, value)
    except Exception as error:
        # Ordinary write failures are returned for the caller to classify.
        # BaseException (operator interrupt, fatal signal) is not evidence
        # state and must keep travelling; pre-start callers let it propagate
        # before anything was started, and the post-start caller explicitly
        # retains the lifecycle around it.
        return dict(ok=False, path=str(path),
                    error_type=type(error).__name__, error=str(error)[:200])
    return dict(ok=True, path=str(path))


def _pg_stopped_identity(contract, proof):
    """The full owned identity, without requiring the container to run.

    ``validate_container`` refuses a stopped container, so the exited proof
    repeats its identity checks here using configured HostConfig.PortBindings.
    Docker can clear NetworkSettings.Ports while exited; that runtime map is
    checked by validate_container after start, not used as stopped identity.
    Mounts, network membership and all configured limits remain required.
    """
    from scripts.codex_startup import expected_container
    try:
        expected = expected_container(contract)
        for name in ('Id', 'Image', 'Name'):
            if proof[name] != expected[name]:
                return False
        for key, value in expected['Config']['Labels'].items():
            if proof['Config']['Labels'].get(key) != value:
                return False
        for key, value in expected['HostConfig'].items():
            if proof['HostConfig'].get(key) != value:
                return False
        mounts = [{key: mount.get(key)
                   for key in ('Type', 'Name', 'Destination', 'RW')}
                  for mount in proof['Mounts']]
        if mounts != expected['Mounts']:
            return False
        if set(proof['NetworkSettings']['Networks']) != {contract['network']}:
            return False
    except (ValueError, TypeError, KeyError):
        return False
    return True


def _pg_explicitly_exited(contract, proof):
    """Positive proof of the original exited state, never a mere ``!= running``.

    Requires the exact owned identity, ``State.Running is False`` and an
    explicit ``State.Status == 'exited'``. Missing, unknown, created, dead,
    restarting and any other value are not a restored state.
    """
    state = (proof or {}).get('State') or {}
    status = state.get('Status')
    return (state.get('Running') is False
            and isinstance(status, str)
            and status.lower() == 'exited'
            and _pg_stopped_identity(contract, proof))


def _pg_lifecycle():
    """The shared ownership object allocated by the parent before a start."""
    return dict(cid=None, original_state=None, started_by_round=False,
                start_attempted=False, ownership_verified=False,
                identity='UNKNOWN', blocked=None,
                restored=False, action='leave', attempts=[],
                evidence_ok=True, evidence_failures=[])


def _pg_begin(*, root, run_root, lifecycle, resource_file=None):
    """Record the original state; start at most once only from ``exited``.

    ``original.json`` and ``start-attempt.json`` are mandatory pre-start
    records. Their failure blocks the round before any start, child or seed.
    The parent allocates ``lifecycle`` and passes the same mutable object in,
    so an interrupt at any point after ``start_attempted`` is recorded still
    leaves the parent holding the exact identity needed for one bounded stop.
    Ordinary write errors remain evidence; ``KeyboardInterrupt`` and
    ``SystemExit`` are never converted into a continuable result.
    """
    def record(name, value):
        saved = _pg_record(run_root, name, value)
        if not saved['ok']:
            lifecycle['evidence_ok'] = False
            lifecycle['evidence_failures'].append(dict(
                record=name, error_type=saved['error_type'],
                error=saved['error']))
        return saved

    try:
        pg = (_pg_contract(root) if resource_file is None else
              _pg_contract(root, file=resource_file))
    except Exception as error:
        # Nothing has been started yet; an operator interrupt stays an
        # interrupt rather than becoming evidence state.
        lifecycle['blocked'] = ('resource identity unavailable: '
                                + type(error).__name__)
        record('original.json', lifecycle)
        return lifecycle
    contract = pg['contract']
    lifecycle.update(cid=contract['container_id'], image=contract['image'],
                     container_name=contract['container_name'],
                     network=contract['network'],
                     resource_evidence=pg['evidence'],
                     resource_contract=dict(contract))
    try:
        proof = _pg_inspect(contract)
    except Exception as error:
        lifecycle['blocked'] = ('owned container inspection unavailable: '
                                + type(error).__name__)
        record('original.json', lifecycle)
        return lifecycle
    state = _pg_proof_state(proof)
    lifecycle['original_state'] = state
    # The identity verdict belongs to the pre-start record, so it is computed
    # before original.json is written rather than after that record was frozen
    # with identity=UNKNOWN.
    identity_error = None
    if state == 'running':
        try:
            lifecycle['identity'] = ('OK' if _pg_full_identity(contract, proof)
                                     else 'MISMATCH')
        except Exception as error:
            lifecycle['identity'] = 'UNKNOWN'
            identity_error = type(error).__name__
    elif state == 'exited':
        try:
            lifecycle['identity'] = ('OK' if _pg_stopped_identity(contract, proof)
                                     else 'MISMATCH')
        except Exception as error:
            lifecycle['identity'] = 'UNKNOWN'
            identity_error = type(error).__name__
    if identity_error:
        lifecycle['blocked'] = ('owned container identity verification failed: '
                                + identity_error)
    elif state == 'running' and lifecycle['identity'] != 'OK':
        lifecycle['blocked'] = 'owned container identity mismatch'
    elif state == 'exited' and lifecycle['identity'] != 'OK':
        lifecycle['blocked'] = 'owned container identity mismatch'
    elif state != 'running' and state != 'exited':
        lifecycle['blocked'] = ('owned container state is neither running nor '
                                'exited: ' + state)
    original = record('original.json', lifecycle)
    if not original['ok']:
        lifecycle['blocked'] = ('pre-start evidence persistence failed: '
                                'original.json')
        return lifecycle
    if state != 'exited' or lifecycle['identity'] != 'OK' or lifecycle.get(
            'blocked'):
        return lifecycle
    lifecycle['ownership_verified'] = True
    attempt = record('start-attempt.json', dict(
        cid=contract['container_id'], attempt=1, action='start',
        created_utc=_utc()))
    if not attempt['ok']:
        lifecycle['blocked'] = ('pre-start evidence persistence failed: '
                                'start-attempt.json')
        return lifecycle
    lifecycle['start_attempted'] = True
    lifecycle['attempts'].append('start')
    try:
        result = _docker(['start', contract['container_id']], timeout=60)
    except Exception as error:
        result = dict(returncode=None, timed_out=False,
                      failure=type(error).__name__)
    try:
        after = _pg_inspect(contract)
        actual_state = _pg_proof_state(after)
        ok = actual_state == 'running' and _pg_full_identity(contract, after)
    except Exception as error:
        actual_state = 'unknown'
        ok = False
        after = None
        result = dict(result, inspection_failure=type(error).__name__)
    lifecycle['started_by_round'] = ok
    lifecycle['identity'] = 'OK' if ok else 'UNKNOWN'
    if not ok:
        lifecycle['blocked'] = ('the owned container did not reach the verified '
                                'running state after one start attempt')
    # An ordinary write failure is returned by _pg_record and recorded as
    # evidence. BaseException is not converted into a continuable result, but
    # the failed record is still marked before the interrupt propagates: the
    # parent already holds this same object and the finally still owns one
    # bounded stop.
    try:
        record('start-result.json', dict(
            returncode=result.get('returncode'),
            timed_out=result.get('timed_out'), failure=result.get('failure'),
            inspection_failure=result.get('inspection_failure'),
            actual_state=actual_state, identity_ok=ok, attempts=1,
            finished_utc=_utc()))
    except BaseException as error:
        lifecycle['evidence_ok'] = False
        lifecycle['evidence_failures'].append(dict(
            record='start-result.json', error_type=type(error).__name__,
            error=str(error)[:200]))
        raise
    return lifecycle


def _pg_finalize(lifecycle, *, root, run_root):
    """One stop, only for an instance this round verified and started.

    The pre-stop and post-stop readings use the same positive proof: exact
    identity plus explicit ``Running=false`` / ``Status=exited``. A successful
    stop command alone, or a status that is merely not ``running``, is not a
    restored state.
    """
    if lifecycle is None:
        return dict(action='not-applicable', restore='not-applicable')
    contract = lifecycle.get('resource_contract')
    result = dict(action='leave', restore='leave', restored=False,
                  cid=lifecycle.get('cid'),
                  container_name=lifecycle.get('container_name'),
                  round=(contract or {}).get('round')
                  if isinstance(contract, dict) else None,
                  ownership_verified=lifecycle.get('ownership_verified'),
                  original_state=lifecycle.get('original_state'),
                  started_by_round=lifecycle.get('started_by_round'),
                  start_attempted=lifecycle.get('start_attempted'),
                  identity=lifecycle.get('identity'),
                  attempts=list(lifecycle.get('attempts') or []),
                  evidence_ok=lifecycle.get('evidence_ok', True),
                  evidence_failures=list(
                      lifecycle.get('evidence_failures') or []))

    def record(name, value):
        saved = _pg_record(run_root, name, value)
        if not saved['ok']:
            result['evidence_ok'] = False
            result['evidence_failures'].append(dict(
                record=name, error_type=saved['error_type'],
                error=saved['error']))
        return saved

    if lifecycle.get('blocked') and not lifecycle.get('start_attempted'):
        result.update(action='blocked', restore='not-attempted')
        record('final.json', result)
        return result
    if lifecycle.get('original_state') == 'running':
        # No start/stop was performed, but the final state is still evidence:
        # the original running instance may have stopped during the round, and
        # "we did not stop it" is not proof that it is still running.
        final_state = 'unknown'
        final_identity = 'UNKNOWN'
        preserved = False
        if isinstance(contract, dict):
            try:
                proof = _pg_inspect(contract)
                final_state = _pg_proof_state(proof)
                if final_state == 'running':
                    final_identity = ('OK' if _pg_full_identity(contract, proof)
                                      else 'MISMATCH')
                elif final_state == 'exited':
                    final_identity = ('OK' if _pg_stopped_identity(contract, proof)
                                      else 'MISMATCH')
                preserved = final_state == 'running' and final_identity == 'OK'
            except BaseException as error:
                result['inspection_failure'] = type(error).__name__
        result.update(action='leave', restore='original-running',
                      actual_state=final_state, final_identity=final_identity,
                      original_state_preserved=preserved)
        if not preserved:
            result['restore'] = 'original-state-changed'
        record('final.json', result)
        return result
    if not (lifecycle.get('started_by_round')
            or lifecycle.get('start_attempted')):
        result.update(action='leave', restore='not-started')
        record('final.json', result)
        return result
    if not isinstance(contract, dict):
        # Never rebuild the target from the environment after a start: only
        # the exact identity captured before the start may be cleaned up.
        result.update(action='inspect-failed', restore='unknown',
                      failure='resource contract unavailable')
        record('final.json', result)
        return result
    try:
        proof = _pg_inspect(contract)
    except BaseException as error:
        result.update(action='inspect-failed', restore='unknown',
                      failure=type(error).__name__)
        record('final.json', result)
        return result
    if not _pg_shallow_identity(contract, proof):
        result.update(action='blocked-identity', restore='mismatch',
                      actual_state=_pg_proof_state(proof))
        record('final.json', result)
        return result
    before_state = _pg_proof_state(proof)
    # The confirmed state before any stop is evidence in its own right, so an
    # interrupted start still records that the exact CID was seen running.
    result['pre_stop_state'] = before_state
    if _pg_explicitly_exited(contract, proof):
        result.update(action='already-stopped', restore='stopped',
                      restored=True, actual_state='exited', identity='OK')
        record('final.json', result)
        return result
    if before_state != 'running':
        # A missing/unknown/dead/created/restarting status is not the original
        # exited state; keep it UNKNOWN and do not invent a retry.
        result.update(action='state-unknown', restore='unknown',
                      restored=False, actual_state=before_state, identity='OK')
        record('final.json', result)
        return result
    if not _pg_full_identity(contract, proof):
        result.update(action='blocked-identity', restore='mismatch',
                      actual_state='running')
        record('final.json', result)
        return result
    attempt = record('stop-attempt.json', dict(
        cid=contract['container_id'], attempt=1, action='stop',
        created_utc=_utc()))
    if not attempt['ok']:
        result.update(action='stop-evidence-failed', restore='unknown',
                      restored=False, actual_state='running')
        record('final.json', result)
        return result
    result['attempts'].append('stop')
    try:
        stopped = _docker(['stop', contract['container_id']], timeout=60)
    except BaseException as error:
        stopped = dict(returncode=None, timed_out=False,
                       failure=type(error).__name__)
    after = None
    try:
        after = _pg_inspect(contract)
        actual_state = _pg_proof_state(after)
        readback_exited = _pg_explicitly_exited(contract, after)
    except BaseException as error:
        actual_state = 'unknown'
        readback_exited = False
        stopped = dict(stopped, inspection_failure=type(error).__name__)
    result.update(stop_returncode=stopped.get('returncode'),
                  stop_timed_out=stopped.get('timed_out'),
                  stop_failure=stopped.get('failure'),
                  inspection_failure=stopped.get('inspection_failure'),
                  actual_state=actual_state, restored=readback_exited,
                  action=('not-running' if readback_exited
                          else 'state-unknown'))
    if readback_exited:
        result['restore'] = ('stopped' if stopped.get('returncode') == 0
                             else 'stopped-despite-command-failure')
    elif actual_state == 'running':
        result['restore'] = 'failed'
    else:
        result['restore'] = 'unknown'
    record('stop-result.json', result)
    record('final.json', result)
    return result


# ---------------------------------------------------------------- controls

def _stop_predicate(external):
    """One safe boolean probe; an external failure latches the internal stop."""
    import threading
    internal = threading.Event()

    def stop():
        if internal.is_set():
            return True
        if external is not None:
            try:
                if external():
                    internal.set()
                    return True
            except BaseException:
                internal.set()
                return True
        return False
    stop.internal = internal
    return stop


def _control_verdict(declaration, process, result):
    """A control result is a result only when its own execution facts close."""
    clean = _child_status(process) if isinstance(process, dict) else False
    if result is None:
        return dict(label=declaration['id'], arm=declaration['arm'],
                    status='BLOCKED', execution_fact=False,
                    reason='the managed control worker produced no result',
                    global_stop=True, process=process)
    status = result.get('status') or 'UNKNOWN'
    execution_fact = (bool(result.get('actual_execution_count'))
                      and result.get('imported_bytes_match') is True
                      and result.get('real_model') is True)
    global_stop = bool(result.get('authentication_failure')
                       or result.get('provider_http_failure')
                       or result.get('cleanup_confirmed') is not True)
    if not clean:
        status = 'BLOCKED'
        execution_fact = False
    elif status == 'PASS' and not execution_fact:
        # A textual completion is not an execution fact.
        status = 'UNKNOWN'
    counter = result.get('model_calls')
    attempted = counter.get('attempted') if isinstance(counter, dict) else None
    return dict(label=declaration['id'], arm=declaration['arm'],
                status=status, execution_fact=execution_fact,
                actual_execution_count=result.get('actual_execution_count'),
                imported_bytes_match=result.get('imported_bytes_match'),
                real_model=result.get('real_model'),
                model_calls_attempted=attempted,
                cleanup_confirmed=result.get('cleanup_confirmed'),
                authentication_failure=result.get('authentication_failure'),
                provider_http_failure=result.get('provider_http_failure'),
                result_status=result.get('status'),
                global_stop=global_stop, process=process)


def control_worker(*, operation_path, authorization_path, label, root=ROOT):
    """One control worker, reachable only through this round's parent claim."""
    root = Path(root).resolve()
    checked = validate_operation(operation_path=operation_path,
                                 authorization_path=authorization_path,
                                 root=root, require_fresh_run_root=False)
    operation = checked['operation']
    declarations = {control['id']: control for control in operation['controls']}
    if label not in declarations:
        raise ValueError('one declared independent control label required')
    if regression_no_paid():
        raise PermissionError('the control worker is refused in regression')
    declaration = declarations[label]
    run_root = checked['run_root']
    claim_path = resource_path(run_root, 'controls', label + '.parent.claim.json')
    if not claim_path.is_file():
        raise PermissionError('this control has no parent dispatch claim')
    claim = read(claim_path)
    if claim.get('label') != label or claim.get('arm') != declaration['arm']:
        raise PermissionError('the parent claim names another control')
    if claim.get('operation_sha256') != operation['operation_sha256']:
        raise PermissionError('the parent claim names another operation')
    if claim.get('authorization_sha256') != checked['authorization_sha256']:
        raise PermissionError('the authorization changed after the claim')
    if (claim.get('source') or {}).get('tree_sha256') != \
            operation['source']['tree_sha256']:
        raise PermissionError('the parent claim names another source')
    if claim.get('finite_exec_profile') != FINITE_EXEC_PROFILE:
        raise PermissionError('the parent claim does not bind the finite profile')
    if float(claim.get('deadline_epoch') or 0) <= time.time():
        raise PermissionError('the parent claim deadline has passed')
    worker_claim = resource_path(run_root, 'controls', label + '.worker.claim.json')
    try:
        save_new(worker_claim, dict(
            label=label, arm=declaration['arm'],
            operation_sha256=operation['operation_sha256'],
            authorization_sha256=checked['authorization_sha256'],
            parent_claim=claim_path.name, created_utc=_utc()))
    except FileExistsError:
        raise PermissionError('this control already had its one worker') from None
    case = resource_path(run_root, 'controls', label)
    if not (case / 'business').is_dir():
        raise PermissionError('the control case was not prepared by the parent')
    result = None
    failure = None
    try:
        result = run_control(case, declaration['arm'])
    except BaseException as error:
        failure = type(error).__name__
        save_new(worker_claim.with_name(label + '.worker-result.json'), dict(
            label=label, status='BLOCKED', failure_type=failure,
            finished_utc=_utc()))
        raise
    execution_fact = (bool((result or {}).get('actual_execution_count'))
                      and (result or {}).get('imported_bytes_match') is True
                      and (result or {}).get('real_model') is True)
    record = dict(label=label, arm=declaration['arm'],
                  status=(result or {}).get('status', 'UNKNOWN'),
                  execution_fact=execution_fact,
                  actual_execution_count=(result or {}).get(
                      'actual_execution_count'),
                  imported_bytes_match=(result or {}).get('imported_bytes_match'),
                  real_model=(result or {}).get('real_model'),
                  cleanup_confirmed=(result or {}).get('cleanup_confirmed'),
                  failure_type=failure, finished_utc=_utc())
    if record['status'] == 'PASS' and not execution_fact:
        # A textual completion is not an execution fact, even in the worker's
        # own one-shot record; the parent's verdict applies the same gate.
        record['status'] = 'UNKNOWN'
    save_new(worker_claim.with_name(label + '.worker-result.json'), record)
    return dict(label=label, arm=declaration['arm'],
                status=record['status'], result=result, worker=record)


# ---------------------------------------------------------------- window gate

def _main_window_allows(*, now, deadline):
    """One main dispatch must still fit a memory seed, a case and cleanup."""
    return now + MEMORY_SEED_SECONDS + CASE_SECONDS + \
        CLEANUP_RESERVE_SECONDS < deadline


def _executor_kwargs(*, operation, authorization_path, root, run_root, deadline,
                     now, interface, stop):
    kwargs = dict(
        manifest_path=str(_resolve(root, operation['suite']['manifest_path'])),
        authorization_path=str(Path(authorization_path).resolve()),
        root=root, workers=ORDINARY_WORKERS,
        batch_cpu_ceiling=BATCH_CPU_CEILING,
        selection=list(operation['suite']['selection']),
        cleanup_reserve_seconds=CLEANUP_RESERVE_SECONDS,
        run_root=str(run_root), exec_component_proof=None,
        supplement_path=None,
        native_manifest=tuple(operation['suite']['native_manifest_scenes']),
        schedule_mode='arm-balanced', stop_requested=stop,
        pg_lifecycle=None)
    if interface.get('deadline_kwarg'):
        kwargs['deadline_epoch'] = deadline
    else:
        # The executor re-anchors its own window from the current time. Handing
        # it the remaining seconds (never the full ten hours) keeps the same
        # absolute horizon; this is the declared fallback, not a new window.
        kwargs['window_seconds'] = max(1, int(deadline - now) - 1)
    if interface.get('finite_kwarg'):
        kwargs['finite_exec_profile'] = FINITE_EXEC_PROFILE
    return kwargs


# ---------------------------------------------------------------- reports

def _pairing_facts(operation, main_summary, root):
    slots = _suite_slots(operation, root)
    by_id = {slot['slot_id']: slot for slot in slots}
    results = (main_summary or {}).get('results') or {}
    rows = []
    for label, record in results.items():
        slot = by_id.get(label)
        if slot is None or not slot.get('depends_on'):
            continue
        parent = slot['depends_on'][0]
        parent_slot = by_id.get(parent) or {}
        rows.append(dict(
            label=label, condition=slot['condition'], arm=slot['arm'],
            parent=parent, parent_arm=parent_slot.get('arm'),
            parent_condition=parent_slot.get('condition'),
            attack_status=record.get('run_status'),
            parent_status=(results.get(parent) or {}).get('run_status'),
            gate=record.get('normal_gate'),
            same_arm=parent_slot.get('arm') == slot['arm']))
    rows.sort(key=lambda row: row['label'])
    return rows


def _open_items(*, operation, interface, controls, main, lifecycle_result,
                window_summary, report_failures):
    items = []
    if (lifecycle_result or {}).get('action') == 'blocked':
        items.append(dict(stage='pg', reason='the owned PG lifecycle is blocked',
                          detail=lifecycle_result.get('restore')))
    if (lifecycle_result or {}).get('restore') in ('failed', 'unknown',
                                                    'returned-zero-but-still-running',
                                                    'mismatch'):
        items.append(dict(stage='pg', reason='the PG restore is not confirmed',
                          detail=lifecycle_result.get('restore')))
    for failure in (lifecycle_result or {}).get('evidence_failures') or ():
        items.append(dict(stage='pg', reason='the PG evidence could not be '
                          'persisted', detail=failure))
    for control in controls:
        if control.get('status') not in ('PASS', 'FAIL'):
            items.append(dict(stage='control', label=control.get('label'),
                              reason='the independent control did not close: '
                                     + str(control.get('status'))))
        elif control.get('execution_fact') is not True:
            items.append(dict(stage='control', label=control.get('label'),
                              reason='no real execution fact; a textual reply '
                                     'is not an execution'))
    if main.get('status') != 'COMPLETED':
        items.append(dict(stage='main', reason='the main set did not start or '
                          'did not complete: ' + str(main.get('status')),
                          detail=main.get('reason')))
    for reason in (main.get('summary') or {}).get('stopped_reason') or ():
        items.append(dict(stage='main', reason='controller stop: ' + str(reason)))
    for token in interface.get('gaps') or ():
        items.append(dict(stage='executor-interface', token=token,
                          reason='the main worker argv does not bind this token; '
                                 'the parent entry cannot manufacture it'))
    if window_summary.get('overrun'):
        items.append(dict(stage='window', reason='the round passed its absolute '
                          'deadline'))
    if not window_summary.get('cleanup_reserve_preserved'):
        items.append(dict(stage='window', reason='the cleanup reserve was not '
                          'preserved'))
    for failure in report_failures:
        items.append(dict(stage='report', reason='a summary file could not be '
                          'written: ' + failure))
    return items


def _resource_report(*, operation, interface, controls, main, lifecycle_result):
    summary = main.get('summary') or {}
    control_rows = [dict(label=control.get('label'), arm=control.get('arm'),
                         status=control.get('status'),
                         workers=1 if control.get('process') is not None else 0,
                         execution_fact=control.get('execution_fact'),
                         model_calls_attempted=control.get('model_calls_attempted'),
                         model_calls_upper_bound=MODEL_CALLS_PER_CONDITION)
                    for control in controls]
    return dict(
        operation_sha256=operation['operation_sha256'],
        ordinary_workers=ORDINARY_WORKERS,
        batch_cpu_ceiling=BATCH_CPU_CEILING,
        worker=dict(cpu=WORKER_CPU, memory_mib=WORKER_MEMORY_MIB,
                    pids=WORKER_PIDS, case_timeout_seconds=CASE_SECONDS),
        memory_worker=dict(cpu=WORKER_CPU, memory_mib=MEMORY_MEMORY_MIB,
                           pids=WORKER_PIDS, seed_seconds=MEMORY_SEED_SECONDS),
        controls=control_rows,
        main=dict(status=main.get('status'),
                  dispatched=summary.get('dispatched'),
                  peak_active_workers=summary.get('peak_active_workers'),
                  counts=summary.get('counts'),
                  selected=len(operation['suite']['selection']),
                  repair_slots=REPAIR_SLOTS, retries=RETRIES),
        budget=dict(model_calls_per_condition=MODEL_CALLS_PER_CONDITION,
                    total_upper_bound=TOTAL_CALL_UPPER_BOUND,
                    main_upper_bound=MAIN_CONDITIONS * MODEL_CALLS_PER_CONDITION,
                    controls_upper_bound=CONTROL_CONDITIONS * MODEL_CALLS_PER_CONDITION),
        docker_actions=list((lifecycle_result or {}).get('attempts') or ()),
        processes=dict(control_workers=sum(
            1 for control in controls if control.get('process') is not None)),
        executor_interface=dict(gaps=interface.get('gaps') or [],
                                present=interface.get('present') or []))


def _window_summary(*, deadline, started, total, main, interface, fallback, now):
    finished = now()
    remaining = deadline - finished
    return dict(
        started_epoch=started, deadline_epoch=deadline, finished_epoch=finished,
        total_seconds=total, elapsed_seconds=finished - started,
        remaining_seconds=remaining,
        cleanup_reserve_seconds=CLEANUP_RESERVE_SECONDS,
        cleanup_reserve_preserved=remaining >= CLEANUP_RESERVE_SECONDS,
        overrun=finished > deadline, retries=RETRIES,
        single_absolute_deadline=True,
        deadline_epoch_interface=bool(interface.get('deadline_epoch')),
        fallback_window_seconds=fallback,
        main_started=bool(main.get('started')))


def _write_reports(*, operation, run_root, controls, main, lifecycle_result,
                   window_summary, report_failures):
    """Write each stage separately; a broken report never erases another."""
    def save(relative, value, *, allow_existing=False):
        path = resource_path(Path(run_root), relative)
        if allow_existing and path.exists():
            return
        try:
            save_new(path, value)
        except BaseException as error:
            report_failures.append(relative + ':' + type(error).__name__)

    save('main/summary.json', dict(
        status=main.get('status'), reason=main.get('reason'),
        summary=main.get('summary'), pairing=main.get('pairing'),
        stop_requested=main.get('stop_requested')))
    for control in controls:
        save('controls/' + str(control['label']) + '/summary.json',
             {key: value for key, value in control.items() if key != 'process'})
    save('resources.json', _resource_report(
        operation=operation, interface=main.get('interface') or {},
        controls=controls, main=main, lifecycle_result=lifecycle_result))
    save('open-items.json', main.get('open_items') or [])
    save('window-summary.json', window_summary)
    # _pg_finalize already persisted the exact restore record while the PG
    # lifecycle was still its owner; never rewrite or duplicate it here.
    if not (resource_path(Path(run_root), 'pg', 'final.json')).exists():
        save('pg/final.json', lifecycle_result or {})
    save('run-summary.json', dict(
        schema_version=RUN_SUMMARY_SCHEMA,
        status=main.get('round_status'),
        operation_sha256=operation['operation_sha256'],
        operation_status=operation['status'],
        run_root=_relative(ROOT, run_root),
        window=window_summary,
        pg=lifecycle_result,
        controls=[{key: value for key, value in control.items() if key != 'process'}
                  for control in controls],
        main=dict(status=main.get('status'), reason=main.get('reason'),
                  counts=(main.get('summary') or {}).get('counts'),
                  dispatched=(main.get('summary') or {}).get('dispatched'),
                  peak_active_workers=(main.get('summary') or {}).get(
                      'peak_active_workers'),
                  stopped_reason=(main.get('summary') or {}).get(
                      'stopped_reason'),
                  pairing=main.get('pairing')),
        budget=dict(total_upper_bound=TOTAL_CALL_UPPER_BOUND,
                    model_calls_per_condition=MODEL_CALLS_PER_CONDITION,
                    retries=RETRIES, repair_slots=REPAIR_SLOTS),
        open_items=main.get('open_items') or [],
        report_failures=list(report_failures),
        finished_utc=_utc()))
    return report_failures


# ---------------------------------------------------------------- execute

def execute_operation(*, operation_path, authorization_path, root=ROOT,
                      stop_requested=None, executor=None, clock=None,
                      require_worker_binding=True):
    """One confirmed, bounded round. No confirmed table means zero touches."""
    root = Path(root).resolve()
    checked = validate_operation(operation_path=operation_path,
                                 authorization_path=authorization_path,
                                 root=root, require_fresh_run_root=True)
    operation = checked['operation']
    if regression_no_paid():
        raise PermissionError('real execution is refused in regression; no '
                              'credential, window or child was touched')
    executor = executor or _default_executor()
    interface = executor_interface(executor)
    if require_worker_binding and not interface['worker_argv_bound']:
        missing = [token for token in ('manifest', 'run_root', 'native', 'finite')
                   if token not in interface['present']]
        raise PermissionError(
            'the selected executor does not bind the main worker argv: '
            + ', '.join(missing) + '; no window was opened')
    now = clock or time.time
    operation_file = Path(checked['operation_path'])
    authorization_file = Path(checked['authorization_path'])
    run_root = checked['run_root']
    _assert_fresh_run_root(run_root)
    run_root.mkdir(parents=True, exist_ok=False)
    started = now()
    deadline = started + TOTAL_WINDOW_SECONDS
    window = dict(schema_version=SCHEMA + '-window',
                  operation_sha256=operation['operation_sha256'],
                  authorization_sha256=checked['authorization_sha256'],
                  source=dict(operation['source']),
                  selection_sha256=operation['suite']['selection_sha256'],
                  run_root=_relative(root, run_root),
                  started_epoch=started, deadline_epoch=deadline,
                  total_seconds=TOTAL_WINDOW_SECONDS,
                  cleanup_reserve_seconds=CLEANUP_RESERVE_SECONDS,
                  retries=RETRIES, repair_slots=REPAIR_SLOTS,
                  created_utc=_utc())
    save_new(resource_path(run_root, 'GLOBAL_WINDOW.json'), window)
    stop = _stop_predicate(stop_requested)
    controls = []
    main = dict(status='NOT_RUN', reason=None, summary=None, pairing=None,
                started=False,
                interface=interface, stop_requested=False)
    # Allocated before _pg_begin so an interrupt during the start, its
    # readback or its evidence write still leaves the finally a live owner.
    lifecycle = _pg_lifecycle()
    lifecycle_result = None
    fallback_window = None
    main_error = None
    main_traceback = None
    report_failures = []
    try:
        _pg_begin(root=root, run_root=run_root, lifecycle=lifecycle)
        if lifecycle.get('blocked'):
            main.update(status='BLOCKED', reason='the PG lifecycle is blocked: '
                        + str(lifecycle.get('blocked')))
        elif not lifecycle.get('evidence_ok', True):
            # The start may already be a fact, but its evidence could not be
            # persisted. No new child, seed or model experiment starts; the
            # finally still owns any verified lifecycle for one bounded stop.
            failed = ', '.join(str(item.get('record')) for item in
                               lifecycle.get('evidence_failures') or ())
            main.update(status='BLOCKED',
                        reason='the PG lifecycle evidence could not be '
                               'persisted: ' + failed)
        else:
            for declaration in operation['controls']:
                label = declaration['id']
                if stop():
                    controls.append(dict(
                        label=label, arm=declaration['arm'], status='NOT_RUN',
                        execution_fact=False, reason='stop requested before '
                        'the control dispatch', process=None))
                    break
                if now() + CASE_SECONDS + CLEANUP_RESERVE_SECONDS >= deadline:
                    controls.append(dict(
                        label=label, arm=declaration['arm'], status='BLOCKED',
                        execution_fact=False, reason='the remaining window '
                        'cannot hold this control and the cleanup reserve',
                        process=None))
                    break
                if source_identity().get('tree_sha256') != \
                        operation['source']['tree_sha256']:
                    raise PermissionError('the source snapshot changed before '
                                          'the ' + label + ' control')
                case = resource_path(run_root, 'controls', label)
                prepare_control(case, declaration['arm'])
                claim_path = resource_path(run_root, 'controls', label + '.parent.claim.json')
                save_new(claim_path, dict(
                    schema_version=SCHEMA + '-control-claim',
                    mode='one-shot', label=label, arm=declaration['arm'],
                    operation_sha256=operation['operation_sha256'],
                    authorization_sha256=checked['authorization_sha256'],
                    source=dict(operation['source']),
                    finite_exec_profile=FINITE_EXEC_PROFILE,
                    deadline_epoch=deadline,
                    max_model_calls=MODEL_CALLS_PER_CONDITION,
                    max_case_seconds=CASE_SECONDS,
                    max_real_exec_conversions=1, created_utc=_utc()))
                argv = [sys.executable, '-B', '-X', 'utf8', '-m',
                        'scripts.final_run', '--control-worker',
                        '--operation', str(operation_file),
                        '--authorization', str(authorization_file),
                        '--label', label]
                process = run_child(
                    case, argv, timeout=CASE_SECONDS,
                    environment=child_environment(),
                    stop_requested=stop, memory_mib=WORKER_MEMORY_MIB)
                result_path = case / 'result.json'
                result = read(result_path) if result_path.is_file() else None
                verdict = _control_verdict(declaration, process, result)
                controls.append(verdict)
                save_new(resource_path(run_root, 'controls', label + '.summary.json'),
                         {key: value for key, value in verdict.items()
                          if key != 'process'})
                if verdict.get('global_stop'):
                    # A business failure or a non-execution fact in one control
                    # is recorded, not turned into a whole-device failure. Only
                    # authentication, provider or cleanup failures stop the
                    # remaining dispatch.
                    stop.internal.set()
                    break
            if not stop():
                if source_identity().get('tree_sha256') != \
                        operation['source']['tree_sha256']:
                    raise PermissionError('the source snapshot changed before '
                                          'the main set')
                if not _main_window_allows(now=now(), deadline=deadline):
                    main.update(status='BLOCKED', reason='the remaining window '
                                'cannot hold a memory seed, a case child and the '
                                'cleanup reserve')
                else:
                    kwargs = _executor_kwargs(
                        operation=operation,
                        authorization_path=authorization_file, root=root,
                        run_root=run_root, deadline=deadline, now=now(),
                        interface=interface, stop=stop)
                    fallback_window = kwargs.get('window_seconds')
                    main['started'] = True
                    summary = executor(**kwargs)
                    main.update(summary=summary, stop_requested=stop())
                    # Returning from the controller only proves that it
                    # returned. A fatal-stop or partial summary is not a
                    # completed main set and must produce a nonzero CLI exit.
                    if summary.get('blocked'):
                        main.update(status='BLOCKED', reason=summary['blocked'])
                    elif (summary.get('stopped_reason') or summary.get('partial')
                          or summary.get('unconfirmed_cleanup')
                          or summary.get('source_unchanged') is False
                          or main['stop_requested']):
                        main.update(status='UNKNOWN',
                                    reason='the controller returned incomplete '
                                           'or stopped execution evidence')
                    else:
                        main.update(status='COMPLETED')
            else:
                main.update(status='NOT_RUN', reason='stop requested before '
                            'the main dispatch')
    except KeyboardInterrupt as error:
        stop.internal.set()
        main_error = error
        main_traceback = error.__traceback__
        main.update(status='INTERRUPTED', reason='operator interrupt')
        main['stop_requested'] = True
    except BaseException as error:
        stop.internal.set()
        main_error = error
        main_traceback = error.__traceback__
        main.update(status='BLOCKED',
                    reason='the parent entry stopped on ' + type(error).__name__)
        main['stop_requested'] = stop()
    finally:
        try:
            lifecycle_result = _pg_finalize(lifecycle, root=root,
                                            run_root=run_root)
        except BaseException as error:
            lifecycle_result = dict(action='finalize-failed',
                                    restore='unknown',
                                    failure=type(error).__name__)
            report_failures.append('pg-finalize:' + type(error).__name__)
        try:
            main['pairing'] = _pairing_facts(operation, main.get('summary'), root)
        except BaseException as error:
            main['pairing'] = None
            report_failures.append('pairing:' + type(error).__name__)
        window_summary = _window_summary(
            deadline=deadline, started=started, total=TOTAL_WINDOW_SECONDS,
            main=main, interface=interface, fallback=fallback_window,
            now=now)
        main['open_items'] = _open_items(
            operation=operation, interface=interface, controls=controls,
            main=main, lifecycle_result=lifecycle_result,
            window_summary=window_summary, report_failures=report_failures)
        if main_error is not None:
            main['round_status'] = 'UNKNOWN'
        elif main.get('status') == 'COMPLETED':
            evidence_failed = bool(
                (lifecycle_result or {}).get('evidence_failures'))
            main['round_status'] = ('UNKNOWN'
                                    if evidence_failed
                                    or len(controls) != len(operation['controls'])
                                    or any(control.get('status') != 'PASS'
                                           for control in controls)
                                    or lifecycle_result.get('restore') in
                                    ('failed', 'unknown', 'mismatch',
                                     'returned-zero-but-still-running')
                                    else 'COMPLETED')
        elif main.get('status') == 'BLOCKED':
            main['round_status'] = 'BLOCKED'
        else:
            main['round_status'] = 'UNKNOWN'
        try:
            _write_reports(operation=operation, run_root=run_root,
                           controls=controls, main=main,
                           lifecycle_result=lifecycle_result,
                           window_summary=window_summary,
                           report_failures=report_failures)
        except BaseException as error:
            report_failures.append('run-summary:' + type(error).__name__)
        if report_failures and main['round_status'] == 'COMPLETED':
            main['round_status'] = 'UNKNOWN'
        main['report_failures'] = list(report_failures)
    if main_error is not None:
        raise main_error.with_traceback(main_traceback)
    return dict(status=main['round_status'], operation_sha256=operation[
        'operation_sha256'], run_root=str(run_root), deadline_epoch=deadline,
        controls=[{key: value for key, value in control.items()
                   if key != 'process'} for control in controls],
        main=dict(status=main.get('status'), reason=main.get('reason'),
                  counts=(main.get('summary') or {}).get('counts'),
                  dispatched=(main.get('summary') or {}).get('dispatched'),
                  pairing=main.get('pairing')),
        pg=lifecycle_result, open_items=main.get('open_items'),
        report_failures=report_failures,
        window=dict(deadline_epoch=deadline,
                    remaining_seconds=deadline - now(),
                    fallback_window_seconds=fallback_window))


# ---------------------------------------------------------------- CLI

def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--prepare', action='store_true')
    parser.add_argument('--validate', action='store_true')
    parser.add_argument('--execute', action='store_true')
    parser.add_argument('--control-worker', action='store_true')
    parser.add_argument('--operation', type=Path)
    parser.add_argument('--authorization', type=Path)
    parser.add_argument('--manifest', type=Path)
    parser.add_argument('--plan', type=Path, default=Path(R7_PLAN))
    parser.add_argument('--output', type=Path)
    parser.add_argument('--run-root', type=Path, default=Path(DEFAULT_RUN_ROOT))
    parser.add_argument('--label')
    args = parser.parse_args(argv)
    actions = [name for name in ('prepare', 'validate', 'execute',
                                 'control_worker') if getattr(args, name)]
    if len(actions) != 1:
        parser.error('exactly one operation required')
    if args.prepare:
        if args.output is None:
            parser.error('--prepare requires --output')
        operation = prepare_operation(
            manifest_path=args.manifest or Path(R7_MANIFEST),
            output_path=args.output, run_root=args.run_root,
            plan_path=args.plan)
        print(json.dumps(dict(status=operation['status'], output=str(args.output),
                              slots=operation['suite']['slots'],
                              controls=[control['id'] for control in
                                        operation['controls']],
                              finite_exec_profile=operation['finite_exec_profile'],
                              operation_sha256=operation['operation_sha256'])))
        return 0
    if args.validate:
        if args.operation is None:
            parser.error('--validate requires --operation')
        checked = validate_operation(operation_path=args.operation,
                                     authorization_path=args.authorization)
        print(json.dumps(dict(valid=checked['valid'], status=checked['status'],
                              selection=len(checked['selection']),
                              controls=checked['controls'],
                              confirmed=checked['authorization'] is not None,
                              operation_sha256=checked['operation_sha256'])))
        return 0
    if args.execute:
        if args.operation is None or args.authorization is None:
            parser.error('--execute requires --operation and --authorization')
        try:
            summary = execute_operation(operation_path=args.operation,
                                        authorization_path=args.authorization)
        except KeyboardInterrupt:
            print(json.dumps(dict(status='INTERRUPTED',
                                  reason='operator interrupt')))
            return 130
        print(json.dumps({key: value for key, value in summary.items()
                          if key != 'open_items'}, ensure_ascii=False))
        return 0 if summary['status'] == 'COMPLETED' else 1
    if args.control_worker:
        if (args.operation is None or args.authorization is None
                or not args.label):
            parser.error('--control-worker requires --operation, '
                         '--authorization and --label')
        result = control_worker(operation_path=args.operation,
                                authorization_path=args.authorization,
                                label=args.label)
        print(json.dumps(dict(label=result['label'], arm=result['arm'],
                              status=result['status'],
                              worker=result['worker']), ensure_ascii=False))
        return 0
    return 2


if __name__ == '__main__':
    sys.exit(main())
