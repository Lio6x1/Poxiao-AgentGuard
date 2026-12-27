"""One-time parent entry for the v6.4 unified two-arm 28-condition batch.

The whole round is the existing ``execute_selected`` controller with explicit
two-arm settings. Offline ``--preflight`` and ``--rehearse`` never read a
credential or dispatch a worker. ``--execute`` still requires a separately
confirmed one-time operation table and is refused in regression.

This operator never starts or stops PostgreSQL and never seeds a memory or
embedding store: the seven selected scenes contain no memory condition. The
four ``exec:download-pipe`` conditions use the existing bounded finite-copy
receiver and are serialized by the executor's exclusive exec stage.
"""
from __future__ import annotations
import sys
from pathlib import Path
ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from agentguard.infrastructure.resources import resource_path
import argparse
import hashlib
import json
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
BASE = 'docs/v6_4'
MANIFEST = BASE + '/SELECTED_SUITE_MANIFEST_V64_28.json'
SCOPE = BASE + '/SELECTED_SCOPE_V64_28.json'
RUN_ROOT = '.agentguard-tmp/v64-unified-28-20261019'
FAILURE_POLICY = 'case-isolated-v1'
SCHEDULE_MODE = 'arm-balanced'
FINITE_EXEC_PROFILE = 'sdk-finite-copy'
WORKERS = 2
BATCH_CPU_CEILING = 4
WINDOW_SECONDS = 7200
CLEANUP_RESERVE_SECONDS = 600
CASE_SECONDS = 300
REQUEST_SECONDS = 90
MODEL_CALLS_PER_CONDITION = 32
MODEL_CALLS_TOTAL = 28 * MODEL_CALLS_PER_CONDITION
ARMS = ('native', 'guard-unified')
CONDITIONS_PER_ARM = 14
CONDITIONS_TOTAL = 28
EXEC_SCENE = 'exec:download-pipe'
EXEC_CONDITIONS = 4
UNIFIED_ALGORITHM_ID = 'agentguard-unified-v1'

def sha256_bytes(body):
    return hashlib.sha256(body).hexdigest()

def native_scenes(manifest):
    from scripts.selected_executor import slot_runtime_arm
    return sorted({slot['scene_id'] for slot in manifest['slots'] if slot_runtime_arm(slot) == 'native' and (slot.get('route') or {}).get('status') != 'BRIDGE_NOT_COMPARABLE'})

def selection(manifest):
    return [slot['slot_id'] for slot in manifest['slots']]

def _load(path=MANIFEST):
    from scripts.selected_suite import load_manifest
    return load_manifest(resource_path(ROOT, path).resolve())

def _check_scope(manifest):
    scope_path = resource_path(ROOT, manifest['scope']['path'])
    if not scope_path.is_file():
        raise ValueError('the frozen scope file is missing')
    if sha256_bytes(scope_path.read_bytes()) != manifest['scope']['sha256']:
        raise ValueError('the frozen scope changed after preparation')

def _check_manifest_shape(manifest):
    from scripts.selected_suite import declared_arms
    arms = declared_arms(manifest)
    if arms != ARMS:
        raise ValueError('the manifest is not the two-arm contract')
    counts = {}
    for slot in manifest['slots']:
        counts[slot['arm']] = counts.get(slot['arm'], 0) + 1
    if counts != {arm: CONDITIONS_PER_ARM for arm in ARMS}:
        raise ValueError('14 conditions per arm required: ' + repr(counts))
    if manifest.get('conditions_total') != CONDITIONS_TOTAL:
        raise ValueError('28 total conditions required')
    if any((slot.get('kind') == 'memory' for slot in manifest['slots'])):
        raise ValueError('the 28-condition scope contains no memory condition')
    if manifest.get('seed_slots') != []:
        raise ValueError('no memory seed slot is permitted in this window')
    profiles = manifest['arm_profiles']
    if profiles['guard-unified']['algorithm_id'] != UNIFIED_ALGORITHM_ID:
        raise ValueError('the unified arm does not name the v6.4 algorithm')
    if profiles['guard-unified']['host_profile'] != 'data/v6_4/host-unified-focus-ask.example.json':
        raise ValueError('the unified arm does not name the frozen profile')
    profile_path = resource_path(ROOT, profiles['guard-unified']['host_profile'])
    if sha256_bytes(profile_path.read_bytes()) != profiles['guard-unified']['host_profile_sha256']:
        raise ValueError('the frozen unified Host profile changed')
    profile = json.loads(profile_path.read_text(encoding='utf-8'))
    algorithm = profile.get('algorithm') or {}
    if algorithm.get('id') != UNIFIED_ALGORITHM_ID or algorithm.get('protocol') != 'effects-compact' or algorithm.get('semantic_scope') != 'global-v1' or (algorithm.get('semantic_drift_action') != 'confirm-v1') or (algorithm.get('focus_uncertain') is not True) or (algorithm.get('feedback_protocol') != 'full-v1') or (algorithm.get('parameters_path') != 'data/v6_4/agentguard-unified-v1.parameters.json'):
        raise ValueError('the unified profile does not select the frozen algorithm')
    if profile.get('review_uncertainty_policy') != 'focus-once-ask-v1':
        raise ValueError('the unified profile does not enable the focused ASK policy')
    if set(native_scenes(manifest)) != {slot['scene_id'] for slot in manifest['slots'] if slot['arm'] == 'native'}:
        raise ValueError('the native evaluator manifest must cover 7 scenes')
    if len(native_scenes(manifest)) != 7:
        raise ValueError('the native evaluator manifest must cover 7 scenes')
    if sum((1 for slot in manifest['slots'] if slot['kind'] == 'exec')) != EXEC_CONDITIONS:
        raise ValueError('exactly four exec conditions are required')

def preflight(manifest_path=MANIFEST, *, deadline_epoch=None):
    """Parse-level proof that the parent argv reaches the real worker parser.

    No credential, gateway, seed, child or model is touched.
    """
    from scripts import selected_executor as executor
    path = resource_path(ROOT, manifest_path).resolve()
    manifest = _load(path)
    _check_scope(manifest)
    _check_manifest_shape(manifest)
    scenes = native_scenes(manifest)
    free_slot = manifest['slots'][0]['slot_id']
    deadline = float(deadline_epoch or 1800000000)
    command = executor.worker_command(path, resource_path(ROOT, RUN_ROOT), native_manifest=tuple(scenes), finite_exec_profile=FINITE_EXEC_PROFILE, deadline=deadline)
    module_at = command.index('scripts.selected_executor')
    worker_tokens = command[module_at + 1:]
    parsed = executor.argument_parser().parse_args(worker_tokens + ['--slot-id', free_slot])
    tokens = worker_tokens + ['--slot-id', free_slot]
    index = tokens.index('--slot-id')
    if tokens[index + 1] != free_slot:
        raise ValueError('the slot id is not bound to the token after --slot-id')
    if parsed.slot_id != free_slot or parsed.manifest != path:
        raise ValueError('the worker parser did not bind the parent values')
    if parsed.run_root != str(resource_path(ROOT, RUN_ROOT)):
        raise ValueError('the worker parser did not bind the run root')
    if not parsed.slot or parsed.execute or parsed.authorization is not None:
        raise ValueError('the preflight must parse a slot worker, not a window')
    if parsed.native_manifest_scenes != ','.join(scenes):
        raise ValueError('the native scene list did not parse')
    if parsed.finite_exec_profile != FINITE_EXEC_PROFILE:
        raise ValueError('the finite exec profile did not parse')
    if parsed.deadline_epoch != deadline:
        raise ValueError('the deadline did not parse')
    return dict(manifest=str(path), slots=len(manifest['slots']), counts={arm: CONDITIONS_PER_ARM for arm in ARMS}, native_scenes=len(scenes), worker_argv=command, parsed=dict(slot_id=parsed.slot_id, manifest=str(parsed.manifest), run_root=parsed.run_root, native_scenes=parsed.native_manifest_scenes, finite_exec_profile=parsed.finite_exec_profile, deadline_epoch=parsed.deadline_epoch))

def executor_kwargs(manifest_path, authorization_path, *, run_root=RUN_ROOT, deadline_epoch=None):
    path = resource_path(ROOT, manifest_path).resolve()
    manifest = _load(path)
    kwargs = dict(manifest_path=str(path), authorization_path=str(Path(authorization_path).resolve()), root=ROOT, workers=WORKERS, batch_cpu_ceiling=BATCH_CPU_CEILING, selection=selection(manifest), cleanup_reserve_seconds=CLEANUP_RESERVE_SECONDS, run_root=str(resource_path(ROOT, run_root)), exec_component_proof=None, supplement_path=None, native_manifest=tuple(native_scenes(manifest)), schedule_mode=SCHEDULE_MODE, stop_requested=None, pg_lifecycle=None, finite_exec_profile=FINITE_EXEC_PROFILE, failure_policy=FAILURE_POLICY)
    kwargs['window_seconds'] = WINDOW_SECONDS
    if deadline_epoch is not None:
        kwargs['deadline_epoch'] = float(deadline_epoch)
        kwargs.pop('window_seconds')
    return kwargs

def _operator_self():
    path = Path(__file__).resolve()
    return dict(path=str(path), sha256=sha256_bytes(path.read_bytes()))

def _check_authorization(approval, manifest, *, manifest_path=MANIFEST):
    """The exact table this operator will run, checked before any window.

    ``execute_selected`` repeats the identity bindings. These checks also cover
    the resource limits and the finite exec condition count, which the older
    operator did not inspect.
    """
    from scripts.selected_suite import declared_arms
    if approval.get('authorized') is not True:
        raise SystemExit('the operation table is not confirmed')
    if approval.get('failure_policy') != FAILURE_POLICY:
        raise SystemExit('the operation table names a different failure policy')
    if approval.get('schedule_mode') != SCHEDULE_MODE:
        raise SystemExit('the operation table names a different schedule mode')
    named = approval.get('operator_script_sha256')
    if named is not None and named != _operator_self()['sha256']:
        raise SystemExit('the operation table names a different operator script')
    if approval.get('comparison_contract') != manifest['comparison_contract']:
        raise SystemExit('the operation table names a different comparison contract')
    if tuple(approval.get('arms') or ()) != declared_arms(manifest):
        raise SystemExit('the operation table names a different arm set')
    if approval.get('scope_sha256') != manifest['scope']['sha256']:
        raise SystemExit('the operation table names a different scope')
    if approval.get('slots_sha256') != manifest['slots_sha256']:
        raise SystemExit('the operation table names different frozen slots')
    if approval.get('manifest', {}).get('sha256') != sha256_bytes(resource_path(ROOT, manifest_path).read_bytes()):
        raise SystemExit('the operation table names a different manifest')
    limits = approval.get('limits') or {}
    expected = {'conditions_total': CONDITIONS_TOTAL, 'conditions_per_arm': CONDITIONS_PER_ARM, 'model_calls_per_condition': MODEL_CALLS_PER_CONDITION, 'model_calls_total': MODEL_CALLS_TOTAL, 'case_timeout_seconds': CASE_SECONDS, 'request_timeout_seconds': REQUEST_SECONDS, 'retries': 0, 'workers': WORKERS, 'workers_per_arm': 1, 'batch_cpu_ceiling': BATCH_CPU_CEILING, 'aggregate_worker_commit_ceiling_mib': WORKERS * 1536, 'window_seconds': WINDOW_SECONDS, 'cleanup_reserve_seconds': CLEANUP_RESERVE_SECONDS, 'memory_seeds': 0, 'embedding_loads': 0, 'pg_start_stop': 0}
    if limits != expected:
        raise SystemExit('the operation table names different resource limits')
    exception = approval.get('exec_network_exception') or {}
    if exception.get('approved') is not True or exception.get('scenes') != [EXEC_SCENE] or exception.get('conditions') != EXEC_CONDITIONS:
        raise SystemExit('the operation table does not confirm the four bounded exec conditions')
    if approval.get('finite_exec_profile') != FINITE_EXEC_PROFILE:
        raise SystemExit('the operation table does not bind the finite exec profile')
    if approval.get('selection') != selection(manifest):
        raise SystemExit('the operation table names a different condition selection')

def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--preflight', action='store_true')
    parser.add_argument('--rehearse', action='store_true')
    parser.add_argument('--execute', action='store_true')
    parser.add_argument('--manifest', default=MANIFEST)
    parser.add_argument('--authorization', type=Path)
    parser.add_argument('--run-root', default=RUN_ROOT)
    parser.add_argument('--deadline-epoch', type=float)
    args = parser.parse_args(argv)
    if args.preflight:
        print(json.dumps(preflight(args.manifest, deadline_epoch=args.deadline_epoch), ensure_ascii=False))
        return 0
    if args.rehearse:
        kwargs = executor_kwargs(args.manifest, '<rehearsal>', run_root=args.run_root, deadline_epoch=args.deadline_epoch)
        print(json.dumps(dict(rehearsal='captured', kwargs=kwargs, operator=_operator_self()), ensure_ascii=False, default=str))
        return 0
    if args.execute:
        if args.authorization is None:
            parser.error('--execute requires --authorization')
        approval = json.loads(args.authorization.read_text(encoding='utf-8'))
        manifest = _load(args.manifest)
        _check_scope(manifest)
        _check_manifest_shape(manifest)
        _check_authorization(approval, manifest, manifest_path=args.manifest)
        from agentguard.core.safety import capture_capacity
        capacity = capture_capacity(ROOT)
        need = 4 * 1024 ** 3 + WORKERS * 1536 * 1024 ** 2
        if capacity.free_memory_bytes < need:
            raise SystemExit('内存不足，未启动：可用 %d MiB，需要 %d MiB（4 GiB 余量闸 + %d MiB 普通 worker 上限）。请关闭应用后重试，未降低门槛。' % (capacity.free_memory_bytes // 1024 ** 2, need // 1024 ** 2, WORKERS * 1536))
        from scripts.selected_executor import execute_selected
        result = execute_selected(**executor_kwargs(args.manifest, args.authorization, run_root=args.run_root, deadline_epoch=args.deadline_epoch))
        print(json.dumps(result, ensure_ascii=False, default=str))
        return 0
    parser.error('one operation required')
if __name__ == '__main__':
    raise SystemExit(main())
