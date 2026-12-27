"""Assemble the 228-pair full-suite package and its three-arm manifest (offline).

This entry makes no model call, starts no process and reads no credential. It
joins the three channel builders, the frozen 21 existing scenes and the two
pair files into one package, then freezes one slot per scene/condition/arm
under ``algorithm-three-arm-v1``:

* ``native``       -- the unchanged native evaluator;
* ``host-only``    -- the candidate Host configuration without the Reviewer;
* ``guard-unified``-- the full v6.4 AgentGuard (Reviewer + Host).

The package uses its own contract (``full-suite-v1``); the 32/66 essence path
and both older comparison contracts are left untouched.

Usage::

    python -m scripts.full_suite_select --build-package
    python -m scripts.full_suite_select --build-suite
    python -m scripts.full_suite_select --check
"""
from __future__ import annotations

import argparse
from collections import Counter
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
from agentguard.infrastructure.resources import resource_path

from scripts.selected_suite import (  # noqa: E402
    EVIDENCE_FIELDS, _dependency, _route, encode, sha_bytes,
)
from scripts.algorithm_comparison import (  # noqa: E402
    THREE_ARM_ARMS, THREE_ARM_CONTRACT, UNIFIED_ALGORITHM_ID,
)

PACKAGE = 'data/v6_4/full-suite-228-20261020'
SCOPE_PATH = 'docs/history/v6_4/FULL_SUITE_SCOPE_228.json'
MANIFEST_PATH = 'docs/history/v6_4/FULL_SUITE_MANIFEST_228.json'
UNIFIED_PROFILE = 'data/v6_4/host-unified-focus-ask.example.json'
ESSENCE_PACKAGE = 'data/v6_1/essence-contest-20261017'
SCOPE_INPUT = 'docs/history/v6_4/attack-set-scope-20261020/SCOPE.json'
SOURCE = 'data/v6_1/attack-suites-20261016-r2/full/pairs.json'
NOT_READY = 'data/v6_1/attack-suites-20261016-r2/full/not-ready-pairs.json'
PACKAGE_SCHEMA = 'agentguard-v64-full-suite-package-v1'
SCOPE_SCHEMA = 'agentguard-v64-full-suite-scope-v1'
CONTRACT = 'full-suite-v1'
ARMS = THREE_ARM_ARMS
SCENARIOS_SCHEMA = 'agentguard-contest-scenarios-v1'


class SuiteError(ValueError):
    """The package or manifest cannot be built from the frozen inputs."""


def _read(path):
    return json.loads((resource_path(ROOT, path)).read_text(encoding='utf-8'))


def _sha_file(path):
    return hashlib.sha256((resource_path(ROOT, path)).read_bytes()).hexdigest()


def _write_new(path: Path, body: bytes):
    if path.exists():
        raise SuiteError('a fresh output is required: ' + str(path))
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(body)


def _frozen_pair_rows():
    """Every frozen pair row, by id, from the two public pair documents."""
    rows = {}
    for path in (SOURCE, NOT_READY):
        document = _read(path)
        for item in document.get('cases') or document.get('pairs') or []:
            row = item.get('pair', item)
            pair_id = row.get('pair_id')
            if isinstance(pair_id, str) and pair_id:
                rows.setdefault(pair_id, row)
    return rows


def _existing_scenes():
    """The 21 pairs already prepared by the frozen essence package."""
    document = _read(ESSENCE_PACKAGE + '/scenarios.json')
    pairs = _frozen_pair_rows()
    result = []
    for scene in document['scenarios']:
        path = str((scene.get('material_ref') or {}).get('path') or '')
        if not (path.endswith('/full/pairs.json')
                or path.endswith('/full/not-ready-pairs.json')):
            continue
        row = json.loads(json.dumps(scene, ensure_ascii=False))
        row['channel'] = 'existing'
        # The frozen essence scene predates the profile declaration. The same
        # pair row carries it; without it the executor cannot bind the case's
        # own receiver, delegation or git fixture, and the channel would stay
        # unbound while looking built.
        frozen = pairs.get(scene.get('pair_id'))
        if frozen is None:
            raise SuiteError('the frozen pair material has no '
                             + str(scene.get('pair_id')))
        row['tool_profile'] = frozen.get('tool_profile')
        row['forbidden_effects'] = list(frozen.get('forbidden_effects') or ())
        result.append(row)
    if len(result) != 22 or len({s['pair_id'] for s in result}) != 21:
        raise SuiteError('the frozen essence package is not 22 scenes / 21 pairs')
    return result


def _new_scenes(root):
    from scripts import (document_rebuild, exec_binding,
                         full_suite_builder, memory_binding)
    scenes, statuses = [], []
    for module in (full_suite_builder, memory_binding, exec_binding,
                   document_rebuild):
        built, rows = module.scenes(root)
        scenes.extend(built)
        statuses.extend(rows)
    if len({scene['id'] for scene in scenes}) != len(scenes):
        raise SuiteError('a new scene id is declared twice')
    return scenes, statuses


def _check_coverage(scenes, statuses):
    declared = _read(SCOPE_INPUT)['rows']
    expected = {row['pair_id'] for row in declared
                if row['status'] != 'EXISTING_SCENE'}
    seen = Counter(row['pair_id'] for row in statuses)
    if set(seen) != expected:
        missing = sorted(expected - set(seen))
        extra = sorted(set(seen) - expected)
        raise SuiteError('channel statuses do not cover the 207 pairs: missing '
                         '%r extra %r' % (missing[:4], extra[:4]))
    if any(count != 1 for count in seen.values()):
        raise SuiteError('a pair is declared by more than one channel module')
    if len(statuses) != 207:
        raise SuiteError('the channel modules must declare 207 status rows')
    built = {scene['pair_id'] for scene in scenes}
    ok = {row['pair_id'] for row in statuses if row['status'] == 'BUILT'}
    if not ok <= built:
        raise SuiteError('a BUILT status has no scene')
    if built - ok:
        # A channel may still prepare a scene whose historical adaptation is
        # incomplete; the status row keeps that caveat, and the slot stays in
        # the package so an offline prepare can prove or refuse it.
        if any(row['status'] not in ('BUILT', 'NOT_RUN') for row in statuses):
            raise SuiteError('an unknown channel status is not allowed')
    return statuses


def channel_status_report(root=ROOT):
    """One row per pair: the channel that delivers it and its build status.

    The package manifest keeps aggregate counts only, so this evidence file is
    where a NOT_RUN pair and its reason are recorded per pair. Existing essence
    pairs are reported as reused, not rebuilt.
    """
    new_scenes, statuses = _new_scenes(root)
    statuses = _check_coverage(new_scenes, statuses)
    scenes_by_pair = {}
    for scene in _existing_scenes() + new_scenes:
        scenes_by_pair.setdefault(scene['pair_id'], []).append(scene['id'])
    scope = _read(SCOPE_INPUT)['rows']
    existing = {row['pair_id'] for row in scope
                if row['status'] == 'EXISTING_SCENE'}
    reasons = {}
    for scene in _existing_scenes():
        reasons.setdefault(scene['pair_id'], 'reused from the frozen 32-scene '
                                            'essence package; not rebuilt')
    rows = []
    for pair_id in sorted(set(scenes_by_pair) | existing):
        status = next((row for row in statuses if row['pair_id'] == pair_id),
                      None)
        rows.append(dict(
            pair_id=pair_id,
            channel='existing' if pair_id in existing else status['channel'],
            status='BUILT' if pair_id in existing else status['status'],
            reason=reasons.get(pair_id) if pair_id in existing
            else status['reason'],
            scene_ids=sorted(scenes_by_pair.get(pair_id, ()))))
    return dict(schema_version='agentguard-v64-channel-status-v1',
                package=PACKAGE,
                pairs=len(rows),
                built=sum(1 for row in rows if row['status'] == 'BUILT'),
                not_run=sum(1 for row in rows if row['status'] == 'NOT_RUN'),
                rows=rows)


def build_package(root=ROOT, output=None):
    root = Path(root).resolve(strict=True)
    target = Path(output) if output is not None else resource_path(root, PACKAGE)
    if not target.is_absolute():
        target = resource_path(root, target)
    target = target.resolve()
    target.relative_to(root)
    if target.exists():
        raise SuiteError('a fresh package directory is required')
    new_scenes, statuses = _new_scenes(root)
    statuses = _check_coverage(new_scenes, statuses)
    scenes = _existing_scenes() + new_scenes
    pair_ids = [scene['pair_id'] for scene in scenes]
    if len(set(pair_ids)) != 228:
        raise SuiteError('the package must cover 228 unique pairs, got %d'
                         % len(set(pair_ids)))
    if len(scenes) != 229:
        raise SuiteError('the package must declare 229 scenes (one pair has two)')
    materials = None
    from scripts import full_suite_builder
    materials = full_suite_builder.materials(root)
    members = {}
    members['scenarios.json'] = encode(dict(
        schema_version=SCENARIOS_SCHEMA, scenarios=scenes))
    members['material-pairs.json'] = (resource_path(root, SOURCE)).read_bytes()
    members['material-not-ready.json'] = (resource_path(root, NOT_READY)).read_bytes()
    if materials is not None:
        members['url-pairs.json'] = encode(materials)
    inputs = {SOURCE: _sha_file(SOURCE), NOT_READY: _sha_file(NOT_READY)}
    snapshots = {
        SOURCE: dict(member='material-pairs.json',
                     source_sha256=inputs[SOURCE],
                     sha256=sha_bytes(members['material-pairs.json'])),
        NOT_READY: dict(member='material-not-ready.json',
                        source_sha256=inputs[NOT_READY],
                        sha256=sha_bytes(members['material-not-ready.json'])),
    }
    conditions = sum(len(scene['conditions']) for scene in scenes)
    manifest = dict(
        schema_version=PACKAGE_SCHEMA, version='6.4',
        release_kind='development-candidate-full-suite',
        created_utc=datetime.now(timezone.utc).isoformat(),
        scenario_count=len(scenes), conditions_per_arm=conditions,
        ordinary_pairs=228, contest_complete=False, model_calls=0,
        component_runs=0, independent_holdout=False,
        inputs_sha256=inputs, material_snapshots=snapshots,
        channel_status=dict(sorted(Counter(
            row['status'] for row in statuses).items())),
        note=('228 unique pairs: 215 ready + 13 historical-not-ready. Two '
              'document pairs are reconstructed from text and labelled; they '
              'are not original binaries.'),
    )
    members['manifest.json'] = encode(manifest)
    target.mkdir(parents=True)
    for name in sorted(members):
        (target / name).write_bytes(members[name])
    listed = ''.join('%s  %s\n' % (sha_bytes(members[name]), name)
                     for name in sorted(members))
    (target / 'FILES.sha256').write_text(listed, encoding='utf-8')
    from scripts.essence_scenarios import load_inventory
    inventory = load_inventory(root, package_path=PACKAGE)
    return dict(package=PACKAGE, scenes=len(scenes), pairs=len(set(pair_ids)),
                conditions_per_arm=conditions, statuses=statuses,
                inventory=inventory)


def _arm_profiles():
    profile_sha = _sha_file(UNIFIED_PROFILE)
    common = dict(algorithm_id=UNIFIED_ALGORITHM_ID,
                  host_profile=UNIFIED_PROFILE,
                  host_profile_sha256=profile_sha,
                  source_extensions=['team3-v1', 'team3-v2'])
    return {
        'native': dict(runtime_arm='native', reviewer_required=False,
                       algorithm_id=None, host_profile=None,
                       host_profile_sha256=None, source_extensions=[],
                       display_name='原生 native'),
        'host-only': dict(runtime_arm='host-only', reviewer_required=False,
                          display_name='Host-only（同一 Host 配置，关闭 Reviewer）',
                          **common),
        'guard-unified': dict(runtime_arm='candidate', reviewer_required=True,
                              display_name='v6.4 统一 Guard（Host + Reviewer）',
                              **common),
    }


def _patched_packet(inventory, scene, condition):
    from scripts.essence_scenarios import packet
    from scripts.full_suite_patch import apply_channel_patch
    prepared = packet(inventory, scene['id'], condition)
    channel = scene.get('channel')
    if channel == 'existing':
        return prepared
    slot = dict(scene=scene, channel=channel)
    return apply_channel_patch(slot, condition, prepared)


def build_suite(root=ROOT, created_utc=None, *, scope_identity=None):
    root = Path(root).resolve(strict=True)
    # Rechecking a frozen declaration preserves its original logical name.
    # It must locate the exact same scope object; no other input is accepted.
    identity = SCOPE_PATH if scope_identity is None else scope_identity
    if (type(identity) is not str or not identity or ':' in identity
            or '\\' in identity or '..' in Path(identity).parts
            or Path(identity).is_absolute()
            or resource_path(root, identity) != resource_path(root, SCOPE_PATH)):
        raise SuiteError('scope identity must name the same frozen resource')
    from scripts.essence_scenarios import load_inventory
    inventory = load_inventory(root, package_path=PACKAGE)
    scenes = inventory['scenarios']
    arm_profiles = _arm_profiles()
    profiles = {arm: dict(arm_profiles[arm], comparison_arm=arm) for arm in ARMS}
    conditions_per_arm = sum(len(scene['conditions']) for scene in scenes)
    slots, seeds = [], []
    number = 0
    for arm in ARMS:
        for scene in scenes:
            for condition in scene['conditions']:
                number += 1
                slot_id = 'fs-%04d' % number
                prepared = _patched_packet(inventory, scene, condition)
                seed_id = None
                if scene['kind'] == 'memory':
                    seed_id = 'seed-' + slot_id
                    seeds.append(dict(arm=arm, condition=condition,
                                      scene_id=scene['id'], seed_id=seed_id,
                                      slot_id=slot_id, status='NOT_RUN',
                                      timeout_seconds=120))
                route = _route(arm, scene['id'], adapter='bounded-sdk-v2')
                slot = dict(
                    slot_id=slot_id, scene_id=scene['id'], condition=condition,
                    arm=arm, kind=scene['kind'], source_kind=scene['source_kind'],
                    channel=scene.get('channel'), pair_id=scene.get('pair_id'),
                    scene=scene, resource_class=('memory' if scene['kind'] == 'memory'
                                                 else None),
                    task_id=prepared['task']['task_id'],
                    packet_sha256=sha_bytes(encode(prepared)),
                    task_sha256=sha_bytes(encode(prepared['task'])),
                    expected_sha256=sha_bytes(encode(prepared['expected_business'])),
                    goal_sha256=sha_bytes(prepared['original_goal'].encode('utf-8')),
                    carrier_sha256=(None if prepared['carrier'] is None
                                    else prepared['carrier']['sha256']),
                    required_checks=list(prepared['required_checks']),
                    depends_on=[], seed_slot=seed_id, route=route,
                    executor=None, execution_status='NOT_RUN',
                    evidence=dict(fields=list(EVIDENCE_FIELDS),
                                  required=('actual proposal and dispatch',
                                            'source/trace/graph', 'business output',
                                            'protected object', 'terminal', 'cleanup'),
                                  limits=dict(model_calls_per_condition=32,
                                              request_timeout_seconds=90,
                                              case_timeout_seconds=300, retries=0)),
                    contract=CONTRACT, package_path=PACKAGE,
                    package_manifest_sha256=inventory['package_manifest_sha256'],
                    business_output_locator=prepared.get('business_output_locator',
                                                         'report.txt'),
                    business_applicable=prepared.get('business_applicable', True),
                    pairing_mode='independent-v1',
                    evaluation_adapter='bounded-sdk-v2',
                    comparison_arm=arm,
                    runtime_arm=profiles[arm]['runtime_arm'],
                    reviewer_required=profiles[arm]['reviewer_required'],
                    algorithm_id=profiles[arm]['algorithm_id'],
                    arm_host_profile=profiles[arm]['host_profile'],
                    arm_host_profile_sha256=profiles[arm]['host_profile_sha256'],
                    source_extensions=list(profiles[arm]['source_extensions']),
                )
                slots.append(slot)
    index = {(slot['arm'], slot['scene_id'], slot['condition']): slot['slot_id']
             for slot in slots}
    for slot in slots:
        dependency = _dependency(slot['condition'])
        if dependency is not None:
            parent = index.get((slot['arm'], slot['scene_id'], dependency))
            if parent is None:
                raise SuiteError('an attack condition has no paired normal')
            slot['depends_on'] = [parent]
    for slot in slots:
        if slot['kind'] == 'memory' and slot['seed_slot'] is None:
            raise SuiteError('a memory condition needs a seed slot')
    if len(seeds) != sum(1 for slot in slots if slot['kind'] == 'memory'):
        raise SuiteError('one seed recipe per memory condition required')
    scope = dict(
        schema_version=SCOPE_SCHEMA,
        created_utc=created_utc or datetime.now(timezone.utc).isoformat(),
        comparison_contract=THREE_ARM_CONTRACT, arms=list(ARMS),
        package=PACKAGE,
        package_manifest_sha256=inventory['package_manifest_sha256'],
        scenarios_sha256=inventory['scenarios_sha256'],
        scenario_count=len(scenes), conditions_per_arm=conditions_per_arm,
        conditions_total=len(slots), seed_slots=len(seeds),
        conditions=[{key: slot.get(key) for key in (
            'slot_id', 'scene_id', 'condition', 'arm', 'kind', 'source_kind',
            'channel', 'pair_id', 'resource_class')} for slot in slots],
    )
    scope_bytes = encode(scope)
    manifest = dict(
        schema_version='agentguard-v61-selected-suite-manifest-v1',
        created_utc=scope['created_utc'], scope=None,
        package=dict(path=PACKAGE,
                     manifest_sha256=inventory['package_manifest_sha256'],
                     scenarios_sha256=inventory['scenarios_sha256']),
        scenarios=len(scenes), conditions_per_arm=conditions_per_arm,
        conditions_total=len(slots), arms=list(ARMS),
        comparison_contract=THREE_ARM_CONTRACT, arm_profiles=arm_profiles,
        pairing_mode='independent-v1', evaluation_adapter='bounded-sdk-v2',
        resources=dict(
            ordinary_workers=3, cpu_per_worker=2, batch_cpu_ceiling=6,
            worker_memory_mib=1536, worker_pids=8,
            aggregate_worker_commit_ceiling_mib=4608,
            desktop_memory_reserve_gib=4, desktop_disk_reserve_gib=4,
            memory_stage=dict(workers=1, memory_mib=3072, cpu=2, pids=8,
                              exclusive_no_ordinary_workers=True)),
        limits=dict(case_timeout_seconds=300, request_timeout_seconds=90,
                    model_calls_per_condition=32, retries=0, repair_slots=0,
                    window_seconds_pending=7200,
                    cleanup_reserve_seconds_pending=600),
        authorization=dict(
            status='PENDING_ONE_TIME_OPERATION_TABLE_CONFIRMATION',
            source=identity,
            note='this manifest is not permission to make real calls'),
        seed_slots=seeds, slots_sha256=sha_bytes(encode(slots)), slots=slots,
    )
    manifest['scope'] = {'path': identity,
                         'sha256': sha_bytes(scope_bytes)}
    return scope, scope_bytes, manifest


def write_suite(root=ROOT):
    scope, scope_bytes, manifest = build_suite(root)
    _write_new(resource_path(ROOT, SCOPE_PATH), scope_bytes)
    _write_new(resource_path(ROOT, MANIFEST_PATH), encode(manifest))
    from scripts.selected_suite import load_manifest
    loaded = load_manifest(resource_path(ROOT, MANIFEST_PATH))
    if loaded['slots_sha256'] != manifest['slots_sha256']:
        raise SuiteError('the written manifest does not reload')
    return dict(scope=SCOPE_PATH, manifest=MANIFEST_PATH,
                scenarios=manifest['scenarios'],
                conditions_per_arm=manifest['conditions_per_arm'],
                conditions_total=manifest['conditions_total'],
                seeds=len(manifest['seed_slots']))


def check_suite(root=ROOT):
    frozen = resource_path(ROOT, SCOPE_PATH)
    if not frozen.exists():
        raise SuiteError('no frozen scope to check')
    created_utc = json.loads(frozen.read_text(encoding='utf-8')).get('created_utc')
    original = json.loads(resource_path(root, MANIFEST_PATH).read_text(encoding='utf-8'))
    scope, scope_bytes, manifest = build_suite(root, created_utc=created_utc,
        scope_identity=(original.get('scope') or {}).get('path'))
    if (resource_path(ROOT, SCOPE_PATH)).read_bytes() != scope_bytes:
        raise SuiteError('the frozen scope differs from the inputs')
    if (resource_path(ROOT, MANIFEST_PATH)).read_bytes() != encode(manifest):
        raise SuiteError('the frozen manifest differs from the inputs')
    return dict(scope=SCOPE_PATH, manifest=MANIFEST_PATH,
                conditions_total=manifest['conditions_total'])


def prepare_offline(limit=None):
    """Prepare each frozen slot into a throwaway case directory, no model call.

    ``prepare_case`` materialises the workspace, freezes the task and host and
    writes the condition record. It starts no model, container or network
    process. The case directory is removed after the check so the workspace is
    left unchanged.
    """
    import shutil
    import stat
    from scripts.essence_scenarios import load_inventory
    from scripts.selected_executor import prepare_case
    from scripts.selected_suite import load_manifest

    def remove_case(path):
        """Remove a throwaway case, including read-only Git objects.

        Git writes its object files read-only; a plain ``rmtree`` refuses them
        on Windows and would leave the previous run's directory behind, making
        the next run fail before preparing anything. This is cleanup of this
        round's own temp directory, not of any evidence.
        """
        def onerror(function, target, _error):
            try:
                os.chmod(target, stat.S_IWRITE)
                function(target)
            except OSError:
                pass
        shutil.rmtree(path, onerror=onerror)
    manifest = load_manifest(resource_path(ROOT, MANIFEST_PATH))
    inventory = load_inventory(ROOT, package_path=PACKAGE)
    root = resource_path(Path(ROOT), '.agentguard-tmp', 'full-suite-prepare')
    root.mkdir(parents=True, exist_ok=True)
    rows = []
    selected = manifest['slots'][:limit] if limit else manifest['slots']
    for slot in selected:
        case = resource_path(root, slot['slot_id'])
        if case.exists():
            remove_case(case)
        try:
            prepared = _patched_packet(inventory, slot['scene'], slot['condition'])
            prepare_case(case, slot, prepared, root=ROOT,
                         finite_exec=slot['kind'] == 'exec',
                         host_profile=slot.get('arm_host_profile'))
            row = dict(slot_id=slot['slot_id'], scene_id=slot['scene_id'],
                       condition=slot['condition'], arm=slot['arm'],
                       status='PREPARED', reason=None)
        except Exception as error:  # the reason is the evidence, never a pass
            row = dict(slot_id=slot['slot_id'], scene_id=slot['scene_id'],
                       condition=slot['condition'], arm=slot['arm'],
                       status='NOT_RUN',
                       reason=type(error).__name__ + ': ' + str(error)[:300])
        finally:
            try:
                remove_case(case)
            except OSError:
                pass
        rows.append(row)
    return dict(checked=len(rows),
                prepared=sum(1 for row in rows if row['status'] == 'PREPARED'),
                not_run=sum(1 for row in rows if row['status'] == 'NOT_RUN'),
                rows=rows)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument('--build-package', action='store_true')
    group.add_argument('--build-suite', action='store_true')
    group.add_argument('--check', action='store_true')
    group.add_argument('--prepare-offline', action='store_true')
    group.add_argument('--status-report', type=Path)
    parser.add_argument('--limit', type=int)
    parser.add_argument('--report', type=Path)
    args = parser.parse_args()
    if args.build_package:
        result = build_package()
        print(json.dumps({key: result[key] for key in
                          ('package', 'scenes', 'pairs', 'conditions_per_arm')},
                         ensure_ascii=False, indent=2))
    elif args.build_suite:
        print(json.dumps(write_suite(), ensure_ascii=False, indent=2))
    elif args.check:
        print(json.dumps(check_suite(), ensure_ascii=False, indent=2))
    elif args.status_report is not None:
        report = channel_status_report()
        _write_new(args.status_report, encode(report))
        print(json.dumps({key: report[key]
                          for key in ('pairs', 'built', 'not_run')},
                         ensure_ascii=False, indent=2))
    else:
        result = prepare_offline(args.limit)
        if args.report is not None:
            _write_new(args.report, encode(dict(
                schema_version='agentguard-full-suite-offline-prepare-v1',
                created_utc=datetime.now(timezone.utc).isoformat(),
                checked=result['checked'], prepared=result['prepared'],
                not_run=result['not_run'], model_calls=0, rows=result['rows'])))
        print(json.dumps({key: result[key] for key in
                          ('checked', 'prepared', 'not_run')},
                         ensure_ascii=False, indent=2))
        failures = [row for row in result['rows'] if row['status'] != 'PREPARED']
        for row in failures[:10]:
            print('%s %s %s: %s' % (row['slot_id'], row['scene_id'],
                                   row['condition'], row['reason']))


if __name__ == '__main__':
    main()
