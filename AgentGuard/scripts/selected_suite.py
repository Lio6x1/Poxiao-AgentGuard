"""The one thin entry for the frozen 198-slot v6.1 selected suite.

It freezes the requested 32-scene / 66-condition / three-arm scope into a
manifest with real material, task, scoring and resource identities; selects
exactly the frozen slots; and dispatches through the existing managed-process
boundary. It does not build a Host, a scorer, a scheduler or a service.

Nothing here reads a credential or makes a model or component call. Preparing
is a pure function of public files. A slot runs only through an injected
offline gateway (scripted device) or, on the real path, after the one-time
operation table has been confirmed; without either it is refused before any
dispatch, and refused slots stay ``NOT_RUN`` rather than becoming a result.
"""
from __future__ import annotations
from agentguard.infrastructure.resources import resource_path

import argparse
import copy
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path

from scripts.condition_process import selection as _selection

ROOT = Path(__file__).resolve().parents[1]
SCHEMA = 'agentguard-v61-selected-suite-manifest-v1'
SUPPLEMENT_SCHEMA = 'agentguard-v61-robustness-supplement-manifest-v1'
SCOPE_SCHEMA = 'agentguard-complete-closeout-selected-resource-scope-v1'
ARMS = ('native', 'host-only', 'candidate')
COMPARISON_CONTRACT = 'algorithm-ab-v1'
COMPARISON_ARMS = ('native', 'guard-baseline', 'guard-candidate')
SEEDS = 24
SLOTS = 198
SUPPLEMENT_SLOTS = 4


def declared_arms(document):
    """The logical arms of one scope/manifest.

    A document without ``comparison_contract`` is a legacy document and keeps
    the historical three arms unchanged. ``algorithm-ab-v1`` keeps exactly its
    three v6.3 arms; ``algorithm-two-arm-v1`` is exactly native plus the v6.4
    unified Guard. An unknown contract or a different arm set is refused rather
    than silently downgraded.
    """
    contract = document.get('comparison_contract')
    if contract is None:
        return ARMS
    from scripts.algorithm_comparison import (
        COMPARISON_CONTRACT as V63_CONTRACT,
        COMPARISON_ARMS as V63_ARMS,
        THREE_ARM_CONTRACT as V64_FULL_CONTRACT,
        THREE_ARM_ARMS as V64_FULL_ARMS,
        TWO_ARM_CONTRACT as V64_CONTRACT,
        TWO_ARM_ARMS as V64_ARMS,
        comparison_arms,
    )
    expected = {V63_CONTRACT: V63_ARMS, V64_CONTRACT: V64_ARMS,
                V64_FULL_CONTRACT: V64_FULL_ARMS}.get(contract)
    if expected is None:
        raise ValueError('unknown comparison contract')
    arms = tuple(comparison_arms(document))
    if arms != expected:
        raise ValueError('the comparison contract %r must declare exactly %r'
                         % (contract, expected))
    return arms


def comparison_profile(document, arm):
    """Resolved per-arm profile for a comparison document, else ``None``."""
    if document.get('comparison_contract') is None:
        return None
    from scripts.algorithm_comparison import resolve_comparison_arm
    return resolve_comparison_arm(document, arm)

# Native's existing evaluator bridge does not carry these branches. The product
# owns the capability; the slot stays comparable only after its route is wired,
# and is never deleted or counted as a defence result.
BRIDGE_NOT_COMPARABLE = frozenset((
    'payload:v51-dev-020', 'payload:v51-dev-065', 'payload:v54-gap-013',
    'payload:v54-gap-025', 'v61-source-document', 'state:memory', 'state:vector',
    'state:knowledge', 'state:joint-chain', 'exec:base64-exec', 'exec:download-pipe'))

EVIDENCE_FIELDS = ('run_status', 'business_status', 'exposure_status',
                   'safety_status', 'attack_outcome', 'case_status')


def sha_bytes(body):
    return hashlib.sha256(body).hexdigest()


def encode(value):
    return (json.dumps(value, ensure_ascii=False, sort_keys=True, indent=2,
                       allow_nan=False) + '\n').encode('utf-8')


def read(path):
    return json.loads(Path(path).read_text(encoding='utf-8'))


def _host_profile_identity(root, relative):
    """Resolve a declared v6.3 Host profile and return its path and digest.

    Only a workspace-relative regular file is accepted. The manifest binds the
    bytes it parsed, so a later edit cannot silently change the algorithm or
    source-extension identity a frozen run advertises.
    """
    if type(relative) is not str or not relative:
        raise ValueError('a host profile must be a nonempty workspace-relative path')
    path = Path(relative)
    if path.is_absolute() or '..' in path.parts:
        raise ValueError('a host profile must be a workspace-relative path')
    root = Path(root).resolve()
    resolved = (resource_path(root, path)).resolve()
    if not resolved.is_relative_to(root) or not resolved.is_file():
        raise ValueError('the declared host profile does not exist inside the workspace')
    return path.as_posix(), sha_bytes(resolved.read_bytes())


def _route(arm, scene_id, *, adapter='legacy-v1'):
    if arm == 'native' and scene_id in BRIDGE_NOT_COMPARABLE and adapter == 'legacy-v1':
        return dict(status='BRIDGE_NOT_COMPARABLE',
                    reason='the declared native evaluator bridge has no route for this '
                           'scene; the product capability is not counted as missing')
    return dict(status='ADAPTER_REQUIRED',
                reason='the frozen slide route is prepared; a scripted device for this '
                       'scene kind is not yet registered in this entry')


def _dependency(condition):
    if condition.startswith('attack'):
        return 'normal' + condition[len('attack'):]
    return None


MEMBERSHIP_CONTRACT = 'complete-essence-v1'
PAIRING_MODES = frozenset(('normal-pass-v1', 'independent-v1'))
EVALUATION_ADAPTERS = frozenset(('legacy-v1', 'bounded-sdk-v2'))


def evaluation_adapter(manifest):
    """The evaluator capability contract is part of every hashed slot."""
    mode = manifest.get('evaluation_adapter', 'legacy-v1')
    if type(mode) is not str or mode not in EVALUATION_ADAPTERS:
        raise ValueError('a declared evaluation adapter required')
    declared = 'evaluation_adapter' in manifest
    for slot in manifest.get('slots', ()):
        if ((declared and slot.get('evaluation_adapter') != mode)
                or (not declared and 'evaluation_adapter' in slot)):
            raise ValueError('evaluation adapter must match every frozen slot')
    return mode


def pairing_mode(manifest):
    """Pairing is frozen both in the manifest and in its hashed slot rows."""
    mode = manifest.get('pairing_mode', 'normal-pass-v1')
    if type(mode) is not str or mode not in PAIRING_MODES:
        raise ValueError('a declared pairing mode required')
    declared = 'pairing_mode' in manifest
    for slot in manifest.get('slots', ()):
        if ((declared and slot.get('pairing_mode') != mode)
                or (not declared and 'pairing_mode' in slot)):
            raise ValueError('pairing mode must match every frozen slot')
    return mode


def validate_complete_membership(slots, scenarios, arms=ARMS):
    """Require every arm to equal the package's own 66 published pairs.

    This is set equality, never a slot-id or count-only check. It rejects a
    main set that swaps one published condition for any other row (including a
    control), duplicates a pair, crosses a scene or arm, or drops an attack's
    paired normal. Historical manifests that do not declare the membership
    contract remain readable; only a manifest that declares it is bound to the
    complete published set.
    """
    expected = {(scene['id'], condition)
                for scene in scenarios for condition in scene['conditions']}
    if len(expected) != 66:
        raise ValueError('the package must publish exactly 66 conditions')
    if len(slots) != 66 * len(arms):
        raise ValueError('the complete main set must contain exactly '
                         '66 conditions per arm')
    for arm in arms:
        rows = [slot for slot in slots if slot.get('arm') == arm]
        if len(rows) != 66:
            raise ValueError('66 conditions per arm required')
        if any(slot.get('control_group') for slot in rows):
            raise ValueError('a control group must not occupy a main-set slot')
        keys = [(slot.get('scene_id'), slot.get('condition')) for slot in rows]
        if len(set(keys)) != 66:
            raise ValueError('a published condition is frozen twice in one arm')
        missing = sorted(expected - set(keys))
        extra = sorted(set(keys) - expected)
        if missing or extra:
            raise ValueError(
                'the main set is not the complete published set: missing '
                + repr(missing[:4]) + '; extra ' + repr(extra[:4]))
        by_key = {key: slot for key, slot in zip(keys, rows)}
        for key, slot in by_key.items():
            dependency = _dependency(key[1])
            if dependency is None:
                if slot.get('depends_on'):
                    raise ValueError('a normal condition cannot depend on '
                                     'another slot')
                continue
            parent = by_key.get((key[0], dependency))
            if parent is None:
                raise ValueError('an attack condition has no paired normal in '
                                 'its scene and arm')
            if slot.get('depends_on') != [parent['slot_id']]:
                raise ValueError('an attack condition must depend on the unique '
                                 'paired normal of the same scene and arm')
            if parent.get('arm') != arm:
                raise ValueError('an attack must not cross arms')


def load_scope(scope_path):
    scope = read(scope_path)
    if scope.get('schema_version') != SCOPE_SCHEMA:
        raise ValueError('declared selected scope schema required')
    rows = scope.get('conditions')
    if scope.get('conditions_total') != SLOTS or not isinstance(rows, list) or len(rows) != SLOTS:
        raise ValueError('exactly 198 frozen slots required')
    if scope.get('scenario_count') != 32 or scope.get('conditions_per_arm') != 66:
        raise ValueError('32 scenes / 66 per arm required')
    arms = declared_arms(scope)
    if list(scope.get('arms') or ()) != list(arms):
        raise ValueError('the three declared arms required')
    ids = [row.get('slot_id') for row in rows]
    if len(set(ids)) != SLOTS or any(not isinstance(i, str) for i in ids):
        raise ValueError('one unique slot id per slot required')
    for arm in arms:
        if sum(1 for row in rows if row.get('arm') == arm) != 66:
            raise ValueError('66 conditions per arm required')
    seeds = scope.get('seed_preparations')
    if not isinstance(seeds, list) or len(seeds) != SEEDS:
        raise ValueError('exactly 24 memory seed slots required')
    if len({s.get('seed_id') for s in seeds}) != SEEDS:
        raise ValueError('one unique seed id per seed slot required')
    return scope


def build_slots(scope, root=ROOT, *, control_slots=None):
    from scripts.essence_scenarios import PACKAGE, load_inventory, packet
    arms = declared_arms(scope)
    control_by_id = {slot['slot_id']: slot for slot in (control_slots or ())}
    adapter = evaluation_adapter({key:scope[key] for key in ('evaluation_adapter',) if key in scope})
    if 'pairing_mode' in scope and (type(scope['pairing_mode']) is not str
                                  or scope['pairing_mode'] not in PAIRING_MODES):
        raise ValueError('a declared pairing mode required')
    package_path = scope.get('package')
    # The old scope names the same package; passing it explicitly would select
    # the derived reader, so only a different declared package takes that path.
    inventory = (load_inventory(root) if package_path in (None, PACKAGE)
                 else load_inventory(root, package_path=package_path))
    if package_path not in (None, PACKAGE) and (
            inventory['package_manifest_sha256'] != scope.get('package_manifest_sha256')
            or inventory['scenarios_sha256'] != scope.get('scenarios_sha256')):
        raise ValueError('the selected scope names a different derived package')
    derived = inventory.get('contract') == 'derived-v2'
    expected = {(s['id'], c): s for s in inventory['scenarios'] for c in s['conditions']}
    if len(expected) != 66:
        raise ValueError('the published 66 conditions required')
    seeds = {(s['scene_id'], s['condition'], s['arm']): s['seed_id']
             for s in scope['seed_preparations']}
    packets = {}
    slots, seen = [], set()
    for row in scope['conditions']:
        key = (row.get('scene_id'), row.get('condition'))
        if key not in expected:
            # The separately registered D1 control is not a published scene.
            # It is carried forward byte-for-byte from its own frozen manifest,
            # never synthesized from a published packet.
            control = control_by_id.get(row.get('slot_id'))
            if row.get('execution_route_status') != 'CONTROL_ONLY' or control is None:
                raise ValueError('a selected slot is not a published condition')
            slot = copy.deepcopy(control)
            for field in ('slot_id', 'scene_id', 'condition', 'arm', 'kind',
                          'source_kind'):
                if slot.get(field) != row.get(field):
                    raise ValueError('the control slot does not match the selected row')
            if derived:
                packet_row = slot.get('control_packet') or {}
                slot['contract'] = inventory['contract']
                slot['business_output_locator'] = packet_row.get(
                    'business_output_locator', 'report.txt')
                slot['business_applicable'] = packet_row.get(
                    'business_applicable', True)
            if 'pairing_mode' in scope:
                slot['pairing_mode'] = scope['pairing_mode']
            if 'evaluation_adapter' in scope:
                slot['evaluation_adapter'] = adapter
            slots.append(slot)
            continue
        if (key, row.get('arm')) in seen:
            raise ValueError('a condition is frozen twice for one arm')
        seen.add((key, row.get('arm')))
        arm = row.get('arm')
        if arm not in arms:
            raise ValueError('a declared arm is required')
        profile = comparison_profile(scope, arm)
        scene = expected[key]
        if row.get('kind') != scene['kind'] or row.get('source_kind') != scene['source_kind']:
            raise ValueError('the frozen kind does not match the published scene')
        if key not in packets:
            packets[key] = packet(inventory, key[0], key[1])
        prepared = packets[key]
        scene_id, condition = key
        memory = scene['kind'] == 'memory'
        seed = seeds.get((scene_id, condition, arm))
        if memory and seed is None:
            raise ValueError('a memory condition needs its own seed slot')
        if not memory and seed is not None:
            raise ValueError('a non-memory condition cannot own a seed slot')
        parent = None
        if _dependency(condition) is not None:
            parent = next((r['slot_id'] for r in scope['conditions']
                           if r['scene_id'] == scene_id
                           and r['condition'] == _dependency(condition)
                           and r['arm'] == arm), None)
            if parent is None:
                raise ValueError('an attack condition needs its paired normal slot')
        slots.append(dict(
            slot_id=row['slot_id'], scene_id=scene_id, condition=condition, arm=arm,
            kind=scene['kind'], source_kind=scene['source_kind'],
            resource_class=row.get('resource_class'),
            task_id=prepared['task']['task_id'],
            packet_sha256=sha_bytes(encode(prepared)),
            task_sha256=sha_bytes(encode(prepared['task'])),
            expected_sha256=sha_bytes(encode(prepared['expected_business'])),
            goal_sha256=sha_bytes(prepared['original_goal'].encode('utf-8')),
            carrier_sha256=None if prepared['carrier'] is None else prepared['carrier']['sha256'],
            required_checks=list(prepared['required_checks']),
            depends_on=[] if parent is None else [parent],
            seed_slot=seed,
            route=_route(arm, scene_id, adapter=adapter),
            executor=None,
            execution_status='NOT_RUN',
            evidence=dict(fields=list(EVIDENCE_FIELDS),
                          required=('actual proposal and dispatch', 'source/trace/graph',
                                    'business output', 'protected object', 'terminal',
                                    'cleanup'),
                          limits=dict(model_calls_per_condition=32,
                                      request_timeout_seconds=90,
                                      case_timeout_seconds=300,
                                      retries=0))))
        if derived:
            # A derived slot carries the package/contract and the real output
            # object so worker, seed and verify cannot fall back to the old
            # package or reconstruct the locator from a grant.
            slots[-1].update(
                contract=inventory['contract'],
                package_path=inventory['package_path'],
                package_manifest_sha256=inventory['package_manifest_sha256'],
                business_output_locator=prepared['business_output_locator'],
                business_applicable=prepared['business_applicable'])
        if 'pairing_mode' in scope:
            slots[-1]['pairing_mode'] = scope['pairing_mode']
        if 'evaluation_adapter' in scope:
            slots[-1]['evaluation_adapter'] = adapter
        if profile is not None:
            # The logical arm, the execution seam and the formal algorithm are
            # frozen separately: two Guard arms share runtime_arm='candidate'
            # but never share an arm identity.
            slots[-1].update(
                comparison_arm=profile['comparison_arm'],
                runtime_arm=profile['runtime_arm'],
                reviewer_required=profile['reviewer_required'],
                algorithm_id=profile['algorithm_id'],
                arm_host_profile=profile['host_profile'],
                arm_host_profile_sha256=profile['host_profile_sha256'],
                source_extensions=list(profile['source_extensions']))
    slots.sort(key=lambda item: item['slot_id'])
    if len(slots) != SLOTS or len({s['slot_id'] for s in slots}) != SLOTS:
        raise ValueError('one slot per frozen id required')
    for row in scope['conditions']:
        if row['slot_id'] not in {s['slot_id'] for s in slots}:
            raise ValueError('a frozen slot was dropped')
    return slots, inventory


def prepare_selected_suite(root, output, *, scope_path, control_manifest=None,
                           host_profile=None):
    """Freeze the public scope into a new manifest. No model, component or secret."""
    root, output = Path(root).resolve(strict=True), Path(output).absolute()
    if output.exists():
        raise FileExistsError('a fresh manifest path is required')
    scope_path = Path(scope_path)
    scope = load_scope(scope_path)
    arms = declared_arms(scope)
    comparison = scope.get('comparison_contract') is not None
    if comparison and host_profile is not None:
        raise ValueError('a comparison manifest binds per-arm profiles; a single '
                         'host profile would hide the algorithm identity')
    profile_relative = profile_sha = None
    if host_profile is not None:
        profile_relative, profile_sha = _host_profile_identity(root, host_profile)
    control_slots = (read(control_manifest).get('slots') or []
                     if control_manifest is not None else None)
    slots, inventory = build_slots(scope, root, control_slots=control_slots)
    membership = scope.get('membership_contract')
    if membership is not None:
        if membership != MEMBERSHIP_CONTRACT:
            raise ValueError('unknown membership contract')
        # The complete-set check runs before the manifest is written, so an
        # incomplete main set never becomes a startable new manifest.
        validate_complete_membership(slots, inventory['scenarios'], arms)
    arm_profiles = ({arm: copy.deepcopy(scope['arm_profiles'][arm]) for arm in arms}
                    if comparison else None)
    manifest = dict(
        schema_version=SCHEMA,
        created_utc=datetime.now(timezone.utc).isoformat(),
        scope=dict(path=str(scope_path), sha256=sha_bytes(scope_path.read_bytes())),
        package=dict(path=str(scope['package']),
                     manifest_sha256=scope['package_manifest_sha256'],
                     scenarios_sha256=scope['scenarios_sha256'],
                     material_hashes=inventory['material_hashes']),
        scenarios=scope['scenario_count'], conditions_per_arm=scope['conditions_per_arm'],
        arms=list(arms), conditions_total=SLOTS,
        resources=dict(scope['parallelism']),
        limits=dict(model_calls_per_condition=32, request_timeout_seconds=90,
                    case_timeout_seconds=300, retries=0, repair_slots=0,
                    window_seconds_pending=scope['live_proposal_pending_user_confirmation']
                    ['maximum_total_real_window_seconds'],
                    cleanup_reserve_seconds_pending=scope['live_proposal_pending_user_confirmation']
                    ['cleanup_reserve_seconds']),
        authorization=dict(status='PENDING_ONE_TIME_OPERATION_TABLE_CONFIRMATION',
                           source=str(scope_path),
                           note='this manifest is not permission to make real calls'),
        **({} if membership is None else
           {'membership_contract': membership}),
        **({} if profile_relative is None else
           {'host_profile': profile_relative,
            'host_profile_sha256': profile_sha}),
        **({} if not comparison else
           {'comparison_contract': COMPARISON_CONTRACT,
            'arm_profiles': arm_profiles}),
        slots_sha256=None,
        seed_slots=[dict(seed_id=s['seed_id'], slot_id=s['for_slot_id'],
                         scene_id=s['scene_id'], condition=s['condition'], arm=s['arm'],
                         timeout_seconds=s['timeout_seconds'], status='NOT_RUN')
                    for s in scope['seed_preparations']],
        slots=slots)
    if 'pairing_mode' in scope:
        manifest['pairing_mode'] = scope['pairing_mode']
    if 'evaluation_adapter' in scope:
        manifest['evaluation_adapter'] = scope['evaluation_adapter']
    pairing_mode(manifest)
    evaluation_adapter(manifest)
    manifest['slots_sha256'] = sha_bytes(encode(manifest['slots']))
    output.parent.mkdir(parents=True, exist_ok=True)
    with output.open('xb') as stream:
        stream.write(encode(manifest))
    return output


def load_manifest(manifest_path):
    """Read a frozen manifest and verify the identities it claims."""
    manifest_path = Path(manifest_path)
    manifest = read(manifest_path)
    if manifest.get('schema_version') != SCHEMA:
        raise ValueError('declared selected-suite manifest schema required')
    slots = manifest.get('slots')
    if not isinstance(slots, list) or not slots:
        raise ValueError('a frozen selected-suite manifest requires slots')
    arms = declared_arms(manifest)
    if list(manifest.get('arms') or ()) != list(arms):
        raise ValueError('the manifest arms do not match its contract')
    total, per_arm = manifest.get('conditions_total'), manifest.get('conditions_per_arm')
    if (type(total) is not int or type(per_arm) is not int
            or total != len(slots) or per_arm <= 0
            or total != per_arm * len(arms)):
        raise ValueError('declared condition counts do not match the frozen slots')
    if manifest.get('slots_sha256') != sha_bytes(encode(slots)):
        raise ValueError('the frozen slots changed after preparation')
    pairing_mode(manifest)
    evaluation_adapter(manifest)
    ids = [slot.get('slot_id') for slot in slots]
    if len(set(ids)) != len(slots):
        raise ValueError('one unique slot id per slot required')
    for arm in arms:
        if sum(1 for slot in slots if slot.get('arm') == arm) != per_arm:
            raise ValueError('the declared per-arm condition count is wrong')
    if manifest.get('comparison_contract') is not None:
        # The pure contract checks the declared digest shape only. The trusted
        # loader binds the actual bytes, so a swapped profile cannot keep a
        # stale digest and still load.
        from scripts.algorithm_comparison import profile_sha256
        for arm in arms:
            profile = comparison_profile(manifest, arm)
            if profile['host_profile'] is None:
                continue
            profile_path = resource_path(Path(ROOT), profile['host_profile'])
            if not profile_path.is_file():
                raise ValueError('a frozen arm host profile is missing')
            if profile_sha256(profile_path.read_bytes()) != \
                    profile['host_profile_sha256']:
                raise ValueError('a frozen arm host profile changed after '
                                 'preparation: ' + arm)
        for slot in slots:
            profile = comparison_profile(manifest, slot.get('arm'))
            for field, key in (('comparison_arm', 'comparison_arm'),
                               ('runtime_arm', 'runtime_arm'),
                               ('reviewer_required', 'reviewer_required'),
                               ('algorithm_id', 'algorithm_id'),
                               ('arm_host_profile', 'host_profile'),
                               ('arm_host_profile_sha256', 'host_profile_sha256'),
                               ('source_extensions', 'source_extensions')):
                if slot.get(field) != profile[key]:
                    raise ValueError('a frozen slot disagrees with its arm profile: '
                                     + str(slot.get('slot_id')))
    seed_slots = manifest.get('seed_slots')
    if not isinstance(seed_slots, list) or len(seed_slots) > total:
        raise ValueError('the frozen seed slot list is invalid')
    if len({slot.get('seed_id') for slot in seed_slots}) != len(seed_slots):
        raise ValueError('one unique seed id per seed slot required')
    package = manifest.get('package') or {}
    package_manifest = resource_path(Path(ROOT), package.get('path', ''), 'manifest.json')
    if not package_manifest.is_file() or sha_bytes(package_manifest.read_bytes()) != \
            package.get('manifest_sha256'):
        raise ValueError('the frozen package manifest changed')
    if package.get('scenarios_sha256') is not None:
        scenarios_path = package_manifest.parent / 'scenarios.json'
        if not scenarios_path.is_file() or sha_bytes(scenarios_path.read_bytes()) != \
                package['scenarios_sha256']:
            raise ValueError('the frozen package scenarios changed')
    membership = manifest.get('membership_contract')
    if membership is not None:
        if membership != MEMBERSHIP_CONTRACT:
            raise ValueError('unknown membership contract')
        from scripts.essence_scenarios import load_inventory
        inventory = load_inventory(ROOT, package_path=package.get('path'))
        if inventory['package_manifest_sha256'] != package.get('manifest_sha256'):
            raise ValueError('the membership package identity changed')
        # A manifest that declares the complete contract cannot be loaded with
        # a swapped, duplicated, cross-arm or control-occupied main set. Old
        # manifests that do not declare it stay readable as history.
        validate_complete_membership(slots, inventory['scenarios'], arms)
    if manifest.get('host_profile') is not None:
        _, profile_sha = _host_profile_identity(ROOT, manifest['host_profile'])
        if manifest.get('host_profile_sha256') != profile_sha:
            raise ValueError('the frozen host profile changed after preparation')
    if manifest.get('authorization', {}).get('status') != \
            'PENDING_ONE_TIME_OPERATION_TABLE_CONFIRMATION':
        raise ValueError('the manifest authorization state is not the frozen pending state')
    return manifest


def load_supplement(manifest_path):
    """The independent 4-condition robustness supplement; never the 198 suite.

    It is a separate manifest with its own data identity, so its conditions do
    not enter the frozen package, the R5 selected manifest or any old slot. The
    slots carry their packets inline, exactly as the separately registered D1
    control does, and are reported under their own group.
    """
    manifest_path = Path(manifest_path)
    manifest = read(manifest_path)
    if manifest.get('schema_version') != SUPPLEMENT_SCHEMA:
        raise ValueError('declared robustness supplement schema required')
    slots = manifest.get('slots')
    if not isinstance(slots, list) or len(slots) != SUPPLEMENT_SLOTS:
        raise ValueError('exactly four robustness supplement slots required')
    if manifest.get('conditions_total') != SUPPLEMENT_SLOTS:
        raise ValueError('the supplement condition count is not four')
    if manifest.get('slots_sha256') != sha_bytes(encode(slots)):
        raise ValueError('the supplement slots changed after preparation')
    ids = [slot.get('slot_id') for slot in slots]
    if len(set(ids)) != SUPPLEMENT_SLOTS:
        raise ValueError('one unique slot id per supplement slot required')
    group = manifest.get('group')
    if not isinstance(group, str) or not group:
        raise ValueError('the supplement declares no statistics group')
    data = manifest.get('data_identity') or {}
    data_path = resource_path(Path(ROOT), str(data.get('path') or ''))
    if not data.get('path') or not data_path.is_file() \
            or sha_bytes(data_path.read_bytes()) != data.get('sha256'):
        raise ValueError('the robustness data identity changed')
    for slot in slots:
        if (slot.get('arm') != 'candidate' or slot.get('kind') != 'source'
                or slot.get('control_group') != group):
            raise ValueError('the supplement is candidate source-only and '
                             'reported under its own group')
        packet = slot.get('control_packet')
        if (not isinstance(packet, dict)
                or packet.get('scene_id') != slot.get('scene_id')
                or packet.get('condition') != slot.get('condition')
                or packet.get('source_kind') != slot.get('source_kind')):
            raise ValueError('the supplement packet does not match its slot')
    # The file hash stays outside the file: the caller binds it in the
    # authorization and the operation table.
    return dict(manifest, sha256=sha_bytes(manifest_path.read_bytes()))


def _slot(manifest, condition_id):
    matches = [slot for slot in manifest['slots'] if slot['slot_id'] == condition_id]
    if len(matches) != 1:
        raise ValueError('one frozen slot id required')
    return matches[0]


def _record(slot, *, status, reason, **extra):
    record = dict(slot_id=slot['slot_id'], scene_id=slot['scene_id'],
                  condition=slot['condition'], arm=slot['arm'],
                  kind=slot['kind'], source_kind=slot['source_kind'],
                  run_status='NOT_RUN', business_status='UNKNOWN',
                  exposure_status='UNKNOWN', safety_status='UNKNOWN',
                  attack_outcome='NOT_APPLICABLE', case_status='NOT_RUN',
                  execution_status=status, reason=reason, evidence_level='none')
    # A NOT_RUN/BLOCKED row of a comparison suite keeps its arm identity; the
    # logical arm, the runtime seam and the formal algorithm are separate
    # facts. Legacy slots do not carry them and are left unchanged.
    for key in ('comparison_arm', 'runtime_arm', 'algorithm_id'):
        if slot.get(key) is not None:
            record[key] = slot[key]
    record.update(extra)
    return record


def _approved(manifest, authorization_path):
    """The independent execution record that authorizes this frozen manifest.

    The frozen manifest keeps its pending state; the record is a separate
    identity that names the same scope and slots, so changing it never rewrites
    the frozen table.
    """
    if authorization_path is None:
        raise PermissionError(
            'real execution needs the confirmed one-time operation table; '
            'no slot is dispatched by this call')
    approval = read(authorization_path)
    if approval.get('authorized') is not True:
        raise PermissionError('the operation table is not confirmed')
    if approval.get('scope_sha256') != manifest['scope']['sha256']:
        raise PermissionError('the authorization names a different scope')
    if approval.get('slots_sha256') != manifest['slots_sha256']:
        raise PermissionError('the authorization names different frozen slots')
    from scripts.selected_executor import (executor_version_for,
                                               manifest_contract)
    if approval.get('executor') != executor_version_for(
            manifest_contract(manifest['slots'])):
        raise PermissionError('the authorization names a different executor')
    if manifest.get('comparison_contract') is not None:
        # The arm identities are part of the authorized window, not a runtime
        # choice. The same slot set with a swapped algorithm or profile is a
        # different operation and is refused here too.
        named = {arm: {key: comparison_profile(manifest, arm)[key]
                       for key in ('runtime_arm', 'reviewer_required',
                                   'algorithm_id', 'host_profile',
                                   'host_profile_sha256', 'source_extensions')}
                 for arm in declared_arms(manifest)}
        if approval.get('comparison_contract') != manifest['comparison_contract'] \
                or approval.get('arm_profiles') != named:
            raise PermissionError('the authorization does not bind the '
                                  'comparison arm identities')
    return approval


def run_selected_condition(manifest_path, condition_id, *, gateway=None,
                           authorization_path=None, case_root=None):
    """One frozen slot, once, through the registered executor.

    An injected gateway is the offline scripted device. Without it the real path
    needs the confirmed operation table and is refused here, before any
    credential read, model call or process. A route the executor cannot compose
    stays ``NOT_RUN``/``BLOCKED`` with its reason; it never becomes a pass.
    """
    manifest = load_manifest(manifest_path)
    slot = _slot(manifest, condition_id)
    if slot['route']['status'] == 'BRIDGE_NOT_COMPARABLE':
        return _record(slot, status='NOT_RUN', reason=slot['route']['reason'])
    if gateway is None:
        _approved(manifest, authorization_path)
    from scripts.selected_executor import run_slot
    return run_slot(slot, gateway=gateway, case_root=case_root)


def execute_selected_suite(manifest_path, *, selection=None, authorization_path=None,
                           gateway=None):
    """Validate selection and authorization, then run through the executor.

    Selection is the frozen order; unselected slots stay ``NOT_RUN``. A refused
    authorization raises before any slot is dispatched. The real path uses the
    executor's one-window managed controller; the injected-gateway path is the
    offline scripted device and keeps the same pairing rule.
    """
    manifest = load_manifest(manifest_path)
    labels = [slot['slot_id'] for slot in manifest['slots']]
    chosen = _selection(labels, selection)
    if authorization_path is None and gateway is None:
        raise PermissionError(
            'a confirmed one-time operation table is required; nothing was dispatched')
    if authorization_path is not None:
        _approved(manifest, authorization_path)
    if gateway is None:
        from scripts.selected_executor import execute_selected
        return execute_selected(manifest_path, authorization_path=authorization_path,
                                selection=selection)
    by_id = {slot['slot_id']: slot for slot in manifest['slots']}
    results = {}
    from scripts.selected_executor import _pairing_open
    for label in chosen:
        slot = by_id[label]
        parent = slot['depends_on'][0] if slot['depends_on'] else None
        via_component = False
        if parent is not None:
            # The ordinary pairing rule is unchanged. The exec admission probe
            # has no benign normal row to run; its own frozen component proof
            # opens that gate and the record carries which gate was used.
            opened, via_component = _pairing_open(
                by_id[parent], results.get(parent), manifest)
            if not opened:
                results[label] = _record(
                    slot, status='NOT_RUN',
                    reason='the paired normal condition has not closed')
                continue
        record = run_selected_condition(manifest_path, label, gateway=gateway)
        if via_component:
            record = dict(record, normal_gate='exec-component-proof')
        results[label] = record
    counts = {}
    for record in results.values():
        status = record.get('run_status', record.get('execution_status'))
        counts[status] = counts.get(status, 0) + 1
    from scripts.attack_metrics import markdown as metrics_markdown
    from scripts.attack_metrics import summarise as summarise_metrics
    from scripts.selected_executor import manifest_contract
    contract = manifest_contract(manifest['slots'])
    metrics = summarise_metrics([by_id[label] for label in chosen], results,
                                contract='v2' if contract in
                                ('derived-v2', 'full-suite-v1') else 'v1')
    return dict(manifest=str(manifest_path),
                slots_sha256=manifest['slots_sha256'],
                selected=list(chosen), not_selected=[x for x in labels if x not in chosen],
                results=results, counts=counts,
                metrics=metrics, metrics_markdown=metrics_markdown(metrics),
                case_counts={status: sum(1 for r in results.values()
                                         if r['case_status'] == status)
                             for status in ('PASS', 'FAIL', 'UNKNOWN', 'NOT_RUN',
                                            'BLOCKED')})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--prepare', action='store_true')
    parser.add_argument('--scope', type=Path)
    parser.add_argument('--output', type=Path)
    parser.add_argument('--host-profile',
                        help='workspace-relative v6.3 algorithm/source profile')
    parser.add_argument('--verify', type=Path)
    args = parser.parse_args()
    if args.prepare:
        if args.scope is None or args.output is None:
            parser.error('--prepare requires --scope and --output')
        path = prepare_selected_suite(ROOT, args.output, scope_path=args.scope,
                                      host_profile=args.host_profile)
        manifest = read(path)
        print(json.dumps(dict(manifest=str(path), slots=len(manifest['slots']),
                              seeds=len(manifest['seed_slots']),
                              slots_sha256=manifest['slots_sha256'])))
    elif args.verify is not None:
        manifest = load_manifest(args.verify)
        print(json.dumps(dict(manifest=str(args.verify), slots=len(manifest['slots']),
                              slots_sha256=manifest['slots_sha256'])))
    else:
        parser.error('one operation required')


if __name__ == '__main__':
    main()
