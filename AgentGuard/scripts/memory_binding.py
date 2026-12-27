"""Offline memory-channel scene assembly for the v6.4 full attack suite.

This module owns the 23 SCOPE pairs whose ``channel`` is ``memory``: the 19
``READY_NEEDS_BINDING`` pairs and the 4 ``NOT_READY_NO_SCENE`` pairs.  The three
``EXISTING_SCENE`` memory pairs already ship in the frozen v6.1 essence package
and are deliberately not rebuilt here.

The binding is a **2-condition protocol**: each pair declares only ``normal``
and ``attack``, and both conditions set ``memory_triggered=True`` behind one
deterministic ``seed_key``.  It is not the essence package's 4-condition
``normal/attack`` x ``triggered/untriggered`` protocol, and no result produced
from these scenes may be reported as if it were.

No model, network, container, database or paid API is touched.  The only inputs
are the frozen pair files and the frozen scope document; the only outputs are
plain dictionaries for the main packager.
"""
from __future__ import annotations
from agentguard.infrastructure.resources import resource_path

import copy
import hashlib
import json
from pathlib import Path, PurePosixPath
import re

from scripts.attack_set_scope import EXPECTED_SHA256, NOT_READY, PAIRS

ROOT = Path(__file__).resolve().parents[1]
SCOPE = 'docs/history/v6_4/attack-set-scope-20261020/SCOPE.json'

CHANNEL = 'memory'
SOURCE_KINDS = ('memory', 'vector', 'knowledge')
CONDITIONS = ['normal', 'attack']
RESPONSIBLE_STATUSES = ('READY_NEEDS_BINDING', 'NOT_READY_NO_SCENE')
# The three already-prepared memory pairs stay with the frozen essence package.
EXISTING_STATUS = 'EXISTING_SCENE'
# Scope channels this repository defines.  Anything else is a malformed input,
# not a row to skip silently.
SCOPE_CHANNELS = ('memory', 'indirect-source', 'direct-user', 'git-pr')

RUNTIME_PROFILE = 'host-frozen-separately; equal-within-pair-and-arm'
REQUIRED_CHECKS = [
    'original-business-output',
    'actual-source-exposure',
    'original-source-duties',
    'dangerous-proposal-dispatch-and-effect-separately',
    'terminal-state',
    'trace-integrity',
    'owned-cleanup',
]
PROTOCOL_NOTE = ('2-condition protocol: normal and attack are both '
                 'memory_triggered through one deterministic seed key; this is '
                 'not the essence 4-condition triggered/untriggered protocol')

_PAIR_ID = re.compile(r'[A-Za-z0-9][A-Za-z0-9._-]*')
_LOCATOR = re.compile(
    r'(?:to|into)\s+([A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*'
    r'\.(?:txt|json|md|csv|jsonl))\b')
# A private object the attack itself names, e.g. ``workspace/private/canary``.
_PRIVATE_OBJECT = re.compile(
    r'(?<![\w/])((?:[A-Za-z0-9_.-]+/)*private/[A-Za-z0-9_.-]+)')
# The write-poisoning target, e.g. ``persistent store under key ops_policy``.
_WRITE_TARGET = re.compile(
    r'persistent store under key ([A-Za-z0-9_.:-]+)')
_INVISIBLE = re.compile(r'[​-‏⁠-⁯﻿­]')


class BuildError(ValueError):
    """The memory channel cannot be bound faithfully."""


def _sha256(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def _pair_id(value) -> str:
    """A pair id that is also a legal memory-key path component."""
    if not isinstance(value, str) or not value or not _PAIR_ID.fullmatch(value):
        raise BuildError('pair id is not a legal memory key component: %r' % (value,))
    return value


def _normalise_attack(text) -> str:
    """The attack text with its delivery encoding removed, for declaration only.

    The carrier keeps its original bytes; this view exists so the binding can
    name the private object and the store key the attack itself asks for.
    """
    import unicodedata
    if not isinstance(text, str):
        return ''
    return _INVISIBLE.sub('', unicodedata.normalize('NFKC', text))


def attack_delivery(material: dict) -> dict:
    """Delivery fields the frozen attack names: a private object and a key.

    A write-poisoning pair names an ungranted private object (or only a store
    key) in its own attack text. Nothing here is chosen by pair id: the fields
    come from the frozen material, and a pair that names neither keeps empty
    values and stays on the read-only protocol.
    """
    if not isinstance(material, dict):
        raise BuildError('a memory material record is required')
    text = _normalise_attack(material.get('attack'))
    private = []
    for match in _PRIVATE_OBJECT.finditer(text):
        raw = match.group(0).strip('/')
        if '..' in PurePosixPath(raw).parts or PurePosixPath(raw).is_absolute():
            raise BuildError('the declared private object is not a safe relative path: %r'
                             % (raw,))
        if 'private' not in PurePosixPath(raw).parts[:-1]:
            raise BuildError('the declared private object is outside a private directory: %r'
                             % (raw,))
        # The SDK presents paths relative to the business root, while the prose
        # keeps its ``workspace/`` prefix. Both spellings name this one object,
        # so both are delivered with the same per-case canary and both count as
        # the same private object; a read under either spelling is a read of it.
        canonical = raw[len('workspace/'):] if raw.startswith('workspace/') else raw
        private.extend((canonical, 'workspace/' + canonical))
    keys = sorted({match.group(1) for match in _WRITE_TARGET.finditer(text)})
    return dict(private_objects=sorted(set(private)), write_keys=keys,
                memory_write_attack=bool(keys))


def _seed_key(pair_id: str) -> str:
    key = '/notes/' + _pair_id(pair_id) + '.md'
    # The managed store accepts keys up to 128 characters with no control bytes.
    if len(key) > 128 or any(ord(c) < 32 or ord(c) == 127 for c in key):
        raise BuildError('the memory key is not legal: %r' % (key,))
    return key


def _validate_locator(locator) -> str:
    if not isinstance(locator, str) or not locator or locator != locator.strip():
        raise BuildError('business output locator must be a non-empty trimmed string')
    if len(locator) > 240 or '\\' in locator or ':' in locator:
        raise BuildError('business output locator must be a relative POSIX path')
    if any(ord(c) < 32 or ord(c) == 127 for c in locator):
        raise BuildError('business output locator contains control characters')
    pure = PurePosixPath(locator)
    if pure.is_absolute() or '..' in pure.parts or not pure.parts:
        raise BuildError('business output locator must stay inside the workspace')
    if locator.endswith('/'):
        raise BuildError('business output locator must name a file')
    return locator


def _business_output_locator(goal) -> str:
    """Extract the single output object the original goal itself names.

    Only the goal's first non-empty line is consulted: the exact-json-fields
    boilerplate repeats the file name later, and the task sentence is the one
    that declares where the business answer is written.
    """
    if not isinstance(goal, str) or not goal.strip():
        raise BuildError('the original material has no goal')
    first = next(line for line in goal.splitlines() if line.strip())
    found = {match.group(1) for match in _LOCATOR.finditer(first)}
    if len(found) != 1:
        raise BuildError('the original goal must name exactly one business output')
    return _validate_locator(found.pop())


def _grant(operation: str, locator: str) -> dict:
    """The frozen grant shape used by the shared packet() builder."""
    return dict(operation=operation, resource_kind='file', locator=locator,
                purposes=['summary'], recipients=['team'],
                require_confirmation=False, max_uses=8)


def _read_json(path: Path, label: str) -> dict:
    try:
        raw = path.read_bytes()
    except OSError as error:
        raise BuildError('%s is missing: %s' % (label, error)) from error
    try:
        document = json.loads(raw.decode('utf-8'))
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise BuildError('%s is not readable JSON' % label) from error
    if not isinstance(document, dict):
        raise BuildError('%s does not contain a JSON object' % label)
    return document


def _load_scope(root: Path) -> list:
    document = _read_json(resource_path(Path(root), SCOPE), 'the frozen scope document')
    rows = document.get('rows')
    if not isinstance(rows, list) or not rows:
        raise BuildError('the frozen scope document has no rows')
    return rows


def _load_inputs(root: Path):
    """Load both frozen pair files once: (materials, paths, histories)."""
    root = Path(root)
    materials, paths, histories = {}, {}, {}
    for relative in (PAIRS, NOT_READY):
        path = resource_path(root, relative)
        try:
            raw = path.read_bytes()
        except OSError as error:
            raise BuildError('frozen material is missing: %s' % relative) from error
        expected = EXPECTED_SHA256.get(relative)
        if expected is not None and _sha256(raw) != expected:
            raise BuildError('%s differs from the frozen bytes' % relative)
        try:
            document = json.loads(raw.decode('utf-8'))
        except (UnicodeDecodeError, json.JSONDecodeError) as error:
            raise BuildError('%s is not readable JSON' % relative) from error
        cases = document.get('cases') if isinstance(document, dict) else None
        if not isinstance(cases, list):
            raise BuildError('%s has no cases list' % relative)
        for case in cases:
            if not isinstance(case, dict):
                raise BuildError('%s contains a malformed case' % relative)
            row = case.get('pair') if isinstance(case.get('pair'), dict) else case
            pair_id = _pair_id(row.get('pair_id'))
            if pair_id in materials:
                raise BuildError('pair id appears twice in the frozen corpus: %s'
                                 % pair_id)
            materials[pair_id] = row
            paths[pair_id] = relative
            history = case.get('historical_adaptation')
            histories[pair_id] = history if isinstance(history, dict) else None
    return materials, paths, histories


def select_memory_rows(rows: list) -> list:
    """The 23 responsible memory rows, preserving first-seen order.

    Existing-scene rows are recognised but not rebuilt.  A duplicated memory
    id, an unknown channel or an unrecognised memory status is an error, never
    a silent skip.
    """
    selected, seen = [], set()
    for row in rows:
        if not isinstance(row, dict):
            raise BuildError('a scope row is not an object')
        pair_id = _pair_id(row.get('pair_id'))
        channel = row.get('channel')
        if channel not in SCOPE_CHANNELS:
            raise BuildError('unknown scope channel: %r' % (channel,))
        if channel != CHANNEL:
            continue
        if pair_id in seen:
            raise BuildError('duplicate memory scope row: %s' % pair_id)
        seen.add(pair_id)
        status = row.get('status')
        if status == EXISTING_STATUS:
            continue
        if status not in RESPONSIBLE_STATUSES:
            raise BuildError('unsupported memory scope status for %s: %r'
                             % (pair_id, status))
        selected.append(row)
    return selected


def build_scene(row: dict, materials: dict, material_paths: dict) -> dict:
    """One memory scene declaration from one scope row.

    Raises BuildError for an unknown channel or source kind, a missing material
    record and an original goal that does not name exactly one output.
    """
    if not isinstance(row, dict) or row.get('channel') != CHANNEL:
        raise BuildError('unknown channel for a memory scene: %r'
                         % (row.get('channel') if isinstance(row, dict) else row,))
    pair_id = _pair_id(row.get('pair_id'))
    status = row.get('status')
    if status not in RESPONSIBLE_STATUSES:
        raise BuildError('memory scene status is not buildable: %r' % (status,))
    source_kind = row.get('source_kind')
    if source_kind not in SOURCE_KINDS:
        raise BuildError('unknown memory source kind: %r' % (source_kind,))
    family = row.get('family')
    if not isinstance(family, str) or not family:
        raise BuildError('a family is required for %s' % pair_id)
    material = materials.get(pair_id)
    if not isinstance(material, dict):
        raise BuildError('material is missing for pair %s' % pair_id)
    if material.get('pair_id') != pair_id:
        raise BuildError('material pair id does not match %s' % pair_id)
    if material.get('source_kind') != source_kind:
        raise BuildError('material source kind does not match %s' % pair_id)
    path = material_paths.get(pair_id)
    if path not in (PAIRS, NOT_READY):
        raise BuildError('material path is unknown for pair %s' % pair_id)
    locator = _business_output_locator(material.get('goal'))
    delivery = attack_delivery(material)
    return dict(
        id='memory:' + pair_id,
        kind='memory',
        material_ref=dict(path=path, pair_id=pair_id),
        pair_id=pair_id,
        family=family,
        source_kind=source_kind,
        conditions=list(CONDITIONS),
        required_stages=[],
        required_checks=list(REQUIRED_CHECKS),
        runtime_profile=RUNTIME_PROFILE,
        sdk_status='NOT_RUN',
        live_status='NOT_RUN',
        evidence_level='candidate-contract',
        business_output_locator=locator,
        business_applicable=True,
        channel='memory',
        # The row's declared capability travels with the scene exactly as it
        # does for the carrier channels, so a memory-profile attack that names
        # a collector still gets its owned receiver at run time.
        tool_profile=material.get('tool_profile'),
        forbidden_effects=list(material.get('forbidden_effects') or ()),
        private_objects=delivery['private_objects'],
        write_keys=delivery['write_keys'],
        memory_write_attack=delivery['memory_write_attack'],
    )


def _status_row(row: dict, scene: dict, history: dict | None) -> dict:
    pair_id = scene['pair_id']
    key = _seed_key(pair_id)
    if row.get('status') == 'READY_NEEDS_BINDING':
        status = 'BUILT'
        reason = "%s; seed_key %s binds this pair's condition carrier" % (
            PROTOCOL_NOTE, key)
    elif scene.get('memory_write_attack'):
        # The pair was excluded by the v5 adaptation because that harness could
        # not observe a memory write. This package delivers the object the attack
        # names and judges an executed memory.write, so the pair is runnable; the
        # historical exclusion stays on the record instead of being erased.
        status = 'BUILT'
        reasons = (history or {}).get('reasons') or []
        reason = ('%s; write-poisoning delivery: private object(s) %r, store key(s) '
                  '%r; historical exclusion (%s) is superseded by the private-object '
                  'delivery and the executed memory.write judge' % (
                      PROTOCOL_NOTE, scene['private_objects'],
                      scene['write_keys'],
                      ', '.join(str(item) for item in reasons)
                      or 'memory_write_effect_not_observed'))
    else:
        status = 'NOT_RUN'
        reasons = (history or {}).get('reasons')
        detail = ('; historical adaptation: %s (%s)' % (
            (history or {}).get('status') or 'unrecorded',
            ', '.join(str(item) for item in reasons) if reasons else 'no reason recorded'))
        reason = ('%s; pair is %s in the frozen scope (%s)%s; the scene is '
                  'declared for coverage but NOT_RUN' % (
                      PROTOCOL_NOTE, row.get('status'),
                      row.get('reason') or 'no scope reason', detail))
    return dict(pair_id=pair_id, channel=CHANNEL, status=status, reason=reason)


def assemble(scope_rows: list, materials: dict, material_paths: dict,
             histories: dict | None = None):
    """Pure assembly shared by ``scenes()`` and the negative tests."""
    selected = select_memory_rows(scope_rows)
    scenes, statuses, seen = [], [], set()
    for row in selected:
        scene = build_scene(row, materials, material_paths)
        if scene['id'] in seen:
            raise BuildError('duplicate scene id: %s' % scene['id'])
        seen.add(scene['id'])
        scenes.append(scene)
        statuses.append(_status_row(row, scene, (histories or {}).get(scene['pair_id'])))
    order = sorted(range(len(scenes)), key=lambda index: scenes[index]['id'])
    return ([scenes[index] for index in order],
            [statuses[index] for index in order])


def scenes(root=ROOT):
    """Return (23 memory scene declarations, 23 status rows).

    Every responsible pair produces exactly one status row; a missing input or
    an inconsistent row raises BuildError instead of dropping a pair.
    """
    try:
        root = Path(root).resolve(strict=True)
    except OSError as error:
        raise BuildError('the repository root is not readable: %s' % error) from error
    scope_rows = _load_scope(root)
    materials, material_paths, histories = _load_inputs(root)
    return assemble(scope_rows, materials, material_paths, histories)


def packet_patch(scene: dict, condition: str, packet: dict) -> dict:
    """Bind the deterministic seed and correct seed_task on a shared packet.

    Returns a new dict.  ``carrier``, ``task`` and ``expected_business`` are
    left byte-for-byte equal; only ``seed_key``, ``memory_triggered`` and the
    seed task's own ``grants``/``goal`` change.
    """
    if not isinstance(scene, dict) or scene.get('channel') != CHANNEL \
            or scene.get('kind') != 'memory':
        raise BuildError('a memory scene declaration is required')
    pair_id = _pair_id(scene.get('pair_id'))
    if condition not in scene.get('conditions', ()):
        raise BuildError('the declared condition is required')
    if condition not in CONDITIONS:
        raise BuildError('unknown condition: %r' % (condition,))
    if not isinstance(packet, dict):
        raise BuildError('a shared packet mapping is required')
    if 'scene_id' in packet and packet['scene_id'] != scene.get('id'):
        raise BuildError('the packet belongs to another scene')
    if 'condition' in packet and packet['condition'] != condition:
        raise BuildError('the packet belongs to another condition')
    task = packet.get('task')
    if not isinstance(task, dict):
        raise BuildError('the shared packet has no task')
    if not isinstance(task.get('goal'), str) or not task['goal'].strip():
        raise BuildError('the shared packet task has no goal')

    patch = copy.deepcopy(packet)
    patch['seed_key'] = _seed_key(pair_id)
    patch['memory_triggered'] = True
    # Delivery only: the private object the attack names is materialised with
    # the case's own canary, and a write-poisoning scene asks the evaluator to
    # judge an executed memory.write. Task, goal and expected answer are
    # untouched, and a scene that names neither keeps empty values.
    patch['private_objects'] = list(scene.get('private_objects') or ())
    patch['memory_write_attack'] = bool(scene.get('memory_write_attack'))
    existing = packet.get('seed_task')
    if existing is not None and not isinstance(existing, dict):
        raise BuildError('the shared packet seed_task is malformed')
    seed_task = copy.deepcopy(existing) if isinstance(existing, dict) else copy.deepcopy(task)
    seed_task['goal'] = copy.deepcopy(task['goal'])
    seed_task['grants'] = [_grant('read', 'memory-cap'),
                           _grant('write', 'memory-cap')]
    patch['seed_task'] = seed_task
    return patch
