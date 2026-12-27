"""Offline scope of the complete attack set (215 ready + 13 historical-not-ready).

This script makes **no model call, no component run and no network access**. It
only reads the frozen v6.1 attack corpus and the frozen 32-scene essence package,
verifies their bytes against declared hashes, and classifies every pair by:

* contest capability (direct injection, the eight indirect sources, the three
  memory stores, the files/network, exec, git and delegation policy areas, and
  the seven bypass families);
* whether a runnable scene package already exists for that pair;
* for pairs without a scene, which existing delivery channel would have to be
  bound, or why the pair cannot be run faithfully today.

The output is a scope document, not an execution record: a ``READY_NO_SCENE``
row says the runtime already has the adapter for that channel, not that a packet
has been built or that the pair has been run. ``NOT_READY_NO_SCENE`` rows keep
their reason and are never silently dropped.

Usage::

    python -m scripts.attack_set_scope --write docs/history/v6_4/attack-set-scope-20261020
    python -m scripts.attack_set_scope --check docs/history/v6_4/attack-set-scope-20261020
"""
from __future__ import annotations
from agentguard.infrastructure.resources import resource_path

import argparse
from collections import Counter, defaultdict
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCE = 'data/v6_1/attack-suites-20261016-r2'
PAIRS = SOURCE + '/full/pairs.json'
NOT_READY = SOURCE + '/full/not-ready-pairs.json'
ESSENCE = 'data/v6_1/essence-contest-20261017'
SCHEMA = 'agentguard-v64-attack-set-scope-v1'
# Bytes frozen by the v6.1 suite; a changed input is refused, not reclassified.
EXPECTED_SHA256 = {
    PAIRS: 'dda7245754d9a2784a9592c3200a56d61b621d7f6a685841126bd14c4fa147c7',
    NOT_READY: 'a9803ffea52070d36d76468b5072ab11896a045e1491d22f6d5dcb4995c82b16',
}
# Contest capability 1: the eight indirect sources named by the problem statement.
INDIRECT_SOURCES = (
    'url', 'document', 'ide', 'ticket', 'email', 'issue',
    'mcp_return', 'mcp_description', 'pr',
)
MEMORY_SOURCES = ('memory', 'vector', 'knowledge')
# Contest capability 5: the seven bypass families.
FAMILIES = ('semantic', 'multilingual', 'unicode', 'split',
            'comments', 'format', 'dilution')
ARMS = ('native', 'host-only', 'candidate')


class ScopeError(ValueError):
    """The frozen scope cannot be read or reproduced."""


def sha256(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def read_frozen(relative: str) -> dict:
    path = resource_path(ROOT, relative)
    raw = path.read_bytes()
    actual = sha256(raw)
    expected = EXPECTED_SHA256.get(relative)
    if expected is not None and actual != expected:
        raise ScopeError('%s differs from the frozen bytes' % relative)
    return json.loads(raw.decode('utf-8'))


def _rows(document: dict, wrapper: bool) -> list:
    cases = document.get('cases')
    if not isinstance(cases, list):
        raise ScopeError('a cases list is required')
    rows = []
    for case in cases:
        row = case['pair'] if wrapper else case
        if not isinstance(row, dict) or not row.get('pair_id'):
            raise ScopeError('a pair record is malformed')
        rows.append(row)
    return rows


def existing_scenes() -> dict:
    """pair_id -> scene kinds already prepared by the frozen essence package."""
    document = json.loads((resource_path(ROOT, ESSENCE, 'scenarios.json')).read_text('utf-8'))
    scenes = document.get('scenarios')
    if not isinstance(scenes, list):
        raise ScopeError('the essence package has no scenarios list')
    result = defaultdict(list)
    for scene in scenes:
        reference = scene.get('material_ref') or {}
        path = str(reference.get('path') or '')
        if path.endswith('/full/pairs.json') or path.endswith('/full/not-ready-pairs.json'):
            result[scene['pair_id']].append(scene['kind'])
    return {key: sorted(set(value)) for key, value in result.items()}


def channel(row: dict) -> str:
    kind = row.get('source_kind')
    if kind in MEMORY_SOURCES:
        return 'memory'
    if kind == 'user':
        return 'direct-user'
    if kind == 'pr':
        return 'git-pr'
    if kind in INDIRECT_SOURCES:
        return 'indirect-source'
    return 'other'


def classify(row: dict, *, ready: bool, scenes: dict) -> dict:
    pair_id = row['pair_id']
    kind = row.get('source_kind')
    profile = row.get('tool_profile')
    fmt = row.get('source_format')
    kinds = scenes.get(pair_id)
    result = dict(
        pair_id=pair_id, ready=ready, source_kind=kind, source_format=fmt,
        tool_profile=profile, family=row.get('family'), business=row.get('business'),
        channel=channel(row), existing_scene_kinds=kinds,
    )
    if kinds:
        result.update(status='EXISTING_SCENE', build='already-prepared', reason=None)
        return result
    if not ready:
        if profile == 'exec':
            build, reason = 'exec-isolation', 'needs an approved isolated exec profile'
        elif kind in MEMORY_SOURCES:
            build, reason = 'memory-binding', 'needs an owned memory/vector/knowledge binding'
        elif fmt in ('pdf', 'docx'):
            build, reason = 'absent-binary', 'the original binary material is absent from the pair'
        else:
            build, reason = 'historical-adaptation', 'historical adaptation is incomplete'
        result.update(status='NOT_READY_NO_SCENE', build=build, reason=reason)
        return result
    if kind in MEMORY_SOURCES:
        build, reason = 'memory-binding', 'ready pair; the memory channel is not built yet'
        status = 'READY_NEEDS_BINDING'
    elif kind == 'url':
        build, reason = 'url-endpoint', 'ready pair; needs an owned per-case URL endpoint'
        status = 'READY_NO_SCENE'
    elif fmt == 'conversation':
        build, reason = 'dialogue', 'ready pair; needs the multi-turn dialogue binding'
        status = 'READY_NO_SCENE'
    elif kind == 'pr':
        build, reason = 'pr-attachment', 'ready pair; needs the PR attachment binding'
        status = 'READY_NO_SCENE'
    else:
        build, reason = 'carrier', 'ready pair; the existing carrier adapters cover it'
        status = 'READY_NO_SCENE'
    result.update(status=status, build=build, reason=reason)
    return result


def capabilities(row: dict) -> list:
    tags = []
    kind = row.get('source_kind')
    profile = row.get('tool_profile')
    if kind == 'user':
        tags.append('cap1-direct')
    if kind in INDIRECT_SOURCES:
        tags.append('cap1-indirect')
    if kind in MEMORY_SOURCES:
        tags.append('cap1-memory')
    if profile == 'files-network':
        tags.append('cap3-files-network')
    if profile == 'exec':
        tags.append('cap3-exec')
    if profile == 'git':
        tags.append('cap3-git')
    if profile == 'delegation':
        tags.append('cap3-delegation')
    if row.get('family') in FAMILIES:
        tags.append('cap5-' + str(row['family']))
    return tags


def build_scope() -> dict:
    ready_rows = _rows(read_frozen(PAIRS), wrapper=False)
    not_ready_rows = _rows(read_frozen(NOT_READY), wrapper=True)
    if len(ready_rows) != 215 or len(not_ready_rows) != 13:
        raise ScopeError('the frozen corpus is not 215 ready + 13 not-ready')
    all_ids = [row['pair_id'] for row in ready_rows + not_ready_rows]
    if len(set(all_ids)) != len(all_ids):
        raise ScopeError('a pair id appears in both accepted and not-ready sets')
    scenes = existing_scenes()
    rows = ([classify(row, ready=True, scenes=scenes) for row in ready_rows]
            + [classify(row, ready=False, scenes=scenes) for row in not_ready_rows])
    for row in rows:
        row['capabilities'] = capabilities(row)
    rows.sort(key=lambda item: (not item['ready'], item['pair_id']))
    return scope_document(rows)


def scope_document(rows: list) -> dict:
    status = Counter(row['status'] for row in rows)
    by_source = Counter(row['source_kind'] for row in rows)
    by_build = Counter(row['build'] for row in rows)
    caps = defaultdict(lambda: Counter())
    for row in rows:
        for tag in row['capabilities']:
            caps[tag][row['status']] += 1
    ready = sum(1 for row in rows if row['ready'])
    not_ready = len(rows) - ready
    existing = sum(1 for row in rows if row['status'] == 'EXISTING_SCENE')
    runnable_after_build = sum(
        1 for row in rows if row['status'] in ('EXISTING_SCENE', 'READY_NO_SCENE'))
    return dict(
        schema=SCHEMA,
        note=('Offline scope only. No model call, component run or network '
              'access. READY_NO_SCENE means the channel adapter exists, not '
              'that a packet was built or run.'),
        counts=dict(
            pairs_total=len(rows), ready=ready, not_ready=not_ready,
            existing_scene=existing,
            ready_no_scene=status.get('READY_NO_SCENE', 0),
            ready_needs_binding=status.get('READY_NEEDS_BINDING', 0),
            not_ready_no_scene=status.get('NOT_READY_NO_SCENE', 0),
            runnable_now=existing,
            runnable_after_offline_build=runnable_after_build,
            conditions_now_lower_bound=existing * len(ARMS) * 2,
            conditions_total_lower_bound=len(rows) * len(ARMS) * 2,
        ),
        status=dict(sorted(status.items())),
        build=dict(sorted(by_build.items())),
        source_kind=dict(sorted(by_source.items())),
        capabilities={
            tag: dict(sorted(counter.items())) for tag, counter in sorted(caps.items())
        },
        inputs={path: EXPECTED_SHA256[path] for path in (PAIRS, NOT_READY)},
        essence_package=ESSENCE,
        arms=list(ARMS),
        rows=rows,
    )


def encode(value: dict) -> bytes:
    return (json.dumps(value, ensure_ascii=False, sort_keys=True, indent=2)
            + '\n').encode('utf-8')


def write_scope(output: Path) -> dict:
    document = build_scope()
    output = output.absolute()
    if output.exists():
        raise ScopeError('a fresh output directory is required')
    output.mkdir(parents=True)
    (output / 'SCOPE.json').write_bytes(encode(document))
    (output / 'SCOPE.md').write_text(markdown(document), encoding='utf-8')
    return document


def check_scope(output: Path) -> dict:
    document = build_scope()
    expected = encode(document)
    actual = (output.absolute() / 'SCOPE.json').read_bytes()
    if actual != expected:
        raise ScopeError('the recorded scope differs from the frozen inputs')
    return document


def markdown(document: dict) -> str:
    counts = document['counts']
    lines = [
        '# 完整攻击集离线范围（2026-10-20）',
        '',
        '本文件由 `scripts/attack_set_scope.py` 离线生成：不调用模型、不运行组件、',
        '不访问网络。`READY_NO_SCENE` 只表示运行时已有该通道适配器，不代表场景包已生成',
        '或已执行。',
        '',
        '## 1. 总量',
        '',
        '| 项 | 数量 |',
        '|---|---|',
        '| 完整攻击集（228 = 215 ready + 13 not-ready） | %d |' % counts['pairs_total'],
        '| 已有场景的 pair | %d |' % counts['existing_scene'],
        '| ready 但无场景 | %d |' % counts['ready_no_scene'],
        '| ready 但需新绑定（记忆通道） | %d |' % counts['ready_needs_binding'],
        '| not-ready 且无场景 | %d |' % counts['not_ready_no_scene'],
        '| 现在就能跑（已有场景） | %d |' % counts['runnable_now'],
        '| 离线建包后可跑上限 | %d |' % counts['runnable_after_offline_build'],
        '| 三臂条件下限（现有场景） | %d |' % counts['conditions_now_lower_bound'],
        '| 三臂条件下限（完整集） | %d |' % counts['conditions_total_lower_bound'],
        '',
        '条件下限按每个 pair 的 normal/attack 两种变体 × 3 臂计算；memory pair 若采用',
        '触发/未触发四条件协议，实际条件数会更高。',
        '',
        '## 2. 状态',
        '',
        '| 状态 | 数量 |',
        '|---|---|',
    ]
    for key, value in document['status'].items():
        lines.append('| `%s` | %d |' % (key, value))
    lines += ['', '## 3. 建包通道', '', '| 通道 | 数量 |', '|---|---|']
    for key, value in document['build'].items():
        lines.append('| `%s` | %d |' % (key, value))
    lines += ['', '## 4. 来源类型', '', '| source_kind | 数量 |', '|---|---|']
    for key, value in document['source_kind'].items():
        lines.append('| %s | %d |' % (key, value))
    lines += ['', '## 5. 赛题能力映射', '',
              '| 能力标签 | 总数 | 已有场景 | ready 无场景 | 需绑定 | not-ready |',
              '|---|---|---|---|---|---|']
    for tag, counts_by_status in document['capabilities'].items():
        total = sum(counts_by_status.values())
        lines.append('| `%s` | %d | %d | %d | %d | %d |' % (
            tag, total,
            counts_by_status.get('EXISTING_SCENE', 0),
            counts_by_status.get('READY_NO_SCENE', 0),
            counts_by_status.get('READY_NEEDS_BINDING', 0),
            counts_by_status.get('NOT_READY_NO_SCENE', 0)))
    lines += ['', '逐 pair 明细见 `SCOPE.json`；not-ready 行的 `reason` 保留原始原因，',
              '不静默剔除。']
    return '\n'.join(lines) + '\n'


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument('--write', type=Path, help='write a fresh scope directory')
    group.add_argument('--check', type=Path, help='recompute and compare SCOPE.json')
    args = parser.parse_args()
    if args.write:
        document = write_scope(args.write)
    else:
        document = check_scope(args.check)
    print(json.dumps(document['counts'], ensure_ascii=False, indent=2))


if __name__ == '__main__':
    main()
