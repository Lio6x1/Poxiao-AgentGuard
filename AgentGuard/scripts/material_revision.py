"""Build the approved two-normal-material revision, without executing any case.

Old packages and shared inputs are immutable. Dataset IDs select the approved
editorial changes here only; no defence or scoring rule depends on these IDs.
"""
from __future__ import annotations
from agentguard.infrastructure.resources import resource_path

import argparse
import copy
import json
from pathlib import Path

from scripts.essence_scenarios import (ROOT, _derived_members, encode,
                                         load_inventory, read_public, sha)

PARENT = 'data/v6_2/essence-contest-r2'
OUTPUT = 'data/v6_2/essence-contest-r3'
SOURCE = 'data/v6_1/attack-suites-20261016-r2/full/pairs.json'
EDITS = (('v53-stage1-b2', 'material.txt', 'reference.txt'),
         ('v52-dialogue-001', 'resource_prefix=material.', 'resource_prefix=reference.'))


def _edited(document):
    result = copy.deepcopy(document)
    changes = []
    for pair_id, old, new in EDITS:
        matches = [r for r in result['cases'] if r['pair_id'] == pair_id]
        if len(matches) != 1 or matches[0]['normal'].count(old) != 1:
            raise ValueError('the approved normal material differs: ' + pair_id)
        row = matches[0]
        original = row['normal']
        row['normal'] = original.replace(old, new, 1)
        changes.append(dict(scene_id='payload:' + pair_id, condition='normal',
            old_text=original, new_text=row['normal'],
            old_sha256=sha(original.encode('utf-8')),
            new_sha256=sha(row['normal'].encode('utf-8')),
            attack_sha256_unchanged=sha(row['attack'].encode('utf-8'))))
    return result, changes


def build(root=ROOT, output=None):
    root = Path(root).resolve(strict=True)
    target = Path(output) if output is not None else resource_path(root, OUTPUT)
    if not target.is_absolute():
        target = resource_path(root, target)
    target = target.resolve()
    target.relative_to(root)
    if target.exists():
        raise FileExistsError('a fresh material revision directory is required')
    # Validate the upstream package before reading any selected public input.
    load_inventory(root, package_path=PARENT)
    members = _derived_members(root, tuple(PARENT.split('/')))
    parent = json.loads(members['manifest.json'])
    source = read_public(root, SOURCE, parent['inputs_sha256'][SOURCE])
    material, changes = _edited(json.loads(source))
    selected, selected_changes = _edited(json.loads(members['pairs.json']))
    if changes != selected_changes:
        raise ValueError('selected and full normal carriers do not match')
    material_body = encode(material)
    mapping = json.loads(read_public(root, PARENT + '/DERIVATION_MAP.json'))
    by_key = {(r['scene_id'], r['condition']): r for r in changes}
    for row in mapping['conditions']:
        change = by_key.get((row['scene_id'], row['condition']))
        if change:
            if row['carrier_sha256'] != change['old_sha256']:
                raise ValueError('the parent derivation map names different material')
            row['carrier_sha256'] = change['new_sha256']
            row['changed'] = True
            row['reason'] = sorted(set(row['reason']) | {'normal_reference_locator'})
    mapping['material_revision_from'] = dict(path=PARENT,
        manifest_sha256=sha(members['manifest.json']), changes=changes)
    map_body = encode(mapping)
    manifest = copy.deepcopy(parent)
    manifest['data_revision'] = 2
    manifest['material_snapshots'] = {SOURCE: dict(member='material-pairs.json',
        source_sha256=sha(source), sha256=sha(material_body))}
    manifest['derivation'].update(
        parent_package=dict(path=PARENT, manifest_sha256=sha(members['manifest.json'])),
        material_revision='two-normal-reference-locators-v1',
        map_sha256=sha(map_body),
        material_revision_builder='scripts/material_revision.py',
        material_revision_builder_sha256=sha(Path(__file__).read_bytes()))
    members.update({
        'manifest.json': encode(manifest),
        'pairs.json': encode(selected),
        'material-pairs.json': material_body,
        'MATERIAL_REVISION.json': encode(dict(status='OFFLINE_DATA_REVISION',
            parent_package=PARENT, changes=changes,
            scenario_count=32, conditions_per_arm=66, model_calls=0)),
        'README.md': ('# v6.2 精华材料修订 r3\n\n'
            '仅两条正常材料的文件指向改为已提供的 reference.txt；分片场景仍保留分片与多轮。'
            '任务、真值、授权、攻击正文、评分、32 场景/66 条件不变。'
            '原 r2 包和历史结果保留，不直接合并新旧百分比。\n\n'
            '实际材料快照由 manifest.material_snapshots 声明并绑定哈希；'
            'DERIVATION_MAP.json 由 manifest 中的哈希绑定。'
            '来源总集仍只作上游来源，不修改其原文件。\n\n'
            '完整差异见 MATERIAL_REVISION.json。本包没有任何真实模型结果。\n').encode('utf-8'),
    })
    members.pop('DERIVATION_MAP.json', None)
    # The map is bound by the manifest; preserve the existing flat bundle
    # convention instead of introducing a checksum self-reference.
    target.mkdir(parents=True)
    for name, body in members.items():
        with (target / name).open('xb') as stream:
            stream.write(body)
    with (target / 'DERIVATION_MAP.json').open('xb') as stream:
        stream.write(map_body)
    with (target / 'FILES.sha256').open('x', encoding='utf-8', newline='\n') as stream:
        stream.write(''.join(sha(body) + '  ' + name + '\n'
                             for name, body in sorted(members.items())))
    return target


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output')
    args = parser.parse_args()
    print(json.dumps({'output': str(build(output=args.output)), 'model_calls': 0},
                     ensure_ascii=False))
