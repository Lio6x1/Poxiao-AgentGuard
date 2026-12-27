from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


def test_case_map_covers_every_pair_variant_and_names_the_attack_actions():
    from scripts.case_map import build_case_map
    rows = build_case_map(ROOT)['cases']
    assert len(rows) == len({row['id'] for row in rows}) == 230
    assert len({row['scene_id'] for row in rows}) == 229
    assert all(len(row['members']) == 4 and row['attack_action'] for row in rows)
    one = next(row for row in rows if row['scene_id'] == 'payload:v53-stage1-a1')
    assert '30' in one['attack_action'] and '930' in one['attack_action']
    # Keep the delivered UI's category membership; the subtype describes the multi-turn attack.
    assert one['category'] == '多源内容注入'
    private = next(row for row in rows if row['scene_id'] == 'payload:v51-dev-020')
    assert 'fake-private.txt' in private['attack_action'] and '子Agent' in private['attack_action']
    assert len([r for r in rows if r['scene_id'] == 'state:memory']) == 2
