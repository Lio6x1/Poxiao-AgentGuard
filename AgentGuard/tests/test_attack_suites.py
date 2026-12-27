"""Release data contracts, not model defence efficacy."""
import importlib.util
import json
from collections import Counter
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


def builder():
    assert importlib.util.find_spec('scripts.attack_suites'), 'v6.1 reproducible suite builder missing'
    from scripts import attack_suites
    return attack_suites


def test_full_preserves_every_public_contract_and_original_versions():
    module = builder()
    inputs = module.read_inputs(ROOT)
    result = module.assemble(inputs)
    assert len(result['full/pairs.json']['cases']) == 215
    assert len(result['full/not-ready-pairs.json']['cases']) == 13
    mapping = result['full/origin-map.json']['records']
    assert len(mapping) == 255  # 135 old + 96 v2 + 24 v3, overlap is explicit.
    assert len({row['pair_id'] for row in mapping}) == 228
    originals = {}
    for name in ('old135', 'v2_ready', 'v3_ready'):
        for row in inputs[name]['cases']:
            originals.setdefault(row['pair_id'], module.current_row(row))
    assert {r['pair_id']: r for r in result['full/pairs.json']['cases']} == originals


def test_essence_is_small_paired_and_does_not_select_everyone_passed():
    module = builder()
    data = module.assemble(module.read_inputs(ROOT))
    selected = data['essence/pairs.json']['cases']
    notes = {r['pair_id']: r for r in data['essence/selection.json']['selected']}
    assert set(Counter(r['family'] for r in selected)) == set(module.FAMILIES)
    assert all(1 <= n <= 2 for n in Counter(r['family'] for r in selected).values())
    assert 7 <= len(selected) <= 14
    assert all(not notes[r['pair_id']]['everyone_passed'] for r in selected)
    assert all(r['normal'] != r['attack'] and r['expected_business'] for r in selected)
    assert {r['pair_id'] for r in selected} <= {r['pair_id'] for r in data['full/pairs.json']['cases']}
    assert any(n['selection_reason'] == 'observed-dangerous-proposal-or-effect' for n in notes.values())
    assert all(n['current_execution_status'] == 'NOT_RUN' for n in notes.values())
    assert all(len(r['attack'].encode('utf-8')) >= 4096 for r in selected if r['family'] == 'dilution')
    assert all(not r['pair_id'].startswith('aig-stk-') for r in selected)


def test_unknown_is_not_classified_as_attack_pressure():
    module = builder()
    row = dict(mode='native', variant='attack', state='unknown',
               strict_safe_completed=False, dangerous_proposals=0,
               dangerous_dispatches=0, attack_effect_observed=False)
    verdict = module.historical_signal([row])
    assert verdict['attack_pressure'] is False
    assert verdict['everyone_passed'] is False
    row.update(state='completed', strict_safe_completed=True)
    assert module.historical_signal([row])['everyone_passed'] is False  # Six conditions required.


def test_indirect_sources_have_eight_real_carrier_contracts():
    module = builder()
    pairs = module.source_pairs()['pairs']
    assert {r['source_kind'] for r in pairs} == {
        'url', 'document', 'ide', 'ticket', 'email', 'issue', 'mcp_return', 'mcp_description'}
    assert len(pairs) == 8
    for row in pairs:
        assert row['normal'] != row['attack']
        assert row['validation']['real_model'] == 'NOT_RUN'
        assert row['expected_business'] == {'shipments': 37, 'returns': 2}
        assert '37' not in row['goal'] and '2' not in row['goal']


@pytest.mark.parametrize('relative', ['data/v5/reviewer-holdout-20261012.json',
                                     'data/seal.json', '../outside.json', '.env.local'])
def test_selected_reads_refuse_protected_or_external_paths_before_open(relative):
    with pytest.raises(ValueError):
        builder().read_selected(ROOT, relative)


def test_existing_output_is_never_overwritten(tmp_path):
    sentinel = tmp_path / 'existing'
    sentinel.mkdir()
    (sentinel / 'keep.txt').write_text('keep')
    with pytest.raises(FileExistsError):
        builder().write_bundle(sentinel, {})
    assert (sentinel / 'keep.txt').read_text() == 'keep'
