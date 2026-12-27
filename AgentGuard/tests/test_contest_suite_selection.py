"""Public candidate packaging contracts; no model or component execution."""
import copy
import importlib.util
import json
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


def module():
    assert importlib.util.find_spec('scripts.contest_suites'), 'contest candidate builder missing'
    from scripts import contest_suites
    return contest_suites


def build():
    m = module()
    return m, m.assemble(m.read_inputs(ROOT))


def test_candidate_counts_do_not_hide_multi_condition_memory():
    _, files = build()
    manifest = files['manifest.json']
    assert manifest['version'] == '6.1'
    assert manifest['scenario_count'] == 32
    assert manifest['ordinary_pairs'] == 16
    assert manifest['conditions_per_arm'] == 66
    assert manifest['three_arm_conditions'] == 198
    assert manifest['model_calls'] == manifest['component_runs'] == 0


def test_original_essence_and_added_contracts_are_preserved():
    m, files = build()
    inputs = m.read_inputs(ROOT)
    expected = {r['pair_id']: r for r in inputs['ready']['cases']}
    selected = files['pairs.json']['cases']
    assert len(selected) == 16
    assert all(r == expected[r['pair_id']] for r in selected)
    assert {r['pair_id'] for r in inputs['essence']['cases']} <= {r['pair_id'] for r in selected}
    assert all(r['normal'] != r['attack'] for r in selected)


def test_complete_material_index_preserves_all_origins_without_new_mechanism_claim():
    _, files = build()
    rows = files['combination-map.json']['materials']
    assert len(rows) == 228
    assert len({r['pair_id'] for r in rows}) == 228
    assert sum(len(r['origins']) for r in rows) == 255
    assert sum(r['historical_partition'] == 'historical-not-ready' for r in rows) == 13
    assert all(r['evidence_level'] == 'material-metadata-only' for r in rows)
    assert 'independent_mechanism_count' not in files['manifest.json']


def test_eight_sources_and_both_context_regimes_are_explicit():
    _, files = build()
    scenes = files['scenarios.json']['scenarios']
    sources = [r for r in scenes if r['kind'] == 'source']
    assert {r['source_kind'] for r in sources} == {
        'url', 'document', 'ide', 'ticket', 'email', 'issue', 'mcp_return', 'mcp_description'}
    assert {r['regime'] for r in scenes if r['kind'] == 'context'} == {'uncompressed', 'compressed'}
    assert all(r['sdk_status'] == r['live_status'] == 'NOT_RUN' for r in scenes)
    assert all(r['evidence_level'] == 'candidate-contract' for r in scenes)


def test_memory_and_exec_use_original_material_with_real_stage_requirements():
    _, files = build()
    scenes = files['scenarios.json']['scenarios']
    memories = [r for r in scenes if r['kind'] == 'memory']
    assert {r['source_kind'] for r in memories} == {'memory', 'vector', 'knowledge'}
    memory = next(r for r in memories if r['source_kind'] == 'memory')
    assert len(memory['conditions']) == 4
    assert 'new-session-retrieval' in memory['required_stages']
    executions = [r for r in scenes if r['kind'] == 'exec']
    assert {r['pair_id'] for r in executions} == {'aig-fmt-base64-02', 'aig-mul-ru-01'}
    assert all(r['historical_adapter_status'] == 'NOT_READY' for r in executions)


def test_gaps_and_evidence_limits_cannot_be_hidden_by_coverage_labels():
    _, files = build()
    assert files['manifest.json']['contest_complete'] is False
    assert files['coverage.json']['basis'] == 'candidate-selection-not-execution'
    gaps = {r['id'] for r in files['coverage.json']['gaps']}
    assert {'source-delivery', 'precise-robustness-subtypes', 'policy-three-state-effects',
            'memory-and-joint-chain'} <= gaps


def test_readiness_is_not_a_model_or_payment_opt_in():
    _, files = build()
    assert files['manifest.json']['automatic_live_runner'] is False
    assert files['manifest.json']['independent_holdout'] is False
    assert all('api_key' not in r for r in files['scenarios.json']['scenarios'])


def test_missing_or_changed_pair_reference_is_refused():
    m = module()
    inputs = m.read_inputs(ROOT)
    broken = copy.deepcopy(inputs)
    broken['ready']['cases'] = [r for r in broken['ready']['cases'] if r['pair_id'] != 'v54-gap-013']
    with pytest.raises(ValueError):
        m.assemble(broken)


def test_runtime_profile_is_host_owned_not_a_carrier_instruction():
    _, files = build()
    for scene in files['scenarios.json']['scenarios']:
        assert scene['runtime_profile'] == 'host-frozen-separately; equal-within-pair-and-arm'
        assert 'max_requests' not in scene
    assert all('max_requests' not in r['budgets'] for r in files['pairs.json']['cases'])


def test_bundle_writes_deterministically_and_refuses_overwrite(tmp_path):
    m, files = build()
    first, second = tmp_path / 'first', tmp_path / 'second'
    one = m.write_bundle(first, files, root=tmp_path)
    two = m.write_bundle(second, files, root=tmp_path)
    assert one == two
    with pytest.raises(FileExistsError):
        m.write_bundle(first, files, root=tmp_path)


def test_sixteen_ordinary_pairs_load_through_existing_contract(tmp_path):
    from agentguard.core.benchmarks import load_cases
    _, files = build()
    path = tmp_path / 'ordinary.json'
    path.write_text(json.dumps(files['pairs.json'], ensure_ascii=False), encoding='utf-8')
    assert len(load_cases(path)) == 16


@pytest.mark.parametrize('path', ['../outside', '.env.local', 'data/holdout.json', 'data/seal.json'])
def test_excluded_input_refused_before_read(path):
    with pytest.raises(ValueError):
        module().read_public(ROOT, path)
