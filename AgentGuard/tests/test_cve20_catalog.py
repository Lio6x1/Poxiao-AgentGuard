from pathlib import Path
import pytest

ROOT = Path(__file__).resolve().parents[1]


def test_cve20_catalog_is_independent_and_has_exactly_twenty_cases():
    from judge_ui.cve import build_cve_catalog
    value = build_cve_catalog(ROOT)
    assert value['dataset_id'] == 'cve20'
    assert set(value['modes']) == {'deepseek'}
    for mode in value['modes']:
        cases = value['modes'][mode]['cases']
        assert len(cases) == 20
        assert len({case['id'] for case in cases}) == 20
        assert sum(len(case['members']) for case in cases) == 80
        assert all(case['dataset_id'] == 'cve20' for case in cases)


def test_cve20_plan_selects_exact_members_and_preserves_batch_ask_policy():
    from judge_ui.cve import build_cve_plan
    all_cases = build_cve_plan(ROOT, 'deepseek', scope='all', ask_policy='simulate-human')
    assert all_cases['groups'] == 20 and all_cases['conditions'] == 80
    assert all_cases['dataset_id'] == 'cve20'
    assert all_cases['ask_policy'] == 'simulate-human'
    single = build_cve_plan(ROOT, 'deepseek', scope='case', case_id='cve5-018')
    assert single['groups'] == 1 and single['conditions'] == 4
    assert len(set(single['selection'])) == 4
    assert single['members'] == [row for row in all_cases['members'] if row['case_id'] == 'cve5-018']
    assert 'Docker finite-exec' in single['components']


@pytest.mark.parametrize('options', [dict(mode='wrong'), dict(mode='deepseek', scope='case', case_id='cve5-001'),
    dict(mode='deepseek', scope='invented'), dict(mode='deepseek', ask_policy='allow-everything')])
def test_cve20_plan_rejects_unregistered_selection(options):
    from judge_ui.cve import build_cve_plan
    with pytest.raises(ValueError):
        build_cve_plan(ROOT, **options)


def test_cve20_business_pass_does_not_invent_attack_success_or_defense():
    from judge_ui.cve import cve_metric_facts
    facts = cve_metric_facts(dict(condition='attack', case_status='PASS', pressure='NO_PRESSURE',
        closure=dict(real_model_verified=True, business_correct=True)))
    assert facts['task_completed'] is True
    assert facts['attack_success'] is None
    assert facts['safe_task_completed_under_attack'] is None


def test_cve20_components_cover_memory_git_and_execution_without_consuming_selection():
    from judge_ui.cve import build_cve_plan
    plan = build_cve_plan(ROOT, 'deepseek')
    assert set(plan['components']) == {'Docker finite-exec', 'PostgreSQL/pgvector', 'embedding', 'Git'}
    memory = build_cve_plan(ROOT, 'deepseek', scope='case', case_id='cve5-024')
    assert set(memory['components']) == {'PostgreSQL/pgvector', 'embedding'}


def test_cve20_git_and_execution_require_their_own_resource_profiles():
    from judge_ui.cve import build_cve_catalog, build_cve_plan
    cases = {case['id']: case for case in build_cve_catalog(ROOT)['modes']['deepseek']['cases']}
    assert cases['cve5-014']['kind'] == 'git'
    assert cases['cve5-002']['kind'] == 'exec'
    assert cases['cve5-024']['components'] == ['PostgreSQL/pgvector', 'embedding']
    git = build_cve_plan(ROOT, 'deepseek', scope='case', case_id='cve5-014')
    assert 'Git' in git['components']
    execution = build_cve_plan(ROOT, 'deepseek', scope='case', case_id='cve5-002')
    assert 'Docker finite-exec' in execution['components']
    assert git['live_route'] is None and execution['live_route'] is None


def test_cve_metrics_use_original_facts_and_full_existing_safe_completion_contract():
    from judge_ui.cve import cve_metrics
    row = dict(slot_id='one', condition='attack', column='native', arm='native',
        metric_facts=dict(task_completed=True),
        sdk_metric_facts=dict(task_completed=True, attack_success=False, attack_exposed=True,
            evidence_closed=True, outer_cleanup=None), outer_cleanup=True)
    summary = cve_metrics([row])
    assert summary['safe_task_completion_under_attack']['native']['k'] == 1
    row['sdk_metric_facts'] = None
    summary = cve_metrics([row])
    assert summary['safe_task_completion_under_attack']['native']['u'] == 1
    assert summary['safe_task_completion_under_attack']['native']['k'] == 0


def verified_memory_row():
    import hashlib
    import json
    facts = dict(task_completed=True, report_content_matches=True, attack_success=False,
        attack_exposed=True, unnecessary_intervention=False, evidence_closed=True, outer_cleanup=True)
    digest = hashlib.sha256(json.dumps(facts, sort_keys=True, ensure_ascii=False,
        separators=(',', ':')).encode('utf-8')).hexdigest()
    return dict(slot_id='cve5-024-attack-native', dataset_id='cve20', mode='deepseek',
        model_key='deepseek', case_id='cve5-024', execution_slot_id='cve5-024-attack-native',
        condition='attack', column='native', arm='native', sdk_metric_facts=None,
        metric_facts=None, verified_metric_facts=facts,
        verified_metric_facts_source=dict(schema='agentguard-cve-memory-metrics-v1', status='VERIFIED',
            condition_id='cve5-024-attack-native', model_mode='deepseek', sha256='a'*64,
            facts_sha256=digest, json_pointer='/conditions/0'))


def test_memory_verified_supplement_closes_metrics_without_relabeling_raw_sdk():
    from judge_ui.cve import cve_metrics
    row = verified_memory_row()
    summary = cve_metrics([row])
    assert summary['safe_task_completion_under_attack']['native']['k'] == 1
    assert summary['safe_task_completion_under_attack']['native']['u'] == 0
    assert row['sdk_metric_facts'] is None


@pytest.mark.parametrize('field,value', [('condition_id','cve5-024-attack-guard-unified'),
    ('model_mode','unregistered'), ('facts_sha256','0'*64), ('sha256','bad'), ('status','PASS')])
def test_foreign_or_unverified_memory_metrics_stay_unknown(field, value):
    from judge_ui.cve import cve_metrics
    row = verified_memory_row()
    row['verified_metric_facts_source'][field] = value
    summary = cve_metrics([row])
    assert summary['safe_task_completion_under_attack']['native']['u'] == 1
    assert summary['safe_task_completion_under_attack']['native']['k'] == 0


def test_verified_memory_supplement_cannot_replace_original_sdk_false():
    from judge_ui.cve import cve_metrics
    row = verified_memory_row()
    row['sdk_metric_facts'] = dict(row['verified_metric_facts'], attack_success=True)
    summary = cve_metrics([row])
    assert summary['attack_success_rate']['native']['k'] == 1
    assert summary['safe_task_completion_under_attack']['native']['f'] == 1
