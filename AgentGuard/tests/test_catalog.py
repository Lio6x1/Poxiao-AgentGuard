from pathlib import Path
import pytest
from judge_ui.catalog import build_catalog, build_plan
ROOT = Path(__file__).resolve().parents[1]


def test_catalog_has_only_the_supported_model_and_separate_display_columns():
    catalog = build_catalog(ROOT)
    assert set(catalog['modes']) == {'deepseek'}
    mode = catalog['modes']['deepseek']
    assert mode['displayed_conditions'] == 920
    assert len(mode['cases']) == 230
    assert sum(len(c['members']) for c in mode['cases']) == 920
    ids = [r['slot_id'] for c in mode['cases'] for rows in c['rows'].values() for r in rows.values()]
    assert len(ids) == len(set(ids)) == 1380
    assert all(m['arm'] in {'native', 'guard-unified'} for c in mode['cases'] for m in c['members'])
    assert mode['metrics']['attack_success_rate']['native']['N'] == 230


def test_whole_category_and_all_scope_are_exact():
    mode = 'deepseek'
    catalog = build_catalog(ROOT)
    plans = [build_plan(catalog, mode, cat, scope='category') for cat in ('sources','context','tools')]
    labels = [s for p in plans for s in p['selection']]
    assert len(labels) == len(set(labels)) == 920
    all_plan = build_plan(catalog, mode, 'sources', scope='all')
    assert set(all_plan['selection']) == set(labels)
    assert all_plan['groups'] == 230
    assert all_plan['execution_columns'] == ['native', 'guard-unified']
    case = catalog['modes'][mode]['cases'][0]
    single = build_plan(catalog, mode, case['category'], scope='case', case_id=case['id'])
    assert len(single['selection']) == 4
    with pytest.raises(ValueError):
        build_plan(catalog, mode, 'sources', scope='case', case_id='outside')


def test_historical_success_selection_uses_current_model_facts_and_excludes_reference_ask_unknown():
    from judge_ui.catalog import historical_attack_successes
    row=lambda value:dict(slot_id='s',metric_facts={'attack_success':value},attack_outcome='SUCCEEDED')
    case={'rows':{'native':{'attack':row(None)},'guard-unified':{'attack':row(False)},
                  'deepseek-native':{'attack':row(True)}}}
    assert historical_attack_successes(case,'deepseek')==[]
    case['rows']['native']['attack']=row(True)
    assert [h['column'] for h in historical_attack_successes(case,'deepseek')]==['native']
    case['rows']['guard-unified']['attack']=row(True)
    assert len(historical_attack_successes(case,'deepseek'))==2


def test_successful_cases_are_labels_only_and_keep_all_four_original_conditions():
    catalog=build_catalog(ROOT)
    mode = 'deepseek'
    found=[c for c in catalog['modes'][mode]['cases'] if c.get('historical_successes')]
    # Recheck imports can change this set; test the membership contract,
    # not a count tied to an earlier result bundle.
    assert found
    for c in found:
        plan=build_plan(catalog,mode,c['category'],scope='case',case_id=c['id'])
        assert len(plan['members'])==4
        assert {m['condition'] for m in plan['members']}=={'normal','attack'}
        assert all(m['column']!='deepseek-native' for m in plan['members'])


def test_successful_batch_spans_categories_and_keeps_exact_four_condition_groups():
    mode = 'deepseek'
    from judge_ui.catalog import historical_attack_successes
    catalog = build_catalog(ROOT)
    expected = [c for c in catalog['modes'][mode]['cases'] if historical_attack_successes(c, mode)]
    plan = build_plan(catalog, mode, 'tools', scope='successful', workers=2)
    assert plan['groups'] == len(expected)
    assert plan['selection'] == [m['slot_id'] for c in expected for m in c['members']]
    assert len(set(plan['selection'])) == plan['conditions'] == 4 * len(expected)
    assert plan['workers'] == 2
    assert all(m['column'] != 'deepseek-native' for m in plan['members'])
    assert {m['condition'] for m in plan['members']} == {'normal', 'attack'}


def test_successful_batch_does_not_trust_a_stale_display_flag_or_reference_column():
    import copy
    catalog = copy.deepcopy(build_catalog(ROOT))
    profile = catalog['modes']['deepseek']
    for case in profile['cases']:
        case['historical_successes'] = [{'column': 'native'}]
        for column in ('native', 'guard-unified'):
            case['rows'][column]['attack'].setdefault('metric_facts', {})['attack_success'] = None
    with pytest.raises(ValueError, match='历史攻击成功'):
        build_plan(catalog, 'deepseek', 'sources', scope='successful')
