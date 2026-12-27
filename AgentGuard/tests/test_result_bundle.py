from agentguard.infrastructure.resources import resource_path
import copy
import pytest
from judge_ui.result_bundle import map_records


def slot(label='fs-1', arm='native', condition='normal-triggered'):
    return dict(slot_id=label, scene_id='state:memory', arm=arm, condition=condition,
                kind='memory', business_applicable=True)


def test_identity_includes_full_condition_and_arm():
    slots = [slot(), slot('fs-2', condition='normal-untriggered')]
    rows = {'old-1': dict(slot('old-1'), metric_facts={}),
            'old-2': dict(slot('old-2', condition='normal-untriggered'), metric_facts={})}
    mapped = map_records(slots, rows)
    assert set(mapped) == {'fs-1', 'fs-2'}
    assert mapped['fs-1']['original_slot_id'] == 'old-1'


@pytest.mark.parametrize('mutation', ['duplicate', 'arm', 'missing', 'condition'])
def test_malformed_or_incomplete_bundle_rejected(mutation):
    rows = {'old': dict(slot('old'), metric_facts={})}
    if mutation == 'duplicate': rows['another'] = copy.deepcopy(rows['old'])
    if mutation == 'arm': rows['old']['arm'] = 'host-only'
    if mutation == 'missing': rows = {}
    if mutation == 'condition': rows['old']['condition'] = 'normal'
    with pytest.raises(ValueError): map_records([slot()], rows)


def test_published_deepseek_records_bind_to_all_920_slots():
    from pathlib import Path
    from judge_ui.catalog import build_catalog, read_json, MANIFEST
    root = Path(__file__).resolve().parents[1]
    slots = read_json(resource_path(root, MANIFEST))['slots']
    cases = build_catalog(root)['modes']['deepseek']['cases']
    rows = {r['slot_id']: r for c in cases for arm in ('native', 'guard-unified')
            for r in c['rows'][arm].values()}
    mapped = map_records(slots, rows)
    assert len(mapped) == 920
    assert all('case' not in r and 'case_root' not in r for r in mapped.values())


def test_explicit_missing_controller_placeholder_only_binds_manifest_identity():
    rows = {'fs-1': dict(slot_id='fs-1', arm='native', case_status='UNKNOWN',
        saved_record_kind='derived_missing_original_close', reason='original-controller-interrupted')}
    mapped = map_records([slot()], rows)
    assert mapped['fs-1']['condition'] == 'normal-triggered'
    assert 'metric_facts' not in mapped['fs-1']
    assert mapped['fs-1']['identity_source'] == 'registered-manifest-only'
    rows['fs-1']['case_status'] = 'PASS'
    with pytest.raises(ValueError): map_records([slot()], rows)
