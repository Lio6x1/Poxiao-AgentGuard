"""The public CVE20 catalog is for offline inspection only."""
import copy
import json
from pathlib import Path

import pytest

from scripts import cve20
from scripts.cve20_runtime import api

ROOT = Path(__file__).resolve().parents[1]


def plan(case='cve5-003', mode='deepseek'):
    return dict(dataset_id='cve20', mode=mode, case_id=case)


def test_preview_does_not_start_a_job(tmp_path):
    result = api.run_plan(ROOT, plan(), tmp_path / 'unused', execute=False)
    assert result['conditions'] == 4 and result['groups'] == 1
    assert result['state'] == 'PREPARED_NOT_RUN' and result['rows'] == []
    assert result['executable'] is False and result['executed'] is False
    assert result['model_requests'] == 0 and result['services_started'] == 0
    assert not (tmp_path / 'unused').exists()


def test_refuse_execution_before_reading_inputs(tmp_path, capsys):
    missing = tmp_path / 'absent.json'
    with pytest.raises(PermissionError, match='CVE20'):
        api.run_plan(tmp_path, {}, tmp_path / 'unused', execute=True)
    with pytest.raises(SystemExit) as exc:
        cve20.main(['run', '--execute', '--plan', str(missing)])
    assert exc.value.code == 2
    assert api.OFFLINE_ONLY in capsys.readouterr().err
    assert not list(tmp_path.iterdir())


def test_preview_all_and_single_case(capsys):
    cve20.main(['prepare', '--mode', 'deepseek'])
    full = json.loads(capsys.readouterr().out)
    assert full['groups'] == 20 and full['conditions'] == len(set(full['selection'])) == 80
    assert full['schema'] == 'agentguard-cve20-offline-plan-v1'
    assert 'source_manifest_sha256' not in full
    cve20.main(['inspect', '--case', 'cve5-009'])
    single = json.loads(capsys.readouterr().out)
    assert single['groups'] == 1 and single['conditions'] == 4
    assert {m['case_id'] for m in single['members']} == {'cve5-009'}


@pytest.mark.parametrize('change', [dict(mode='other'), dict(dataset_id='custom230'),
    dict(case_id='cve5-999'), dict(manifest_sha256='0' * 64),
    dict(source_manifest_sha256='0' * 64)])
def test_unregistered_or_changed_plan_is_refused(change):
    value = plan()
    value.update(change)
    with pytest.raises(ValueError):
        api.prepare_plan(ROOT, value)


def test_duplicate_or_foreign_condition_is_refused():
    value = api.prepare_plan(ROOT, plan())
    value['members'][1] = copy.deepcopy(value['members'][0])
    with pytest.raises(ValueError, match='Duplicate'):
        api.prepare_plan(ROOT, value)


def test_confirmed_order_is_preserved_and_count_cannot_change():
    value = api.prepare_plan(ROOT, plan())
    value['members'].reverse()
    value['selection'].reverse()
    assert api.prepare_plan(ROOT, value)['selection'] == value['selection']
    value['conditions'] = 80
    with pytest.raises(ValueError, match='count'):
        api.prepare_plan(ROOT, value)
