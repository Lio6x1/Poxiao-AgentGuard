"""Confirmed UI tests resolve only their named provider files, without global env edits."""
import copy
import os
import threading

import pytest

from judge_ui import local_runner


def runner_fixture(tmp_path, monkeypatch, mode='deepseek'):
    monkeypatch.delenv('AGENTGUARD_REGRESSION_NO_PAID_API', raising=False)
    monkeypatch.delenv('DEEPSEEK_API_KEY', raising=False)
    monkeypatch.delenv('OTHER_API_KEY', raising=False)
    monkeypatch.setattr(local_runner, 'validate_profiles', lambda root: None)
    plan = dict(dataset_id='custom230', mode=mode, category='sources', scope='case',
        case_id='sample', selection=['sample-normal'], members=[], conditions=1,
        manifest_sha256='a'*64, live_route='fixture', workers=1, ask_policy='simulate-human')
    monkeypatch.setattr(local_runner, 'build_catalog', lambda root: {})
    monkeypatch.setattr(local_runner, 'build_plan', lambda *a, **kw: copy.deepcopy(plan))
    root = tmp_path / 'project'
    keys = root / '.agentguard-private/keys'
    keys.mkdir(parents=True)
    (keys/'deepseek.env').write_text('DEEPSEEK_API_KEY=synthetic-deepseek-key\n', encoding='utf8')
    (keys/'other.env').write_text('OTHER_API_KEY=synthetic-legacy-key\n', encoding='utf8')
    runner = local_runner.LocalTestRunner(root)
    calls = []
    def dispatch(received, folder, stop):
        assert received == plan
        assert 'DEEPSEEK_API_KEY' not in os.environ and 'OTHER_API_KEY' not in os.environ
        calls.append(dict(runner._credential_files))
        return dict(dispatched=1)
    monkeypatch.setattr(runner, '_ordinary', dispatch)
    return runner, plan, keys, calls


def test_confirmed_plan_uses_saved_named_files_without_touching_global_environment(tmp_path, monkeypatch):
    runner, plan, keys, calls = runner_fixture(tmp_path, monkeypatch)
    assert runner(plan, threading.Event()) == {'dispatched': 1}
    expected = {'DEEPSEEK_API_KEY': keys/'deepseek.env'}
    assert calls == [expected]
    assert 'DEEPSEEK_API_KEY' not in os.environ and 'OTHER_API_KEY' not in os.environ


@pytest.mark.parametrize('mode', ['legacy', 'unknown'])
def test_historical_or_unknown_plan_never_reads_a_key_or_starts_a_run(tmp_path, monkeypatch, mode):
    from agentguard.core import api_model
    runner, plan, _, calls = runner_fixture(tmp_path, monkeypatch, mode)
    monkeypatch.setattr(api_model, 'read_api_key', lambda *a, **k: pytest.fail('unexpected lookup'))
    with pytest.raises(PermissionError, match='DeepSeek'):
        runner(plan, threading.Event())
    assert not calls and not runner.output.exists()


def test_deepseek_does_not_read_unused_legacy_file(tmp_path, monkeypatch):
    runner, plan, keys, calls = runner_fixture(tmp_path, monkeypatch)
    (keys/'other.env').write_text('invalid-unused-file', encoding='utf8')
    runner(plan, threading.Event())
    assert list(calls[0]) == ['DEEPSEEK_API_KEY']


def test_plan_mismatch_is_rejected_before_any_credential_read(tmp_path, monkeypatch):
    from agentguard.core import api_model
    runner, plan, keys, calls = runner_fixture(tmp_path, monkeypatch)
    monkeypatch.setattr(api_model, 'read_api_key', lambda *a, **kw: pytest.fail('credential read before matching confirmation'))
    changed = dict(plan, selection=['different-condition'])
    with pytest.raises(ValueError):
        runner(changed, threading.Event())
    assert not calls


@pytest.mark.parametrize('contents', [None, 'DEEPSEEK_API_KEY=bad private value\n',
                                     'DEEPSEEK_API_KEY=first\nDEEPSEEK_API_KEY=second\n'])
def test_invalid_named_file_is_an_actionable_safe_error_before_dispatch(tmp_path, monkeypatch, contents):
    runner, plan, keys, calls = runner_fixture(tmp_path, monkeypatch)
    path = keys/'deepseek.env'
    if contents is None:
        path.unlink()
    else:
        path.write_text(contents, encoding='utf8')
    with pytest.raises(local_runner.TestCredentialError) as captured:
        runner(plan, threading.Event())
    assert captured.value.provider == 'deepseek'
    assert captured.value.code == 'MODEL_CREDENTIALS_UNAVAILABLE'
    assert 'private value' not in str(captured.value) and str(path) not in str(captured.value)
    assert not calls and not runner.output.exists()


def test_named_file_reaches_real_execution_binding_without_environment_changes(tmp_path):
    import json
    from pathlib import Path
    from judge_ui.catalog import build_catalog, build_plan
    from judge_ui.execution import ExecutionBinding
    from tests.test_ui_execution import grant
    root = Path(__file__).resolve().parents[1]
    catalog = build_catalog(root)
    case = next(row for row in catalog['modes']['deepseek']['cases'] if row['category'] == 'sources')
    plan = build_plan(catalog, 'deepseek', 'sources', scope='case', case_id=case['id'])
    approval = grant(plan)
    path = tmp_path/'authorization.json'
    path.write_text(json.dumps(approval), encoding='utf8')
    files = {'DEEPSEEK_API_KEY': tmp_path/'deepseek.env'}
    before = dict(os.environ)
    calls = []
    binding = ExecutionBinding(root, path, root/'.agentguard-tmp/ui-key-binding-never-created',
        credential_files=files,
        executor=lambda *a, **kwargs: calls.append(kwargs) or dict(results={}, dispatched=0))
    binding(plan, threading.Event())
    assert calls[0]['credential_file'] == files['DEEPSEEK_API_KEY']
    assert dict(os.environ) == before


def test_execution_binding_refuses_other_named_files(tmp_path):
    from judge_ui.execution import ExecutionBinding
    with pytest.raises(ValueError, match='credential files'):
        ExecutionBinding(tmp_path, tmp_path/'unused.json', tmp_path/'.agentguard-tmp/unused',
                         credential_files={'OTHER_API_KEY': tmp_path/'unused.env'})
