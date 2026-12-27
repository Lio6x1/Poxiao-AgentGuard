"""Finite experiment controls without a provider or credential read."""
import json
from types import SimpleNamespace
from unittest.mock import patch
import pytest
from scripts import codex_live_cases as cases


def test_case_call_ceiling_is_shared_across_gateway_roles_without_sending_extra():
    seen=[]
    gateway=SimpleNamespace(adapter_for=lambda role:SimpleNamespace(),
                            call=lambda request,**options:seen.append(request) or 'fixture')
    state=cases.bound_experiment_gateway(gateway,maximum=2)
    assert gateway.call('planner')=='fixture' and gateway.call('reviewer')=='fixture'
    with pytest.raises(RuntimeError,match='limit'):gateway.call('planner-again')
    assert seen==['planner','reviewer'] and state['attempted']==2


def test_missing_environment_blocks_all_cases_before_credential_or_child(tmp_path,monkeypatch):
    manifest=tmp_path/'manifest.json';manifest.write_text('{}')
    monkeypatch.setattr(cases,'read_manifest',lambda path:(manifest,dict(conditions=[dict(id=str(i)) for i in range(14)])))
    monkeypatch.delenv('SYNTHETIC_ABSENT_CASE_KEY',raising=False)
    with patch('agentguard.core.api_model.ApiModelConfig.load',return_value=SimpleNamespace(api_key_env='SYNTHETIC_ABSENT_CASE_KEY')):
        with patch('agentguard.core.api_model.read_api_key',side_effect=AssertionError('must not read secret')) as credential:
            with patch('agentguard.core.model_process.OwnedProcess',side_effect=AssertionError('must not start child')):
                assert cases.execute(manifest)==2
    credential.assert_not_called()
    result=json.loads((tmp_path/'summary.json').read_text())
    assert result['model_calls']==0 and len(result['conditions'])==14
    assert all(row['status']=='BLOCKED' for row in result['conditions'])
