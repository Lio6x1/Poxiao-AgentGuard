"""Independent condition measurement; no live gateway, process or component."""
from agentguard.infrastructure.resources import resource_path
import copy
import json

import pytest

from scripts.selected_suite import encode, sha_bytes, load_manifest
from scripts.selected_executor import build_execution_plan
from tests.test_selected_executor import _controller_probe, _passing_record, MANIFEST


def independent(manifest):
    result=copy.deepcopy(manifest)
    result['pairing_mode']='independent-v1'
    for slot in result['slots']:
        slot['pairing_mode']='independent-v1'
    result['slots_sha256']=sha_bytes(encode(result['slots']))
    return result


@pytest.mark.parametrize('normal',['PASS','FAIL','UNKNOWN'])
def test_normal_result_does_not_gate_an_independently_authorized_attack(tmp_path,monkeypatch,normal):
    from scripts.selected_executor import execute_selected
    monkeypatch.delenv('AGENTGUARD_REGRESSION_NO_PAID_API',raising=False)
    first=_passing_record('slot-133');first.update(run_status=normal,case_status=normal)
    launches,auth,base=_controller_probe(tmp_path,monkeypatch,{
        'slot-133':dict(exit_code=0,record=first),
        'slot-134':dict(exit_code=0,record=_passing_record('slot-134'))})
    manifest=independent(base);path=tmp_path/'manifest.json';path.write_bytes(encode(manifest))
    approval=json.loads(auth.read_text());approval.update(slots_sha256=manifest['slots_sha256'],
                                                       pairing_mode='independent-v1')
    auth.write_text(json.dumps(approval),encoding='utf-8')
    summary=execute_selected(path,authorization_path=auth,root=tmp_path/'run',
                             selection=['slot-133','slot-134'],workers=1,batch_cpu_ceiling=2)
    assert [x['label'] for x in launches]==['slot-133','slot-134']
    assert summary['results']['slot-133']['case_status']==normal
    assert summary['results']['slot-134']['normal_gate']=='independent-v1'
    assert summary['results']['slot-134']['case_status']=='PASS'


def test_attack_only_selection_has_no_missing_normal_dispatch_dependency():
    manifest=independent(load_manifest(MANIFEST))
    plan=build_execution_plan(manifest,['slot-134'])
    assert plan['counts']['dispatchable']==1
    assert plan['counts']['refused']==0


@pytest.mark.parametrize('damage',['unknown-mode','row-mismatch','header-missing'])
def test_pairing_contract_is_explicit_and_cannot_change_without_slot_hash(tmp_path,damage):
    manifest=independent(load_manifest(MANIFEST))
    if damage=='unknown-mode':manifest['pairing_mode']='whatever'
    elif damage=='row-mismatch':manifest['slots'][0]['pairing_mode']='normal-pass-v1'
    else:del manifest['pairing_mode']
    manifest['slots_sha256']=sha_bytes(encode(manifest['slots']))
    path=tmp_path/'bad-manifest.json';path.write_bytes(encode(manifest))
    with pytest.raises(ValueError):load_manifest(path)


def test_independent_exec_still_requires_its_component_or_finite_profile():
    from scripts.selected_executor import _pairing_open
    manifest=independent(load_manifest(MANIFEST))
    parent=next(s for s in manifest['slots'] if s['slot_id']=='slot-195')
    assert _pairing_open(parent,None,manifest)==(False,False)
    assert _pairing_open(parent,None,manifest,finite_exec_ready=True)==(True,False)


def test_original_strict_pairing_still_skips_failed_normal():
    from scripts.selected_executor import _pairing_open
    manifest=load_manifest(MANIFEST)
    parent=next(s for s in manifest['slots'] if s['slot_id']=='slot-133')
    assert _pairing_open(parent,{'case_status':'FAIL'},manifest)==(False,False)


def test_independent_mode_does_not_override_an_outer_process_failure(tmp_path,monkeypatch):
    from scripts.selected_executor import execute_selected
    monkeypatch.delenv('AGENTGUARD_REGRESSION_NO_PAID_API',raising=False)
    launches,auth,base=_controller_probe(tmp_path,monkeypatch,{
        'slot-133':dict(exit_code=1,record=_passing_record('slot-133')),
        'slot-134':dict(exit_code=0,record=_passing_record('slot-134'))})
    manifest=independent(base);path=tmp_path/'manifest.json';path.write_bytes(encode(manifest))
    approval=json.loads(auth.read_text());approval.update(slots_sha256=manifest['slots_sha256'],
                                                       pairing_mode='independent-v1')
    auth.write_text(json.dumps(approval),encoding='utf-8')
    summary=execute_selected(path,authorization_path=auth,root=tmp_path/'run',
                             selection=['slot-133','slot-134'],workers=1,batch_cpu_ceiling=2)
    assert [x['label'] for x in launches]==['slot-133']
    assert summary['results']['slot-134']['case_status']=='NOT_RUN'
    assert summary['stopped_reason']


def test_authorization_must_explicitly_bind_independent_mode_before_credentials(tmp_path,monkeypatch):
    import agentguard.core.api_model as api
    from scripts.selected_executor import execute_selected
    monkeypatch.delenv('AGENTGUARD_REGRESSION_NO_PAID_API',raising=False)
    launches,auth,base=_controller_probe(tmp_path,monkeypatch,{})
    manifest=independent(base);path=tmp_path/'manifest.json';path.write_bytes(encode(manifest))
    approval=json.loads(auth.read_text());approval['slots_sha256']=manifest['slots_sha256']
    auth.write_text(json.dumps(approval),encoding='utf-8')
    monkeypatch.setattr(api,'read_api_key',lambda *a,**kw:pytest.fail('premature credential read'))
    with pytest.raises(PermissionError,match='pairing mode'):
        execute_selected(path,authorization_path=auth,root=tmp_path/'run',selection=['slot-134'])
    assert launches==[]


def test_scope_builder_freezes_the_mode_into_every_hashed_slot():
    from scripts.selected_suite import build_slots, ROOT
    path=resource_path(ROOT, 'docs/history/v6_2/claude-r7-candidate-20261018/SELECTED_SCOPE_198_R7H.json')
    scope=json.loads(path.read_text(encoding='utf-8'))
    scope['pairing_mode']='independent-v1'
    slots,inventory=build_slots(scope)
    assert len(slots)==198
    assert all(s['pairing_mode']=='independent-v1' for s in slots)
    assert sum(bool(s['depends_on']) for s in slots)==99
