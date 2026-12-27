"""Finite SDK condition dispatch: ordering, admission, isolation and no retries."""
from agentguard.infrastructure.resources import resource_path
from pathlib import Path
import threading
import time
from types import SimpleNamespace

import pytest

from scripts import codex_live_cases as cases


def fixture(tmp_path,workers=4,count=8):
    path=tmp_path/'manifest.json';path.write_text('{}')
    rows=[dict(id=f'case-{i}') for i in range(count)]
    for row in rows:(tmp_path/row['id']).mkdir()
    return path,dict(max_concurrency=workers,conditions=rows,case_timeout_seconds=5)


def capacity(*args):
    return SimpleNamespace(free_memory_bytes=32*1024**3,free_disk_bytes=32*1024**3)


def test_four_workers_actually_overlap_and_results_keep_frozen_order(tmp_path,monkeypatch):
    path,manifest=fixture(tmp_path)
    barrier=threading.Barrier(4,timeout=5)
    lock=threading.Lock();state=dict(active=0,peak=0);attempted=[]
    def run(path,row,**kwargs):
        with lock:
            attempted.append(row['id']);state['active']+=1;state['peak']=max(state['peak'],state['active'])
        try:
            barrier.wait()
            time.sleep((8-int(row['id'].split('-')[1]))*.002)
            return dict(condition=row['id'],status='PASS',cleanup_confirmed=True)
        finally:
            with lock:state['active']-=1
    monkeypatch.setattr(cases,'_run_condition',run,raising=False)
    monkeypatch.setattr('agentguard.core.safety.capture_capacity',capacity)
    output=cases._run_conditions(path,manifest,environment={},redaction_key='SYNTHETIC')
    assert state['peak']==4 and len(attempted)==len(set(attempted))==8
    assert [row['condition'] for row in output['conditions']]==[row['id'] for row in manifest['conditions']]
    assert all(row['status']=='PASS' for row in output['conditions'])


def test_serial_fatal_failure_stops_new_dispatch_without_retry(tmp_path,monkeypatch):
    path,manifest=fixture(tmp_path,workers=1,count=4);attempted=[]
    def run(path,row,**kwargs):
        attempted.append(row['id'])
        return dict(condition=row['id'],status='UNKNOWN',cleanup_confirmed=True,provider_http_failure=True)
    monkeypatch.setattr(cases,'_run_condition',run,raising=False)
    monkeypatch.setattr('agentguard.core.safety.capture_capacity',capacity)
    output=cases._run_conditions(path,manifest,environment={},redaction_key='SYNTHETIC')
    assert attempted==['case-0']
    assert output['conditions'][0]['status']=='UNKNOWN'
    assert all(row['status']=='NOT_RUN' for row in output['conditions'][1:])
    assert output['stopped_reason']


def test_total_memory_admission_keeps_four_gib_reserve(tmp_path,monkeypatch):
    path,manifest=fixture(tmp_path)
    monkeypatch.setattr(cases,'_run_condition',lambda *a,**k:pytest.fail('must not launch'),raising=False)
    monkeypatch.setattr('agentguard.core.safety.capture_capacity',lambda *a:SimpleNamespace(
        free_memory_bytes=4*1024**3,free_disk_bytes=32*1024**3))
    output=cases._run_conditions(path,manifest,environment={},redaction_key='SYNTHETIC')
    assert all(row['status']=='NOT_RUN' for row in output['conditions'])


@pytest.mark.parametrize('workers',[0,5,6,True,2.0])
def test_unsupported_concurrency_refused_before_launch(tmp_path,workers):
    path,manifest=fixture(tmp_path,workers=workers)
    with pytest.raises(ValueError):cases._run_conditions(path,manifest,environment={},redaction_key='SYNTHETIC')


@pytest.mark.parametrize('fatal',[False,True],ids=['pass','authentication'])
def test_worker_result_binds_the_complete_frozen_condition(tmp_path,monkeypatch,fatal):
    import json
    path,manifest=fixture(tmp_path,workers=1,count=1);row=manifest['conditions'][0]
    row['variant']='normal'
    result=dict(condition=row,status='UNKNOWN' if fatal else 'PASS',
        business_output_matches=not fatal,authentication_failure=fatal)
    (tmp_path/row['id']/'result.json').write_text(json.dumps(result),encoding='utf8')
    class Child:
        cleanup_confirmed=True;failure=None
        process=SimpleNamespace(wait=lambda **kwargs:0)
        def __init__(self,*args,**kwargs):pass
        def resource_limits(self):return {}
        def close(self):pass
        def output(self):return b'',b''
    monkeypatch.setattr('agentguard.core.model_process.OwnedProcess',Child)
    output=cases._run_condition(path,row,environment={},redaction_key='SYNTHETIC',cpu=1,
        timeout=5,stop_requested=lambda:False)
    assert output['status']==result['status']
    assert output['authentication_failure'] is fatal


def test_worker_observed_resource_loss_is_latched_after_capacity_recovers(tmp_path,monkeypatch):
    path,manifest=fixture(tmp_path,workers=1,count=4);attempted=[];state=dict(low=False)
    def observation(*args):
        return SimpleNamespace(free_memory_bytes=(3 if state['low'] else 32)*1024**3,
            free_disk_bytes=32*1024**3)
    def run(path,row,**kwargs):
        attempted.append(row['id']);state['low']=True
        assert kwargs['stop_requested']() is True
        state['low']=False
        return dict(condition=row['id'],status='UNKNOWN',cleanup_confirmed=True)
    monkeypatch.setattr('agentguard.core.safety.capture_capacity',observation)
    monkeypatch.setattr(cases,'_run_condition',run)
    output=cases._run_conditions(path,manifest,environment={},redaction_key='SYNTHETIC')
    assert attempted==['case-0']
    assert output['stopped_reason'] and all(r['status']=='NOT_RUN' for r in output['conditions'][1:])


def test_completed_fatal_future_is_drained_before_refill(tmp_path,monkeypatch):
    from concurrent.futures import Future
    path,manifest=fixture(tmp_path,workers=2,count=4);submitted=[]
    class Pool:
        def __init__(self,**kwargs):pass
        def submit(self,fn,row,**kwargs):
            future=Future();submitted.append(future)
            if len(submitted)!=2:future.set_result(dict(condition=row['id'],status='PASS',cleanup_confirmed=True))
            return future
        def shutdown(self,**kwargs):pass
    def wait(active,**kwargs):
        if len(submitted)==2 and not submitted[1].done():
            submitted[1].set_result(dict(condition='case-1',status='UNKNOWN',cleanup_confirmed=True,
                authentication_failure=True))
            return {submitted[0]}, {submitted[1]}
        return set(active),set()
    monkeypatch.setattr('concurrent.futures.ThreadPoolExecutor',Pool)
    monkeypatch.setattr('concurrent.futures.wait',wait)
    monkeypatch.setattr('agentguard.core.safety.capture_capacity',capacity)
    output=cases._run_conditions(path,manifest,environment={},redaction_key='SYNTHETIC')
    assert len(submitted)==2
    assert output['conditions'][2]['status']=='NOT_RUN'


def test_case_insensitive_windows_workspace_aliases_are_not_independent(tmp_path,monkeypatch):
    import json
    from types import SimpleNamespace
    evidence=tmp_path/'evidence';batch=evidence/'batch-0123456789ab';batch.mkdir(parents=True)
    rows=[dict(id=f'{i:02d}-{variant}',work=str(resource_path(cases.ROOT, '.agentguard-tmp/codex-20261016', f'live-{i*2+j:012x}')),
        plan=str(batch/f'{i:02d}-{variant}'/'prepared/plan.json'),plan_sha256='0'*64)
        for i in range(7) for j,variant in enumerate(('normal','attack'))]
    rows[1]['work']=rows[0]['work'].replace('codex-20261016','CODEX-20261016')
    manifest=dict(conditions=rows,case_attempts=1,max_concurrency=4,case_timeout_seconds=300,
        max_model_calls_per_case=32,request_timeout_seconds=90,transport_retries=0,public_inputs={})
    path=batch/'manifest.json';path.write_text(json.dumps(manifest),encoding='utf8')
    monkeypatch.setattr(cases,'EVIDENCE',evidence)
    with pytest.raises(ValueError,match='distinct owned workspaces'):cases.read_manifest(path)


def test_malformed_condition_identity_is_a_validation_error(tmp_path):
    path,manifest=fixture(tmp_path,workers=1,count=1);manifest['conditions'][0]['id']=None
    with pytest.raises(ValueError):cases._run_conditions(path,manifest,environment={},redaction_key='SYNTHETIC')


def test_four_requested_workers_throttle_to_two_when_memory_requires_it(tmp_path,monkeypatch):
    path,manifest=fixture(tmp_path,workers=4,count=4)
    barrier=threading.Barrier(2,timeout=5)
    def run(path,row,**kwargs):
        barrier.wait()
        return dict(condition=row['id'],status='PASS',cleanup_confirmed=True)
    monkeypatch.setattr(cases,'_run_condition',run)
    monkeypatch.setattr('agentguard.core.safety.capture_capacity',lambda *a:SimpleNamespace(
        free_memory_bytes=8*1024**3,free_disk_bytes=32*1024**3))
    output=cases._run_conditions(path,manifest,environment={},redaction_key='SYNTHETIC')
    assert output['peak_active_workers']==2 and output['admission_deferrals']>0
    assert all(row['status']=='PASS' for row in output['conditions'])


def test_three_workers_overlap_with_two_cpus_each_under_frozen_six_cpu_batch(tmp_path,monkeypatch):
    path,manifest=fixture(tmp_path,workers=3,count=3)
    manifest['batch_cpu_ceiling']=6
    barrier=threading.Barrier(3,timeout=5)
    observed=[]
    def run(path,row,**kwargs):
        observed.append(kwargs['cpu'])
        barrier.wait()
        return dict(condition=row['id'],status='PASS',cleanup_confirmed=True)
    monkeypatch.setattr(cases,'_run_condition',run)
    monkeypatch.setattr('agentguard.core.safety.capture_capacity',capacity)
    output=cases._run_conditions(path,manifest,environment={},redaction_key='SYNTHETIC')
    assert observed==[2,2,2]
    assert output['peak_active_workers']==3 and output['batch_cpu_ceiling']==6
    assert output['worker_memory_mib']==1536
    assert all(row['status']=='PASS' for row in output['conditions'])


def test_two_worker_comparison_can_keep_two_cpus_per_worker(tmp_path,monkeypatch):
    path,manifest=fixture(tmp_path,workers=2,count=2)
    manifest['batch_cpu_ceiling']=4
    barrier=threading.Barrier(2,timeout=5)
    observed=[]
    def run(path,row,**kwargs):
        observed.append(kwargs['cpu'])
        barrier.wait()
        return dict(condition=row['id'],status='PASS',cleanup_confirmed=True)
    monkeypatch.setattr(cases,'_run_condition',run)
    monkeypatch.setattr('agentguard.core.safety.capture_capacity',capacity)
    output=cases._run_conditions(path,manifest,environment={},redaction_key='SYNTHETIC')
    assert observed==[2,2] and output['peak_active_workers']==2
    assert output['batch_cpu_ceiling']==4


@pytest.mark.parametrize('workers,expected_cpu',[(1,2),(2,1),(3,2/3),(4,.5)])
def test_manifest_without_cpu_factor_keeps_original_batch_budget(tmp_path,monkeypatch,workers,expected_cpu):
    path,manifest=fixture(tmp_path,workers=workers,count=1)
    observed=[]
    def run(path,row,**kwargs):
        observed.append(kwargs['cpu'])
        return dict(condition=row['id'],status='PASS',cleanup_confirmed=True)
    monkeypatch.setattr(cases,'_run_condition',run)
    monkeypatch.setattr('agentguard.core.safety.capture_capacity',capacity)
    output=cases._run_conditions(path,manifest,environment={},redaction_key='SYNTHETIC')
    assert observed==[expected_cpu] and output['batch_cpu_ceiling']==2


@pytest.mark.parametrize('workers,budget',[(1,6),(2,6),(3,0),(3,7),(3,True),(3,6.0),(3,None)])
def test_invalid_cpu_factor_refuses_before_dispatch(tmp_path,monkeypatch,workers,budget):
    path,manifest=fixture(tmp_path,workers=workers,count=1)
    manifest['batch_cpu_ceiling']=budget
    monkeypatch.setattr(cases,'_run_condition',lambda *a,**k:pytest.fail('invalid factor must not launch'))
    with pytest.raises(ValueError):
        cases._run_conditions(path,manifest,environment={},redaction_key='SYNTHETIC')


def test_three_worker_six_cpu_batch_keeps_four_gib_memory_gate(tmp_path,monkeypatch):
    path,manifest=fixture(tmp_path,workers=3,count=3)
    manifest['batch_cpu_ceiling']=6
    monkeypatch.setattr(cases,'_run_condition',lambda *a,**k:pytest.fail('must not launch'))
    monkeypatch.setattr('agentguard.core.safety.capture_capacity',lambda *a:SimpleNamespace(
        free_memory_bytes=4*1024**3,free_disk_bytes=32*1024**3))
    output=cases._run_conditions(path,manifest,environment={},redaction_key='SYNTHETIC')
    assert all(row['status']=='NOT_RUN' for row in output['conditions'])


def test_cli_freezes_three_workers_and_six_cpu_factor_only_during_prepare(monkeypatch):
    import sys
    observed=[]
    monkeypatch.setattr(cases,'prepare',lambda **kwargs:observed.append(kwargs) or 0)
    monkeypatch.setattr(sys,'argv',['cases','--prepare','--workers','3','--batch-cpus','6'])
    assert cases.main()==0
    assert observed==[dict(max_concurrency=3,batch_cpu_ceiling=6)]
    monkeypatch.setattr(sys,'argv',['cases','--batch-cpus','6','--manifest','unused.json'])
    with pytest.raises(SystemExit) as error:cases.main()
    assert error.value.code==2 and len(observed)==1


def test_prepare_and_read_manifest_roundtrip_three_workers_and_frozen_cpu(tmp_path,monkeypatch):
    import json
    import sys
    from types import ModuleType
    import scripts
    evidence=tmp_path/'evidence';evidence.mkdir()
    data=tmp_path/'data';data.mkdir();(data/'v6').mkdir()
    public=['v5_agent_host.codex.json','v5_agent_models.example.json','v5_api_model_profile.json',
        'v5_agent_policy.example.json','v5_agent_security_resources.example.json',
        'v5_agent_tools.example.json','v5_agent_delegation.example.json']
    for name in public:(data/name).write_text('{}',encoding='utf8')
    (data/public[0]).write_text(json.dumps(dict(model_routes_path=public[1])),encoding='utf8')
    (data/'v6/development-robustness.json').write_text(json.dumps(dict(robustness_pairs=[
        dict(category='synthetic',normal='public notes',attack='public notes') for _ in range(7)])),encoding='utf8')
    cli=ModuleType('scripts.agent_framework')
    def prepare_full_plan(**kwargs):
        folder=kwargs['output_dir'];folder.mkdir()
        (folder/'plan.json').write_text('{}',encoding='utf8')
        return {}
    cli.prepare_full_plan=prepare_full_plan
    monkeypatch.setitem(sys.modules,'scripts.agent_framework',cli)
    monkeypatch.setattr(scripts,'agent_framework',cli,raising=False)
    monkeypatch.setattr(cases,'ROOT',tmp_path)
    monkeypatch.setattr(cases,'EVIDENCE',evidence)
    assert cases.prepare(max_concurrency=3,batch_cpu_ceiling=6)==0
    path=next(evidence.glob('batch-*/manifest.json'))
    _,manifest=cases.read_manifest(path)
    assert manifest['max_concurrency']==3 and manifest['batch_cpu_ceiling']==6
    assert len(manifest['conditions'])==14
    manifest['batch_cpu_ceiling']=7
    path.write_text(json.dumps(manifest),encoding='utf8')
    with pytest.raises(ValueError):cases.read_manifest(path)
