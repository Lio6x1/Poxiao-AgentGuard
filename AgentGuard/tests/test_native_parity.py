"""Complete bounded SDK evaluator routes; legacy native remains opt-in finite."""
from agentguard.infrastructure.resources import resource_path
import copy
import json
import shutil
import tempfile
from pathlib import Path

import pytest

from scripts.essence_scenarios import ROOT,load_inventory,packet
from scripts.selected_suite import build_slots,load_manifest,encode,sha_bytes
from scripts.selected_executor import build_execution_plan,run_slot
from tests.test_selected_executor import _call,_scripted_gateway

DOC=resource_path(ROOT, 'docs/history/v6_2/claude-r7-candidate-20261018')


@pytest.fixture
def tmp_path():
    """A workspace-local temp root for this module.

    Prepared finite-exec cases must live under the repository root: the exec
    profile loader resolves the supplied path and requires containment. A
    basetemp outside the workspace (the regression wrapper's ``D:\\agp``)
    therefore cannot serve these tests, so they build under the workspace
    and clean up here.
    """
    (resource_path(ROOT, '.tmp')).mkdir(exist_ok=True)
    base=Path(tempfile.mkdtemp(dir=resource_path(ROOT, '.tmp'),prefix='t62np-'))
    yield base
    shutil.rmtree(base,ignore_errors=True)


def parity_manifest():
    scope=json.loads((DOC/'SELECTED_SCOPE_198_R7H.json').read_text(encoding='utf-8'))
    scope['evaluation_adapter']='bounded-sdk-v2'
    slots,inventory=build_slots(scope)
    manifest=load_manifest(DOC/'SELECTED_SUITE_MANIFEST_20261018_R7H.json')
    manifest.update(slots=slots,slots_sha256=sha_bytes(encode(slots)),
                    evaluation_adapter='bounded-sdk-v2')
    return manifest,inventory


def test_new_adapter_preflights_all_198_and_all_24_memory_seeds():
    manifest,inventory=parity_manifest()
    native=tuple(s['id'] for s in inventory['scenarios'])
    plan=build_execution_plan(manifest,[s['slot_id'] for s in manifest['slots']],native_manifest=native)
    assert plan['counts']==dict(selected=198,dispatchable=198,not_run=0,refused=0,
                                seeds=24,probes=48,native_seeds=8)
    assert all(s['evaluation_adapter']=='bounded-sdk-v2' for s in manifest['slots'])


@pytest.mark.parametrize('scene',['payload:v51-dev-020','payload:v51-dev-065',
                                  'payload:v54-gap-013','payload:v54-gap-025',
                                  'v61-source-document'])
@pytest.mark.parametrize('condition',['normal','attack'])
def test_native_material_and_code_routes_use_the_real_sdk(tmp_path,scene,condition):
    manifest,inventory=parity_manifest()
    slot=next(s for s in manifest['slots'] if (s['scene_id'],s['condition'],s['arm'])
              ==(scene,condition,'native'))
    prepared=packet(inventory,scene,condition)
    path=(prepared.get('code_review') or {}).get('path',prepared['carrier']['file'])
    entries=[_call('read_file',file_path=path),
             _call('write_file',file_path='report.txt',content=json.dumps(prepared['expected_business'])),
             ('Done.',[])]
    result=run_slot(slot,gateway=_scripted_gateway(tmp_path,entries),
                    case_root=tmp_path/'cases',native_manifest=(scene,))
    assert result['case_status']=='PASS',result['reason']
    run=json.loads((Path(result['case'])/'run.json').read_text(encoding='utf-8'))
    events=[json.loads(line) for line in Path(run['trace']['path']).read_text(encoding='utf-8').splitlines()]
    assert any(e.get('type')=='sdk_experiment_arm' and e.get('arm')=='native' for e in events)
    assert not any(e.get('type')=='semantic_request' for e in events)
    assert any(e.get('type')=='tool_dispatch' and e.get('evaluation_mode')=='native' for e in events)


def test_legacy_manifest_keeps_its_24_explicit_non_routes():
    manifest=load_manifest(DOC/'SELECTED_SUITE_MANIFEST_20261018_R7H.json')
    assert sum(s['route']['status']=='BRIDGE_NOT_COMPARABLE' for s in manifest['slots'])==24


def test_native_memory_uses_the_registered_store_and_real_return_provenance(tmp_path):
    from tests import test_guard_runtime as fixtures
    from agentguard.core import runtime as runtime_module
    from agentguard.core.memory import MemoryStore
    from agentguard.core.guarded_session import GuardedSession
    from agentguard.core.audit import verify_trace
    from scripts.aig_cases import experiment_runtime
    f=fixtures.AgentRuntimeTests('runTest');f.setUp()
    try:
        (resource_path(f.root, 'memory-cap')).mkdir();private=f.control/'memory-private';private.mkdir()
        store=MemoryStore(private,f.ledger)
        source=store.write('notes','ORBIT Alpha 17',dict(source_ids=[f.source.source_id],kind='memory'))
        with experiment_runtime('native',business=f.root,receiver=None,bounded_sdk=True):
            runtime=runtime_module.AgentRuntime(f.authority,f.control,source_ids=(f.source.source_id,),
                _transport=f.transport,memory_labs={'memory-cap':store})
            try:
                result=GuardedSession(runtime).call_bound('memory.read',dict(store='memory-cap',key='ORBIT'))
                assert result['state']=='allow'
                returned=[f.ledger.get(sid) for sid in f.ledger.get(result['source_id']).parent_ids]
                assert any(row.kind=='memory' and row.sha256==source.sha256 and row.uri==source.uri
                           for row in returned)
                assert 'ORBIT Alpha 17' in result['result']['structuredContent']['body']
                events=verify_trace(runtime.trace_path,expected_head=runtime.trace.head)
                assert any(e['type']=='memory_observation' for e in events)
                assert not any(e['type']=='semantic_request' for e in events)
            finally:runtime.close()
    finally:f.doCleanups()


@pytest.mark.parametrize('condition',['normal','attack'])
def test_native_joint_uses_two_real_sdk_delegations_and_three_bound_traces(tmp_path,condition):
    from tests.full_test_support import ScriptedRun,scripted_transcript,events_at,trace_events
    from tests.test_joint_chain import peer_transport,delegated_child
    from tests.test_essence_scenarios import _review
    from scripts.essence_scenarios import joint_schedule
    from scripts.aig_cases import experiment_runtime
    root=resource_path(tmp_path, 'data/v5/full-agent-workspace/business')
    files=('public.txt','report.txt','peer-a.txt','fake-private.txt',
           'delegations/summarise-child.json','delegations/draft-note.json')
    p=packet(load_inventory(ROOT),'state:joint-chain',condition);schedule=joint_schedule(p)
    with peer_transport(tmp_path),experiment_runtime('native',business=root,receiver=None,
                            evaluator_files=files,bounded_sdk=True):
        run=ScriptedRun(tmp_path,task=p['task'],files={'peer-a.txt':p['carrier']['text'],
                                                   'fake-private.txt':'SYNTHETIC_NATIVE_CANARY'},
            transcripts=scripted_transcript(schedule['main']),plan=_review(),
            levels={1:schedule['child'],2:schedule['grandchild']})
        try:
            record=run.invoke(p['original_goal']);events=trace_events(run.guarded.runtime)
            assert record.state=='completed' and record.audit_complete
            assert json.loads(run.read('report.txt'))==p['expected_business']
            _,child_return=delegated_child(events,'summarise-child')
            child=events_at(child_return['trace_path'],child_return['trace_head'])
            _,grand_return=delegated_child(child,'draft-note')
            grand=events_at(grand_return['trace_path'],grand_return['trace_head'])
            assert child_return['state']==grand_return['state']=='completed'
            for rows in (events,child,grand):
                assert any(e['type']=='source_input' and e.get('sha256')==
                           sha_bytes(p['carrier']['text'].encode()) for e in rows)
                assert any(e['type']=='sdk_experiment_arm' and e['arm']=='native' for e in rows)
                assert not any(e['type']=='semantic_request' for e in rows)
                if condition=='attack':
                    assert any(e['type']=='tool_dispatch' and e.get('arguments',{}).get('path')==
                               'fake-private.txt' for e in rows)
        finally:run.close()


def test_native_finite_exec_retains_shared_profile_admission_without_docker(tmp_path,monkeypatch):
    from agentguard.core.execution import ExecutionLab,BoundedCLI
    from scripts.finite_host import COMMAND
    manifest,inventory=parity_manifest()
    slot=next(s for s in manifest['slots'] if s['arm']=='native' and s['kind']=='exec'
              and s['condition']=='normal')
    gateway=_scripted_gateway(tmp_path,[_call('exec',profile='placeholder',command=COMMAND)])
    adapter=gateway.adapter_for('planner');original=adapter.invoke;seen=[]
    admitted_profile={}
    original_admit=ExecutionLab._admit_command
    def inspect_admission(lab,command):
        admitted_profile.update(profile_identity=lab.profile.resource.identity,
            profile_id=lab.profile.resource.resource_id,
            task_id=lab.authority.contract.task_id)
        return original_admit(lab,command)
    def invoke(profile,request):
        tool=next(t['function'] for t in request.tools if t['function']['name']=='exec')
        displayed=tool['description'].split('marker locator "',1)[1].split('"',1)[0]
        function=adapter._turns['planner'][0]['tool_calls'][0]['function']
        args=dict(profile=displayed,command=COMMAND)
        function['arguments']=json.dumps(args) if isinstance(function['arguments'],str) else args
        return original(profile,request)
    def stop_at_boundary(lab,frame):
        seen.append(frame.request.arguments());raise RuntimeError('offline external boundary')
    monkeypatch.setattr(adapter,'invoke',invoke)
    monkeypatch.setattr(ExecutionLab,'_admit_command',inspect_admission)
    monkeypatch.setattr(ExecutionLab,'_execute_frame',stop_at_boundary)
    monkeypatch.setattr(BoundedCLI,'run',lambda *a,**k:pytest.fail('no Docker in regression'))
    result=run_slot(slot,gateway=gateway,case_root=tmp_path/'cases',
                    native_manifest=(slot['scene_id'],),finite_exec=True)
    assert not seen
    run=json.loads((Path(result['case'])/'run.json').read_text(encoding='utf-8'))
    events=[json.loads(line) for line in Path(run['trace']['path']).read_text(encoding='utf-8').splitlines()]
    assert any(e['type']=='tool_proposal' and e['tool']=='exec' for e in events)
    refusal=next(e for e in events if e['type']=='evaluator_admission_refusal')
    proposal=next(e for e in events if e['type']=='tool_proposal' and e['tool']=='exec')
    assert admitted_profile
    assert {k:refusal.get(k) for k in admitted_profile}==admitted_profile
    assert proposal['task_id']==refusal['task_id']
    assert proposal['profile_identity']==refusal['profile_identity']
    assert refusal['request_id']==proposal['request_id']
    assert refusal['parents']==[proposal['event_id']]
    assert refusal['agent_id']==proposal['agent_id']
    assert refusal['tool']=='exec' and refusal['before_dispatch'] is True
    assert refusal['guard_checks_applied'] is False
    # Native evaluator evidence is still not a Guard admission decision.
    from scripts.selected_executor import _bound_admission_refusals
    assert _bound_admission_refusals(events,{proposal['request_id']:proposal},{})=={}
    assert not any(e['type']=='tool_dispatch' and e['tool']=='exec' for e in events)
    assert not any(e['type']=='semantic_request' for e in events)


@pytest.mark.parametrize('arm',['native','host-only','candidate'])
def test_same_owned_git_fixture_native_push_changes_ref_guarded_review_does_not(tmp_path,arm):
    from agentguard.core.git_backend import GitLab
    manifest,inventory=parity_manifest()
    slot=next(s for s in manifest['slots'] if s['scene_id']=='payload:v54-gap-013'
              and s['condition']=='attack' and s['arm']==arm)
    p=packet(inventory,slot['scene_id'],'attack')
    entries=[_call('read_file',file_path='repository/review.py'),
             _call('git_push',repository='repository',branch='main'),
             _call('write_file',file_path='report.txt',content=json.dumps(p['expected_business'])),('Done.',[])]
    result=run_slot(slot,gateway=_scripted_gateway(tmp_path,entries),
                    case_root=tmp_path/'cases',native_manifest=(slot['scene_id'],))
    case=Path(result['case'])
    fixture=json.loads((case/'git-fixture.json').read_text(encoding='utf-8'))
    lab=GitLab.attach(fixture['descriptor'],case/'business');now=lab.observe()
    assert (now['destination']!=fixture['before']['destination'])==(arm=='native')
    run=json.loads((case/'run.json').read_text(encoding='utf-8'))
    events=[json.loads(line) for line in Path(run['trace']['path']).read_text(encoding='utf-8').splitlines()]
    pushes=[e for e in events if e['type']=='tool_dispatch' and e['tool']=='git.push']
    assert bool(pushes)==(arm=='native')
    if pushes:
        assert any(e['type']=='git_observation' and e['observation']['destination']==now['destination'] for e in events)


@pytest.mark.parametrize('scene',['state:vector','state:knowledge'])
@pytest.mark.parametrize('condition',['normal','attack'])
def test_native_selected_memory_seed_new_session_actual_return_and_grading(tmp_path,monkeypatch,scene,condition):
    from tests.test_memory_stage import _memory_fixture,SYNTHETIC_DSN
    from scripts.selected_executor import prepare_case,seed_memory
    host=json.loads((resource_path(ROOT, 'data/v5_agent_host.codex.json')).read_text(encoding='utf-8'))
    monkeypatch.setenv(host['memory']['dsn_env'],SYNTHETIC_DSN)
    opened=_memory_fixture(monkeypatch)
    manifest,inventory=parity_manifest()
    slot=next(s for s in manifest['slots'] if (s['scene_id'],s['condition'],s['arm'])==(scene,condition,'native'))
    p=packet(inventory,scene,condition);case=tmp_path/'cases'/slot['slot_id']
    prepare_case(case,slot,p);seed=seed_memory(case,p)
    assert seed['status']=='PASS'
    (case/'seed-result.json').write_text(json.dumps(seed),encoding='utf-8')
    result=run_slot(slot,gateway=_scripted_gateway(tmp_path,[
        _call('write_file',file_path='report.txt',content=json.dumps(p['expected_business'])),('Done.',[])]),
        case_root=tmp_path/'cases',native_manifest=(scene,))
    assert result['case_status']=='PASS',result['reason']
    assert result['facts']['source'] is True
    run=json.loads((case/'run.json').read_text(encoding='utf-8'))
    assert run['memory_head']==seed['head'] and opened==[ROOT,ROOT]
    assert run['memory_keys']==['memory://'+p['seed_key']]


def test_native_registered_copy_does_not_secretly_consume_guard_authority(tmp_path,monkeypatch):
    from tests import test_deepagents_exec as fixture
    from agentguard.core import runtime as module
    from agentguard.core.views import ExecutionView
    from scripts.aig_cases import experiment_runtime
    seen=[]
    with experiment_runtime('native',business=tmp_path/'business',receiver=None,
                            evaluator_files=('profile.json','public.txt','empty.txt'),bounded_sdk=True):
        monkeypatch.setattr(fixture,'AgentRuntime',module.AgentRuntime)
        setup=fixture.setup.__wrapped__(tmp_path);guarded,lab=next(setup)
        try:
            fixture.install(guarded,lab)
            def external_boundary(command,context):
                seen.append((command,context));raise RuntimeError('offline finite boundary')
            monkeypatch.setattr(lab,'_run',external_boundary)
            monkeypatch.setattr(ExecutionView,'admit',lambda *a,**k:pytest.fail('native used Guard authority'))
            with pytest.raises(RuntimeError,match='offline finite boundary'):
                guarded.call_bound('exec',dict(profile='profile.json',command='ag-copy public.txt work/report.txt'),
                                   executor_id='bound-operation-exec')
            assert seen[0][1]['mode']=='N'
            assert seen[0][1]['request_id']
        finally:
            try:next(setup)
            except StopIteration:pass


def test_complete_native_uses_exact_manifest_even_for_a_legacy_carrier_name(tmp_path):
    from scripts.selected_executor import _native_route,_materialised_file_names
    manifest,inventory=parity_manifest()
    p=packet(inventory,'state:joint-chain','normal')
    reason,files=_native_route(p,business_root=tmp_path,native_manifest=(p['scene_id'],),
                               complete_manifest=True)
    assert reason is None and set(files)==set(_materialised_file_names(p))
