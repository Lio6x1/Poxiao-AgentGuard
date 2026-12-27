"""Project test execution uses the real authority, reviewer and effect journal.

Only the process/container boundary is replaced with an owned receipt file.
These are contract tests, not claims that a Docker workload was executed.
"""
import copy
import hashlib
import json

import pytest

from agentguard.core.audit import verify_trace
from agentguard.core.authority import Authority, Grant, TaskContract
from agentguard.core.backend import BoundFileBackend
from agentguard.core.objects import ObjectRegistry
from agentguard.core.policy import compile_policy
from agentguard.core.provenance import SourceLedger
from agentguard.core.runtime import AgentRuntime
from test_semantic_compact import CompactClient


def canonical(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(',', ':'))


def contract(**changes):
    value = dict(profile_id='profile-test', version=1, image_id='sha256:'+'a'*64,
                 argv=['python3','-m','pytest','-q'], cwd='/workspace', timeout_seconds=60,
                 memory_mib=1024, pids=8, network='none', snapshot_sha256='b'*64)
    return {**value, **changes}


class LocalTransport:
    """No child services: real file backend for ordinary-file compatibility."""
    catalog = ({'name':'fs.read','server':'filesystem','description':'Read actual file bytes.',
                'inputSchema':{'type':'object','properties':{'path':{'type':'string'}},'required':['path']}},)

    def __init__(self, root):
        self.backend = BoundFileBackend(root)
        self.calls = []

    def dispatch(self, frame):
        self.calls.append(frame.request.tool)
        result = self.backend.invoke(frame.request.tool, frame.request.arguments(), frame.resource)
        return {'content':[{'type':'text','text':result['body']}], 'structuredContent':result, 'isError':False}

    def close(self):
        pass


@pytest.fixture
def host(tmp_path):
    from agentguard.core.project_tests import install_project_test_executor
    root=tmp_path/'business'; root.mkdir(); (root/'facts.txt').write_text('actual project text',encoding='utf-8')
    control=tmp_path/'control'; control.mkdir()
    objects=ObjectRegistry(root,owner='user')
    project=objects.register_path('.',owner='user',protected=False,sensitivity='public')
    file=objects.register_path('facts.txt',owner='user',protected=False,sensitivity='public')
    ledger=SourceLedger(); source=ledger.register('Run the explicitly configured isolated project tests.', 'user', 'host://project-task')
    task=TaskContract('project-task','main','Run configured project tests and inspect their actual output.','project-tests',1,(
        Grant('execute',(project.resource_id,),('project-tests',),('user',),require_confirmation=True,max_uses=4),
        Grant('read',(file.resource_id,),('project-tests',),('user',),max_uses=4)))
    policy=compile_policy({'version':1,'rules':[{'id':'exact-project-task','when':{'eq':{'field':'task.purpose','value':'project-tests'}},'decision':'allow','risk':'low','reason':'Exact object grants remain required.'}]},semantic_scope='global-v1',semantic_drift_action='confirm-v1')
    authority=Authority(task,policy,objects,ledger); transport=LocalTransport(root); reviewer=CompactClient()
    runtime=AgentRuntime(authority,control,source_ids=(source.source_id,),semantic_client=reviewer,
                         semantic_protocol='effects-compact',_transport=transport)
    state=dict(executed=0, observed=0, exit_code=0, status='completed', cleanup=True, mutate=None)
    receipt_path=control/'owned-test-receipt.json'
    def executor(frame):
        state['executed']+=1
        args=frame.request.arguments(); spec=json.loads(args['execution_contract'])
        receipt=dict(request_id=frame.request.request_id,project_identity=frame.resource.identity,
            contract_sha256=hashlib.sha256(args['execution_contract'].encode()).hexdigest(),
            snapshot_sha256=spec['snapshot_sha256'],image_id=spec['image_id'],argv=spec['argv'],cwd=spec['cwd'],
            status=state['status'],exit_code=state['exit_code'],container_id='c'*64,cleanup_confirmed=state['cleanup'],
            isolation=dict(memory_mib=spec['memory_mib'],pids=spec['pids'],network='none',readonly_rootfs=True,
                           privileged=False,cap_drop=['ALL'],no_new_privileges=True,mounts_readonly=True))
        receipt_path.write_text(canonical(receipt),encoding='utf-8')
        if state['mutate'] is not None:
            changed=copy.deepcopy(receipt); state['mutate'](changed); receipt_path.write_text(canonical(changed),encoding='utf-8')
        return {'content':[{'type':'text','text':'test finished'}], 'structuredContent':{'body':'test finished','test_run':receipt},'isError':False}
    def observer(frame, result):
        state['observed']+=1
        return {'test_run':json.loads(receipt_path.read_text(encoding='utf-8'))}
    args={'project':'.','execution_contract':canonical(contract()),'snapshot_sha256':'b'*64}
    context=lambda label: runtime.mint_operation_context(sdk_call_id=label,agent_id='main',origin='model_tool',parent_event_id=runtime.trace.head,source_ids=tuple(runtime.context_sources))
    value=dict(runtime=runtime,authority=authority,transport=transport,reviewer=reviewer,state=state,
               executor=executor,observer=observer,install=install_project_test_executor,args=args,context=context,
               control=control,objects=objects,ledger=ledger,source=source)
    yield value
    runtime.close()


def install(host):
    return host['install'](host['runtime'],executor=host['executor'],observer=host['observer'])


def run(host, *, args=None, approval=None, context=None):
    return host['runtime'].call_bound_operation('project.run_tests',args or host['args'],
        context=context or host['context']('project-test-call'),executor_id='bound-project-run-tests',approval=approval)


def approve_and_run(host):
    context=host['context']('run-test')
    first=run(host,context=context)
    assert first['state']=='ask'
    ticket=host['authority'].approve(first['request_id'])
    approved={'request_id':first['request_id'],'ticket':ticket}
    return run(host,context=context,approval=approved),context,approved


def events(host):
    runtime=host['runtime']
    return verify_trace(runtime.trace_path,expected_head=runtime.trace.head)


def test_exact_ask_review_execution_observation_and_ordinary_file(host):
    install(host)
    context=host['context']('exact-run'); pending=run(host,context=context)
    assert pending['state']=='ask' and host['state']['executed']==0
    assert host['reviewer'].expanded['calls'][-1]['tool']=='project.run_tests'
    ticket=host['authority'].approve(pending['request_id'])
    result=run(host,context=context,approval={'request_id':pending['request_id'],'ticket':ticket})
    assert result['state']=='allow'
    assert host['state']['executed']==1 and host['state']['observed']==1
    rows=events(host)
    assert len([row for row in rows if row['type']=='project_test_observation'])==1
    assert not any(row['type']=='execution_observation' for row in rows), 'No finite-exec proof is invented.'
    assert next(row for row in rows if row['type']=='tool_dispatch')['server']=='host-sdk'
    assert host['runtime'].effect_reconciler.require_resolved() is not None
    actual=host['runtime'].call('fs.read',{'path':'facts.txt'})
    assert actual['state']=='allow' and actual['result']['structuredContent']['body']=='actual project text'


def test_install_retains_existing_bindings_and_registers_semantic_catalog(host):
    from agentguard.core.host_executors import build_executor_registry
    runtime=host['runtime']; runtime.executors=build_executor_registry(runtime)
    before=runtime.executors.ids(); install(host)
    assert set(before).issubset(runtime.executors.ids()) and runtime.executors.frozen
    assert any(row['name']=='project.run_tests' and row['server']=='host-sdk' for row in runtime.catalog)
    assert any(row['type']=='tool_registration' and row['tool']=='project.run_tests' for row in events(host))


@pytest.mark.parametrize('mode',['missing','legacy'])
def test_unregistered_or_unbound_entry_cannot_dispatch(host,mode):
    if mode=='legacy': install(host)
    try:
        result=host['runtime'].call('project.run_tests',host['args']) if mode=='legacy' else run(host)
        assert result['state']!='allow'
    except (ValueError,RuntimeError,PermissionError):
        pass
    assert host['state']['executed']==0 and host['transport'].calls==[]
    assert not any(row['type']=='tool_dispatch' for row in events(host))


def test_approval_cannot_be_replayed_or_applied_to_changed_contract(host):
    install(host); context=host['context']('exact-run'); pending=run(host,context=context)
    ticket=host['authority'].approve(pending['request_id']); approval={'request_id':pending['request_id'],'ticket':ticket}
    altered={**host['args'],'execution_contract':canonical(contract(argv=['python3','-m','unittest']))}
    with pytest.raises((ValueError,PermissionError)):
        run(host,args=altered,context=context,approval=approval)
    assert host['state']['executed']==0
    assert run(host,context=context,approval=approval)['state']=='allow'
    with pytest.raises((ValueError,PermissionError)):
        run(host,context=context,approval=approval)
    assert host['state']['executed']==1


def test_execute_scope_is_not_inferred_from_file_read_grant(host):
    install(host); authority=host['authority']; old=authority.contract
    authority.update_contract(TaskContract(old.task_id,old.agent_id,old.goal,old.purpose,2,(old.grants[1],)))
    result=run(host)
    assert result['state']!='allow' and result['state']!='ask' and host['state']['executed']==0


@pytest.mark.parametrize('status,exit_code',[('completed',1),('timeout',None),('cancelled',None)])
def test_known_failed_or_cancelled_test_closes_execution_receipt(host,status,exit_code):
    install(host); host['state'].update(status=status,exit_code=exit_code)
    result,_,_=approve_and_run(host)
    assert result['state']=='allow', 'Known process outcome is valid feedback, not success of assertions.'
    assert result['result']['structuredContent']['test_run']['exit_code']==exit_code
    host['runtime'].effect_reconciler.require_resolved()


@pytest.mark.parametrize('mode',['cleanup','changed-observation','wrong-image','network','limits'])
def test_uncertain_or_mismatched_observation_fences_next_dispatch(host,mode):
    install(host)
    if mode=='cleanup': host['state']['cleanup']=False
    else:
        def mutate(receipt):
            if mode=='changed-observation':receipt['exit_code']=9
            elif mode=='wrong-image':receipt['image_id']='sha256:'+'d'*64
            elif mode=='network':receipt['isolation']['network']='bridge'
            else:receipt['isolation']['pids']=32
        host['state']['mutate']=mutate
    result,_,_=approve_and_run(host)
    assert result['state']=='unknown' and host['state']['executed']==1
    assert list(host['control'].glob('pending-effect-*.json'))
    with pytest.raises((RuntimeError,ValueError)):
        host['runtime'].effect_reconciler.require_resolved()
    with pytest.raises((RuntimeError,ValueError)):
        host['runtime'].call('fs.read',{'path':'facts.txt'})
    assert host['transport'].calls==[]


@pytest.mark.parametrize('change',[{'network':'bridge'},{'pids':9},{'memory_mib':4097},{'timeout_seconds':901},
                                  {'image_id':'python:latest'},{'argv':[]},{'cwd':'/etc'},{'version':True}])
def test_invalid_execution_contract_never_reaches_review_or_dispatch(host,change):
    install(host); args={**host['args'],'execution_contract':canonical(contract(**change))}
    with pytest.raises(ValueError): run(host,args=args)
    assert host['state']['executed']==0
    assert not any(row['type'] in {'tool_dispatch','semantic_request'} for row in events(host))


def test_duplicate_json_noncanonical_and_snapshot_mismatch_are_refused(host):
    install(host)
    values=[json.dumps(contract()),canonical(contract())[:-1]+',"version":1}',canonical(contract(snapshot_sha256='e'*64))]
    for index,value in enumerate(values):
        with pytest.raises(ValueError):
            run(host,args={**host['args'],'execution_contract':value},context=host['context']('bad-'+str(index)))
    assert host['state']['executed']==0


@pytest.mark.parametrize('prior',['call','context','installed'])
def test_installation_is_immutable_after_boundary_or_call(host,prior):
    if prior=='call':host['runtime'].call('fs.read',{'path':'facts.txt'})
    elif prior=='context':host['context']('already-started')
    else:install(host)
    with pytest.raises((ValueError,RuntimeError)):
        install(host)


def test_pending_test_survives_closed_runtime_and_cannot_be_retried(host):
    install(host); host['state']['cleanup']=False
    result,_,_=approve_and_run(host);assert result['state']=='unknown';host['runtime'].close()
    with pytest.raises((RuntimeError,ValueError)):
        AgentRuntime(host['authority'],host['control'],source_ids=(host['source'].source_id,),_transport=host['transport'])
    assert host['state']['executed']==1
