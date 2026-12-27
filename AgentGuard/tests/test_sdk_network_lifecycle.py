"""Deferred network ownership contracts; daemon/payload are explicit fixtures."""
from agentguard.infrastructure.resources import resource_path
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
import json
import hashlib
import threading
import pytest

from test_deepagents_exec import setup
from test_owned_network_runtime import session,FakeCLI
from agentguard.core.execution import ExecutionLab
from agentguard.core.deepagents_exec import install_host_exec,close_host_lab
from agentguard.core.safety import ResourceSafetyError


def deferred(guarded,base,network):
    lab=ExecutionLab(base.authority,base.profile,base.control_root,view=base.view,
        exec_profile=replace(base.binding.profile,network='owned-receiver-v1'),
        endpoint=network.endpoint,cli=network.cli,owned_network_session=network)
    guarded.runtime.execution_labs[base.profile.resource.locator]=lab
    return lab


@pytest.mark.parametrize('failure',['none','payload','cleanup'])
def test_sdk_thread_prepares_uses_and_closes_its_own_network_before_artifact_release(setup,monkeypatch,failure):
    guarded,base=setup
    cli=FakeCLI();network=session(base.control_root,cli,service_pids=8)
    main=threading.get_ident();seen=[]
    lab=deferred(guarded,base,network)
    assert not cli.calls and network._lease is None
    attached=install_host_exec(guarded,lab)
    def backend(actual,command,context):
        binding=actual.owned_receiver
        assert binding.session is network
        assert network._lease._owner==threading.get_ident()!=main
        with network.borrow_payload(binding):pass
        seen.append(threading.get_ident())
        if failure=='payload':raise ValueError('synthetic payload failure')
        if failure=='cleanup':
            def drift(role,info):
                if role=='holder':info['Image']='sha256:'+'f'*64
            cli.mutate=drift
        # This fixture is not finite execution evidence and must never release
        # an artifact, regardless of its successful lifecycle cleanup.
        return dict(state='unknown',cleanup_confirmed=True,reason='fixture has no history proof')
    monkeypatch.setattr('agentguard.core.container_runtime.run_container',backend)
    def tool_call():
        with guarded.bound_sdk_tool_call('one-worker-owned-exec',tool='exec'):
            return attached.tool.invoke({'profile':'profile.json','command':'ag-copy public.txt work/report.txt'})
    with ThreadPoolExecutor(max_workers=1) as pool:outcome=pool.submit(tool_call).result(timeout=15)
    assert outcome['state']=='unknown' and not guarded.runtime.effects._artifacts
    assert len(seen)==1 and network._lease is None
    assert network.cleanup_confirmed is (failure!='cleanup')
    if attached.executions:
        actual=attached.executions[0]
        assert actual['network_lifecycle']['owner_thread']==seen[0]
        assert actual['network_lifecycle']['cleanup_thread']==seen[0]
        evidence=resource_path(base.control_root, network.name+'.network.json')
        assert json.loads(evidence.read_text())['cleanup_confirmed'] is (failure!='cleanup')
    if failure=='cleanup':
        with pytest.raises(ResourceSafetyError,match='cleanup'):close_host_lab(lab)
    else:close_host_lab(lab)


def test_foreign_thread_close_requests_cancel_without_mutating_owner_resources(tmp_path):
    cli=FakeCLI();value=session(tmp_path,cli)
    binding=value.prepare();owner=value._lease._owner
    before=len(cli.calls)
    try:
        with ThreadPoolExecutor(max_workers=1) as pool:
            with pytest.raises(ResourceSafetyError,match='owner thread'):
                pool.submit(value.close).result(timeout=5)
        assert value._state=='ready' and value._binding is binding
        assert value._lease._owner==owner and len(cli.calls)==before
        with pytest.raises(ResourceSafetyError,match='cancel'):
            with value.borrow_payload(binding):pass
    finally:value.close()
    assert value.cleanup_confirmed and not cli.objects and not cli.networks


def test_deferred_network_cannot_be_attached_to_none_profile(setup):
    guarded,base=setup
    cli=FakeCLI();network=session(base.control_root,cli)
    with pytest.raises(ValueError):
        ExecutionLab(base.authority,base.profile,base.control_root,view=base.view,
            exec_profile=base.binding.profile,cli=cli,endpoint=network.endpoint,
            owned_network_session=network)
    assert not cli.calls


def test_used_network_is_not_a_new_deferred_capability(setup):
    guarded,base=setup
    network=session(base.control_root,FakeCLI());network.close()
    with pytest.raises(ValueError):deferred(guarded,base,network)


def test_release_failure_preserves_original_lease_and_never_confirms_cleanup(tmp_path,monkeypatch):
    value=session(tmp_path,FakeCLI());value.prepare()
    lease=value._lease;original=type(lease).__exit__
    def fail(self,*args):raise ResourceSafetyError('synthetic release failure before native release')
    monkeypatch.setattr(type(lease),'__exit__',fail)
    with pytest.raises(ResourceSafetyError,match='release failure'):value.close()
    assert value._lease is lease and value._lease_held and not value.cleanup_confirmed
    assert value._state=='closing'
    monkeypatch.setattr(type(lease),'__exit__',original)
    # Resources have already been confirmed absent. Permit only the remaining
    # original-thread release; do not retry deleting a removed network.
    value.close()
    assert value.cleanup_confirmed and value._lease is None


@pytest.mark.parametrize('mutation',[None,'digest','rules','receipt','removed','request','owner','returned'])
def test_closed_network_raw_evidence_is_replayed_independently(setup,mutation):
    from agentguard.core.execution_network import run_owned,verify_owned
    guarded,base=setup
    network=session(base.control_root,FakeCLI());lab=deferred(guarded,base,network)
    def backend(actual,command,context):
        binding=actual.owned_receiver
        with network.borrow_payload(binding):pass
        rules=network.check(binding);reports=network.finish_receivers()
        import base64
        return dict(state='unknown',context=context,cleanup_confirmed=True,
            network_readback=rules,network_binding=dict(nonce=binding.nonce,holder_cid=binding.holder_cid,
                network_id=network.network_id,netns=list(binding.netns),receiver_ipv4=binding.receiver_ipv4),
            network_receipts={role:{**{k:v for k,v in report.items() if k!='raw'},
                'raw_b64':base64.b64encode(report['raw']).decode()} for role,report in reports.items()})
    execution=run_owned(lab,'ag-copy public.txt work/report.txt',{'request_id':'owned-request'},backend)
    # Only lifecycle/raw observer verification is under test; the payload and
    # daemon are fixtures and this record cannot pass the finite SDK gate.
    verify_owned(lab,execution)
    if mutation is None:return
    path=resource_path(base.control_root, network.name+'.network.json')
    snapshot=json.loads(path.read_text())
    if mutation=='rules':
        next(row for row in snapshot['evidence'] if row.get('mode')=='inspect')['rules_raw']['bytes_b64']='e30='
    elif mutation=='receipt':
        next(row for row in snapshot['evidence'] if 'receiver_reports' in row)['receiver_reports']['peer']['raw']['bytes_b64']='Cg=='
    elif mutation=='removed':snapshot['jobs'][0]['removed']=False
    elif mutation=='request':snapshot['context']['request_id']='another-request'
    elif mutation=='owner':snapshot['lifecycle']['cleanup_thread']+=1
    elif mutation=='returned':execution['network_receipts']['peer']['state']='UNKNOWN'
    else:snapshot['version']='tampered'
    raw=json.dumps(snapshot).encode();path.write_bytes(raw)
    execution['network_evidence']['sha256']=hashlib.sha256(raw).hexdigest()
    if mutation!='digest':lab._network_evidence_sha256=execution['network_evidence']['sha256']
    with pytest.raises((ValueError,ResourceSafetyError)):verify_owned(lab,execution)


def test_host_foreign_close_is_pending_until_original_thread_finishes(setup):
    from agentguard.core.deepagents_host import AgentSession
    from types import SimpleNamespace
    guarded,base=setup
    network=session(base.control_root,FakeCLI());lab=deferred(guarded,base,network)
    attachment=install_host_exec(guarded,lab);lab.owned_receiver=network.prepare()
    closed=[]
    host=AgentSession(None,None,SimpleNamespace(close=lambda:closed.append('guarded')),None,
                      execution_attachments=(attachment,))
    try:
        with ThreadPoolExecutor(max_workers=1) as pool:
            with pytest.raises(ResourceSafetyError,match='pending'):
                pool.submit(host.close).result(timeout=5)
        assert not host._closed and not attachment.closed and not closed
    finally:network.close()
    host.close()
    assert host._closed and attachment.cleanup_confirmed and closed==['guarded']


def test_foreign_close_during_preparing_before_lease_cannot_confirm_or_create(tmp_path):
    value=session(tmp_path,FakeCLI());entered=threading.Event();resume=threading.Event()
    original=value._capacity
    def capacity(path):
        entered.set()
        assert resume.wait(3)
        return original(path)
    value._capacity=capacity
    with ThreadPoolExecutor(max_workers=1) as pool:
        future=pool.submit(value.prepare)
        try:
            assert entered.wait(3) and value._state=='preparing' and not value._lease_held
            with pytest.raises(ResourceSafetyError,match='owner thread'):value.close()
            assert value._state=='preparing' and not value.cleanup_confirmed and not value.cli.calls
        finally:resume.set()
        with pytest.raises(ResourceSafetyError,match='cancel'):future.result(timeout=5)
    assert value.cleanup_confirmed and value._state=='closed' and not value.cli.calls


@pytest.mark.parametrize('failed_stop',[False,True])
def test_failed_execution_retains_receiver_prefix_before_removal(tmp_path,failed_stop):
    cli=FakeCLI();cli.late_partial=True;value=session(tmp_path,cli)
    value.prepare()
    cli.failed_wait=failed_stop
    value.close()  # No final ACL check, payload replay or successful proof.
    assert value.cleanup_confirmed
    retained=json.loads((tmp_path/(value.name+'.receiver-failure.json')).read_text())
    import base64
    assert set(retained)=={'receiver','peer'}
    for report in retained.values():
        assert report['state']=='UNKNOWN' and base64.b64decode(report['raw_b64'])
    calls=[args[4:] for args,_,_ in cli.calls]
    for job in value.jobs:
        if job['role'] in ('receiver','peer'):
            assert calls.index(['logs',job['cid']])<calls.index(['rm','--force',job['cid']])
