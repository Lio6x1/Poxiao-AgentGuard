"""Container ownership and lifetime tests; the Docker peer is fully inert."""
import copy
import json
from pathlib import Path
import sys
import threading
import pytest
from agentguard.core.execution import CLIResult
from agentguard.agent.browser_sessions import BrowserSessions
from agentguard.workspaces.execution import ExecutionCapacity
from tests.test_browser_container import IMAGE,CID,config
from tests.test_browser_contracts import scope
from tests.test_project_ranges import context


class Docker:
    executable=sys.executable
    def __init__(self):
        self.calls=[];self.exists=False;self.row=None;self.get_record=None
        self.foreign=False;self.bad_config=False;self.lost_create=False;self.inspect_error=False;self.cleanup_fails=False
    def run(self,arguments,**options):
        self.calls.append(list(arguments));args=arguments[4:];command=args[0]
        state='completed';code=0;out='';err=''
        if command=='info':out=json.dumps(dict(os='linux',memory=8*1024**3,security=[]))
        elif command=='image':out=json.dumps(dict(id=IMAGE,user='10001:10001',env=['PATH=/usr/bin:/bin']))
        elif command=='create':
            record=self.get_record();self.row=config(record);self.exists=True
            self.row['labels']['agentguard.run']=record['run_id'];self.row['argv'][-1]=record['run_id']
            if self.foreign:self.row['labels']['agentguard.owner']='foreign'
            if self.bad_config:self.row['network']='host'
            Path(args[args.index('--cidfile')+1]).write_text(CID,encoding='ascii');out=CID
            if self.lost_create:state='unknown';code=None;out=''
        elif command=='inspect':
            if self.inspect_error:code=1;err='permission denied connecting to daemon'
            elif not self.exists:code=1;err='Error: No such object'
            else:out=json.dumps(self.row)
        elif command=='rm':
            if self.cleanup_fails:code=1;err='cleanup failed'
            else:self.exists=False
        elif command=='ps':out=CID if self.exists else ''
        else:raise AssertionError(args)
        return CLIResult(state,True,code,out.encode(),err.encode(),0,cleanup_confirmed=True)


class Transport:
    host_limits=dict(memory_bytes=256*1024**2,pids=4,kill_on_close=True,peak_memory_bytes=16*1024**2)
    def __init__(self,docker):self.docker=docker;self.alive=True;self.native_cleanup_confirmed=False;self.calls=[];self.close_fails=False
    def request(self,operation,arguments,**options):
        self.calls.append((operation,copy.deepcopy(arguments)))
        if operation=='hello':
            self.docker.row['running']=True
            return dict(playwright_version='1.63.0',chromium_revision='1243',browser_version='153.0.8010.12',sandbox_requested=True)
        return dict(page_id=arguments.get('page_id'),text='fixture')
    def close(self):
        if not self.close_fails:self.native_cleanup_confirmed=True;self.alive=False


def setup(tmp_path,*,factory_fails=False):
    from agentguard.agent.browser_supervisor import BrowserSupervisor
    sessions=BrowserSessions(tmp_path/'sessions');ctx=context();session=sessions.prepare(ctx,scope(ctx));docker=Docker();streams=[]
    capacity=ExecutionCapacity(tmp_path/'execution-capacity',available=lambda:16*1024**3)
    def factory(*args,**kw):
        if factory_fails:raise OSError('Synthetic unknown native constructor outcome')
        result=Transport(docker);streams.append(result);return result
    supervisor=BrowserSupervisor(tmp_path,sessions,cli=docker,capacity=capacity,transport_factory=factory)
    docker.get_record=lambda:supervisor._row['container']
    return supervisor,ctx,session['id'],docker,streams,capacity


def test_browser_supervisor_starts_exact_worker_then_releases_only_after_both_cleanup_proofs(tmp_path):
    supervisor,ctx,session,docker,streams,capacity=setup(tmp_path)
    result=supervisor.start(ctx,session,IMAGE)
    from agentguard.agent.browser_container import WORKER_LEASES
    assert result['state']=='running' and len(capacity.active())==len(WORKER_LEASES)+1 and docker.exists
    assert streams[0].calls[0][0]=='hello'
    closed=supervisor.close(ctx,session)
    assert closed['state']=='closed' and closed['cleanup_confirmed'] and not capacity.active()
    assert not docker.exists and streams[0].native_cleanup_confirmed


def test_actual_native_readback_includes_peak_telemetry_without_changing_limits(tmp_path,monkeypatch):
    monkeypatch.setattr(Transport,'host_limits',dict(memory_bytes=256*1024**2,pids=4,
        kill_on_close=True,peak_memory_bytes=16*1024**2))
    supervisor,ctx,session,docker,streams,capacity=setup(tmp_path)
    try:assert supervisor.start(ctx,session,IMAGE)['state']=='running'
    finally:
        if supervisor._row is not None:supervisor.close(ctx,session)
    assert not docker.exists and not capacity.active()


def test_second_supervisor_or_new_scope_cannot_overlap_a_live_or_unknown_host_browser(tmp_path):
    supervisor,ctx,session,docker,streams,capacity=setup(tmp_path);supervisor.start(ctx,session,IMAGE)
    from agentguard.agent.browser_supervisor import BrowserSupervisor
    second=BrowserSupervisor(tmp_path,supervisor.sessions,cli=docker,capacity=capacity)
    try:
        with pytest.raises(PermissionError):second.start(ctx,session,IMAGE)
        with pytest.raises(PermissionError):supervisor.close(context('other'),session)
    finally:supervisor.close(ctx,session)


@pytest.mark.parametrize('failure',['bad_config','lost_create'])
def test_failed_start_cleans_exact_owned_container_and_does_not_claim_started(tmp_path,failure):
    supervisor,ctx,session,docker,streams,capacity=setup(tmp_path);setattr(docker,failure,True)
    with pytest.raises((RuntimeError,PermissionError)):supervisor.start(ctx,session,IMAGE)
    assert not docker.exists and not capacity.active() and supervisor.status(ctx,session)['state']=='closed'


def test_foreign_container_or_unavailable_inspection_is_unknown_and_retains_fence(tmp_path):
    supervisor,ctx,session,docker,streams,capacity=setup(tmp_path);docker.foreign=True
    with pytest.raises(PermissionError):supervisor.start(ctx,session,IMAGE)
    assert docker.exists and capacity.active() and supervisor.status(ctx,session)['state']=='unknown'
    assert not any(args[4]=='rm' for args in docker.calls)


@pytest.mark.parametrize('failure',['inspect_error','cleanup_fails'])
def test_docker_cleanup_failure_never_becomes_absence_proof(tmp_path,failure):
    supervisor,ctx,session,docker,streams,capacity=setup(tmp_path);supervisor.start(ctx,session,IMAGE)
    setattr(docker,failure,True);result=supervisor.close(ctx,session)
    assert result['state']=='unknown' and capacity.active() and not result['cleanup_confirmed']
    setattr(docker,failure,False);assert supervisor.close(ctx,session)['cleanup_confirmed'] and not capacity.active()


def test_native_constructor_or_cleanup_uncertainty_keeps_reservations(tmp_path):
    supervisor,ctx,session,docker,streams,capacity=setup(tmp_path,factory_fails=True)
    with pytest.raises(OSError):supervisor.start(ctx,session,IMAGE)
    assert not docker.exists and capacity.active() and supervisor.status(ctx,session)['state']=='unknown'


def test_idle_cancel_watcher_closes_owned_container_and_native_peer(tmp_path):
    supervisor,ctx,session,docker,streams,capacity=setup(tmp_path);stop=threading.Event()
    supervisor.start(ctx,session,IMAGE,stop_requested=stop.is_set);stop.set()
    assert supervisor._finished.wait(3)
    assert not docker.exists and streams[0].native_cleanup_confirmed and not capacity.active()


def test_edited_journal_cannot_become_new_live_scope_or_cleanup_target(tmp_path):
    supervisor,ctx,session,docker,streams,capacity=setup(tmp_path);supervisor.start(ctx,session,IMAGE)
    original=supervisor.store.read(session+'.json');changed=copy.deepcopy(original)
    changed['container']['ownership']['token']='f'*48;supervisor.store.write(session+'.json',changed)
    with pytest.raises(PermissionError):supervisor.close(ctx,session)
    assert docker.exists
    supervisor.store.write(session+'.json',original);supervisor.close(ctx,session)


def test_native_cleanup_unknown_keeps_fence_until_the_actual_peer_can_close(tmp_path):
    supervisor,ctx,session,docker,streams,capacity=setup(tmp_path);supervisor.start(ctx,session,IMAGE)
    streams[0].close_fails=True
    result=supervisor.close(ctx,session)
    assert result['state']=='unknown' and not docker.exists and capacity.active()
    streams[0].close_fails=False
    assert supervisor.close(ctx,session)['cleanup_confirmed'] and not capacity.active()


def test_idle_peer_death_closes_container_without_replay(tmp_path):
    supervisor,ctx,session,docker,streams,capacity=setup(tmp_path);supervisor.start(ctx,session,IMAGE)
    streams[0].alive=False
    assert supervisor._finished.wait(3)
    assert not docker.exists and not capacity.active()
    assert [operation for operation,args in streams[0].calls]==['hello']


def test_expired_original_scope_still_allows_owned_cleanup(tmp_path,monkeypatch):
    supervisor,ctx,session,docker,streams,capacity=setup(tmp_path);supervisor.start(ctx,session,IMAGE)
    from agentguard.agent import browser_sessions
    monkeypatch.setattr(browser_sessions.time,'time',lambda:supervisor._scope.expires_at+1)
    assert supervisor.close(ctx,session)['cleanup_confirmed'] and not capacity.active()


def test_original_handshake_and_native_arguments_and_separate_control_reservation(tmp_path):
    supervisor,ctx,session,docker,streams,capacity=setup(tmp_path);original=supervisor._factory;seen=[]
    def factory(*args,**kwargs):seen.append((args,kwargs));return original(*args,**kwargs)
    supervisor._factory=factory;run=docker.run;controls=[]
    def observe(arguments,**options):
        controls.append(list(capacity.active().values()))
        return run(arguments,**options)
    docker.run=observe
    try:
        supervisor.start(ctx,session,IMAGE)
        argv=seen[0][0][1]
        assert argv[0]==sys.executable and argv[1:5]==docker.calls[0][:4]
        assert argv[5:]==['start','--attach','--interactive',CID]
        from agentguard.agent.browser_container import WORKER_LEASES
        assert all(len(rows)==len(WORKER_LEASES)+2 and sum(r['memory_bytes'] for r in rows)==1536*1024**2 for rows in controls)
        assert all(sorted(r['pids'] for r in rows)==[4,4]+[16]*len(WORKER_LEASES) for rows in controls)
        hello=streams[0].calls[0][1];scope=supervisor.sessions.live_scope(ctx,session)
        assert hello['scope_digest']==ctx.scope_digest and hello['origins']==list(scope.origins)
        assert hello['expires_at']==scope.expires_at and hello['byte_limit']==scope.byte_limit
    finally:supervisor.close(ctx,session)


def test_restart_cannot_recover_json_as_authority(tmp_path):
    supervisor,ctx,session,docker,streams,capacity=setup(tmp_path)
    from agentguard.agent.browser_supervisor import BrowserSupervisor
    restarted=BrowserSupervisor(tmp_path,BrowserSessions(tmp_path/'sessions'),cli=docker,capacity=capacity)
    with pytest.raises(PermissionError):restarted.start(ctx,session,IMAGE)
    assert not docker.calls and not capacity.active()


def test_closed_session_is_never_restarted(tmp_path):
    supervisor,ctx,session,docker,streams,capacity=setup(tmp_path);supervisor.start(ctx,session,IMAGE)
    supervisor.close(ctx,session)
    with pytest.raises(PermissionError):supervisor.start(ctx,session,IMAGE)
    assert len(streams)==1 and not capacity.active()


@pytest.mark.parametrize('field,value',[
    ('memory_bytes',float(256*1024**2)),('memory_bytes',512*1024**2),('memory_bytes',None),
    ('pids',4.0),('pids',8),('pids',True),('kill_on_close',1),('kill_on_close',False)])
def test_native_limit_telemetry_does_not_relax_required_limits(tmp_path,monkeypatch,field,value):
    limits=copy.deepcopy(Transport.host_limits);limits[field]=value
    monkeypatch.setattr(Transport,'host_limits',limits)
    supervisor,ctx,session,docker,streams,capacity=setup(tmp_path)
    with pytest.raises(PermissionError):supervisor.start(ctx,session,IMAGE)
    assert streams[0].native_cleanup_confirmed and not docker.exists and not capacity.active()
    assert supervisor.status(ctx,session)['cleanup_confirmed'] and not streams[0].calls
