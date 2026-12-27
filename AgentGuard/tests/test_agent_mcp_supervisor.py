"""Owned MCP lifecycle with inert Docker/native peers and real resource leases."""
import copy
import hashlib
import json
from pathlib import Path
import sys
import threading
import time
import pytest

from agentguard.agent.contracts import TaskContext
from agentguard.core.execution import CLIResult
from agentguard.workspaces.execution import ExecutionCapacity
from agentguard.agent.mcp_container import BASE_IMAGE,TMPFS,WORKER_ARGV,runtime_environment

IMAGE='sha256:'+'b'*64
CID='c'*64


def context():return TaskContext('owner','chat-test','task-'+'a'*24,'task-'+'a'*24,'d'*64)


class Docker:
    executable=sys.executable
    def __init__(self):
        self.calls=[];self.events=[];self.exists=False;self.row=None;self.bad_config=False;self.foreign=False
        self.lost_create=False;self.inspect_fails=False;self.rm_fails=False;self.control_unknown=False;self.before_run=None
        self.image_env=['PATH=/usr/local/bin:/usr/bin','LANG=C.UTF-8']
        self.platform_security=['name=seccomp,profile=builtin']
    def run(self,arguments,**options):
        self.calls.append(list(arguments));args=arguments[4:];command=args[0]
        if self.before_run:self.before_run(command)
        state='completed';code=0;out='';err='';cleanup=True
        def option(name):return args[args.index(name)+1]
        if command=='info':
            out=json.dumps(dict(os='linux',memory=8*1024**3,security=self.platform_security))
            if self.control_unknown:cleanup=False;state='unknown';code=None
        elif command=='image':
            assert args[-1]==BASE_IMAGE
            out=json.dumps([dict(Id=IMAGE,Config=dict(Env=self.image_env),RepoDigests=['python@'+BASE_IMAGE.split('@')[1]],Os='linux')])
        elif command=='create':
            self.events.append('create');labels=dict(v.split('=',1) for i,v in enumerate(args) if i and args[i-1]=='--label')
            bind=dict(part.split('=',1) if '=' in part else (part,True) for part in option('--mount').split(','))
            explicit_env=[v for i,v in enumerate(args) if i and args[i-1]=='--env']
            env=dict(v.split('=',1) for v in self.image_env);env.update(dict(v.split('=',1) for v in explicit_env))
            self.row=dict(id=CID,name='/'+option('--name'),labels=labels,image=IMAGE,argv=list(WORKER_ARGV),
                entrypoint=[option('--entrypoint')],cwd=option('--workdir'),user=option('--user'),network=option('--network'),
                readonly_rootfs='--read-only' in args,privileged=False,cap_drop=[option('--cap-drop')],memory=int(option('--memory')),
                memory_swap=int(option('--memory-swap')),pids=int(option('--pids-limit')),nano_cpus=int(float(option('--cpus'))*10**9),
                init=False,log_config={'Type':option('--log-driver'),'Config':{}},publish_all_ports=False,shm_size=int(option('--shm-size')),
                pid_mode='',ipc_mode=option('--ipc'),cap_add=None,devices=[],device_requests=None,port_bindings={},
                env=sorted(k+'='+v for k,v in env.items()),tmpfs={'/tmp':option('--tmpfs').split(':',1)[1]},
                security_opt=[option('--security-opt')],mounts=[dict(Type=bind['type'],Destination=bind['dst'],RW=False,Source=bind['src'])],
                running=False,exit_code=0,started_at='')
            if self.bad_config:self.row['network']='host'
            if self.foreign:self.row['labels']['agentguard.owner']='foreign'
            self.exists=True;Path(option('--cidfile')).write_text(CID,encoding='ascii');out=CID
            if self.lost_create:state='unknown';code=None;out=''
        elif command=='inspect':
            if self.inspect_fails:code=1;err='permission denied connecting to daemon'
            elif not self.exists:code=1;err='Error: No such object: '+args[-1]
            else:out=json.dumps(self.row)
        elif command=='stop':
            assert args[-1]==CID;self.events.append('stop');self.row['running']=False
        elif command=='rm':
            assert args[-1]==CID;self.events.append('rm')
            if self.rm_fails:code=1;err='cleanup refused'
            else:self.exists=False
        else:raise AssertionError(args)
        return CLIResult(state,True,code,out.encode(),err.encode(),.001,cleanup_confirmed=cleanup)


class Process:
    def __init__(self):self.alive=True
    def poll(self):return None if self.alive else 0


class Tree:
    cleanup_confirmed=False
    def resource_limits(self):return dict(memory_bytes=256*1024**2,pids=4,kill_on_close=True,peak_memory_bytes=8*1024**2)


class Client:
    def __init__(self,docker):
        self.docker=docker;self._process_tree=Tree();self.process=Process();self._cleanup_complete=False;self._closed=False
        self._fatal=threading.Event();self._ready=True;self.catalog_changed=False;self.calls=[];self.close_fails=False;self.fail=False
        self.server_info=dict(protocolVersion='2025-11-25',capabilities=dict(tools={}),serverInfo=dict(name='owned',version='1'))
        docker.row['running']=True;docker.events.append('attach')
    def request(self,method,params,**kwargs):
        self.calls.append((method,copy.deepcopy(params)))
        if self.fail:raise OSError('Owned synthetic lost reply')
        return dict(tools=[]) if method=='tools/list' else dict(content=[],structuredContent={'body':'owned'})
    def close(self):
        self.docker.events.append('native-close')
        if self.close_fails:raise OSError('Owned synthetic readers did not join')
        self._cleanup_complete=True;self._closed=True;self._process_tree.cleanup_confirmed=True;self.process.alive=False


def setup(tmp_path,*,docker=None,available=16*1024**3,factory_fails=False,stop=None,deadline=None):
    from agentguard.agent.mcp_supervisor import MCPContainerChannel
    docker=docker or Docker();clients=[];seen=[];capacity=ExecutionCapacity(tmp_path/'capacity',available=lambda:available)
    raw=b'Only the accepted document.';docs=[dict(path='note.txt',size=len(raw),sha256=hashlib.sha256(raw).hexdigest())]
    def factory(command,**kwargs):
        seen.append((list(command),kwargs))
        if factory_fails:raise OSError('Native constructor may already have made a process')
        client=Client(docker);clients.append(client);return client
    def build():return MCPContainerChannel(tmp_path,context(),docs,lambda name:raw,cli=docker,capacity=capacity,
        client_factory=factory,stop_requested=stop,deadline=deadline)
    return build,docker,clients,seen,capacity


def test_exact_owned_container_native_limits_and_cleanup_proof_order(tmp_path):
    build,docker,clients,seen,capacity=setup(tmp_path);channel=build()
    assert docker.exists and len(capacity.active())==2
    assert channel.request('tools/list',{})==dict(tools=[])
    command,kwargs=seen[0]
    assert command[1:5]==docker.calls[0][:4] and command[5:]==['start','--attach','--interactive',CID]
    assert kwargs['native_profile']=='component-v1' and 0<kwargs['timeout']<=5
    closed=channel.close()
    assert closed['cleanup_confirmed'] is True and not docker.exists and not capacity.active()
    assert docker.events.index('native-close')<docker.events.index('stop')<docker.events.index('rm')
    assert channel.receipt()['native_limits']['memory_bytes']==256*1024**2
    assert 'docker-config' not in json.dumps(channel.receipt())


def test_less_than_four_gib_never_creates_or_starts_native_peer(tmp_path):
    build,docker,clients,seen,capacity=setup(tmp_path,available=4*1024**3-1)
    with pytest.raises(RuntimeError):build()
    assert docker.calls==[] and not clients and not seen and not capacity.active()


def test_control_cli_has_own_durable_reservation_before_every_call(tmp_path):
    docker=Docker();build,docker,clients,seen,capacity=setup(tmp_path,docker=docker);observed=[]
    docker.before_run=lambda command:observed.append((command,list(capacity.active().values())))
    channel=build()
    try:
        assert all(len(rows)==3 and sorted(r['pids'] for r in rows)==[4,4,8] for _,rows in observed)
        assert all(sum(r['memory_bytes'] for r in rows)==1024**3 for _,rows in observed)
    finally:channel.close()


def test_changed_isolation_prevents_attach_and_only_owned_container_is_removed(tmp_path):
    docker=Docker();docker.bad_config=True;build,docker,clients,seen,capacity=setup(tmp_path,docker=docker)
    with pytest.raises(PermissionError):build()
    assert not seen and not clients and not docker.exists and not capacity.active()


def test_foreign_labels_never_cleanup_another_container(tmp_path):
    docker=Docker();docker.foreign=True;build,docker,clients,seen,capacity=setup(tmp_path,docker=docker)
    with pytest.raises(PermissionError):build()
    assert docker.exists and capacity.active() and 'rm' not in docker.events
    assert (tmp_path/'mcp-runtime'/'active.json').exists()


def test_create_lost_ack_discovers_only_random_owned_name_and_labels(tmp_path):
    docker=Docker();docker.lost_create=True;build,docker,clients,seen,capacity=setup(tmp_path,docker=docker)
    with pytest.raises(RuntimeError):build()
    assert not docker.exists and not capacity.active() and not seen
    inspections=[args[-1] for args in docker.calls if args[4]=='inspect']
    assert inspections[0].startswith('agentguard-mcp-')
    assert set(inspections)<={CID,docker.row['name'][1:]}


def test_native_constructor_without_handle_retains_fence_and_leases_no_restart(tmp_path):
    build,docker,clients,seen,capacity=setup(tmp_path,factory_fails=True)
    with pytest.raises(OSError):build()
    assert not docker.exists and capacity.active() and (tmp_path/'mcp-runtime'/'active.json').exists()
    prior=len(docker.calls)
    with pytest.raises(PermissionError):build()
    assert len(docker.calls)==prior and len(seen)==1


def test_unknown_control_cleanup_does_not_release_or_claim_complete(tmp_path):
    docker=Docker();docker.control_unknown=True;build,docker,clients,seen,capacity=setup(tmp_path,docker=docker)
    with pytest.raises(RuntimeError):build()
    assert len(capacity.active())==3 and not docker.exists and not seen
    assert (tmp_path/'mcp-runtime'/'active.json').exists()


def test_disconnect_never_retries_and_unclean_native_retains_reservations(tmp_path):
    build,docker,clients,seen,capacity=setup(tmp_path);channel=build();client=clients[0];client.fail=True;client.close_fails=True
    with pytest.raises(OSError):channel.request('tools/call',dict(name='read_document',arguments=dict(path='note.txt')))
    assert len(client.calls)==1
    assert channel.close()['cleanup_confirmed'] is False and capacity.active()
    with pytest.raises((RuntimeError,PermissionError)):channel.request('tools/list',{})
    assert len(client.calls)==1
    client.close_fails=False
    assert channel.close()['cleanup_confirmed'] is True and not capacity.active()
    assert channel.receipt()['unconfirmed_requests']==1


@pytest.mark.parametrize('failure',['inspect_fails','rm_fails'])
def test_daemon_or_removal_errors_are_not_absence_proof(tmp_path,failure):
    build,docker,clients,seen,capacity=setup(tmp_path);channel=build();setattr(docker,failure,True)
    assert channel.close()['cleanup_confirmed'] is False and capacity.active()
    setattr(docker,failure,False)
    assert channel.close()['cleanup_confirmed'] is True and not capacity.active()


def test_idle_stop_watchdog_closes_without_request_and_without_replay(tmp_path):
    stop=threading.Event();build,docker,clients,seen,capacity=setup(tmp_path,stop=stop.is_set);channel=build();stop.set()
    assert channel.finished.wait(3)
    assert not docker.exists and not capacity.active() and clients[0].calls==[]
    assert channel.receipt()['cleanup_confirmed'] is True


def test_idle_original_deadline_closes_peer_without_reset(tmp_path,monkeypatch):
    from types import SimpleNamespace
    from agentguard.agent import mcp_supervisor
    offset=[0];real_time=time.time;real_monotonic=time.monotonic
    monkeypatch.setattr(mcp_supervisor,'time',SimpleNamespace(time=lambda:real_time()+offset[0],monotonic=real_monotonic))
    build,docker,clients,seen,capacity=setup(tmp_path,deadline=real_time()+30);channel=build();offset[0]=60
    assert channel.finished.wait(3)
    assert not docker.exists and not capacity.active() and clients[0].calls==[]


def test_private_config_and_literal_local_endpoint_ignore_docker_host_environment(tmp_path,monkeypatch):
    monkeypatch.setenv('DOCKER_HOST','tcp://untrusted.invalid:2375')
    build,docker,clients,seen,capacity=setup(tmp_path);channel=build()
    try:
        assert all(args[:1]==['--config'] and args[2]=='--host' and args[3] in {'npipe:////./pipe/docker_engine','unix:///var/run/docker.sock'} for args in docker.calls)
        assert 'untrusted.invalid' not in str(docker.calls)+str(seen)
        config=Path(docker.calls[0][1]);(config/'config.json').write_text('{}')
        with pytest.raises(PermissionError):channel.request('tools/list',{})
        (config/'config.json').unlink()
    finally:channel.close()


def test_edited_journal_cannot_supply_a_foreign_cleanup_target(tmp_path):
    build,docker,clients,seen,capacity=setup(tmp_path);channel=build();name=channel.record_id+'.json'
    original=channel.store.read(name);changed=copy.deepcopy(original);changed['container']['container_id']='f'*64
    channel.store.write(name,changed)
    with pytest.raises(PermissionError):channel.close()
    assert docker.exists and not clients[0]._cleanup_complete
    channel.store.write(name,original);assert channel.close()['cleanup_confirmed']


@pytest.mark.parametrize('security',[[],['name=seccomp,profile=unconfined']])
def test_daemon_without_the_declared_default_seccomp_is_not_used(tmp_path,security):
    docker=Docker();docker.platform_security=security;build,docker,clients,seen,capacity=setup(tmp_path,docker=docker);channel=None
    try:
        with pytest.raises(RuntimeError):channel=build()
        assert 'create' not in docker.events and clients==[] and not capacity.active()
    finally:
        if channel is not None:channel.close()


def test_live_request_is_reported_unconfirmed_until_its_actual_reply(tmp_path):
    build,docker,clients,seen,capacity=setup(tmp_path);channel=build();entered=threading.Event();release=threading.Event();errors=[]
    def blocked(*args,**kwargs):entered.set();release.wait(3);return dict(tools=[])
    clients[0].request=blocked
    def request():
        try:channel.request('tools/list',{})
        except Exception as error:errors.append(error)
    thread=threading.Thread(target=request);thread.start()
    try:
        assert entered.wait(2)
        assert channel.receipt()['unconfirmed_requests']==1
    finally:release.set();thread.join(3);assert channel.close()['cleanup_confirmed']
    assert not errors and not thread.is_alive() and channel.receipt()['unconfirmed_requests']==0
