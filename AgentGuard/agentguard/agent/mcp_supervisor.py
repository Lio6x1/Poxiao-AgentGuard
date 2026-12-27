"""One fixed MCP container and its native stdio peer, with owned cleanup.

Persisted rows are fences and evidence, never recovered process handles or
permission to replay a request. Only the original live instance may clean up.
"""
from __future__ import annotations

from dataclasses import asdict
import copy
import hashlib
import json
import math
import os
from pathlib import Path
import re
import secrets
import threading
import time

from agentguard.core.execution import BoundedCLI,CLIResult
from agentguard.core.transport import StdioClient,PROTOCOL_VERSION
from agentguard.workspaces.execution import ExecutionCapacity
from agentguard.workspaces.projects import check_path,_read_bytes
from agentguard.workspaces.testing import MIN_MEMORY,_INSPECT
from .contracts import TaskContext
from .mcp_container import (BASE_IMAGE,base_image_observation,prepare_bundle,verify_bundle,container_record,
    create_arguments,verify_configuration,owns_container)
from .storage import PrivateStore,digest,encoded,_unique


_INSPECTION=_INSPECT[:-1].replace('{{json .HostConfig.Tmpfs}}','{{json (index .HostConfig "Tmpfs")}}')+','+','.join(
    '"'+key+'":{{json '+source+'}}' for key,source in (
        ('env','.Config.Env'),('init','(index .HostConfig "Init")'),('log_config','.HostConfig.LogConfig'),
        ('devices','.HostConfig.Devices'),('device_requests','(index .HostConfig "DeviceRequests")'),
        ('port_bindings','.HostConfig.PortBindings'),('publish_all_ports','.HostConfig.PublishAllPorts'),
        ('shm_size','.HostConfig.ShmSize'))) + '}'
_INFO='{"memory":{{json .MemTotal}},"os":{{json .OSType}},"security":{{json .SecurityOptions}}}'
_HEX=re.compile('[0-9a-f]{64}\\Z')


class MCPContainerChannel:
    def __init__(self,state_root,ctx,documents,reader,*,cli=None,capacity=None,client_factory=None,
                 stop_requested=None,deadline=None):
        if (not isinstance(ctx,TaskContext) or not callable(reader) or stop_requested is not None and not callable(stop_requested)
                or client_factory is not None and not callable(client_factory)):
            raise ValueError('Original MCP context and trusted host adapters required.')
        now=time.time()
        if deadline is None:deadline=now+300
        if type(deadline) not in (int,float) or not math.isfinite(deadline) or deadline<=now:
            raise ValueError('The original MCP task deadline has expired.')
        self.context=ctx;self.expires_at=min(now+300,deadline);self._deadline=time.monotonic()+min(300,deadline-now)
        self._stop_requested=stop_requested;self._check_stop()
        root=check_path(Path(state_root).absolute());self.store=PrivateStore(root/'mcp-runtime')
        self.capacity=capacity or ExecutionCapacity(root/'execution-capacity');self.cli=cli
        self._factory=client_factory or StdioClient;self._client=None;self._identity=None
        self._leases=[];self._controls=[];self._row=None;self._failed=False
        self._lock=threading.RLock();self._request_lock=threading.Lock();self._close_lock=threading.Lock()
        self._closing=threading.Event();self.finished=threading.Event();self._watcher=None
        self._config=self.store.directory/'docker-config';self._config.mkdir(exist_ok=True,mode=0o700);check_path(self._config)
        info=self._config.lstat();self._config_identity=(info.st_dev,info.st_ino)
        self._host='npipe:////./pipe/docker_engine' if os.name=='nt' else 'unix:///var/run/docker.sock'
        self.record_id='mcp-channel-'+secrets.token_hex(12)
        with self.store.locked():
            if self.store.path('active.json').exists():raise PermissionError('A previous MCP container is live or unresolved; do not replay.')
            if len(self.store.names('mcp-channel-'))>=128:raise PermissionError('MCP evidence capacity reached; preserve and review the previous records.')
            self._row=dict(id=self.record_id,context=asdict(ctx),state='creating',nonce=secrets.token_hex(24),expires_at=self.expires_at,
                container=None,bundle=None,create_attempted=False,native_attempted=False,native_cleanup_confirmed=True,
                container_cleanup_confirmed=True,cleanup_confirmed=False,leases=[],control_leases=[],native_limits=None,
                requests=[],control_receipts=[],failure_type=None)
            self.store.write(self.record_id+'.json',self._row);self.store.write('active.json',self._fence())
        try:self._start(documents,reader)
        except BaseException:
            try:self.close()
            except Exception:pass
            raise

    def _fence(self):return dict(id=self.record_id,nonce=self._row['nonce'],context=asdict(self.context))

    def _validate(self):
        if self.store.read(self.record_id+'.json')!=self._row:raise PermissionError('The original MCP runtime journal changed.')
        if self._row['context']!=asdict(self.context):raise PermissionError('The MCP task context changed.')
        if self._row['state']!='closed' and self.store.read('active.json')!=self._fence():raise PermissionError('The original MCP runtime fence changed.')

    def _update(self,**changes):
        with self._lock,self.store.locked():
            self._validate();self._row.update(copy.deepcopy(changes));self.store.write(self.record_id+'.json',self._row)

    def _check_stop(self):
        if self._stop_requested is None:return False
        value=self._stop_requested()
        if type(value) is not bool:raise ValueError('The trusted MCP stop observer must return a boolean.')
        return value

    def _gate(self):
        if self._closing.is_set() or self._check_stop() or time.time()>=self.expires_at or time.monotonic()>=self._deadline:
            raise InterruptedError('The original MCP run was stopped or expired.')

    def _prefix(self):
        check_path(self._config);info=self._config.lstat()
        if (info.st_dev,info.st_ino)!=self._config_identity or any(self._config.iterdir()):
            raise PermissionError('MCP Docker configuration must remain the original empty private directory.')
        return ['--config',str(self._config),'--host',self._host]

    @staticmethod
    def _json(raw):
        try:
            return json.loads(raw.decode('utf-8'),object_pairs_hook=_unique,
                parse_constant=lambda _:(_ for _ in ()).throw(ValueError('Non-finite Docker observation.')))
        except (UnicodeError,ValueError,RecursionError) as error:raise RuntimeError('Invalid bounded Docker observation.') from error

    def _call(self,arguments,*,check=True,cleanup=False):
        prefix=self._prefix()
        if not cleanup:self._gate()
        lease=self.capacity.acquire(self.context,256*1024**2,4)
        with self._lock:
            self._controls.append(lease);self._update(control_leases=[asdict(v) for v in self._controls])
        # A constructor or run exception may follow process creation. Without a
        # real CLIResult cleanup proof this exact reservation remains fenced.
        if self.cli is None:self.cli=BoundedCLI(memory_mib=256,pids=4)
        timeout=15 if cleanup else max(.001,min(15,self._deadline-time.monotonic()))
        value=self.cli.run([*prefix,*arguments],timeout=timeout,output_bytes=256*1024,
            stop_requested=None if cleanup else self._stop_requested)
        if (not isinstance(value,CLIResult) or type(value.stdout) is not bytes or type(value.stderr) is not bytes
                or len(value.stdout)+len(value.stderr)>256*1024 or type(value.started) is not bool
                or type(value.cleanup_confirmed) is not bool or type(value.elapsed) not in (int,float)
                or not math.isfinite(value.elapsed) or value.elapsed<0):raise RuntimeError('A real bounded Docker CLI observation is required.')
        with self._lock:
            receipts=self._row['control_receipts']
            if len(receipts)>=512:raise RuntimeError('MCP control evidence capacity exceeded.')
            receipts=receipts+[dict(command=arguments[0],state=value.state,started=value.started,returncode=value.returncode,
                stdout_sha256=hashlib.sha256(value.stdout).hexdigest(),stderr_sha256=hashlib.sha256(value.stderr).hexdigest(),cleanup_confirmed=value.cleanup_confirmed)]
            self._update(control_receipts=receipts)
            if value.cleanup_confirmed:
                self.capacity.release(lease,cleanup_confirmed=True);self._controls.remove(lease)
                self._update(control_leases=[asdict(v) for v in self._controls])
        if value.state!='completed' or not value.started or value.cleanup_confirmed is not True or type(value.returncode) is not int:
            raise RuntimeError('Docker CLI outcome or native cleanup is unconfirmed.')
        if check and value.returncode!=0:raise RuntimeError('The fixed MCP Docker operation failed.')
        return value

    def _inspect(self,target,*,allow_absent=False,cleanup=False):
        result=self._call(['inspect','--format',_INSPECTION,target],check=False,cleanup=cleanup)
        if result.returncode!=0:
            error=result.stderr.decode('utf-8','strict').strip()
            if (allow_absent and not result.stdout.strip() and re.fullmatch(
                    r'(?i)(?:Error(?: response from daemon)?:\s*)?No such (?:object|container)(?:: [^\r\n]+)?',error)):
                suffix=error.rsplit(': ',1)[-1]
                if ': ' in error and suffix not in {target,'No such object','No such container'}:
                    raise RuntimeError('Container absence refers to a different target.')
                return None
            raise RuntimeError('Independent MCP container inspection failed.')
        actual=self._json(result.stdout)
        if type(actual) is not dict:raise RuntimeError('An actual MCP container observation is required.')
        return actual

    def _start(self,documents,reader):
        for memory,pids in ((512*1024**2,8),(256*1024**2,4)):
            lease=self.capacity.acquire(self.context,memory,pids);self._leases.append(lease)
            self._update(leases=[asdict(v) for v in self._leases])
        self._gate();bundle=prepare_bundle(self.store.directory/('bundle-'+secrets.token_hex(12)),documents,reader)
        self._update(bundle=bundle)
        platform=self._json(self._call(['info','--format',_INFO]).stdout)
        if (type(platform) is not dict or platform.get('os')!='linux' or type(platform.get('memory')) is not int
                or platform['memory']<MIN_MEMORY or type(platform.get('security')) is not list
                or 'name=seccomp,profile=builtin' not in platform['security']
                or any(type(v) is not str or 'rootless' in v.casefold() or 'userns' in v.casefold() for v in platform['security'])):
            raise RuntimeError('MCP requires the registered rootful local Linux Docker daemon with at least4GiB memory.')
        image=base_image_observation(self._json(self._call(['image','inspect',BASE_IMAGE]).stdout))
        record=container_record(self.context,image['image_id'],bundle,image['image_env'])
        self._update(container=record);self._gate()
        cidfile=self.store.directory/(self.record_id+'.cid')
        arguments=create_arguments(record,cidfile)
        self._update(create_attempted=True,container_cleanup_confirmed=False)
        created=self._call(arguments);cid=created.stdout.decode('ascii').strip()
        if _HEX.fullmatch(cid) is None or _read_bytes(cidfile,100).decode('ascii').strip()!=cid:
            raise RuntimeError('MCP create lacks its exact independent cidfile identity.')
        record['container_id']=cid;self._update(container=record)
        actual=self._inspect(cid);verify_configuration(actual,record)
        if actual.get('running') is not False:raise PermissionError('The fixed MCP container must be stopped before native attach.')
        record['configuration']=actual;self._update(container=record);verify_bundle(bundle);self._gate()
        command=[self.cli.executable,*self._prefix(),'start','--attach','--interactive',cid]
        self._update(native_attempted=True,native_cleanup_confirmed=False)
        self._client=self._factory(command,timeout=max(.001,min(5,self._deadline-time.monotonic())),native_profile='component-v1')
        tree=getattr(self._client,'_process_tree',None)
        limits=tree.resource_limits() if tree is not None else None
        if (type(limits) is not dict or type(limits.get('memory_bytes')) is not int or limits['memory_bytes']!=256*1024**2
                or type(limits.get('pids')) is not int or limits['pids']!=4 or limits.get('kill_on_close') is not True):
            raise PermissionError('Actual native MCP memory, process or ownership limits differ from the fixed profile.')
        info=getattr(self._client,'server_info',None)
        if (getattr(self._client,'_ready',False) is not True or type(info) is not dict or info.get('protocolVersion')!=PROTOCOL_VERSION
                or type(info.get('capabilities')) is not dict or type(info['capabilities'].get('tools')) is not dict):
            raise PermissionError('The actual MCP initialization did not establish the fixed tool protocol.')
        running=self._inspect(cid);verify_configuration(running,record)
        if running.get('running') is not True or not self._native_alive():raise RuntimeError('The fixed MCP worker did not remain live.')
        self._gate();self._identity=digest(dict(context=asdict(self.context),container_id=cid,run_id=record['run_id'],
            snapshot=digest(dict(files=bundle['files'],documents=bundle['documents'])),nonce=self._row['nonce']))
        record['running_configuration']=running
        self._update(state='running',container=record,native_limits=limits,identity=self._identity)
        self._watcher=threading.Thread(target=self._watch,name='owned-mcp-watchdog',daemon=True);self._watcher.start()

    @property
    def identity(self):return self._identity

    @property
    def catalog_changed(self):
        return self._failed or self._closing.is_set() or self._client is None or getattr(self._client,'catalog_changed',False)

    def _native_alive(self):
        process=getattr(self._client,'process',None);fatal=getattr(self._client,'_fatal',None)
        return (process is not None and process.poll() is None and getattr(self._client,'_closed',True) is False
            and (fatal is None or not fatal.is_set()))

    def _live(self):
        with self._lock:
            self._validate()
            if self._row['state']!='running' or self._failed or self.catalog_changed or not self._native_alive():
                raise PermissionError('The original MCP channel is no longer live; do not replay.')
            self._gate()
            record=copy.deepcopy(self._row['container']);verify_bundle(record['bundle'])
        actual=self._inspect(record['container_id']);verify_configuration(actual,record)
        with self._lock:
            self._validate();self._gate()
            if actual.get('running') is not True or self._row['state']!='running':raise PermissionError('The MCP container is no longer running.')

    def request(self,method,params):
        if method not in {'tools/list','tools/call'} or type(params) is not dict or len(encoded(params))>96*1024:
            raise ValueError('Only bounded discovered-tool MCP requests are available.')
        with self._request_lock:
            self._live()
            with self._lock:
                requests=self._row['requests']
                if len(requests)>=128 or method=='tools/call' and sum(r['method']=='tools/call' for r in requests)>=32:
                    raise PermissionError('Fixed MCP request capacity reached; do not restart the channel to retry.')
                request=dict(sequence=len(requests)+1,method=method,params_sha256=digest(params),phase='attempting',exchange=[])
                self._update(requests=requests+[request])
            def observer(observation):
                # Retain actual transport phases and correlation, not raw
                # content, absolute host paths or a server's success assertion.
                if type(observation) is not dict:return
                row={key:observation[key] for key in ('phase','instance_id','rpc_id','protocol_version') if key in observation}
                with self._lock:
                    if len(request['exchange'])>=16:raise RuntimeError('MCP exchange evidence capacity exceeded.')
                    request['exchange'].append(row);self._request_update(request)
            try:
                self._gate()
                result=self._client.request(method,copy.deepcopy(params),observer=observer)
                if type(result) is not dict or len(encoded(result))>128*1024:raise RuntimeError('The original MCP reply is not a bounded JSON object.')
                self._gate()
                with self._lock:
                    request.update(phase='received',response_sha256=digest(result));self._request_update(request)
                return result
            except BaseException:
                self._failed=True
                with self._lock:
                    request['phase']='unknown';self._request_update(request)
                try:self.close()
                except Exception:pass
                raise

    def _request_update(self,request):
        with self._lock:
            rows=copy.deepcopy(self._row['requests'])
            if not rows or rows[-1]['sequence']!=request['sequence']:raise PermissionError('Original MCP request cursor changed.')
            rows[-1]=copy.deepcopy(request);self._update(requests=rows)

    def _cleanup_container(self):
        if not self._row['create_attempted']:return True
        record=copy.deepcopy(self._row['container']);target=record['container_id'] or record['ownership']['name']
        actual=self._inspect(target,allow_absent=True,cleanup=True)
        if actual is not None:
            if not owns_container(actual,record):raise PermissionError('Foreign MCP container; cleanup refused.')
            cidfile=self.store.directory/(self.record_id+'.cid')
            if cidfile.exists() and _read_bytes(cidfile,100).decode('ascii').strip()!=actual['id']:
                raise PermissionError('The original MCP cidfile and owned observation disagree.')
            record['container_id']=actual['id'];self._update(container=record)
            if actual.get('running') is True:self._call(['stop','--time','1',actual['id']],cleanup=True)
            self._call(['rm','--force','--volumes',actual['id']],cleanup=True)
        for identifier in dict.fromkeys(value for value in (record['container_id'],record['ownership']['name']) if value):
            if self._inspect(identifier,allow_absent=True,cleanup=True) is not None:
                raise RuntimeError('The exact owned MCP container absence is unconfirmed.')
        return True

    def close(self):
        with self._close_lock:
            with self._lock:
                self._validate()
                if self._row['state']=='closed':return self.receipt()
                self._closing.set();self._update(state='stopping')
            native=not self._row['native_attempted']
            if self._client is not None:
                try:
                    self._client.close();tree=getattr(self._client,'_process_tree',None)
                    native=getattr(self._client,'_cleanup_complete',False) is True and getattr(tree,'cleanup_confirmed',False) is True
                except Exception:native=False
            container=False
            try:container=self._cleanup_container()
            except Exception as error:self._update(failure_type=type(error).__name__)
            with self._lock:
                confirmed=native and container and not self._controls
                self._update(native_cleanup_confirmed=native,container_cleanup_confirmed=container)
                if confirmed:
                    try:
                        self._validate()
                        for lease in list(self._leases):
                            self.capacity.release(lease,cleanup_confirmed=True);self._leases.remove(lease)
                        self._update(leases=[],state='closed',cleanup_confirmed=True)
                        with self.store.locked():
                            if self.store.read('active.json')!=self._fence():raise PermissionError('MCP cleanup fence changed.')
                            check_path(self.store.path('active.json')).unlink()
                    except Exception as error:
                        confirmed=False;self._update(failure_type=type(error).__name__)
                if not confirmed:self._update(state='unknown',cleanup_confirmed=False,leases=[asdict(v) for v in self._leases])
                self.finished.set();return self.receipt()

    def receipt(self):
        with self._lock:
            self._validate()
            return dict(id=self.record_id,state=self._row['state'],identity=self._identity,expires_at=self.expires_at,
                cleanup_confirmed=self._row['cleanup_confirmed'],native_cleanup_confirmed=self._row['native_cleanup_confirmed'],
                container_cleanup_confirmed=self._row['container_cleanup_confirmed'],native_limits=copy.deepcopy(self._row['native_limits']),
                unconfirmed_requests=sum(r['phase']!='received' for r in self._row['requests']),requests=copy.deepcopy(self._row['requests']),
                pending_resource_leases=len(self._leases)+len(self._controls),failure_type=self._row['failure_type'])

    def _watch(self):
        while not self.finished.wait(.05):
            try:stop=self._check_stop() or time.time()>=self.expires_at or time.monotonic()>=self._deadline or not self._native_alive()
            except Exception:stop=True
            if stop:
                try:self.close()
                except Exception:self.finished.set()
                return
