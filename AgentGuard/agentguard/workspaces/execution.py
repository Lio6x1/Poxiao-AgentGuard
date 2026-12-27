"""Confirmed commands on private copies, never a writable user-project mount."""
from dataclasses import asdict,dataclass
from pathlib import Path,PurePosixPath
import copy
import hashlib
import json
import os
import re
import secrets
import stat
import time

from agentguard.agent.contracts import TaskContext
from agentguard.agent.storage import PrivateStore,digest,encoded
from .projects import check_path,pinned_file,pinned_directory,_read_bytes
from .files import relative_parts,path_allowed,excluded_component
from .testing import _available_memory,MIN_MEMORY,_INSPECT,ProjectTestRunner

IMAGE=re.compile(r'sha256:[0-9a-f]{64}\Z')
HEX=re.compile(r'[0-9a-f]{64}\Z')
ENV=('HOME=/tmp','TMPDIR=/tmp','PYTHONDONTWRITEBYTECODE=1','UV_THREADPOOL_SIZE=1')


@dataclass(frozen=True)
class ExecutionSpec:
    image_id:str
    argv:tuple[str,...]
    cwd:str='/workspace'
    timeout_seconds:int=60
    memory_bytes:int=512*1024**2
    pids:int=8
    network_profile:str='none'
    environment_refs:tuple=()

    def __post_init__(self):
        if type(self.image_id) is not str or IMAGE.fullmatch(self.image_id) is None:raise ValueError('An immutable local image ID is required.')
        if (type(self.argv) not in (list,tuple) or not 1<=len(self.argv)<=64
                or any(type(a) is not str or not a or len(a.encode())>2048 or '\x00' in a for a in self.argv)
                or '/' in self.argv[0] or '\\' in self.argv[0] or self.argv[0].startswith('-')):raise ValueError('Exact executable and argv required.')
        object.__setattr__(self,'argv',tuple(self.argv))
        if (type(self.cwd) is not str or '\\' in self.cwd or not(self.cwd=='/workspace' or self.cwd.startswith('/workspace/'))
                or '..' in PurePosixPath(self.cwd).parts or str(PurePosixPath(self.cwd))!=self.cwd):raise ValueError('cwd must stay inside the work copy.')
        if (type(self.timeout_seconds) is not int or not 1<=self.timeout_seconds<=300
                or self.memory_bytes!=512*1024**2 or type(self.memory_bytes) is not int
                or self.pids!=8 or type(self.pids) is not int or self.network_profile!='none'
                or self.environment_refs not in ((),[])):raise ValueError('Execution isolation cannot be relaxed.')

    def document(self):return json.loads(encoded(asdict(self)))


@dataclass(frozen=True)
class ResourceLease:
    id:str
    token:str
    context:dict
    memory_bytes:int
    pids:int


class ExecutionCapacity:
    """One durable cross-process reservation table per configured host state."""
    def __init__(self,directory,*,available=None):
        self.store=PrivateStore(directory);self.available=available or _available_memory
    def _rows(self):
        if not self.store.path('leases.json').exists():return {}
        rows=self.store.read('leases.json')
        if type(rows) is not dict or len(rows)>128:raise ValueError('Invalid resource reservations.')
        for key,row in rows.items():
            if (type(key) is not str or re.fullmatch('lease-[0-9a-f]{24}',key) is None
                    or set(row)!={'id','token','context','memory_bytes','pids'} or row['id']!=key
                    or re.fullmatch('[0-9a-f]{48}',row['token']) is None or not isinstance(TaskContext(**row['context']),TaskContext)
                    or type(row['memory_bytes']) is not int or not 0<row['memory_bytes']<=2*1024**3
                    or type(row['pids']) is not int or not 1<=row['pids']<=16):raise ValueError('Invalid aggregate resource lease.')
        return rows
    def active(self):
        with self.store.locked():return copy.deepcopy(self._rows())
    def acquire(self,ctx,memory_bytes,pids):
        if not isinstance(ctx,TaskContext) or type(memory_bytes) is not int or not 0<memory_bytes<=2*1024**3 or type(pids) is not int or not 1<=pids<=16:raise ValueError('Bounded aggregate host resource lease required.')
        with self.store.locked():
            rows=self._rows();available=self.available()
            if (len(rows)>=128 or type(available) is not int
                    or available<MIN_MEMORY+memory_bytes+sum(r['memory_bytes'] for r in rows.values())):
                raise RuntimeError('Insufficient capacity: retain 4GiB plus active reservations. Retry after an owned run is cleaned.')
            lease=ResourceLease('lease-'+secrets.token_hex(12),secrets.token_hex(24),asdict(ctx),memory_bytes,pids)
            rows[lease.id]=asdict(lease);self.store.write('leases.json',rows);return lease
    def release(self,lease,*,cleanup_confirmed):
        if not isinstance(lease,ResourceLease) or cleanup_confirmed is not True:raise ValueError('A lease requires confirmed cleanup before release.')
        with self.store.locked():
            rows=self._rows()
            if rows.get(lease.id)!=asdict(lease):raise ValueError('Foreign or changed resource lease.')
            del rows[lease.id];self.store.write('leases.json',rows)


class WorkspaceRunner:
    def __init__(self,project,state_root,*,cli=None,capacity=None,output_profile='text-v1'):
        if output_profile not in ('text-v1','download-v1'):raise ValueError('Known host command output profile required.')
        self.output_profile=output_profile
        self.project=project;project.prepare()
        root=check_path(Path(state_root).absolute());self.directory=check_path(root/'project-execution'/project.id)
        self.directory.mkdir(parents=True,exist_ok=True)
        self.state=PrivateStore(self.directory,max_bytes=4*1024*1024)
        self.marker=project.control/'unresolved-project-execution.json'
        self.capacity_manager=ExecutionCapacity(root/'execution-capacity',available=capacity)
        self.cli=cli or self._default_cli
        for name in ('prepared','runs','docker-config'):(self.directory/name).mkdir(exist_ok=True)
    def _default_cli(self,argv,*,binary=False,output_bytes=1024*1024,**kwargs):
        from .docker_transport import run_docker
        return run_docker(argv,config_dir=self.directory/'docker-config',output_bytes=output_bytes,truncate=not binary,binary=binary,**kwargs)
    def _platform(self):
        value=json.loads(self._call(['docker','info','--format','{"memory":{{json .MemTotal}},"os":{{json .OSType}},"security":{{json .SecurityOptions}}}'])['stdout'])
        if (type(value) is not dict or value.get('os')!='linux' or type(value.get('memory')) is not int or value['memory']<MIN_MEMORY
                or type(value.get('security')) is not list or any(type(v) is not str or 'rootless' in v.casefold() or 'userns' in v.casefold() for v in value['security'])):
            raise RuntimeError('Commands require a rootful Linux Docker daemon with at least 4GiB memory; do not change user mappings to bypass this check.')
        return value
    def _call(self,argv,*,check=True,timeout=20,stop=None,emit=None):
        value=self.cli(argv,timeout=timeout,stop=stop,emit=emit)
        if (type(value) is not dict or type(value.get('returncode')) is not int
                or any(type(value.get(k)) is not str or len(value[k].encode())>1024*1024+4 for k in ('stdout','stderr'))):raise RuntimeError('Missing bounded Docker result.')
        if check and value['returncode']!=0:raise RuntimeError('Docker operation failed: '+value['stderr'][:1000])
        return value
    @staticmethod
    def _write_bytes(path,raw):
        with pinned_file(path,create=True) as fd:
            offset=0
            while offset<len(raw):
                n=os.write(fd,raw[offset:])
                if n<=0:raise OSError('Private copy write made no progress.')
                offset+=n
            os.fsync(fd)
    @staticmethod
    def _scan(root,*,inputs=False,max_files=5000,max_bytes=64*1024**2,output_profile='text-v1'):
        if output_profile not in ('text-v1','download-v1') or inputs and output_profile!='text-v1':
            raise ValueError('Project inputs remain UTF-8 source text.')
        root=check_path(root);pending=[root];files=[];entries=0;total=0
        while pending:
            folder=pending.pop()
            with pinned_directory(folder):
                for name in sorted(os.listdir(folder)):
                    entries+=1
                    if entries>15000:raise ValueError('Copy traversal exceeded its complete-snapshot limit.')
                    if inputs and excluded_component(name,directory=True):continue
                    path=folder/name;info=path.lstat();isdir=stat.S_ISDIR(info.st_mode)
                    if inputs and excluded_component(name,directory=isdir):continue
                    relative=path.relative_to(root).as_posix()
                    if not path_allowed(relative_parts(relative),directory=isdir):raise PermissionError('Output path is private or excluded.')
                    check_path(path)
                    if stat.S_ISLNK(info.st_mode) or getattr(info,'st_file_attributes',0)&0x400:raise PermissionError('Links are not copy inputs or outputs.')
                    if isdir:pending.append(path);continue
                    if not stat.S_ISREG(info.st_mode) or info.st_nlink!=1:raise PermissionError('Only independent ordinary files are accepted.')
                    if len(files)>=max_files or info.st_size>1024*1024:raise ValueError('Copy file limit exceeded; snapshot is incomplete.')
                    raw=_read_bytes(path,1024*1024)
                    from .execution_storage import validate_output_bytes
                    validate_output_bytes(raw,relative,output_profile)
                    total+=len(raw)
                    if total>max_bytes:raise ValueError('Copy byte limit exceeded.')
                    files.append(dict(path=relative,size=len(raw),sha256=hashlib.sha256(raw).hexdigest(),identity=[info.st_dev,info.st_ino]))
        return sorted(files,key=lambda r:r['path'])
    def prepare(self,ctx,spec):
        if not isinstance(ctx,TaskContext) or not isinstance(spec,ExecutionSpec):raise ValueError('Trusted context and command specification required.')
        with self.state.locked():
            self.project.require_resolved()
            if self.marker.exists():raise RuntimeError('Previous execution is unresolved.')
            self._platform()
            image=json.loads(self._call(['docker','image','inspect','--format','{"id":{{json .Id}},"env":{{json .Config.Env}}}',spec.image_id])['stdout'])
            if type(image) is not dict or image.get('id')!=spec.image_id or type(image.get('env')) not in (list,type(None)):raise ValueError('Local image inspection is incomplete; do not pull implicitly.')
            # No inherited API credentials or image entrypoint/healthcheck is permitted.
            allowed_image_env={'PATH','LANG','LC_ALL','PYTHON_VERSION','PYTHON_SHA256','PYTHON_GPG_KEY','GPG_KEY','NODE_VERSION','YARN_VERSION'}
            if any(type(v) is not str or '=' not in v or v.split('=',1)[0] not in allowed_image_env for v in image.get('env') or []):raise ValueError('Image environment must be prepared without embedded secrets or execution overrides.')
            identifier='prepared-'+secrets.token_hex(12);base=self.directory/'prepared'/identifier;base.mkdir(mode=0o700)
            for name in ('snapshot','work','outputs','collected'):(base/name).mkdir()
            self.project.validate();manifest=self._scan(self.project.root,inputs=True)
            for row in manifest:
                raw=self.project.read_source(row['path'])
                if hashlib.sha256(raw).hexdigest()!=row['sha256']:raise PermissionError('Source changed during snapshot.')
                for name in ('snapshot','work'):
                    target=check_path(base/name/row['path']);target.parent.mkdir(parents=True,exist_ok=True)
                    self._write_bytes(target,raw)
            if self._scan(self.project.root,inputs=True)!=manifest:raise PermissionError('Project changed during snapshot.')
            if spec.cwd!='/workspace' and not (base/'work'/spec.cwd[len('/workspace/'):]).is_dir():raise ValueError('Selected cwd does not exist in the work copy.')
            # Container uid 65534 can change its own copy only. Root/base remain private.
            if os.name!='nt':
                for folder,dirs,files in os.walk(base/'snapshot'):
                    os.chmod(folder,0o755)
                    for name in files:os.chmod(Path(folder)/name,0o644)
            from .execution_storage import storage_profile
            document=dict(id=identifier,context=asdict(ctx),project_id=self.project.id,root_identity=list(self.project._identity),
                storage_profile=storage_profile(),
                spec=spec.document(),image_env=sorted(image.get('env') or []),manifest=manifest,
                snapshot_dir=str(base/'snapshot'),work_dir=str(base/'work'),output_dir=str(base/'outputs'),
                snapshot_sha256=digest([{k:r[k] for k in ('path','sha256','size')} for r in manifest]))
            if self.output_profile!='text-v1':document['output_profile']=self.output_profile
            document['approval_digest']=digest(document)
            self.state.write(identifier+'.json',document);return copy.deepcopy(document)
    def observe_prepared(self,p,*,check_project=True):
        if type(p) is not dict or re.fullmatch('prepared-[0-9a-f]{24}',p.get('id','')) is None:raise ValueError('Invalid prepared execution.')
        saved=self.state.read(p['id']+'.json')
        if saved!=p or p['approval_digest']!=digest({k:v for k,v in p.items() if k!='approval_digest'}):raise PermissionError('Execution changed after preview.')
        from .execution_storage import storage_profile
        if p.get('storage_profile')!=storage_profile():raise PermissionError('Storage profile changed; prepare again.')
        if p.get('output_profile','text-v1')!=self.output_profile:raise PermissionError('Output collection profile changed; prepare again.')
        spec=ExecutionSpec(**p['spec']);self.project.validate()
        if p['root_identity']!=list(self.project._identity) or p['project_id']!=self.project.id:raise PermissionError('Project identity changed.')
        base=self.directory/'prepared'/p['id']
        for key,folder in (('snapshot_dir','snapshot'),('work_dir','work'),('output_dir','outputs')):
            if p[key]!=str(base/folder):raise PermissionError('Private copy locator changed.')
        actual=self._scan(base/'snapshot');expected=[{k:r[k] for k in ('path','sha256','size')} for r in p['manifest']]
        if [{k:r[k] for k in ('path','sha256','size')} for r in actual]!=expected:raise PermissionError('Immutable base changed.')
        if check_project and self._scan(self.project.root,inputs=True)!=p['manifest']:raise PermissionError('Project changed after preview; prepare again.')
        return copy.deepcopy(p)
    def _inspect(self,target,*,allow_absent=False):
        # A permission/daemon error is never proof that a container is absent.
        # Docker omits an unset Tmpfs map. A keeper intentionally has none;
        # map lookup yields null, while a required job tmpfs is still checked.
        fmt=_INSPECT[:-1].replace('{{json .HostConfig.Tmpfs}}','{{json (index .HostConfig "Tmpfs")}}')+',"env":{{json .Config.Env}},"init":{{json (index .HostConfig "Init")}},"log_config":{{json .HostConfig.LogConfig}}}'
        result=self._call(['docker','inspect','--format',fmt,target],check=False)
        if result['returncode']!=0:
            if allow_absent and re.search(r'(?i)(no such (object|container))',result['stderr']):return None
            raise RuntimeError('Cannot independently inspect the execution container.')
        value=json.loads(result['stdout'])
        if type(value) is not dict:raise ValueError('Invalid container inspection.')
        return value
    @staticmethod
    def _ownership(config,record):return ProjectTestRunner._ownership(config,record)
    def _configuration(self,c,r):
        from .execution_containers import validate
        return validate(c,r['prepared'],r,r['volumes'],ENV,self._ownership)

    def _keeper_configuration(self,c,r):
        from .execution_containers import validate
        return validate(c,r['prepared'],r['keeper'],r['volumes'],ENV,self._ownership,keeper=True)

    def _cleanup(self,r):
        target=r.get('container_id') or r['ownership']['name'];c=self._inspect(target,allow_absent=True)
        if c is not None:
            if not self._ownership(c,r) or r.get('container_id') is not None and c['id']!=r['container_id']:raise RuntimeError('Foreign container; cleanup refused.')
            r['container_id']=c['id'];self._call(['docker','rm','--force','--volumes',c['id']])
        proof=self._call(['docker','ps','--all','--no-trunc','--filter',('id='+r['container_id']) if r.get('container_id') else ('name=^/'+r['ownership']['name']+'$'),'--format','{{.ID}}'])
        if proof['stdout'].strip():raise RuntimeError('Owned container cleanup remains unconfirmed.')
        return dict(container_id=r.get('container_id'),confirmed=True)
    def _collect(self,p,*,work_root=None,output_root=None):
        work_root=Path(work_root or p['work_dir']);output_root=Path(output_root or p['output_dir'])
        baseline={r['path']:r for r in p['manifest']};work=self._scan(work_root);now={r['path']:r for r in work}
        rows=[];total=0;base=Path(p['snapshot_dir']).parent
        for origin,root,items in (('workspace',work_root,work),('outputs',output_root,self._scan(output_root,max_files=100,max_bytes=16*1024**2,output_profile=p.get('output_profile','text-v1')))):
            for row in items:
                old=baseline.get(row['path']) if origin=='workspace' else None
                if old and old['sha256']==row['sha256']:continue
                total+=row['size']
                if len(rows)>=100 or total>16*1024**2:raise ValueError('Execution recovery exceeds 100 files/16MiB.')
                target=base/'collected'/origin/row['path'];target.parent.mkdir(parents=True,exist_ok=True)
                raw=_read_bytes(root/row['path'],1024*1024)
                if hashlib.sha256(raw).hexdigest()!=row['sha256']:raise PermissionError('Output changed during collection.')
                self._write_bytes(target,raw)
                rows.append(dict(path=row['path'],origin=origin,change='modified' if old else 'created',sha256=row['sha256'],size=row['size'],artifact_path=str(target),base_sha256=None if old is None else old['sha256']))
        for path,old in baseline.items():
            if path not in now:
                if len(rows)>=100:raise ValueError('Execution recovery exceeds 100 files.')
                rows.append(dict(path=path,origin='workspace',change='deleted',sha256=None,size=0,artifact_path=None,base_sha256=old['sha256']))
        return rows
    def _recover_archive(self,raw,target,*,max_files,max_bytes,admission_profile='text-v1'):
        from .execution_storage import recover_archive
        return recover_archive(raw,target,max_files=max_files,max_bytes=max_bytes,admission_profile=admission_profile)
    def _read_collected(self,path):
        return _read_bytes(path,1024*1024)
    def run(self,p,*,approval,stop,emit,request_id=None,project_identity=None,dispatch_guard=None):
        with self.state.locked():
            self.observe_prepared(p)
            if approval!=p['approval_digest']:raise PermissionError('Exact execution approval required.')
            if dispatch_guard is None:self.project.require_resolved()
            else:dispatch_guard()
            if self.marker.exists():raise RuntimeError('Previous execution is unresolved.')
            used='used-'+p['id'].removeprefix('prepared-')+'.json'
            if self.state.path(used).exists():raise ValueError('This preparation was already dispatched; prepare a new confirmed run.')
            if stop is not None and stop.is_set():raise InterruptedError('Execution cancelled before creation.')
            if ',' in p['snapshot_dir']:raise ValueError('Docker bind source cannot contain a comma.')
            # A prepared work copy must still equal its immutable base before launch.
            expected=[{k:r[k] for k in ('path','sha256','size')} for r in p['manifest']]
            if [{k:r[k] for k in ('path','sha256','size')} for r in self._scan(Path(p['work_dir']))]!=expected or self._scan(Path(p['output_dir'])):
                raise PermissionError('Prepared work/output changed before launch.')
            self._platform()
            from .execution_storage import OwnedVolumes,KEEPER_MEMORY,recover_archive
            from .execution_containers import command as container_command
            ctx=TaskContext(**p['context']);s=p['spec'];lease=self.capacity_manager.acquire(ctx,s['memory_bytes']+KEEPER_MEMORY,s['pids']+1)
            rid='command-run-'+secrets.token_hex(12);r=dict(run_id=rid,prepared=copy.deepcopy(p),lease=asdict(lease),
                ownership=dict(name='agentguard-command-'+secrets.token_hex(12),token=secrets.token_hex(24)),container_id=None,state='creating',volumes=[])
            r['keeper']=dict(run_id=rid,ownership=dict(name='agentguard-keeper-'+secrets.token_hex(12),token=secrets.token_hex(24)),container_id=None)
            self.state.write(rid+'.json',r)
            self._write_bytes(self.marker,encoded(dict(run_id=rid,lease=lease.id)))
            self.state.write(used,dict(run_id=rid,approval_digest=p['approval_digest']))
            storage=OwnedVolumes(rid,r['ownership']['token'],self._call)
            status='completed';code=None;failure=None;logs=dict(stdout='',stderr='',captured=False);began=time.monotonic();outputs=[]
            def store_volumes(rows):r['volumes']=rows;self.state.write(rid+'.json',r)
            def create_container(record,*,keeper=False):
                cidfile=self.directory/'runs'/(rid+('-keeper' if keeper else '')+'.cid')
                value=self._call(container_command(p,record,cidfile,r['volumes'],ENV,keeper=keeper),stop=stop)
                cid=value['stdout'].strip()
                if HEX.fullmatch(cid) is None or _read_bytes(cidfile,100).decode('ascii').strip()!=cid:raise RuntimeError('Container identity reply lacks independent cidfile.')
                record['container_id']=cid;config=self._inspect(cid)
                (self._keeper_configuration if keeper else self._configuration)(config,r)
                record['configuration']=config;self.state.write(rid+'.json',r);return cid
            try:
                storage.create(observe=store_volumes)
                keeper_id=create_container(r['keeper'],keeper=True)
                self._call(['docker','start',keeper_id],stop=stop)
                keeper=self._inspect(keeper_id);self._keeper_configuration(keeper,r)
                if keeper.get('running') is not True:raise RuntimeError('Owned volume keeper did not start.')
                r['keeper']['running_configuration']=keeper;self.state.write(rid+'.json',r)
                cid=create_container(r)
                self.observe_prepared(p);r['state']='running';self.state.write(rid+'.json',r)
                emit(dict(phase='command_execute',run_id=rid));deadline=time.monotonic()+s['timeout_seconds']
                try:
                    attached=self._call(['docker','start','--attach',cid],timeout=s['timeout_seconds'],stop=stop,emit=emit,check=False)
                    logs=dict(attached,captured=True)
                    waited=self._call(['docker','wait',cid],timeout=max(.1,deadline-time.monotonic()),stop=stop)
                    code=int(waited['stdout'].strip());terminal=self._inspect(cid);self._configuration(terminal,r)
                    if (terminal.get('running') is not False or terminal.get('exit_code')!=code or not terminal.get('started_at')
                            or terminal['started_at'].startswith('0001-') or attached['returncode'] not in (0,code)):raise RuntimeError('Container terminal state and exit code disagree.')
                    r['terminal']=terminal
                except TimeoutError as error:status='timeout';logs=dict(getattr(error,'docker_output',logs))
                except InterruptedError as error:status='cancelled';logs=dict(getattr(error,'docker_output',logs))
                # The stopped job must be absent before reading shared storage:
                # its descendants can no longer race the independent recovery.
                r['job_cleanup']=self._cleanup(r);self.state.write(rid+'.json',r)
                keeper=self._inspect(keeper_id);self._keeper_configuration(keeper,r)
                if keeper.get('running') is not True:raise RuntimeError('Keeper stopped before output recovery.')
                for row,plan in zip(r['volumes'],storage.plans()):
                    if storage.validate(storage.inspect(row['Name']),plan)!=row:raise PermissionError('Owned volume changed during execution.')
                roots={};base=Path(p['snapshot_dir']).parent
                for origin,destination,limit,files,maximum in (
                        ('work','/workspace/.',p['storage_profile']['archive_work_bytes'],5000,64*1024**2),
                        ('outputs','/outputs/.',p['storage_profile']['archive_output_bytes'],100,16*1024**2)):
                    archive=self.cli(['docker','cp',keeper_id+':'+destination,'-'],timeout=30,stop=stop if status=='completed' else None,
                        emit=None,binary=True,output_bytes=limit)
                    if (type(archive) is not dict or archive.get('returncode')!=0 or type(archive.get('stdout')) is not bytes
                            or len(archive['stdout'])>limit):raise RuntimeError('Bounded binary volume recovery failed.')
                    roots[origin]=base/('recovered-'+origin)
                    self._recover_archive(archive['stdout'],roots[origin],max_files=files,max_bytes=maximum,
                        admission_profile=p.get('output_profile','text-v1') if origin=='outputs' else 'text-v1')
                outputs=self._collect(p,work_root=roots['work'],output_root=roots['outputs'])
                self.observe_prepared(p,check_project=False)
            except Exception as error:
                failure=error;r['failure_type']=type(error).__name__;r['failure_detail']=str(error)[:2000]
            try:
                r['cleanup']=self._cleanup(r)
                r['keeper_cleanup']=self._cleanup(r['keeper'])
                r['volume_cleanup']=storage.remove(r['volumes'])
                self.capacity_manager.release(lease,cleanup_confirmed=True)
            except Exception as error:
                r.update(state='unknown',cleanup_error=type(error).__name__,cleanup_detail=str(error)[:2000]);self.state.write(rid+'.json',r)
                raise RuntimeError('Container cleanup is unconfirmed; lease and project fence retained.') from error
            if failure is None:
                try:
                    logrefs={}
                    for stream in ('stdout','stderr'):
                        target=self.directory/'runs'/(rid+'-'+stream+'.txt');self._write_bytes(target,logs[stream].encode())
                        logrefs[stream]=dict(path=str(target),sha256=hashlib.sha256(logs[stream].encode()).hexdigest(),size=len(logs[stream].encode()),truncated=logs.get('truncated',{}).get(stream,False),captured=logs.get('captured',False))
                    r['receipt']=dict(run_id=rid,request_id=request_id or rid,project_identity=project_identity or digest(p['root_identity']),status=status,exit_code=code if status=='completed' else None,cleanup_confirmed=True,
                        container_id=r['container_id'],approval_digest=p['approval_digest'],context=p['context'],snapshot_sha256=p['snapshot_sha256'],
                        spec=s,storage_profile=p['storage_profile'],output_manifest=outputs,stdout_ref=logrefs['stdout'],stderr_ref=logrefs['stderr'],
                        stdout=logs['stdout'][:8192],stderr=logs['stderr'][:8192],duration_seconds=round(time.monotonic()-began,3))
                except Exception as error:failure=error;r['failure_type']=type(error).__name__
            r['state']='failed' if failure else 'finished';self.state.write(rid+'.json',r)
            if json.loads(_read_bytes(self.marker,1024))!=dict(run_id=rid,lease=lease.id):raise RuntimeError('Execution fence changed; do not clear.')
            check_path(self.marker).unlink()
            if failure:raise failure
            return self.observe(rid)
    def observe(self,rid):
        if type(rid) is not str or re.fullmatch('command-run-[0-9a-f]{24}',rid) is None:raise ValueError('Invalid command run ID.')
        r=self.state.read(rid+'.json');p=r['prepared']
        if (r['state']!='finished' or not all(r.get(k,{}).get('confirmed') is True for k in ('cleanup','job_cleanup','keeper_cleanup','volume_cleanup'))):raise ValueError('No completed independent execution receipt.')
        self._configuration(r['configuration'],r);receipt=r['receipt']
        self._keeper_configuration(r['keeper']['configuration'],r);self._keeper_configuration(r['keeper']['running_configuration'],r)
        if r['keeper']['running_configuration'].get('running') is not True or receipt.get('storage_profile')!=p['storage_profile']:raise ValueError('Keeper/storage evidence changed.')
        if receipt['status']=='completed':
            self._configuration(r['terminal'],r)
            if r['terminal']['running'] or r['terminal']['exit_code']!=receipt['exit_code']:raise ValueError('Terminal evidence changed.')
        elif receipt['status'] not in {'timeout','cancelled'} or receipt['exit_code'] is not None:raise ValueError('Invalid terminal status.')
        for key in ('stdout_ref','stderr_ref'):
            ref=receipt[key];expected=self.directory/'runs'/(rid+'-'+key[:-4]+'.txt')
            if ref['path']!=str(expected):raise PermissionError('Log locator changed.')
            raw=_read_bytes(expected,1024*1024+4)
            if len(raw)!=ref['size'] or hashlib.sha256(raw).hexdigest()!=ref['sha256']:raise ValueError('Log evidence changed.')
        for row in receipt['output_manifest']:
            if row['artifact_path'] is None:continue
            path=self.directory/'prepared'/p['id']/'collected'/row['origin']/row['path']
            if row['artifact_path']!=str(path):raise PermissionError('Output artifact locator changed.')
            raw=self._read_collected(path)
            if len(raw)!=row['size'] or hashlib.sha256(raw).hexdigest()!=row['sha256']:raise ValueError('Output artifact changed.')
        return copy.deepcopy(receipt)
