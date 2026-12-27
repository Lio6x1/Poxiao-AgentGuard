"""Positive material snapshots and the fixed, read-only MCP container contract."""
from dataclasses import asdict
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import stat

from .contracts import TaskContext,sha
from .storage import digest,encoded
from agentguard.workspaces.files import relative_parts,path_allowed
from agentguard.workspaces.projects import check_path,pinned_file,pinned_directory,_read_bytes

ROOT=Path(__file__).resolve().parents[2]
BASE_IMAGE='python:3.11-slim-bookworm@sha256:f06d01d4ba3f8ad5af45a3ec87df19c1d317d8e8961edc0fabda61811af6f7cf'
TMPFS='rw,noexec,nosuid,nodev,size=67108864,nr_inodes=10000,mode=1777,uid=10001,gid=10001'
WORKER_ARGV=('-I','-B','-u','/component/mcp_worker.py','--input-root','/component/inputs','--manifest','/component/manifest.json')
ENV=('HOME=/tmp','TMPDIR=/tmp','PYTHONDONTWRITEBYTECODE=1','PYTHONUNBUFFERED=1')


def _documents(documents):
    if type(documents) is not list or not 1<=len(documents)<=32:raise ValueError('One to 32 exact original documents required.')
    names=set();total=0
    for item in documents:
        if type(item) is not dict or set(item)!={'path','sha256','size'}:raise ValueError('Exact document identity required.')
        parts=relative_parts(item['path'])
        if len(parts)>12 or not path_allowed(parts) or item['path'].casefold() in names:raise PermissionError('Private or conflicting document path.')
        names.add(item['path'].casefold());sha(item['sha256'])
        if type(item['size']) is not int or not 0<=item['size']<=65536:raise ValueError('Document byte bound exceeded.')
        total+=item['size']
    if total>1024**2:raise ValueError('MCP material snapshot exceeds 1MiB.')
    return sorted(documents,key=lambda item:item['path'])


def _write(path,raw):
    check_path(path).parent.mkdir(parents=True,exist_ok=True,mode=0o755)
    with pinned_file(path,create=True) as fd:
        offset=0
        while offset<len(raw):
            count=os.write(fd,raw[offset:])
            if count<=0:raise OSError('MCP snapshot write made no progress.')
            offset+=count
        os.fsync(fd)


def prepare_bundle(directory,documents,reader):
    documents=_documents(documents)
    if not callable(reader):raise ValueError('Original permission-checking reader required.')
    root=check_path(Path(directory).absolute());root.mkdir(parents=True,exist_ok=False,mode=0o755)
    sources={'mcp_worker.py':_read_bytes(ROOT/'agentguard/agent/mcp_worker.py',65536),
        'manifest.json':encoded(dict(files=documents))}
    for item in documents:
        raw=reader(item['path'])
        if type(raw) is not bytes or len(raw)!=item['size'] or hashlib.sha256(raw).hexdigest()!=item['sha256']:
            raise PermissionError('Original document changed before its positive snapshot.')
        text=raw.decode('utf-8')
        if '\x00' in text:raise ValueError('Only bounded UTF-8 MCP originals are supported.')
        sources['inputs/'+item['path']]=raw
    for name,raw in sources.items():_write(root/name,raw)
    (root/'inputs').mkdir(exist_ok=True,mode=0o755)
    info=root.stat()
    bundle=dict(path=str(root),identity=[info.st_dev,info.st_ino],documents=documents,
        files={name:dict(size=len(raw),sha256=hashlib.sha256(raw).hexdigest()) for name,raw in sources.items()})
    verify_bundle(bundle);return bundle


def verify_bundle(bundle):
    if type(bundle) is not dict or set(bundle)!={'path','identity','documents','files'}:raise ValueError('Original MCP snapshot record required.')
    documents=_documents(bundle['documents']);root=check_path(Path(bundle['path']));info=root.stat()
    if [info.st_dev,info.st_ino]!=bundle['identity']:raise PermissionError('MCP snapshot directory changed.')
    expected={'mcp_worker.py','manifest.json'}|{'inputs/'+item['path'] for item in documents}
    if type(bundle['files']) is not dict or set(bundle['files'])!=expected:raise PermissionError('MCP snapshot inventory changed.')
    found=set();count=0
    for folder,dirs,files in os.walk(root,followlinks=False):
        for name in dirs+files:
            count+=1
            if count>512:raise ValueError('MCP snapshot traversal bound exceeded.')
            path=check_path(Path(folder)/name);entry=path.lstat()
            if stat.S_ISLNK(entry.st_mode) or getattr(entry,'st_file_attributes',0)&0x400:raise PermissionError('MCP snapshot links refused.')
            if name in files:
                if not stat.S_ISREG(entry.st_mode) or entry.st_nlink!=1:raise PermissionError('MCP snapshot requires single-link ordinary files.')
                relative=path.relative_to(root).as_posix()
                if relative not in expected:raise PermissionError('Unexpected MCP snapshot material.')
                raw=_read_bytes(path,65536)
                if bundle['files'][relative]!=dict(size=len(raw),sha256=hashlib.sha256(raw).hexdigest()):raise PermissionError('MCP snapshot bytes changed.')
                found.add(relative)
    if found!=expected or _read_bytes(root/'manifest.json',65536)!=encoded(dict(files=documents)):
        raise PermissionError('MCP snapshot is incomplete or its manifest changed.')


def runtime_environment(image_env):
    if type(image_env) is not list or len(image_env)>32 or any(type(v) is not str or '=' not in v or '\x00' in v for v in image_env):
        raise ValueError('Bounded immutable base-image environment required.')
    values=dict(v.split('=',1) for v in image_env)
    allowed={'PATH','LANG','LC_ALL','TZ','DEBIAN_FRONTEND','PYTHON_VERSION','PYTHON_SHA256','PYTHON_GPG_KEY','GPG_KEY','HOME','TMPDIR',
        'PYTHONDONTWRITEBYTECODE','PYTHONUNBUFFERED'}
    if len(values)!=len(image_env) or set(values)-allowed:raise PermissionError('Unregistered image environment entries refused.')
    values.update(dict(v.split('=',1) for v in ENV));return sorted(key+'='+value for key,value in values.items())


def base_image_observation(info):
    if type(info) is not list or len(info)!=1 or type(info[0]) is not dict:raise ValueError('One actual base-image observation required.')
    row=info[0];image_id=row.get('Id');repos=row.get('RepoDigests');env=row.get('Config',{}).get('Env')
    expected=BASE_IMAGE.split('@')[1]
    if (type(image_id) is not str or re.fullmatch('sha256:[0-9a-f]{64}',image_id) is None or row.get('Os')!='linux'
            or type(repos) is not list or not 1<=len(repos)<=32 or any(type(v) is not str or len(v)>512 for v in repos)
            or not any(v in {name+'@'+expected for name in ('python','library/python','docker.io/library/python')} for v in repos)):
        raise PermissionError('Actual image does not name the fixed official Python content digest.')
    runtime_environment(env)
    return dict(image_id=image_id,image_env=list(env),repo_digest=expected)


def container_record(ctx,image_id,bundle,image_env):
    if not isinstance(ctx,TaskContext) or type(image_id) is not str or re.fullmatch('sha256:[0-9a-f]{64}',image_id) is None:
        raise ValueError('Original task and immutable image ID required.')
    verify_bundle(bundle);runtime_environment(image_env)
    return dict(run_id='mcp-'+secrets.token_hex(12),context=asdict(ctx),image_id=image_id,bundle=bundle,image_env=list(image_env),container_id=None,
        ownership=dict(name='agentguard-mcp-'+secrets.token_hex(12),token=secrets.token_hex(24)))


def create_arguments(record,cidfile):
    verify_bundle(record['bundle']);source=record['bundle']['path']
    if ',' in source:raise ValueError('Docker bind source cannot contain a comma.')
    return ['create','--name',record['ownership']['name'],'--cidfile',str(cidfile),
        '--label','agentguard.owner='+record['ownership']['token'],'--label','agentguard.run='+record['run_id'],
        '--network','none','--read-only','--user','10001:10001','--cap-drop','ALL','--security-opt','no-new-privileges',
        '--memory',str(512*1024**2),'--memory-swap',str(512*1024**2),'--pids-limit','8','--cpus','1',
        '--ipc','private','--shm-size',str(8*1024**2),'--init=false','--no-healthcheck','--log-driver','none',
        '--tmpfs','/tmp:'+TMPFS,'--mount','type=bind,src='+source+',dst=/component,readonly',
        '--workdir','/component','--interactive','--entrypoint','python3',
        *[part for value in ENV for part in ('--env',value)],record['image_id'],*WORKER_ARGV]


def owns_container(actual,record):
    return (type(actual) is dict and type(actual.get('id')) is str and re.fullmatch('[0-9a-f]{64}',actual['id']) is not None
        and actual.get('name')=='/'+record['ownership']['name'] and actual.get('labels',{}).get('agentguard.owner')==record['ownership']['token']
        and actual.get('labels',{}).get('agentguard.run')==record['run_id']
        and (record['container_id'] is None or actual['id']==record['container_id']))


def verify_configuration(actual,record):
    expected=dict(image=record['image_id'],argv=list(WORKER_ARGV),entrypoint=['python3'],cwd='/component',user='10001:10001',
        network='none',readonly_rootfs=True,privileged=False,cap_drop=['ALL'],memory=512*1024**2,memory_swap=512*1024**2,
        pids=8,nano_cpus=10**9,init=False,log_config={'Type':'none','Config':{}},publish_all_ports=False,shm_size=8*1024**2)
    if not owns_container(actual,record) or any(actual.get(k)!=v or type(actual.get(k)) is not type(v) for k,v in expected.items()):
        raise PermissionError('Actual MCP container isolation or ownership differs from its contract.')
    if (actual.get('pid_mode') not in ('','private') or actual.get('ipc_mode') not in ('','private')
            or any(actual.get(k) not in (None,[]) for k in ('cap_add','devices','device_requests'))
            or actual.get('port_bindings') not in (None,{}) or actual.get('env') is None
            or sorted(actual['env'])!=runtime_environment(record['image_env']) or actual.get('tmpfs')!={'/tmp':TMPFS}
            or actual.get('security_opt') not in (['no-new-privileges'],['no-new-privileges=true'])):
        raise PermissionError('Actual MCP environment, resources or sandbox options changed.')
    mounts=actual.get('mounts')
    if type(mounts) is not list or len(mounts)!=1:raise PermissionError('Unexpected MCP mounts.')
    mount=mounts[0]
    if (mount.get('Type')!='bind' or mount.get('Destination')!='/component' or mount.get('RW') is not False
            or os.path.normcase(os.path.normpath(mount.get('Source','')))!=os.path.normcase(os.path.normpath(record['bundle']['path']))):
        raise PermissionError('Actual MCP snapshot mount changed.')
