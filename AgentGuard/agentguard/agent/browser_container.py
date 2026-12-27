"""Exact browser container profile and public-only worker source bundle."""
from __future__ import annotations
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
from agentguard.workspaces.projects import check_path,_read_bytes,pinned_file
from .storage import digest

ROOT=Path(__file__).resolve().parents[2]
BROWSER_PIDS=192
# Linux cgroup PID accounting includes Chromium threads. The three-page live
# fixture used104; these browser-only leases keep the same1GiB total and the
# existing per-lease16PID ceiling. General tools retain their original limits.
WORKER_LEASES=((64*1024**2,16),)*11+((320*1024**2,16),)
SECCOMP_SHA256='96d96d46b8040089a1e1ddee84f30aee1a76a961ee75917c8bc82381258075e6'
WORKER_FILES=('agentguard/__init__.py','agentguard/agent/__init__.py','agentguard/tools/__init__.py',
    'agentguard/agent/browser_protocol.py','agentguard/agent/browser_worker.py',
    'agentguard/agent/browser_driver.py','agentguard/tools/browser.py','agentguard/tools/web.py','agentguard/tools/public_https.py')
WORKER_ARGV=('-B','-u','-m','agentguard.agent.browser_worker','--session-id')
TMPFS='rw,noexec,nosuid,nodev,size=134217728,nr_inodes=20000,mode=1777,uid=10001,gid=10001'
ENV=('HOME=/tmp/agentguard-browser','TMPDIR=/tmp','PYTHONDONTWRITEBYTECODE=1','PYTHONUNBUFFERED=1',
    'PYTHONPATH=/opt/agentguard-browser','PLAYWRIGHT_BROWSERS_PATH=/ms-playwright')


def prepare_bundle(directory):
    directory=check_path(Path(directory).absolute());directory.mkdir(parents=True,mode=0o755,exist_ok=False)
    sources={name:_read_bytes(ROOT/name,65536) for name in WORKER_FILES}
    policy=_read_bytes(ROOT/'deploy/browser/seccomp_profile.json',65536)
    if hashlib.sha256(policy).hexdigest()!=SECCOMP_SHA256:raise PermissionError('Reviewed browser seccomp profile changed.')
    sources['seccomp_profile.json']=policy
    sources['LICENSE.playwright']=_read_bytes(ROOT/'deploy/browser/LICENSE.playwright',32768)
    if sum(map(len,sources.values()))>512*1024:raise ValueError('Browser source bundle exceeds512KiB.')
    manifest={}
    for name,raw in sources.items():
        path=check_path(directory/name);path.parent.mkdir(parents=True,exist_ok=True,mode=0o755)
        with pinned_file(path,create=True) as fd:
            offset=0
            while offset<len(raw):
                count=os.write(fd,raw[offset:])
                if count<=0:raise OSError('Worker bundle write made no progress.')
                offset+=count
            os.fsync(fd)
        if os.name!='nt':os.chmod(path,0o444)
        manifest[name]=dict(size=len(raw),sha256=hashlib.sha256(raw).hexdigest())
    result=dict(path=str(directory),files=manifest,seccomp=json.loads(policy),seccomp_sha256=SECCOMP_SHA256)
    verify_bundle(result);return result


def verify_bundle(bundle):
    expected=set(WORKER_FILES)|{'seccomp_profile.json','LICENSE.playwright'}
    if type(bundle) is not dict or set(bundle)!={'path','files','seccomp','seccomp_sha256'} or set(bundle['files'])!=expected:
        raise PermissionError('Original worker bundle manifest required.')
    root=check_path(Path(bundle['path']));found=set();entries=0
    for folder,dirs,files in os.walk(root,followlinks=False):
        for name in dirs+files:
            entries+=1
            if entries>32:raise PermissionError('Worker bundle contains unexpected entries.')
            path=check_path(Path(folder)/name)
            if name in files:found.add(path.relative_to(root).as_posix())
    if found!=expected:raise PermissionError('Worker source bundle file set changed.')
    for name,row in bundle['files'].items():
        raw=_read_bytes(root/name,65536)
        if row!=dict(size=len(raw),sha256=hashlib.sha256(raw).hexdigest()):raise PermissionError('Worker source bytes changed.')
    raw=_read_bytes(root/'seccomp_profile.json',65536)
    if (bundle['seccomp_sha256']!=SECCOMP_SHA256 or hashlib.sha256(raw).hexdigest()!=SECCOMP_SHA256
            or json.loads(raw)!=bundle['seccomp']):raise PermissionError('Browser sandbox policy changed.')


def runtime_environment(image_env):
    if type(image_env) is not list or len(image_env)>64 or any(type(v) is not str or '=' not in v for v in image_env):
        raise ValueError('Bounded immutable image environment required.')
    values=dict(v.split('=',1) for v in image_env)
    allowed={'PATH','LANG','LC_ALL','TZ','DEBIAN_FRONTEND','PYTHON_VERSION','PYTHON_SHA256','PYTHON_GPG_KEY','GPG_KEY',
        'HOME','TMPDIR','PYTHONDONTWRITEBYTECODE','PYTHONUNBUFFERED','PLAYWRIGHT_BROWSERS_PATH','PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD'}
    if set(values)-allowed:raise PermissionError('Image has unregistered environment entries.')
    values.update(dict(v.split('=',1) for v in ENV))
    return sorted(key+'='+value for key,value in values.items())


def container_record(session_id,image_id,bundle,image_env):
    if re.fullmatch('browser-[0-9a-f]{24}',session_id or '') is None or re.fullmatch('sha256:[0-9a-f]{64}',image_id or '') is None:
        raise ValueError('Original browser identity and immutable image required.')
    verify_bundle(bundle);runtime_environment(image_env)
    return dict(run_id=session_id,image_id=image_id,bundle=bundle,image_env=list(image_env),container_id=None,
        ownership=dict(name='agentguard-browser-'+secrets.token_hex(12),token=secrets.token_hex(24)))


def create_arguments(record,cidfile):
    verify_bundle(record['bundle']);source=record['bundle']['path']
    if ',' in source:raise ValueError('Docker bind source cannot contain a comma.')
    return ['create','--name',record['ownership']['name'],'--cidfile',str(cidfile),
        '--label','agentguard.owner='+record['ownership']['token'],'--label','agentguard.run='+record['run_id'],
        '--network','none','--read-only','--user','10001:10001','--cap-drop','ALL',
        '--security-opt','no-new-privileges','--security-opt','seccomp='+str(Path(source)/'seccomp_profile.json'),
        '--memory',str(1024**3),'--memory-swap',str(1024**3),'--pids-limit',str(BROWSER_PIDS),'--cpus','1',
        '--ipc','private','--shm-size',str(64*1024**2),'--init=false','--no-healthcheck','--log-driver','none',
        '--tmpfs','/tmp:'+TMPFS,'--mount','type=bind,src='+source+',dst=/opt/agentguard-browser,readonly',
        '--workdir','/opt/agentguard-browser','--interactive','--entrypoint','python3',
        *[part for value in ENV for part in ('--env',value)],record['image_id'],*WORKER_ARGV,record['run_id']]


def owns_container(actual,record):
    return (type(actual) is dict and type(actual.get('id')) is str and re.fullmatch('[0-9a-f]{64}',actual['id']) is not None
        and actual.get('name')=='/'+record['ownership']['name'] and actual.get('labels',{}).get('agentguard.owner')==record['ownership']['token']
        and actual.get('labels',{}).get('agentguard.run')==record['run_id']
        and (record['container_id'] is None or actual['id']==record['container_id']))


def verify_configuration(actual,record):
    expected=dict(image=record['image_id'],argv=[*WORKER_ARGV,record['run_id']],entrypoint=['python3'],
        cwd='/opt/agentguard-browser',user='10001:10001',network='none',readonly_rootfs=True,privileged=False,
        cap_drop=['ALL'],memory=1024**3,memory_swap=1024**3,pids=BROWSER_PIDS,nano_cpus=10**9,init=False,
        log_config={'Type':'none','Config':{}},publish_all_ports=False,shm_size=64*1024**2)
    if not owns_container(actual,record) or any(actual.get(key)!=value or type(actual.get(key)) is not type(value) for key,value in expected.items()):
        raise PermissionError('Actual browser container isolation or ownership changed.')
    if (actual.get('pid_mode') not in ('','private') or actual.get('ipc_mode') not in ('','private')
            or any(actual.get(key) not in (None,[]) for key in ('cap_add','devices','device_requests'))
            or actual.get('port_bindings') not in (None,{}) or type(actual.get('env')) is not list
            or sorted(actual['env'])!=runtime_environment(record['image_env'])
            or actual.get('tmpfs')!={'/tmp':TMPFS}):raise PermissionError('Actual browser resources or environment changed.')
    security=actual.get('security_opt')
    if type(security) is not list or len(security)!=2:raise PermissionError('Browser sandbox options are incomplete.')
    if not any(value in ('no-new-privileges','no-new-privileges=true') for value in security):raise PermissionError('No-new-privileges missing.')
    policies=[value[8:] for value in security if type(value) is str and value.startswith('seccomp=')]
    try:matched=len(policies)==1 and digest(json.loads(policies[0]))==digest(record['bundle']['seccomp'])
    except (ValueError,TypeError):matched=False
    if not matched:raise PermissionError('Actual browser seccomp policy differs from approved policy.')
    mounts=actual.get('mounts')
    if type(mounts) is not list or len(mounts)!=1:raise PermissionError('Unexpected browser mounts.')
    mount=mounts[0]
    if (mount.get('Type')!='bind' or mount.get('Destination')!='/opt/agentguard-browser' or mount.get('RW') is not False
            or os.path.normcase(os.path.normpath(mount.get('Source','')))!=os.path.normcase(os.path.normpath(record['bundle']['path']))):
        raise PermissionError('Browser worker mount changed.')
