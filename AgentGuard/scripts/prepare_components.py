"""Explicit operator deployment. Plans/checks never create Docker resources."""
from __future__ import annotations
from agentguard.infrastructure.resources import resource_path

import argparse
import contextlib
import ctypes
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import socket
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
from agentguard.core.local_components import CONFIG_ENV, plain_path, load_components
from agentguard.core.local_pg import manifest_contract, new_contract, validate_local_network, validate_local_volume
from scripts.codex_startup import IMAGE, ROUND, expected_container, validate_container

REVISION = 'e8f8c211226b894fcb81acc59f3b34ba3efd5f42'
MODEL = '.agentguard-models/paraphrase-multilingual-MiniLM-L12-v2'
IMAGES = {'postgres':IMAGE,
    'exec':'sha256:9869507e87baaf65d1c14e68fd4d75519ab423242b1a42371985e879a6e47ec4',
    'helper':'sha256:971d456502b35cf9355efb65b19712033edea89e009cbaf4e343fbac594d978f'}
# Independently read from RepoDigests; not inferred from an image config ID.
POSTGRES_REPOSITORY_DIGEST = 'pgvector/pgvector@sha256:7b822b0aac60967beb1ea5e576b8602c94c300a157d187f385ae3e0da199b90a'
PROJECTION = ('{"Id":{{json .Id}},"Image":{{json .Image}},"Name":{{json .Name}},'
    '"State":{"Running":{{json .State.Running}},"Status":{{json .State.Status}}},'
    '"Config":{"Labels":{{json .Config.Labels}}},"HostConfig":{{json .HostConfig}},'
    '"Mounts":{{json .Mounts}},"NetworkSettings":{{json .NetworkSettings}}}')
NETWORK = ('{"Id":{{json .Id}},"Name":{{json .Name}},"Driver":{{json .Driver}},'
    '"Internal":{{json .Internal}},"Labels":{{json .Labels}},'
    '"IPAM":{{json .IPAM.Config}},"Options":{{json .Options}}}')
VOLUME = '{"Name":{{json .Name}},"Driver":{{json .Driver}},"Labels":{{json .Labels}}}'


class PreparationError(ValueError):
    pass


class Docker:
    def __init__(self, executable=None):
        self.executable = executable or shutil.which('docker')
        if not self.executable or Path(self.executable).suffix.lower() in ('.bat','.cmd'):
            raise PreparationError('Docker CLI unavailable; install Docker Desktop and reopen the terminal')

    def run(self, argv, *, stdin=None, timeout=30):
        try:
            result = subprocess.run([self.executable,*argv],input=stdin.encode('utf-8') if stdin is not None else None,
                capture_output=True,timeout=timeout,check=False)
        except (OSError, subprocess.TimeoutExpired) as error:
            raise PreparationError('Docker operation unavailable: '+type(error).__name__) from None
        if result.returncode or len(result.stdout)>1024*1024:
            # SQL/stdin and daemon error text can contain private credentials.
            raise PreparationError('Docker '+str(argv[0])+' failed; check Docker access, image and resource availability')
        return result.stdout.decode('utf-8','strict').strip()

    def inspect(self, kind, identity, projection):
        return json.loads(self.run([kind,'inspect','--format',projection,identity]))


def write_new(path, value):
    body=(json.dumps(value,ensure_ascii=False,indent=2)+'\n').encode('utf-8')
    with Path(path).open('xb') as stream:
        stream.write(body);stream.flush();os.fsync(stream.fileno())


def read_json(path):
    return json.loads(plain_path(path,limit=65536).read_text(encoding='utf-8-sig'))


def require_free_port(port):
    if type(port) is not int or not 1024<=port<=65535:
        raise PreparationError('PG port must be between 1024 and 65535')
    try:
        with socket.socket() as sock:
            if os.name=='nt':sock.setsockopt(socket.SOL_SOCKET,socket.SO_EXCLUSIVEADDRUSE,1)
            sock.bind(('127.0.0.1',port))
    except OSError:
        raise PreparationError('PG port is occupied; use --port auto or select another --port') from None


def choose_port(value):
    if value=='auto':
        with socket.socket() as sock:
            sock.bind(('127.0.0.1',0));return sock.getsockname()[1]
    try:return int(value)
    except ValueError:raise PreparationError('port must be an integer or auto') from None


def preparation_plan(root, *, port=55433):
    return dict(action='prepare local test components',platform='Windows Docker Desktop Linux',
        port=port,host='127.0.0.1',container_memory_mib=512,container_cpu=1,pids=128,
        create=['one uniquely named PostgreSQL container','one labelled volume','one labelled bridge network'],
        embedding=dict(directory=MODEL,revision=REVISION,dimensions=384),
        private_configuration='.agentguard-private/local-components.json',
        model_api_calls=0,automatic_image_pull=False,automatic_model_download=False,
        note='Explicit download flags or verified image archives are required when resources are missing')


def private_dacl(sid):
    if not re.fullmatch(r'S-1-\d+(?:-\d+)+',sid):raise PreparationError('invalid Windows user SID')
    return 'D:P(A;OICI;FA;;;'+sid+')'


def secure_directory(path):
    if os.name!='nt':raise PreparationError('this deployment path requires Windows current-user DPAPI')
    path.mkdir(parents=True,exist_ok=True)
    plain_path(path,directory=True)
    # Disable inherited access before any secret is written; only the current
    # operator receives access. No password or SID is exposed in public reports.
    result=subprocess.run(['whoami','/user','/fo','csv','/nh'],capture_output=True,check=False)
    sid=re.search(r'S-1-\d+(?:-\d+)+',result.stdout.decode('utf-8','replace'))
    if result.returncode or sid is None:raise PreparationError('current Windows user identity unavailable')
    advapi=ctypes.WinDLL('advapi32',use_last_error=True);kernel=ctypes.WinDLL('kernel32',use_last_error=True)
    descriptor=ctypes.c_void_p()
    advapi.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes=[ctypes.c_wchar_p,ctypes.c_uint32,ctypes.POINTER(ctypes.c_void_p),ctypes.c_void_p]
    advapi.SetFileSecurityW.argtypes=[ctypes.c_wchar_p,ctypes.c_uint32,ctypes.c_void_p]
    kernel.LocalFree.argtypes=[ctypes.c_void_p];kernel.LocalFree.restype=ctypes.c_void_p
    if not advapi.ConvertStringSecurityDescriptorToSecurityDescriptorW(private_dacl(sid[0]),1,ctypes.byref(descriptor),None):
        raise PreparationError('cannot prepare private directory permissions')
    try:
        if not advapi.SetFileSecurityW(str(path),0x80000004,descriptor):
            raise PreparationError('cannot restrict private directory access')
    finally:kernel.LocalFree(descriptor)


def protect_secret(password, path):
    if os.name!='nt' or not re.fullmatch('[A-Za-z0-9_-]{43}',password):
        raise PreparationError('Windows current-user DPAPI and a bounded generated password are required')
    class Blob(ctypes.Structure):
        _fields_=[('size',ctypes.c_uint32),('data',ctypes.POINTER(ctypes.c_ubyte))]
    raw=password.encode('utf-8');buf=(ctypes.c_ubyte*len(raw)).from_buffer_copy(raw)
    source,target=Blob(len(raw),buf),Blob()
    crypt=ctypes.WinDLL('crypt32',use_last_error=True);kernel=ctypes.WinDLL('kernel32',use_last_error=True)
    crypt.CryptProtectData.argtypes=[ctypes.POINTER(Blob),ctypes.c_void_p,ctypes.c_void_p,ctypes.c_void_p,ctypes.c_void_p,ctypes.c_uint32,ctypes.POINTER(Blob)]
    crypt.CryptProtectData.restype=ctypes.c_int
    kernel.LocalFree.argtypes=[ctypes.c_void_p];kernel.LocalFree.restype=ctypes.c_void_p
    if not crypt.CryptProtectData(ctypes.byref(source),None,None,None,None,1,ctypes.byref(target)):
        raise PreparationError('current-user credential encryption failed')
    try:
        with Path(path).open('xb') as stream:stream.write(ctypes.string_at(target.data,target.size))
    finally:
        ctypes.memset(buf,0,len(raw));ctypes.memset(target.data,0,target.size);kernel.LocalFree(target.data)


def require_capacity(root, *, planned_mib=512):
    from agentguard.core.safety import capture_capacity
    facts=capture_capacity(root)
    if facts.free_memory_bytes is None or facts.free_memory_bytes<(4096+planned_mib)*1024**2:
        raise PreparationError('not enough available RAM for the component plus the 4 GiB reserve')
    if facts.free_disk_bytes is None or facts.free_disk_bytes<1024**3:
        raise PreparationError('not enough available disk space')


def labels(nonce):
    return ['--label','agentguard.core.round='+ROUND,'--label','agentguard.core.owner_nonce='+nonce]


def choose_subnet(docker):
    """Avoid exhausted default pools and existing Docker/host IPv4 routes."""
    identifiers=docker.run(['network','ls','--format','{{.ID}}']).splitlines()
    if len(identifiers)>256 or any(not re.fullmatch('[0-9a-f]{12,64}',x) for x in identifiers):
        raise PreparationError('Docker network inventory unavailable or too large')
    occupied=[]
    if identifiers:
        for line in docker.run(['network','inspect','--format','{{json .IPAM.Config}}',*identifiers]).splitlines():
            for row in json.loads(line) or []:
                if row.get('Subnet') and ':' not in row['Subnet']:
                    occupied.append(ipaddress.IPv4Network(row['Subnet'],strict=False))
    if os.name=='nt':
        result=subprocess.run(['route','print','-4'],capture_output=True,timeout=10,check=False)
        if result.returncode:raise PreparationError('host IPv4 routes unavailable; no network was created')
        for line in result.stdout.decode('utf-8','replace').splitlines():
            parts=line.split()
            if len(parts)<4:continue
            try:
                network=ipaddress.IPv4Network(parts[0]+'/'+parts[1],strict=False)
                if network.prefixlen:occupied.append(network)
            except ValueError:pass
    for prefix in ('10.240.0.0/16','10.241.0.0/16','192.168.0.0/16'):
        for network in ipaddress.IPv4Network(prefix).subnets(new_prefix=28):
            if not any(network.overlaps(used) for used in occupied):return str(network)
    raise PreparationError('no non-overlapping private bridge range found; ask the local network administrator')


def wait_ready(docker, cid):
    deadline=time.monotonic()+90
    while True:
        try:docker.run(['exec',cid,'pg_isready','-h','127.0.0.1','-U','postgres'],timeout=5);return
        except PreparationError:
            if time.monotonic()>=deadline:raise PreparationError('PostgreSQL startup timed out')
            time.sleep(.5)


def inspect_owned(docker, manifest, *, running=True):
    m=manifest_contract(manifest)
    proof=docker.inspect('container',m['container_id'],PROJECTION)
    state=proof.get('State',{})
    if state.get('Status') not in ('running','exited') or (running and state.get('Running') is not True):
        raise PreparationError('registered PG is not in the required running/exited state')
    compared=json.loads(json.dumps(proof));compared['State']['Running']=True
    if not state.get('Running'):
        # Runtime-only Ports can be absent on a legitimately stopped container.
        compared['NetworkSettings']['Ports']=expected_container(m)['NetworkSettings']['Ports']
    validate_container(m,compared)
    validate_local_network(m,docker.inspect('network',m['network_id'],NETWORK))
    validate_local_volume(m,docker.inspect('volume',m['volume'],VOLUME))
    return proof


def registered(private):
    config=read_json(Path(private)/'local-components.json')
    if config.get('schema')!='agentguard-local-components-v1':raise PreparationError('local component registration missing')
    return manifest_contract(read_json(Path(private)/config['pg_resource_manifest']))


@contextlib.contextmanager
def configuration(path):
    old=os.environ.get(CONFIG_ENV);os.environ[CONFIG_ENV]=str(Path(path).absolute())
    try:yield
    finally:
        if old is None:os.environ.pop(CONFIG_ENV,None)
        else:os.environ[CONFIG_ENV]=old


def check(root, *, private, docker=None, probe=False):
    docker=docker or Docker();path=Path(private)/'local-components.json'
    config=load_components(path,verify_model=True);m=registered(private)
    inspect_owned(docker,m)
    from scripts.codex_startup import prepared_environment, require_database_identity
    import psycopg
    with configuration(path):env,_=prepared_environment('components')
    with psycopg.connect(env['AGENTGUARD_MEMORY_DSN'],autocommit=True) as conn:
        require_database_identity(conn)
        version=conn.execute("SELECT extversion FROM pg_extension WHERE extname='vector'").fetchone()
        if not version:raise PreparationError('pgvector extension is unavailable')
        roles=conn.execute('SELECT rolsuper,rolcreatedb,rolcreaterole FROM pg_roles WHERE rolname=current_user').fetchone()
        if roles!=(False,False,False):raise PreparationError('application role has unexpected privileges')
        if probe:
            # Temporary, scoped component diagnostic, not an Agent/model score.
            conn.execute('CREATE TEMP TABLE ag_deployment_probe (principal text, embedding vector(3))')
            conn.execute("INSERT INTO ag_deployment_probe VALUES ('one','[1,0,0]'),('two','[0,1,0]')")
            if conn.execute("SELECT principal FROM ag_deployment_probe WHERE principal='one' ORDER BY embedding <=> '[1,0,0]' LIMIT 1").fetchone()!=('one',):
                raise PreparationError('vector component probe did not return the registered row')
            conn.execute('DROP TABLE ag_deployment_probe')
    return dict(status='READY',container_id=m['container_id'],port=m['port'],database_identity_verified=True,
        application_role_restricted=True,pgvector_version=version[0],embedding_verified=True,
        vector_probe=probe,model_api_calls=0)


def cleanup_created(docker, created, nonce):
    failures=[]
    for kind,identity in reversed(created):
        try:
            projection=PROJECTION if kind=='container' else NETWORK if kind=='network' else VOLUME
            # A timed-out client cannot prove the daemon has finished creating.
            # Absence in one inventory is insufficient; unresolved intent stays
            # unconfirmed, even if the object is not visible yet.
            proof=docker.inspect(kind,identity,projection)
            seen=proof.get('Config',{}).get('Labels') if kind=='container' else proof.get('Labels')
            if not seen or seen.get('agentguard.core.owner_nonce')!=nonce or seen.get('agentguard.core.round')!=ROUND:
                raise PreparationError('cleanup resource identity differs')
            if kind=='container':
                cid=proof.get('Id','')
                if not re.fullmatch('[0-9a-f]{64}',cid):raise PreparationError('cleanup CID unavailable')
                if identity!=cid and proof.get('Name','').lstrip('/')!=identity:raise PreparationError('cleanup name differs')
                if proof.get('State',{}).get('Running'):docker.run(['stop','--time','10',cid],timeout=20)
                docker.run(['rm',cid])
            else:
                if identity!=proof.get('Id') and identity!=proof.get('Name'):raise PreparationError('cleanup resource name differs')
                docker.run([kind,'rm',proof.get('Id') if kind=='network' else identity])
        except BaseException as error:failures.append(dict(kind=kind,error_type=type(error).__name__))
    return dict(cleanup_confirmed=not failures,failures=failures)


def remove_failed_registration(path, primary):
    try:
        if path.is_file():path.unlink()
        return dict(removed=True)
    except BaseException as error:
        primary.add_note('new configuration removal unconfirmed: '+type(error).__name__)
        return dict(removed=False,error_type=type(error).__name__)


def pull_postgres(docker):
    docker.run(['pull',POSTGRES_REPOSITORY_DIGEST],timeout=300)
    if docker.run(['image','inspect','--format','{{.Id}}',POSTGRES_REPOSITORY_DIGEST])!=IMAGE:
        raise PreparationError('downloaded PostgreSQL content identity differs; no container created')


def initialize(root, *, private, embedding, port, docker=None):
    root,private,embedding=Path(root),Path(private),Path(embedding)
    if (private/'local-components.json').exists() or (private/'pg').exists():
        raise PreparationError('existing registration is not overwritten; use check/start/stop or a fresh private directory')
    if not private.absolute().is_relative_to((resource_path(root, '.agentguard-private')).absolute()):
        raise PreparationError('private registration must stay below the project .agentguard-private directory')
    require_free_port(port)
    from agentguard.core.embedding_provider import verify_resource
    verify_resource(embedding)
    require_capacity(root)
    docker=docker or Docker();docker.run(['version','--format','{{.Server.Version}}'])
    if docker.run(['image','inspect','--format','{{.Id}}',IMAGE])!=IMAGE:
        raise PreparationError('the fixed PostgreSQL image is missing')
    subnet=choose_subnet(docker)
    private.mkdir(parents=True,exist_ok=True);plain_path(private,directory=True)
    pg=private/'pg';secure_directory(pg)
    nonce=secrets.token_hex(16);prefix='agv7-'+nonce[:16]
    created=[];manifest=None;env_file=pg/'initialization.env'
    write_new(pg/'preparation-intent.json',dict(nonce=nonce,port=port,image=IMAGE,model_api_calls=0))
    primary = None
    def attempt(kind,name):
        write_new(pg/('resource-attempt-'+str(len(created))+'.json'),dict(kind=kind,name=name,nonce=nonce,round=ROUND))
        created.append((kind,name))
    try:
        password,admin=secrets.token_urlsafe(32),secrets.token_urlsafe(32)
        protect_secret(password,pg/'password.dpapi');protect_secret(admin,pg/'admin.dpapi')
        with env_file.open('x',encoding='utf-8') as stream:stream.write('POSTGRES_PASSWORD='+admin+'\n')
        attempt('network',prefix+'-net')
        nid=docker.run(['network','create','--driver','bridge','--subnet',subnet,'--opt','com.docker.network.bridge.host_binding_ipv4=127.0.0.1',*labels(nonce),prefix+'-net'])
        if not re.fullmatch('[0-9a-f]{64}',nid):raise PreparationError('network creation did not return a complete ID')
        attempt('volume',prefix+'-data')
        docker.run(['volume','create',*labels(nonce),prefix+'-data'])
        attempt('container',prefix+'-pg')
        cid=docker.run(['create','--name',prefix+'-pg',*labels(nonce),'--memory','512m','--memory-swap','512m',
            '--cpus','1','--pids-limit','128','--shm-size','128m','--security-opt','no-new-privileges:true',
            '--network',prefix+'-net','--publish',f'127.0.0.1:{port}:5432',
            '--mount','type=volume,source='+prefix+'-data,target=/var/lib/postgresql/data',
            '--env-file',str(env_file),IMAGE,'postgres','-c','shared_buffers=128MB','-c','max_connections=20',
            '-c','work_mem=4MB','-c','maintenance_work_mem=32MB','-c','max_parallel_workers=1'])
        if not re.fullmatch('[0-9a-f]{64}',cid):raise PreparationError('container creation did not return a complete ID')
        network=docker.inspect('network',nid,NETWORK)
        manifest=new_contract(cid,nonce,port=port,network_id=nid,network_ipam=network['IPAM'])
        write_new(pg/'resource-manifest.json',manifest)
        docker.run(['start',cid])
        wait_ready(docker,cid)
        inspect_owned(docker,manifest)
        sql=("CREATE ROLE agcodex LOGIN PASSWORD '"+password+"' NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION;\n"
            "CREATE DATABASE agentguard_codex_test OWNER agcodex;\n"
            "REVOKE CONNECT ON DATABASE postgres FROM PUBLIC;\n"
            "REVOKE CONNECT ON DATABASE agentguard_codex_test FROM PUBLIC;\n"
            "GRANT CONNECT ON DATABASE agentguard_codex_test TO agcodex;\n")
        docker.run(['exec','-i',cid,'psql','-v','ON_ERROR_STOP=1','-q','-U','postgres','-d','postgres','-f','-'],stdin=sql)
        docker.run(['exec','-i',cid,'psql','-v','ON_ERROR_STOP=1','-q','-U','postgres','-d','agentguard_codex_test','-f','-'],
            stdin='CREATE EXTENSION vector;\nREVOKE ALL ON SCHEMA public FROM PUBLIC;\nGRANT USAGE,CREATE ON SCHEMA public TO agcodex;\n')
        settings=dict(schema='agentguard-local-components-v1',embedding_directory=os.path.relpath(embedding,private),
            pg_resource_manifest='pg/resource-manifest.json',pg_credential_file='pg/password.dpapi')
        # Publish the settings only after preparation; if the final check fails,
        # leave a failure receipt and remove this newly created settings file.
        write_new(private/'local-components.json',settings)
        result=check(root,private=private,docker=docker,probe=True)
        write_new(pg/'preparation-result.json',result)
        return result
    except BaseException as error:
        primary = error
        cleanup=cleanup_created(docker,created,nonce)
        removal=remove_failed_registration(private/'local-components.json',error)
        try:write_new(pg/'preparation-failed.json',dict(error_type=type(error).__name__,created=created,registration_cleanup=removal,**cleanup))
        except Exception as secondary:error.add_note('deployment failure receipt could not be written: '+type(secondary).__name__)
        raise
    finally:
        try:
            if env_file.exists():env_file.unlink()
        except BaseException as secondary:
            if primary is None:raise
            primary.add_note('private initialization file cleanup unconfirmed: '+type(secondary).__name__)


def sha_file(path):
    h=hashlib.sha256()
    with Path(path).open('rb') as stream:
        for block in iter(lambda:stream.read(1024*1024),b''):h.update(block)
    return h.hexdigest()


def export_images(directory, *, docker=None):
    directory=Path(directory);docker=docker or Docker()
    if directory.exists():raise PreparationError('image export requires a new output directory')
    for expected in IMAGES.values():
        if docker.run(['image','inspect','--format','{{.Id}}',expected])!=expected:
            raise PreparationError('an exact fixed image is unavailable')
    directory.mkdir(parents=True)
    rows={}
    for name,expected in IMAGES.items():
        target=directory/(name+'.tar');docker.run(['save','--output',str(target),expected],timeout=300)
        rows[name]=dict(image_id=expected,file=target.name,bytes=target.stat().st_size,sha256=sha_file(target))
    result=dict(schema='agentguard-fixed-images-v1',images=rows)
    write_new(directory/'images.json',result);return result


def import_images(directory, *, docker=None):
    directory=plain_path(directory,directory=True);docker=docker or Docker();manifest=read_json(directory/'images.json')
    if manifest.get('schema')!='agentguard-fixed-images-v1' or set(manifest.get('images',{}))!=set(IMAGES):
        raise PreparationError('fixed-image bundle manifest differs')
    verified=[]
    for name,expected in IMAGES.items():
        row=manifest['images'][name]
        if row.get('image_id')!=expected or row.get('file')!=name+'.tar':raise PreparationError('fixed image binding differs')
        path=plain_path(directory/row['file'],limit=2*1024**3)
        if path.stat().st_size!=row.get('bytes') or sha_file(path)!=row.get('sha256'):
            raise PreparationError('image archive size or SHA-256 mismatch')
        verified.append(path)
    # Verify every archive before importing the first one.
    for path in verified:docker.run(['load','--input',str(path)],timeout=300)
    for expected in IMAGES.values():
        if docker.run(['image','inspect','--format','{{.Id}}',expected])!=expected:
            raise PreparationError('imported image content identity differs')
    return dict(imported=list(IMAGES),verified=True,model_api_calls=0)


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action',choices=['plan','init','check','start','stop','export-images','import-images'],nargs='?',default='plan')
    parser.add_argument('--private',type=Path,default=Path('.agentguard-private'))
    parser.add_argument('--embedding',type=Path,default=Path(MODEL))
    parser.add_argument('--port',default='55433')
    parser.add_argument('--images-dir',type=Path)
    parser.add_argument('--download-embedding',action='store_true')
    parser.add_argument('--pull-postgres',action='store_true')
    parser.add_argument('--probe',action='store_true')
    parser.add_argument('--yes',action='store_true',help='operator accepts the printed preparation plan')
    args=parser.parse_args(argv)
    for name in ['private','embedding','images_dir']:
        value=getattr(args,name)
        if value is not None:setattr(args,name,Path(os.path.abspath(resource_path(ROOT, value))))
    if not args.private.is_relative_to(resource_path(ROOT, '.agentguard-private')):
        parser.error('--private must remain below this project .agentguard-private')
    port=choose_port(args.port)
    if args.action=='plan':print(json.dumps(preparation_plan(ROOT,port=port),ensure_ascii=False,indent=2));return 0
    if args.action in ('init','import-images','export-images'):
        print(json.dumps(preparation_plan(ROOT,port=port),ensure_ascii=False,indent=2),flush=True)
        print('Requested action: '+args.action+'; image bundle='+str(args.images_dir)+
            '; download embedding='+str(args.download_embedding)+'; pull pinned PostgreSQL='+str(args.pull_postgres),flush=True)
        if not args.yes and input('确认执行上述部署操作？输入 YES：').strip()!='YES':return 0
    docker=Docker()
    if args.action in ('import-images','export-images'):
        if args.images_dir is None:parser.error('--images-dir is required')
        result=(export_images if args.action=='export-images' else import_images)(args.images_dir,docker=docker)
    elif args.action=='init':
        # Diagnose conflicts before downloads or Docker resource creation.
        if (args.private/'local-components.json').exists() or (args.private/'pg').exists():
            raise PreparationError('existing registration is not overwritten; use check/start/stop')
        require_free_port(port)
        if args.images_dir:import_images(args.images_dir,docker=docker)
        if args.pull_postgres:pull_postgres(docker)
        if args.download_embedding:
            from scripts.prepare_embedding_model import main as download
            if download(['--revision',REVISION,'--dest',str(args.embedding)])!=0:
                raise PreparationError('fixed embedding download did not complete')
        result=initialize(ROOT,private=args.private,embedding=args.embedding,port=port,docker=docker)
    elif args.action=='check':result=check(ROOT,private=args.private,docker=docker,probe=args.probe)
    else:
        m=registered(args.private);proof=inspect_owned(docker,m,running=False)
        receipt=args.private/'pg'/('operation-'+secrets.token_hex(8)+'.json')
        write_new(receipt,dict(action=args.action,state='ATTEMPT',container_id=m['container_id'],
            original_state=proof['State'],model_api_calls=0))
        if args.action=='start' and not proof['State']['Running']:
            require_capacity(ROOT);require_free_port(m['port']);docker.run(['start',m['container_id']])
        elif args.action=='stop' and proof['State']['Running']:docker.run(['stop','--time','10',m['container_id']],timeout=20)
        if args.action=='start':
            wait_ready(docker,m['container_id']);result=check(ROOT,private=args.private,docker=docker)
        else:result=dict(status='STOPPED',container_id=m['container_id'],volume_preserved=True,model_api_calls=0)
        write_new(receipt.with_name(receipt.stem+'-result.json'),result)
    print(json.dumps(result,ensure_ascii=False,indent=2));return 0


if __name__=='__main__':
    try:raise SystemExit(main())
    except KeyboardInterrupt:
        print('部署已中断；请保留本机 preparation 记录并检查清理状态。',file=sys.stderr);raise SystemExit(130)
    except Exception as error:
        detail=str(error) if isinstance(error,PreparationError) else type(error).__name__
        print('部署未完成：'+detail+'；请查看部署指引和本机 preparation 记录。',file=sys.stderr);raise SystemExit(2)
