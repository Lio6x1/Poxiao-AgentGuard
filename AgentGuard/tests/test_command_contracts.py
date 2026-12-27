"""Host-owned commands use private copies, exact approval and pinned images."""
import copy
import json
from pathlib import Path
import pytest
from tests.test_project_ranges import project,context
from tests.test_project_test_runner import IMAGE,CID,Docker


class CommandDocker(Docker):
    def __init__(self):
        super().__init__();self.exit_code=0;self.effect=None;self.foreign=False;self.inspect_error=False
        self.containers={};self.volumes={};self.volume_roots={};self.config=None;self.volume_directory=None
    def root_for(self,config,destination):
        mount=next(m for m in config['mounts'] if m['Destination']==destination)
        return self.volume_roots[mount['Name']] if mount['Type']=='volume' else Path(mount['Source'])
    def __call__(self,argv,**kwargs):
        import io,shutil,tarfile
        self.calls.append(list(argv));command=argv[1]
        result=dict(returncode=0,stdout='',stderr='')
        if argv[1:3]==['image','inspect']:
            result['stdout']=json.dumps(dict(id=IMAGE,env=['PATH=/usr/local/bin:/usr/bin:/bin']));return result
        if command=='info':
            result['stdout']=json.dumps(dict(memory=8*1024**3,os='linux',security=[]));return result
        if command=='volume':
            op=argv[2];name=argv[-1]
            if op=='inspect':
                if name in self.volumes:result['stdout']=json.dumps(self.volumes[name])
                else:result.update(returncode=1,stderr='Error: no such volume')
            elif op=='create':
                labels=dict(argv[i+1].split('=',1) for i,v in enumerate(argv) if v=='--label')
                options=dict(argv[i+1].split('=',1) for i,v in enumerate(argv) if v=='--opt')
                self.volumes[name]=dict(Name=name,Driver='local',Scope='local',Options=options,Labels=labels,
                    CreatedAt='2026-10-25T03:00:00Z',Mountpoint='/var/lib/docker/volumes/'+name+'/_data')
                assert self.volume_directory is not None
                self.volume_roots[name]=self.volume_directory/name;self.volume_roots[name].mkdir(parents=True)
                result['stdout']=name
            elif op=='rm':self.volumes.pop(name,None);result['stdout']=name
            else:raise AssertionError(argv)
            return result
        def option(name,default=None):return argv[argv.index(name)+1] if name in argv else default
        if command=='create':
            keeper=option('--entrypoint')=='/bin/sleep';cid=('c' if keeper else 'b')*64
            labels=dict(argv[i+1].split('=',1) for i,v in enumerate(argv) if v=='--label')
            mounts=[]
            for i,v in enumerate(argv):
                if v!='--mount':continue
                fields=dict(p.split('=',1) for p in argv[i+1].split(',') if '=' in p)
                mount=dict(Type=fields['type'],Destination=fields['dst'],RW='readonly' not in argv[i+1].split(','))
                if fields['type']=='volume':mount.update(Name=fields['src'],Source=self.volumes[fields['src']]['Mountpoint'])
                else:mount['Source']=fields['src']
                mounts.append(mount)
            cfg=dict(id=cid,image=IMAGE,name='/'+option('--name'),labels=labels,entrypoint=[option('--entrypoint')],
                argv=argv[argv.index(IMAGE)+1:],cwd=option('--workdir'),user=option('--user'),network=option('--network'),
                readonly_rootfs='--read-only' in argv,privileged=False,cap_drop=[option('--cap-drop')],cap_add=None,
                security_opt=[option('--security-opt')],memory=int(option('--memory')),memory_swap=int(option('--memory-swap')),
                pids=int(option('--pids-limit')),nano_cpus=10**9,pid_mode='',ipc_mode='private',
                tmpfs={} if keeper else {'/tmp':'rw,noexec,nosuid,size=134217728'},log_config=dict(Type=option('--log-driver'),Config={}),
                env=['PATH=/usr/local/bin:/usr/bin:/bin',*[argv[i+1] for i,v in enumerate(argv) if v=='--env']],mounts=mounts,
                running=False,exit_code=0,started_at='0001-01-01T00:00:00Z')
            if self.foreign:cfg['labels']['agentguard.owner']='another-owner'
            if self.bad_config:cfg['network']='host'
            self.containers[cid]=cfg
            if not keeper:self.config=cfg;self.exists=True
            Path(option('--cidfile')).write_text(cid,encoding='ascii')
            if self.lost_create:raise OSError('Synthetic lost create response')
            result['stdout']=cid;return result
        target=argv[-1]
        cfg=self.containers.get(target) or next((c for c in self.containers.values() if c['name']=='/'+target),None)
        if command=='inspect':
            if self.inspect_error:result.update(returncode=1,stderr='permission denied connecting to daemon')
            elif cfg is None:result.update(returncode=1,stderr='Error: No such object')
            else:result['stdout']=json.dumps(cfg)
        elif command=='start':
            assert cfg is not None;cfg.update(running=True,started_at='2026-10-25T03:01:00Z')
            if cfg['entrypoint']==['/bin/sh']:
                source=self.root_for(cfg,'/inputs');work=self.root_for(cfg,'/workspace')
                shutil.copytree(source,work,dirs_exist_ok=True)
                if self.effect:self.effect(cfg)
            result['stdout']='actual bounded stdout\n'
        elif command=='wait':
            if self.wait_error:raise self.wait_error
            cfg.update(running=False,exit_code=self.exit_code);result['stdout']=str(self.exit_code)
        elif command=='rm':
            if self.cleanup_fails:result.update(returncode=1,stderr='cannot confirm cleanup')
            else:
                self.containers.pop(target,None)
                self.exists=any(c['entrypoint']==['/bin/sh'] for c in self.containers.values())
        elif command=='ps':
            selection=option('--filter');matches=[]
            for cid,c in self.containers.items():
                if selection=='id='+cid or selection=='name=^'+c['name']+'$':matches.append(cid)
            result['stdout']='\n'.join(matches)
        elif command=='cp':
            assert kwargs.get('binary') is True
            cid,path=argv[2].split(':',1);cfg=self.containers[cid];root=self.root_for(cfg,path.removesuffix('/.'))
            stream=io.BytesIO()
            with tarfile.open(fileobj=stream,mode='w') as out:out.add(root,arcname='.')
            raw=stream.getvalue()
            if len(raw)>kwargs['output_bytes']:raise RuntimeError('Synthetic bounded archive exceeded limit')
            return dict(returncode=0,stdout=raw,stderr=b'')
        else:raise AssertionError('Unexpected fake command '+repr(argv))
        return result


def setup(project,*,docker=None):
    from agentguard.workspaces.execution import ExecutionSpec,WorkspaceRunner
    (project.root/'main.py').write_bytes(b'print("original")\n')
    docker=docker or CommandDocker()
    runner=WorkspaceRunner(project,project.registry.state_root,cli=docker,capacity=lambda:8*1024**3)
    docker.volume_directory=runner.directory/'fake-volume-data'
    spec=ExecutionSpec(IMAGE,('python3','main.py','literal;echo not-a-shell'))
    prepared=runner.prepare(context(),spec)
    return runner,prepared,docker


def execute(runner,prepared):
    return runner.run(prepared,approval=prepared['approval_digest'],stop=None,emit=lambda e:None)


def test_argv_not_shell_and_original_project_not_writable_mount(project,monkeypatch):
    monkeypatch.setenv('DEEPSEEK_API_KEY','synthetic-never-copy')
    runner,p,cli=setup(project);receipt=execute(runner,p)
    assert receipt['status']=='completed' and receipt['exit_code']==0 and receipt['cleanup_confirmed']
    create=next(a for a in cli.calls if a[1]=='create' and '/bin/sh' in a)
    assert create[create.index(IMAGE)+1:][-3:]==['python3','main.py','literal;echo not-a-shell']
    assert '--pull' in create and create[create.index('--pull')+1]=='never'
    assert str(project.root) not in repr(cli.config['mounts'])
    assert all('synthetic-never-copy' not in v and 'API_KEY' not in v for v in cli.config['env'])
    assert cli.config['network']=='none' and cli.config['pids']==8
    assert (project.root/'main.py').read_bytes()==b'print("original")\n'


def test_post_approval_spec_or_source_change_denied_before_create(project):
    runner,p,cli=setup(project);changed=copy.deepcopy(p);changed['spec']['argv'].append('other')
    with pytest.raises((ValueError,PermissionError)):execute(runner,changed)
    (project.root/'main.py').write_bytes(b'changed manually')
    with pytest.raises((ValueError,PermissionError)):execute(runner,p)
    assert not any(a[1]=='create' for a in cli.calls)


@pytest.mark.parametrize('values',[dict(cwd='/etc'),dict(cwd='/workspace/../etc'),dict(network_profile='host'),dict(timeout_seconds=301),dict(environment_refs=('DEEPSEEK_API_KEY',)),dict(pids=9)])
def test_execution_spec_cannot_relax_isolation(values):
    from agentguard.workspaces.execution import ExecutionSpec
    with pytest.raises(ValueError):ExecutionSpec(IMAGE,('python3','main.py'),**values)


def test_snapshot_excludes_secrets_and_accepts_one_mib_source(project):
    (project.root/'large.py').write_bytes(b'#\n'*(512*1024))
    (project.root/'.env').write_bytes(b'synthetic private')
    runner,p,_=setup(project)
    base=Path(p['snapshot_dir']);assert (base/'large.py').stat().st_size==1024*1024
    assert not (base/'.env').exists()
    assert runner.observe_prepared(p)['approval_digest']==p['approval_digest']


def test_consumed_preparation_cannot_create_a_second_container(project):
    runner,p,cli=setup(project);execute(runner,p)
    with pytest.raises((ValueError,PermissionError,RuntimeError)):execute(runner,p)
    assert len([a for a in cli.calls if a[1]=='create'])==2


def test_command_uses_quota_volumes_and_readonly_keeper_instead_of_host_writable_binds(project):
    runner,p,cli=setup(project)
    assert p['storage_profile']['id']=='owned-tmpfs-volumes-v1'
    execute(runner,p)
    jobs=[a for a in cli.calls if a[1]=='create']
    assert len(jobs)==2 and any(a[a.index('--pids-limit')+1]=='1' for a in jobs)
    for args in jobs:
        assert args[args.index('--log-driver')+1]=='none'
        for i,arg in enumerate(args):
            if arg=='--mount' and 'type=bind,' in args[i+1]:assert 'readonly' in args[i+1].split(',')
    assert not cli.volumes and not cli.containers


def test_optional_docker_tmpfs_field_is_read_with_map_lookup(project):
    class RealTemplateSemantics(CommandDocker):
        def __call__(self,args,**kwargs):
            if args[1]=='inspect' and '.HostConfig.Tmpfs' in args[3]:
                return dict(returncode=1,stdout='',stderr='template parsing error: map has no entry for key Tmpfs')
            return super().__call__(args,**kwargs)
    runner,p,_=setup(project,docker=RealTemplateSemantics())
    assert execute(runner,p)['cleanup_confirmed']
