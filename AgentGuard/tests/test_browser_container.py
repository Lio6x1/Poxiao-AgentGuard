"""Browser-specific Docker isolation and public-only worker bundle."""
import copy
import hashlib
import json
from pathlib import Path
import pytest
from tests.test_browser_worker import SESSION

IMAGE='sha256:'+'a'*64
CID='b'*64


def test_browser_profile_covers_measured_three_page_threads_without_widening_general_limits():
    from agentguard.agent.browser_container import BROWSER_PIDS,WORKER_LEASES
    from agentguard.workspaces.execution import ExecutionSpec
    assert BROWSER_PIDS==192 and sum(pids for _,pids in WORKER_LEASES)==BROWSER_PIDS
    assert sum(memory for memory,_ in WORKER_LEASES)==1024**3
    assert all(0<memory<=2*1024**3 and 0<pids<=16 for memory,pids in WORKER_LEASES)
    with pytest.raises(ValueError):ExecutionSpec(IMAGE,('node','test.js'),pids=9)


def test_drop_all_browser_profile_permits_chroot_inside_chromium_user_namespace(tmp_path):
    record=prepare(tmp_path);policy=record['bundle']['seccomp']
    assert policy['defaultAction']=='SCMP_ACT_ERRNO'
    assert any('chroot' in rule['names'] and rule['action']=='SCMP_ACT_ALLOW'
        and not rule.get('includes') and not rule.get('excludes') for rule in policy['syscalls'])


def test_minimal_worker_bundle_can_import_its_network_body_dependency_without_the_repository(tmp_path):
    import subprocess,sys
    record=prepare(tmp_path)
    script=('import sys;sys.path.insert(0,sys.argv[1]);'
        'import agentguard.agent.browser_worker;import agentguard.agent.browser_driver;'
        'import agentguard.tools.public_https;'
        'assert "agentguard.agent.storage" not in sys.modules')
    result=subprocess.run([sys.executable,'-I','-S','-B','-c',script,record['bundle']['path']],capture_output=True,timeout=10)
    assert result.returncode==0,result.stderr.decode('utf-8','replace')


def prepare(tmp_path):
    from agentguard.agent.browser_container import prepare_bundle,container_record
    bundle=prepare_bundle(tmp_path/'bundle')
    record=container_record(SESSION,IMAGE,bundle,['PATH=/usr/bin:/bin'])
    return record


def config(record):
    from agentguard.agent.browser_container import runtime_environment,WORKER_ARGV,TMPFS,BROWSER_PIDS
    return dict(id=CID,name='/'+record['ownership']['name'],image=IMAGE,
        labels={'agentguard.owner':record['ownership']['token'],'agentguard.run':SESSION},
        argv=[*WORKER_ARGV,SESSION],entrypoint=['python3'],cwd='/opt/agentguard-browser',user='10001:10001',
        network='none',readonly_rootfs=True,privileged=False,cap_drop=['ALL'],cap_add=None,
        security_opt=['no-new-privileges','seccomp='+json.dumps(record['bundle']['seccomp'])],
        memory=1024**3,memory_swap=1024**3,pids=BROWSER_PIDS,nano_cpus=10**9,pid_mode='',ipc_mode='private',
        tmpfs={'/tmp':TMPFS},log_config={'Type':'none','Config':{}},init=False,
        env=runtime_environment(record['image_env']),
        mounts=[{'Type':'bind','Source':record['bundle']['path'],'Destination':'/opt/agentguard-browser','RW':False}],
        devices=[],device_requests=None,port_bindings={},publish_all_ports=False,
        readonly_paths=None,masked_paths=None,shm_size=64*1024**2,running=False)


def test_bundle_contains_only_fixed_worker_python_and_pinned_sandbox_profile(tmp_path):
    from agentguard.agent.browser_container import verify_bundle
    record=prepare(tmp_path);bundle=record['bundle'];verify_bundle(bundle)
    files={p.relative_to(bundle['path']).as_posix() for p in Path(bundle['path']).rglob('*') if p.is_file()}
    assert files==set(bundle['files']) and not any('key' in name or 'tests/' in name for name in files)
    assert 'agentguard/agent/browser_worker.py' in files and bundle['seccomp']['defaultAction']=='SCMP_ACT_ERRNO'
    target=Path(bundle['path'])/'agentguard/agent/browser_worker.py';target.chmod(0o644);target.write_text('changed',encoding='utf-8')
    with pytest.raises(PermissionError):verify_bundle(bundle)


def test_browser_container_argv_keeps_network_root_profile_and_pid_limits(tmp_path):
    from agentguard.agent.browser_container import create_arguments,verify_configuration
    record=prepare(tmp_path);arguments=create_arguments(record,tmp_path/'container.cid')
    def option(name):return arguments[arguments.index(name)+1]
    assert option('--network')=='none' and option('--pids-limit')=='192' and option('--memory')==str(1024**3)
    assert option('--user')=='10001:10001' and '--read-only' in arguments and '--init=false' in arguments
    assert option('--cap-drop')=='ALL' and '--privileged' not in arguments and option('--ipc')=='private'
    verify_configuration(config(record),record)


@pytest.mark.parametrize('field,value',[
    ('network','host'),('user','0:0'),('readonly_rootfs',False),('privileged',True),
    ('cap_add',['SYS_ADMIN']),('pids',64),('memory',2*1024**3),('init',True),
    ('ipc_mode','host'),('pid_mode','host'),('log_config',{'Type':'json-file','Config':{}}),
    ('devices',[{'PathOnHost':'/dev/kvm'}]),('port_bindings',{'80/tcp':[{'HostPort':'1234'}]}),
    ('security_opt',['no-new-privileges','seccomp=unconfined'])])
def test_changed_actual_isolation_is_not_accepted(tmp_path,field,value):
    from agentguard.agent.browser_container import verify_configuration
    record=prepare(tmp_path);actual=config(record);actual[field]=value
    with pytest.raises(PermissionError):verify_configuration(actual,record)


def test_mount_or_ownership_changes_refuse_cleanup_identity(tmp_path):
    from agentguard.agent.browser_container import verify_configuration,owns_container
    record=prepare(tmp_path);actual=config(record);actual['labels']['agentguard.owner']='foreign'
    assert not owns_container(actual,record)
    actual=config(record);actual['mounts'].append({'Type':'bind','Source':'/var/run/docker.sock','Destination':'/socket','RW':True})
    with pytest.raises(PermissionError):verify_configuration(actual,record)
    actual=config(record);record['container_id']='c'*64
    assert not owns_container(actual,record)
