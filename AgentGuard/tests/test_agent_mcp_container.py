"""The MCP container sees only the exact positive snapshot, never a project root."""
import copy
import hashlib
import json
import pytest
from agentguard.agent.contracts import TaskContext


def make_bundle(tmp_path):
    from agentguard.agent.mcp_container import prepare_bundle
    raw=b'Only the accepted original.';calls=[]
    documents=[dict(path='inputs/note.txt',sha256=hashlib.sha256(raw).hexdigest(),size=len(raw))]
    def reader(path):calls.append(path);return raw
    bundle=prepare_bundle(tmp_path/'component',documents,reader)
    return bundle,calls


def test_bundle_is_a_positive_bounded_copy_and_does_not_scan_project(tmp_path):
    from agentguard.agent.mcp_container import verify_bundle
    bundle,calls=make_bundle(tmp_path)
    assert calls==['inputs/note.txt']
    assert set(bundle['files'])=={'mcp_worker.py','manifest.json','inputs/inputs/note.txt'}
    assert verify_bundle(bundle) is None
    root=tmp_path/'component'
    assert json.loads((root/'manifest.json').read_text())['files'][0]['path']=='inputs/note.txt'
    (root/'unexpected.txt').write_text('Never silently mount this additional file.')
    with pytest.raises((PermissionError,ValueError)):verify_bundle(bundle)


def test_snapshot_changed_bytes_and_private_paths_are_rejected_before_container(tmp_path):
    from agentguard.agent.mcp_container import prepare_bundle,verify_bundle
    with pytest.raises((ValueError,PermissionError)):
        prepare_bundle(tmp_path/'mismatch',[dict(path='note.txt',sha256='a'*64,size=3)],lambda _:b'bad')
    for index,path in enumerate(('../secret','C:/secret','.env','safe/.git/config')):
        with pytest.raises((ValueError,PermissionError)):
            prepare_bundle(tmp_path/('private-'+str(index)),[dict(path=path,sha256='a'*64,size=3)],lambda _:pytest.fail('No private read'))
    bundle,_=make_bundle(tmp_path)
    (tmp_path/'component'/'inputs'/'inputs'/'note.txt').write_bytes(b'Altered original snapshot.')
    with pytest.raises((PermissionError,ValueError)):verify_bundle(bundle)


def test_create_profile_is_literal_readonly_isolated_and_no_host_mounts(tmp_path):
    from agentguard.agent.mcp_container import container_record,create_arguments
    bundle,_=make_bundle(tmp_path);ctx=TaskContext('owner','chat-test','task-'+'a'*24,'task-'+'a'*24,'b'*64)
    record=container_record(ctx,'sha256:'+'c'*64,bundle,['PATH=/usr/local/bin:/usr/bin','LANG=C.UTF-8'])
    args=create_arguments(record,tmp_path/'run.cid')
    assert args[0]=='create' and '--privileged' not in args and '--rm' not in args
    assert args[args.index('--network')+1]=='none' and '--read-only' in args
    assert args[args.index('--user')+1]=='10001:10001'
    assert args[args.index('--pids-limit')+1]=='8'
    assert args[args.index('--memory')+1]==str(512*1024**2)
    assert args.count('--mount')==1 and 'readonly' in args[args.index('--mount')+1]
    assert 'docker.sock' not in str(args) and '--env-file' not in args
    assert record['container_id'] is None and len(record['ownership']['token'])==48
    with pytest.raises((PermissionError,ValueError)):
        container_record(ctx,'sha256:'+'c'*64,bundle,['FAKE_CREDENTIAL=never-inherit'])


def test_actual_container_observation_requires_all_requested_boundaries(tmp_path):
    from agentguard.agent.mcp_container import container_record,verify_configuration,runtime_environment,TMPFS,WORKER_ARGV
    bundle,_=make_bundle(tmp_path);ctx=TaskContext('owner','chat-test','task-'+'a'*24,'task-'+'a'*24,'b'*64)
    record=container_record(ctx,'sha256:'+'c'*64,bundle,['PATH=/usr/bin']);record['container_id']='d'*64
    actual=dict(id='d'*64,name='/'+record['ownership']['name'],labels={'agentguard.owner':record['ownership']['token'],'agentguard.run':record['run_id']},
        image=record['image_id'],argv=list(WORKER_ARGV),entrypoint=['python3'],cwd='/component',user='10001:10001',network='none',
        readonly_rootfs=True,privileged=False,cap_drop=['ALL'],memory=512*1024**2,memory_swap=512*1024**2,pids=8,nano_cpus=10**9,
        init=False,log_config={'Type':'none','Config':{}},publish_all_ports=False,shm_size=8*1024**2,pid_mode='',ipc_mode='private',
        cap_add=None,devices=[],device_requests=None,port_bindings={},env=runtime_environment(record['image_env']),tmpfs={'/tmp':TMPFS},
        security_opt=['no-new-privileges=true'],mounts=[dict(Type='bind',Destination='/component',RW=False,Source=bundle['path'])])
    assert verify_configuration(actual,record) is None
    for key,value in [('network','bridge'),('privileged',True),('pids',16),('memory',0),('user','root'),('security_opt',['seccomp=unconfined']),
                      ('env',actual['env']+['FAKE_SECRET=must-refuse']),('readonly_rootfs',False),('port_bindings',{'80/tcp':[{}]})]:
        changed=copy.deepcopy(actual);changed[key]=value
        with pytest.raises((PermissionError,ValueError)):verify_configuration(changed,record)
