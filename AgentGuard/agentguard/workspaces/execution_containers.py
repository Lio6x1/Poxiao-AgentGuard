"""Exact job/keeper container configurations for owned quota volumes."""
import os
from .execution_storage import BOOTSTRAP,KEEPER_MEMORY


def command(prepared,record,cidfile,volumes,environment,*,keeper=False):
    s=prepared['spec'];memory=KEEPER_MEMORY if keeper else s['memory_bytes'];pids=1 if keeper else s['pids']
    args=['docker','create','--pull','never','--name',record['ownership']['name'],
        '--label','agentguard.owner='+record['ownership']['token'],'--label','agentguard.run='+record['run_id'],
        '--cidfile',str(cidfile),'--network','none','--read-only','--cap-drop','ALL','--security-opt','no-new-privileges',
        '--memory',str(memory),'--memory-swap',str(memory),'--pids-limit',str(pids),'--cpus','1',
        '--no-healthcheck','--init=false','--log-driver','none','--user','65534:65534','--workdir','/' if keeper else '/workspace']
    for value in environment:args+=['--env',value]
    if not keeper:
        args+=['--tmpfs','/tmp:rw,noexec,nosuid,size=134217728','--mount',f'type=bind,src={prepared["snapshot_dir"]},dst=/inputs,readonly']
    for row,destination in zip(volumes,('/workspace','/outputs')):
        args+=['--mount',f'type=volume,src={row["Name"]},dst={destination},volume-nocopy'+(',readonly' if keeper else '')]
    if keeper:return [*args,'--entrypoint','/bin/sleep',s['image_id'],'infinity']
    return [*args,'--entrypoint','/bin/sh',s['image_id'],'-c',BOOTSTRAP,'agentguard-copy',s['cwd'],*s['argv']]


def validate(config,prepared,record,volumes,environment,ownership,*,keeper=False):
    s=prepared['spec'];env=dict(v.split('=',1) for v in prepared['image_env']);env.update(v.split('=',1) for v in environment)
    argv=['infinity'] if keeper else ['-c',BOOTSTRAP,'agentguard-copy',s['cwd'],*s['argv']]
    memory=KEEPER_MEMORY if keeper else s['memory_bytes'];actual_env=config.get('env')
    if (not ownership(config,record) or config.get('image')!=s['image_id']
            or config.get('entrypoint')!=['/bin/sleep' if keeper else '/bin/sh'] or config.get('argv')!=argv
            or config.get('cwd')!=('/' if keeper else '/workspace') or config.get('user')!='65534:65534'
            or config.get('network')!='none' or config.get('readonly_rootfs') is not True or config.get('privileged') is not False
            or config.get('cap_drop')!=['ALL'] or config.get('cap_add') not in (None,[]) or config.get('memory')!=memory
            or config.get('memory_swap')!=memory or config.get('pids')!=(1 if keeper else s['pids']) or config.get('nano_cpus')!=10**9
            or config.get('pid_mode') not in ('','private') or config.get('ipc_mode') not in ('','private')
            or config.get('init') not in (None,False)
            or config.get('log_config')!={'Type':'none','Config':{}}
            or not any(v in ('no-new-privileges','no-new-privileges=true') for v in config.get('security_opt') or [])
            or (config.get('tmpfs') or {})!=({} if keeper else {'/tmp':'rw,noexec,nosuid,size=134217728'})
            or type(actual_env) is not list or any(type(v) is not str or '=' not in v for v in actual_env)
            or len(actual_env)!=len(env) or dict(v.split('=',1) for v in actual_env)!=env):
        raise PermissionError('Actual job/keeper isolation differs from approval.')
    expected={dest:row for dest,row in zip(('/workspace','/outputs'),volumes)};mounts=config.get('mounts')
    if type(mounts) is not list or len(mounts)!=(2 if keeper else 3):raise PermissionError('Unexpected job/keeper mount count.')
    saw_input=False
    for mount in mounts:
        dest=mount.get('Destination')
        if dest=='/inputs' and not keeper and not saw_input:
            if (mount.get('Type')!='bind' or mount.get('RW') is not False
                    or os.path.normcase(os.path.normpath(mount.get('Source','')))!=os.path.normcase(os.path.normpath(prepared['snapshot_dir']))):raise PermissionError('Source snapshot is not read-only and exact.')
            saw_input=True;continue
        row=expected.pop(dest,None)
        if (row is None or mount.get('Type')!='volume' or mount.get('Name')!=row['Name']
                or mount.get('Source')!=row['Mountpoint'] or mount.get('RW') is not (not keeper)):
            raise PermissionError('Volume mount does not bind the owned quota storage.')
    if expected or not keeper and not saw_input:raise PermissionError('Missing exact job/keeper mount.')
