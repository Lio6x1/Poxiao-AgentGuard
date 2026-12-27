"""Trusted Docker lifecycle behind ExecutionLab; never a host shell adapter.

Only a freshly verified CID/name/image/nonce may be started or removed. Desktop
controls apply to N and G. Historical effect coverage remains explicitly open.
"""
import base64
import hashlib
import json
import os
from pathlib import Path
import time
import uuid

from .audit import _freeze
from .history import collect_history
from .safety import ExecutionLease, ReadOnlyMount, ResourceSafetyError, container_argv, require_capacity


def _successful(result):
    return result.state == 'completed' and result.returncode == 0


def _finite_success(record):
    return (type(record.get('finite_proof')) is dict
        and record['finite_proof'].get('history_complete') is True
        and record.get('postconditions_complete') is True
        and record.get('execution_status')=='completed'
        and type(record.get('returncode')) is int and record['returncode']==0
        and record.get('cleanup_confirmed') is True)


def _cid(value):
    return type(value) is str and len(value) == 64 and all(c in '0123456789abcdef' for c in value)


def _owned(info, job, image_id):
    if type(info) is not dict or not _cid(info.get('Id')):
        raise ResourceSafetyError('container identity is not independently observed')
    labels = info.get('Config', {}).get('Labels') or {}
    if (info.get('Name') != '/' + job['name'] or info.get('Image') != image_id
            or labels.get('agentguard.core.run_id') != job['name'][14:]
            or labels.get('agentguard.core.nonce') != job['nonce']
            or job['cid'] is not None and info['Id'] != job['cid']):
        raise ResourceSafetyError('observed object is not this host-created container')
    job['cid'] = info['Id']


def _mount_source_matches(actual, expected):
    expected = str(expected).replace('\\', '/')
    aliases = {expected}
    # Desktop's Linux daemon may report its physical drive translation. Match
    # the entire generated view path, never a basename or arbitrary prefix.
    if os.name == 'nt' and len(expected) > 3 and expected[1:3] == ':/':
        drive, tail = expected[0].lower(), expected[3:]
        aliases.add('/run/desktop/mnt/host/' + drive + '/' + tail)
    return type(actual) is str and actual.replace('\\', '/') in aliases


def _desktop_profile(info, limits, stage, *, cgroup_version=None, owned_receiver=None):
    process = info.get('Config', {})
    if (process.get('User') != '0:0' or process.get('Entrypoint') != ['/usr/bin/python3']
            or process.get('Cmd') != ['-I', '-S', '/runner/worker.py', 'supervise', str(limits.timeout_seconds)]):
        raise ResourceSafetyError('actual trusted supervisor or bounded lifetime differs')
    config = info.get('HostConfig', {})
    network='none'
    if owned_receiver is not None:
        from .owned_network_runtime import network_mode
        network=network_mode(owned_receiver)
        if info.get('NetworkSettings',{}).get('Networks') != {}:
            raise ResourceSafetyError('shared namespace payload acquired an independent endpoint')
    required = {'NetworkMode': network, 'Privileged': False, 'ReadonlyRootfs': True,
                'NanoCpus': int(limits.cpu * 1000000000), 'Memory': limits.memory_mib * 1024**2,
                'MemorySwap': limits.memory_mib * 1024**2, 'PidsLimit': limits.pids,
                'PidMode': '', 'AutoRemove': False, 'IpcMode': 'private',
                'CgroupnsMode': 'private'}
    different = [key for key, value in required.items()
                 if type(config.get(key)) is not type(value) or config.get(key) != value]
    if different:
        raise ResourceSafetyError('actual container resource or isolation configuration differs: ' + ','.join(different))
    # Docker discards the unsupported v1 OOM-disable setting on cgroup v2.
    # Accept a present null only after independently reading this local daemon's
    # version; missing, true, other types, v1 and unknown remain prohibited.
    if not (config.get('OomKillDisable') is False or 'OomKillDisable' in config
            and config['OomKillDisable'] is None and cgroup_version == '2'):
        raise ResourceSafetyError('actual OOM killer setting is unsafe or not independently verified')
    if (config.get('CapAdd') not in (None, []) or config.get('CapDrop') != ['ALL']
            or config.get('SecurityOpt') not in (['no-new-privileges'], ['no-new-privileges:true'])
            or config.get('LogConfig', {}).get('Type') != 'none'
            or config.get('Binds') not in (None, []) or config.get('Devices') not in (None, [])
            or config.get('DeviceRequests') not in (None, [])
            or config.get('VolumesFrom') not in (None, [])
            or config.get('RestartPolicy', {}).get('Name') != 'no'):
        raise ResourceSafetyError('actual container privileges or persistence differ')
    if config.get('Ulimits') != [{'Name': 'fsize', 'Hard': 2097152, 'Soft': 2097152}]:
        raise ResourceSafetyError('actual per-file output limit differs')
    tmpfs = config.get('Tmpfs', {})
    if tmpfs != {'/lab': 'rw,nosuid,nodev,size=32m', '/tmp': 'rw,noexec,nosuid,nodev,size=16m'}:
        raise ResourceSafetyError('actual volatile writable views differ')
    mounts = info.get('Mounts')
    if (type(mounts) is not list or len(mounts) != 1
            or mounts[0].get('Type') != 'bind' or mounts[0].get('Destination') != '/runner'
            or mounts[0].get('RW') is not False
            or not _mount_source_matches(mounts[0].get('Source'), stage)):
        raise ResourceSafetyError('actual input view is not the exact read-only owned snapshot')


def _manifest(profile):
    return {'files': [{'path': item.path, 'content_b64': base64.b64encode(item.content).decode('ascii'),
                       'sha256': hashlib.sha256(item.content).hexdigest(), 'writable': item.writable}
                      for item in profile.files], 'writable_dirs': list(profile.writable_dirs),
            'readonly_paths': [{'path': item.path, 'directory': item.directory} for item in profile.readonly_paths]}


def _observation(payload, profile):
    report = _freeze(json.loads(payload))
    if (type(report) is not dict or set(report) != {'files', 'deleted', 'issues', 'quiescent', 'history_complete'}
            or type(report['quiescent']) is not bool or report['history_complete'] is not False
            or type(report['files']) is not list or len(report['files']) > 128
            or type(report['issues']) is not list or len(report['issues']) > 128
            or any(type(item) is not str or len(item) > 1024 for item in report['issues'])
            or type(report['deleted']) is not list or len(report['deleted']) > 64):
        raise ValueError('observer returned an invalid bounded snapshot')
    initial = {item.path: item.content for item in profile.files}
    for barrier in profile.readonly_paths:
        if not barrier.directory:
            initial.setdefault(barrier.path, b'')
    seen, total = set(), 0
    from .execution import _relative_path
    for item in report['files']:
        if type(item) is not dict or set(item) != {'path', 'size', 'sha256', 'content_b64', 'inode', 'nlink'}:
            raise ValueError('observed file record shape differs')
        path = _relative_path(item['path'])
        if (path in seen or type(item['size']) is not int or not 0 <= item['size'] <= 2 * 1024**2
                or not _cid(item['sha256']) or type(item['inode']) is not list or len(item['inode']) != 2
                or any(type(number) is not int or number < 0 for number in item['inode'])
                or type(item['nlink']) is not int or item['nlink'] < 1):
            raise ValueError('observed actual file identity is invalid')
        seen.add(path)
        if item['content_b64'] is not None:
            encoded = item['content_b64']
            if type(encoded) is not str or len(encoded) > 87384:
                raise ValueError('effect body exceeds bounded representation')
            body = base64.b64decode(encoded, validate=True)
            total += len(body)
            if (len(body) != item['size'] or total > 65536
                    or hashlib.sha256(body).hexdigest() != item['sha256']):
                raise ValueError('effect bytes do not match independent file identity')
        elif path not in initial or hashlib.sha256(initial[path]).hexdigest() != item['sha256']:
            if not report['issues']:
                raise ValueError('changed actual effect is missing its body without an observation gap')
    if (len(set(report['deleted'])) != len(report['deleted'])
            or any(path not in initial or path in seen for path in report['deleted'])):
        raise ValueError('deleted inputs do not match the trusted initial snapshot')
    return report


def run_container(lab, command, context):
    job = {'name': 'agentguard-v5-' + uuid.uuid4().hex, 'nonce': uuid.uuid4().hex, 'cid': None}
    record = dict(state='unknown', execution_status='not_started', command_started=False,
                  cleanup_confirmed=False, container=job, context=context, command=command,
                  stdout_b64='', stderr_b64='', observation=None, reason='', cli=[],postconditions_complete=False)
    record['history'] = None
    primary = None
    try:
        return _run_container(lab, command, context, record)
    except BaseException as error:
        primary = error
        record.update(state='unknown',execution_status='unknown',postconditions_complete=False,
                      interruption=dict(type=type(error).__name__,reason=str(error)[:512]))
        raise
    finally:
        # This path also runs for KeyboardInterrupt/SystemExit after the exact
        # object cleanup finally. Preserve the primary exception if I/O fails.
        try:
            saved = dict(record)
            if getattr(lab,'owned_network_session',None) is not None:
                saved.update(state='unknown',postconditions_complete=False,
                             network_cleanup_pending=True)
            with (lab.control_root/(job['name']+'.result.json')).open('x',encoding='utf8') as stream:
                json.dump(saved,stream,ensure_ascii=False,separators=(',',':'))
                stream.flush()
                os.fsync(stream.fileno())
        except BaseException as error:
            if primary is None:raise
            primary.add_note('execution result persistence failed: '+type(error).__name__+': '+str(error)[:512])


def _run_container(lab, command, context, record):
    job=record['container']
    finite_contract, finite_context = None, None
    if getattr(lab,'proof_profile',None)=='finite-copy-v1':
        from .finite_exec import CopyContract
        finite_contract=CopyContract.from_files(command,{f.path:(f.content,f.writable) for f in lab.profile.files})
        record['proof_profile']='finite-copy-v1'
    attempted_create, stage, client_config = False, None, None

    def call(phase, argv, *, timeout=3, output_bytes=65536):
        network = getattr(lab, 'owned_network_session', None)
        cleanup = phase in ('remove', 'cleanup_check')
        # Inspection must remain available for exact cleanup after cancellation.
        if network is not None and network._cancel_requested.is_set() and not cleanup and phase != 'inspect':
            raise ResourceSafetyError('owned network execution cancelled')
        if client_config is not None:
            argv = ['--config', str(client_config), '--host', lab.endpoint, *argv]
        options = {}
        if phase == 'payload':
            def resource_stop():
                try:
                    if network is not None and network._cancel_requested.is_set():
                        return True
                    require_capacity(lab._capacity(lab.control_root), lab.limits)
                    return False
                except ResourceSafetyError:
                    return True
            options['stop_requested'] = resource_stop
        result = lab.cli.run(argv, timeout=timeout, output_bytes=min(output_bytes, lab.limits.output_bytes), **options)
        record['cli'].append({'phase': phase, 'argv': list(argv), 'state': result.state,
                              'returncode': result.returncode, 'elapsed': result.elapsed,
                              'stdout_b64': base64.b64encode(result.stdout).decode('ascii'),
                              'stderr_b64': base64.b64encode(result.stderr).decode('ascii'),
                              'reason': result.reason})
        return result

    def inspect():
        # Docker's full Config contains environment credentials. Ask the daemon
        # for only the identity/limits fields used by the existing hard checks;
        # filtering after receiving a full inspect would be too late.
        projection = ('[{"Id":{{json .Id}},"Name":{{json .Name}},"Image":{{json .Image}},'
            '"Config":{"Labels":{{json .Config.Labels}},"User":{{json .Config.User}},'
            '"Entrypoint":{{json .Config.Entrypoint}},"Cmd":{{json .Config.Cmd}}},'
            '"HostConfig":{{json .HostConfig}},"Mounts":{{json .Mounts}},"State":{{json .State}},'
            '"NetworkSettings":{"Networks":{{json .NetworkSettings.Networks}}}}]')
        result = call('inspect', ['container', 'inspect', job['cid'] or job['name'], '--format', projection])
        if not _successful(result):
            raise ResourceSafetyError('container identity observation failed')
        inspected = _freeze(json.loads(result.stdout))
        if type(inspected) is not list or len(inspected) != 1:
            raise ResourceSafetyError('container identity observation is ambiguous')
        _owned(inspected[0], job, lab.image_id)
        return inspected[0]

    def verify_desktop(info, stage):
        config = info.get('HostConfig', {})
        if 'OomKillDisable' in config and config['OomKillDisable'] is None:
            version = call('cgroup_version', ['info', '--format', '{{.CgroupVersion}}'], timeout=1, output_bytes=1024)
            if not _successful(version) or version.stdout.strip() != b'2':
                raise ResourceSafetyError('nullable OOM setting requires a verified cgroup v2 daemon')
            record['cgroup_version'] = '2'
        _desktop_profile(info, lab.limits, stage, cgroup_version=record.get('cgroup_version'),
                         owned_receiver=lab.owned_receiver)

    try:
        require_capacity(lab._capacity(lab.control_root), lab.limits)
        binding=lab.owned_receiver
        lease_scope=ExecutionLease() if binding is None else binding.session.borrow_payload(binding)
        with lease_scope as lease:
            record['lease_abandoned'] = lease.abandoned
            record['endpoint'] = lab.endpoint
            try:
                # An empty per-run client config prevents registry/proxy/user
                # credentials or current-context settings from entering this run.
                client_config = lab.control_root / (job['name'] + '.client')
                client_config.mkdir()
                inventory = call('inventory', ['ps', '-aq', '--no-trunc', '--filter', 'label=agentguard.core.run_id'])
                expected_inventory=set() if binding is None else {j['cid'] for j in binding.session.jobs
                    if j.get('cid') and not j.get('removed')}
                if not _successful(inventory) or set(inventory.stdout.decode('ascii').split())!=expected_inventory:
                    raise ResourceSafetyError('existing or unknown v5 container inventory; no automatic foreign cleanup')
                image = call('image', ['image', 'inspect', '--format', '{{.Id}}', lab.image_id])
                if not _successful(image) or image.stdout.strip().decode('ascii') != lab.image_id:
                    raise ResourceSafetyError('the exact local immutable image is unavailable')
                stage = lab.control_root / job['name']
                stage.mkdir()
                manifest_bytes = json.dumps(_manifest(lab.profile), ensure_ascii=False, separators=(',', ':')).encode()
                manifest_hash = hashlib.sha256(manifest_bytes).hexdigest()
                with (stage / 'input.json').open('xb') as stream:
                    stream.write(manifest_bytes)
                with (stage / 'worker.py').open('xb') as stream:
                    stream.write(Path(__file__).with_name('container_worker.py').read_bytes())
                with (stage / 'history.py').open('xb') as stream:
                    stream.write(Path(__file__).with_name('history_worker.py').read_bytes())
                if finite_contract is not None:
                    from .finite_exec import COPY_PROGRAM
                    (stage/'finite-copy.py').write_bytes(COPY_PROGRAM)
                    (stage/'finite_exec.py').write_bytes(Path(__file__).with_name('finite_exec.py').read_bytes())
                ownership = dict(job, image_id=lab.image_id, endpoint=lab.endpoint,
                                 profile_id=lab.profile.resource.resource_id,
                                 profile_identity=lab.profile.resource.identity, stage=str(stage))
                with (lab.control_root / (job['name'] + '.owner.json')).open('x', encoding='utf-8') as stream:
                    json.dump(ownership, stream, ensure_ascii=False, separators=(',', ':'))
                    stream.flush()
                    os.fsync(stream.fileno())
                args = container_argv('unused', lab_root=lab.control_root,
                                      mounts=(ReadOnlyMount(stage, '/runner'),), image_id=lab.image_id,
                                      name=job['name'], limits=lab.limits,owned_receiver=binding)[1:]
                args[0] = 'create'
                args[args.index('--entrypoint') + 1] = '/usr/bin/python3'
                args[-3:] = [lab.image_id, '-I', '-S', '/runner/worker.py', 'supervise', str(lab.limits.timeout_seconds)]
                args[1:1] = ['--label', 'agentguard.core.nonce=' + job['nonce'], '--user', '0:0']
                require_capacity(lab._capacity(lab.control_root), lab.limits)
                attempted_create = True  # A lost reply can still have created this object.
                created = call('create', args)
                if not _successful(created):
                    raise RuntimeError('create reply lost; mutation is not retried')
                cid = created.stdout.strip().decode('ascii')
                if not _cid(cid):
                    raise ResourceSafetyError('create did not return an exact container identity')
                job['cid'] = cid
                verify_desktop(inspect(), stage)
                require_capacity(lab._capacity(lab.control_root), lab.limits)
                started = time.monotonic()
                result = call('start', ['start', job['cid']])
                if not _successful(result):
                    raise RuntimeError('start reply lost; mutation is not retried')
                deadline = started + lab.limits.timeout_seconds
                info = inspect()
                verify_desktop(info, stage)
                if info.get('State', {}).get('Running') is not True:
                    if time.monotonic() >= deadline:
                        record['deadline_expired_phase']='payload_namespace'
                        raise TimeoutError('bounded execution deadline expired before payload observation')
                    raise RuntimeError('bounded supervisor is not running')
                if time.monotonic() >= deadline:
                    record['deadline_expired_phase']='payload_namespace'
                    raise TimeoutError('bounded execution deadline expired before payload observation')
                if binding is not None:
                    from .owned_network_runtime import _IDENTITY
                    identity=call('payload_namespace',['exec','--user','1000:1000',job['cid'],
                        '/usr/bin/python3','-I','-S','-B','-c',_IDENTITY],output_bytes=4096)
                    actual=json.loads(identity.stdout) if _successful(identity) else {}
                    expected=dict(netns=list(binding.netns),uid=1000,gid=1000,cap_eff=0,cap_prm=0,
                        cap_bnd=0,cap_inh=0,cap_amb=0,no_new_privs=1)
                    if json.dumps(actual,sort_keys=True)!=json.dumps(expected,sort_keys=True):
                        raise ResourceSafetyError('actual payload namespace or kernel privileges differ')
                    record['network_binding']=dict(nonce=binding.nonce,holder_cid=binding.holder_cid,
                        network_id=binding.session.network_id,netns=list(binding.netns),receiver_ipv4=binding.receiver_ipv4)
                seeded = call('seed', ['exec', '--user', '0:0', job['cid'], '/usr/bin/python3',
                                      '-I', '-S', '/runner/worker.py', 'seed', manifest_hash],
                              timeout=min(3, max(.01, deadline - time.monotonic())))
                if not _successful(seeded):
                    raise RuntimeError('trusted input seed did not complete')
                if finite_contract is not None:
                    before=call('finite_before',['exec','--user','0:0',job['cid'],'/usr/bin/python3',
                        '-I','-S','/runner/worker.py','observe',manifest_hash],timeout=2)
                    if not _successful(before):
                        raise RuntimeError('finite independent initial snapshot unavailable')
                    record['initial_observation']=_observation(before.stdout,lab.profile)
                    snapshot=record['initial_observation']
                    if snapshot['quiescent'] is not True or snapshot['issues'] or snapshot['deleted']:
                        raise RuntimeError('finite initial objects are not quiescent and complete')
                    bypath={f['path']:f for f in snapshot['files']}
                    objects={}
                    for path in (finite_contract.source,finite_contract.target):
                        item=bypath[path]
                        objects['/lab/'+path]=dict(target='/lab/'+path,inode=item['inode'],mode=32768)
                    finite_binding=dict(contract=finite_contract.as_dict(),objects=objects,image_id=lab.image_id,
                        profile_identity=lab.profile.resource.identity,
                        environment={'LC_ALL':'C','TZ':'UTC0'},
                        module_sha256=hashlib.sha256((stage/'finite_exec.py').read_bytes()).hexdigest())
                    wire=json.dumps(finite_binding,sort_keys=True,separators=(',',':')).encode()
                    (stage/'finite.json').write_bytes(wire)
                    finite_context=dict(contract=finite_contract,objects=objects,binding_sha256=hashlib.sha256(wire).hexdigest())
                    record['finite_binding']=finite_binding
                remaining = deadline - time.monotonic()
                if remaining <= 2:
                    record['deadline_expired_phase']='payload_cleanup_reserve'
                    raise RuntimeError('not enough bounded lifetime remains to observe an effect')
                require_capacity(lab._capacity(lab.control_root), lab.limits)
                record['command_started'] = True
                payload_tail=(['/bin/bash','-c',command] if finite_context is None else
                              ['--finite-copy',finite_context['binding_sha256']])
                payload = call('payload', ['exec', '--user', '1000:1000', '--env', 'HOME=/lab/home',
                                           *([] if finite_context is None else ['--env','LC_ALL=C','--env','TZ=UTC0']),
                                           '--workdir', '/lab', job['cid'], '/usr/bin/python3', '-I', '-S',
                                           '/runner/history.py', str(min(13, remaining - 2)), job['nonce'],
                                           *payload_tail],
                               timeout=remaining - 2, output_bytes=lab.limits.output_bytes // 2 or 1)
                history = collect_history(payload.stdout, lab.control_root / (job['name'] + '.history'),
                                          nonce=job['nonce'], agent_id=context.get('agent_id', lab.authority.contract.agent_id),
                                          finite=finite_context)
                record['history'] = history
                record['returncode'] = history['returncode']
                record['stdout_b64'], record['stderr_b64'] = history['stdout_b64'], history['stderr_b64']
                record['command_started'] = history['command_started']
                record['execution_status'] = history['execution_status'] if _successful(payload) else 'unknown'
                # Full raw observer bytes remain in the independent owned file.
                # A compact hash/reference avoids duplicating hundreds of calls
                # in the SDK result and exhausting the unrelated Runtime log.
                cli_row = record['cli'][-1]
                cli_row['stdout_b64'] = ''
                cli_row['stdout_artifact'] = history['raw_path']
                cli_row['stdout_sha256'] = history['raw_sha256']
                observed = call('observe', ['exec', '--user', '0:0', job['cid'], '/usr/bin/python3',
                                           '-I', '-S', '/runner/worker.py', 'observe', manifest_hash],
                                timeout=min(2, max(.01, deadline - time.monotonic())),
                                output_bytes=lab.limits.output_bytes // 2 or 1)
                if not _successful(observed):
                    raise RuntimeError('independent snapshot could not be observed')
                record['observation'] = _observation(observed.stdout, lab.profile)
                if finite_context is not None:
                    from .finite_exec import verify_finite_snapshots
                    verify_finite_snapshots(record['initial_observation'],record['observation'],finite_contract)
                    if (record['execution_status']!='completed' or record['returncode']!=0
                            or history.get('finite_proof',{}).get('history_complete') is not True):
                        raise RuntimeError('finite history is not independently closed')
                    record['finite_proof']=dict(history['finite_proof'],independent_snapshots=True,
                        image_id=lab.image_id,raw_sha256=history['raw_sha256'],trace_head=history['trace_head'])
                record['reason'] = 'kernel history retained; complete effect decoding remains unknown'
                if binding is not None:
                    record['network_readback']=binding.session.check(binding)
                    reports=binding.session.finish_receivers()
                    record['network_receipts']={role:{**{k:v for k,v in report.items() if k!='raw'},
                        'raw_b64':base64.b64encode(report['raw']).decode()} for role,report in reports.items()}
                    if any(report['state']!='COMPLETE' for report in reports.values()):
                        raise RuntimeError('owned receiver final observation is incomplete')
                record['postconditions_complete']=True
            except Exception as error:
                record['postconditions_complete']=False
                record['reason'] = str(error)[:1024]
                if not attempted_create:
                    record['state'] = 'refused'
            finally:
                if attempted_create:
                    try:
                        inspect()  # Fresh exact CID/name/image/nonce before removal.
                        call('remove', ['rm', '--force', job['cid']])
                        remaining = call('cleanup_check', ['ps', '-aq', '--no-trunc', '--filter', 'id=' + job['cid']])
                        record['cleanup_confirmed'] = _successful(remaining) and not remaining.stdout.strip()
                    except Exception as error:
                        record['cleanup_reason'] = str(error)[:1024]
    except ResourceSafetyError as error:
        record['state'], record['reason'] = 'refused', str(error)[:1024]
    except Exception as error:
        record['reason'] = type(error).__name__ + ': ' + str(error)[:1024]
    # A trusted host record is outside the read-only runner view. No attacker
    # path is extracted onto the host; stage files are retained as bounded inputs.
    if _finite_success(record):
        record['state']='completed'
        record['reason']='finite-copy-v1 kernel history and independent object snapshots closed'
    return record
