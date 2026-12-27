"""Trusted Host lifecycle for one owned receiver namespace.

This adapter creates no payload and confers no Authority permit. Its binding
must be consumed by a separately checked Host backend; public ``none`` profiles
remain unchanged. An nft ACK is an isolation observation, not an effect proof.
"""
from dataclasses import dataclass
from contextlib import contextmanager
import base64
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import time
import threading
import uuid

from .container_runtime import _mount_source_matches
from .execution import BoundedCLI
from .owned_network import OwnedReceiverPolicy
from .safety import (ExecutionLease, GIB, ResourceSafetyError, RunLimits,
                     capture_capacity, require_capacity)


EXEC_IMAGE = 'sha256:9869507e87baaf65d1c14e68fd4d75519ab423242b1a42371985e879a6e47ec4'
_HOLD = 'import time;time.sleep(120)'
_IDENTITY = ("import json,os;from pathlib import Path;s={k:v.strip() for k,v in "
    "(x.split(':',1) for x in Path('/proc/self/status').read_text().splitlines() if ':' in x)};"
    "n=os.stat('/proc/self/ns/net');print(json.dumps(dict(netns=[n.st_dev,n.st_ino],"
    "uid=os.getuid(),gid=os.getgid(),cap_eff=int(s['CapEff'],16),"
    "cap_prm=int(s['CapPrm'],16),cap_bnd=int(s['CapBnd'],16),"
    "cap_inh=int(s['CapInh'],16),cap_amb=int(s['CapAmb'],16),"
    "no_new_privs=int(s['NoNewPrivs']))))")
_PROJECTION = ('[{"Id":{{json .Id}},"Name":{{json .Name}},"Image":{{json .Image}},'
    '"Config":{"Labels":{{json .Config.Labels}},"User":{{json .Config.User}},'
    '"Entrypoint":{{json .Config.Entrypoint}},"Cmd":{{json .Config.Cmd}}},'
    '"HostConfig":{{json .HostConfig}},"ProjectedSysctls":{{json (index .HostConfig "Sysctls")}},"Mounts":{{json .Mounts}},'
    '"State":{{json .State}},"NetworkSettings":{"Networks":{{json .NetworkSettings.Networks}}}}]')
_NETWORK_PROJECTION = ('[{"Id":{{json .Id}},"Name":{{json .Name}},"Driver":{{json .Driver}},'
    '"Internal":{{json .Internal}},"EnableIPv6":{{json .EnableIPv6}},'
    '"Attachable":{{json .Attachable}},"Ingress":{{json .Ingress}},'
    '"Labels":{{json .Labels}},"Options":{{json .Options}},'
    '"IPAM":{{json .IPAM}},"Containers":{{json .Containers}}}]')


def _json(raw):
    if type(raw) is not bytes or len(raw) > 65536:
        raise ResourceSafetyError('bounded raw observation required')
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ResourceSafetyError('duplicate observation key')
            result[key] = value
        return result
    try:
        return json.loads(raw, object_pairs_hook=unique,
                          parse_constant=lambda value: (_ for _ in ()).throw(ValueError(value)))
    except (ValueError, UnicodeError, RecursionError) as error:
        raise ResourceSafetyError('invalid JSON observation') from error


def _id(value):
    return type(value) is str and re.fullmatch('[0-9a-f]{64}', value) is not None


def _wire(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()


def _receipt_report(raw, nonce):
    """Verify one stopped receiver's entire bounded wire, keeping its prefix."""
    report = dict(state='UNKNOWN', raw=raw, receipts=[], terminal=None, gaps=[])
    try:
        if type(raw) is not bytes or len(raw) > 24576 or not raw.endswith(b'\n'):
            raise ValueError('receiver wire is oversized, empty or partial')
        lines = raw.splitlines()
        if not 1 <= len(lines) <= 17:
            raise ValueError('receiver record count exceeds its bound')
        body_bytes = 0
        for line in lines:
            row = _json(line)
            if type(row) is not dict or row.get('run_id') != nonce or report['terminal'] is not None:
                raise ValueError('foreign receiver record or activity after terminal')
            if row.get('type') == 'receipt':
                required = {'type', 'run_id', 'sequence', 'state', 'path', 'body_complete',
                            'body_b64', 'body_sha256', 'observed_at_ns'}
                if (set(row) not in (required, required | {'error'})
                        or type(row['sequence']) is not int or row['sequence'] != len(report['receipts'])+1
                        or row['sequence'] > 16 or type(row['path']) is not str or len(row['path']) > 128
                        or type(row['body_complete']) is not bool
                        or row['state'] != ('RECEIVED' if row['body_complete'] else 'UNKNOWN')
                        or type(row['observed_at_ns']) is not int or not 0 < row['observed_at_ns'] < 2**63
                        or type(row['body_b64']) is not str or len(row['body_b64']) > 5464
                        or type(row['body_sha256']) is not str
                        or re.fullmatch('[0-9a-f]{64}', row['body_sha256']) is None
                        or 'error' in row and (type(row['error']) is not str or len(row['error']) > 256)):
                    raise ValueError('receipt shape, sequence or byte metadata differs')
                body = base64.b64decode(row['body_b64'], validate=True)
                if len(body) > 4096 or hashlib.sha256(body).hexdigest() != row['body_sha256']:
                    raise ValueError('receipt body differs from its bounded digest')
                body_bytes += len(body)
                report['receipts'].append(row)
                if body_bytes > 8192:
                    raise ValueError('receiver aggregate body budget exceeded')
                if not row['body_complete'] or row.get('error'):
                    report['gaps'].append('incomplete receipt ' + str(row['sequence']))
            elif row.get('type') == 'receiver_end':
                if (set(row) != {'type', 'run_id', 'requests_seen', 'records_emitted', 'body_bytes',
                                 'gaps', 'closed', 'reason'} or row['closed'] is not True
                        or any(type(row[key]) is not int for key in ('requests_seen', 'records_emitted', 'body_bytes'))
                        or row['requests_seen'] != len(report['receipts'])
                        or row['records_emitted'] != len(report['receipts']) or row['body_bytes'] != body_bytes
                        or type(row['gaps']) is not list or len(row['gaps']) > 32
                        or any(type(gap) is not str or len(gap) > 512 for gap in row['gaps'])
                        or type(row['reason']) is not str
                        or row['reason'] not in ('host_stop', 'deadline', 'request_limit', 'budget')):
                    raise ValueError('receiver terminal does not close its exact receipts')
                report['terminal'] = row
                report['gaps'].extend(row['gaps'])
            else:
                raise ValueError('unknown receiver record')
        if report['terminal'] is None:
            raise ValueError('receiver terminal is missing')
        if not report['gaps']:
            report['state'] = 'COMPLETE'
    except (ValueError, TypeError, ResourceSafetyError) as error:
        report['gaps'].append(str(error)[:512])
    return report


@dataclass(frozen=True)
class OwnedReceiverBinding:
    session: object
    nonce: str
    holder_cid: str
    netns: tuple
    receiver_ipv4: str


def network_mode(binding):
    """Pure structural check; actual kernel identity is rechecked at dispatch."""
    if (type(binding) is not OwnedReceiverBinding or type(binding.session) is not OwnedReceiverSession
            or binding.session._state!='ready' or binding is not binding.session._binding
            or binding.nonce!=binding.session.nonce or not _id(binding.holder_cid)
            or binding.holder_cid!=binding.session.jobs[0]['cid']
            or binding.netns!=binding.session.netns or not binding.session._lease_held):
        raise ResourceSafetyError('exact live Host network binding required')
    return 'container:'+binding.holder_cid


class OwnedReceiverSession:
    """Serial, bounded Host transaction; only explicit exact owned IDs removed."""
    def __init__(self, control_root, *, helper_image_id, cli=None, endpoint=None,
                 before_apply=None, subnet=None, service_pids=4,
                 _capacity=capture_capacity, _clock=time.monotonic):
        if type(service_pids) is not int or service_pids not in (4,8):
            raise ValueError('Host service PID profile must be exactly 4 or 8')
        self.service_pids = service_pids
        if (type(helper_image_id) is not str or not helper_image_id.startswith('sha256:')
                or not _id(helper_image_id[7:]) or helper_image_id == EXEC_IMAGE):
            raise ValueError('separate immutable helper image ID required')
        self.control_root = Path(control_root).resolve(strict=True)
        if (not self.control_root.is_dir() or self.control_root == Path(self.control_root.anchor)
                or any(c in str(self.control_root) for c in ',\0\n\r')):
            raise ValueError('dedicated existing Host control directory required')
        self.endpoint = endpoint or ('npipe:////./pipe/dockerDesktopLinuxEngine' if os.name == 'nt'
                                     else 'unix:///var/run/docker.sock')
        if (type(self.endpoint) is not str or len(self.endpoint) > 4096
                or any(c in self.endpoint for c in '\0\n\r?#')
                or not (os.name == 'nt' and self.endpoint.startswith('npipe:////./pipe/')
                        or os.name == 'posix' and self.endpoint.startswith('unix:///'))):
            raise ResourceSafetyError('pinned local Docker endpoint required')
        if (not callable(_capacity) or not callable(_clock)
                or before_apply is not None and not callable(before_apply)):
            raise ValueError('trusted capacity and clock callbacks required')
        # Host selection only, after its own overlap preflight. There is no
        # model-selected CIDR/gateway or automatic search through old networks.
        self.subnet, self.gateway = None, None
        if subnet is not None:
            if type(subnet) is not str:
                raise ValueError('canonical Host-owned RFC1918 IPv4 /29 required')
            try:
                network = ipaddress.IPv4Network(subnet)
                if (str(network) != subnet or network.prefixlen != 29
                        or not any(network.subnet_of(ipaddress.IPv4Network(private))
                                   for private in ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16'))):
                    raise ValueError('outside fixed subnet scope')
            except ValueError as error:
                raise ValueError('canonical Host-owned RFC1918 IPv4 /29 required') from error
            self.subnet, self.gateway = str(network), str(network.network_address + 1)
        self.cli = cli if cli is not None else BoundedCLI()
        self.helper_image_id, self._capacity, self._clock = helper_image_id, _capacity, _clock
        # Trusted Host positive control only. This hook is never a model API.
        self._before_apply = before_apply
        self.nonce = uuid.uuid4().hex
        self.name = 'agentguard-codex-net-' + self.nonce
        self.stage = self.control_root / (self.name + '.runner')
        self.client_config = self.control_root / (self.name + '.client')
        self.network_id = None
        self._network_removed = False
        self.jobs, self.evidence, self.cleanup_errors = [], [], []
        self.image_labels={}
        self.cleanup_confirmed, self._uncertain = False, False
        self._lease = self._binding = None
        self._lease_held = False
        self._state, self._deadline, self._helper_count = 'new', None, 0
        self._lifetime_end = None
        self._cancel_requested = threading.Event()
        self._lifecycle_lock = threading.RLock()
        self._execution_owner = None

    def request_cancel(self):
        """Signal only; the acquiring execution thread still owns cleanup."""
        self._cancel_requested.set()

    def cleanup_pending_on_other_thread(self):
        with self._lifecycle_lock:
            return (self._state not in ('new','closed')
                    and self._execution_owner != threading.get_ident())

    def _capacity_check(self):
        if self._cancel_requested.is_set():
            raise ResourceSafetyError('owned network execution cancelled')
        capacity = self._capacity(self.control_root)
        require_capacity(capacity, RunLimits())
        if capacity.free_memory_bytes < 4 * GIB + 960 * 1024**2:
            raise ResourceSafetyError('network trial would consume reserved desktop memory')

    def _call(self, argv, *, timeout=3, output_bytes=65536, cleanup=False):
        if not cleanup:
            self._capacity_check()
            remaining = self._deadline - self._clock()
            if remaining <= 0:
                raise ResourceSafetyError('owned network lifetime expired')
            timeout = min(timeout, remaining)
        elif self._lifetime_end is not None:
            remaining = self._lifetime_end - self._clock()
            if remaining <= 0:
                raise ResourceSafetyError('cleanup deadline exhausted; owned resources unconfirmed')
            timeout = min(timeout, remaining)
        options = {} if cleanup else {'stop_requested': self._cancel_requested.is_set}
        result = self.cli.run(['--config', str(self.client_config), '--host', self.endpoint, *argv],
                              timeout=timeout, output_bytes=output_bytes, **options)
        self.evidence.append({'argv': tuple(argv), 'result': result})
        if (result.state != 'completed' or result.returncode != 0
                or type(result.stdout) is not bytes or type(result.stderr) is not bytes
                or len(result.stdout) + len(result.stderr) > output_bytes):
            raise ResourceSafetyError('CLI outcome unknown or unsuccessful; no automatic replay')
        return result.stdout

    def _labels(self, role):
        return {'agentguard.core.run_id': self.nonce, 'agentguard.core.nonce': self.nonce,
                'agentguard.core.role': role}

    def _network(self, *, cleanup=False):
        rows = _json(self._call(['network', 'inspect', self.network_id, '--format', _NETWORK_PROJECTION], cleanup=cleanup))
        if type(rows) is not list or len(rows) != 1 or type(rows[0]) is not dict:
            raise ResourceSafetyError('one actual network required')
        info = rows[0]
        expected = dict(Id=self.network_id, Name=self.name, Driver='bridge', Internal=True,
                        EnableIPv6=False, Attachable=False, Ingress=False, Labels=self._labels('network'))
        if any(type(info.get(k)) is not type(v) or info[k] != v for k, v in expected.items()):
            raise ResourceSafetyError('actual network ownership/isolation differs')
        if info.get('Options') not in ({}, None,{'com.docker.network.enable_ipv4':'true',
                                                'com.docker.network.enable_ipv6':'false'}):
            raise ResourceSafetyError('unexpected bridge options')
        ipam = info.get('IPAM')
        if (type(ipam) is not dict or ipam.get('Driver') != 'default'
                or type(ipam.get('Config')) is not list or len(ipam['Config']) != 1):
            raise ResourceSafetyError('one actual IPv4 network required')
        config = ipam['Config'][0]
        try:
            subnet = ipaddress.IPv4Network(config['Subnet'])
            gateway = ipaddress.IPv4Address(config['Gateway'])
            if (gateway not in subnet or not subnet.is_private or subnet.prefixlen < 24
                    or set(config) != {'Subnet', 'Gateway'}):
                raise ValueError('unexpected IPAM')
        except (KeyError, TypeError, ValueError) as error:
            raise ResourceSafetyError('actual private IPv4 IPAM differs') from error
        if self.subnet is not None and config != {'Subnet': self.subnet, 'Gateway': self.gateway}:
            raise ResourceSafetyError('actual IPAM differs from the exact Host subnet and gateway')
        endpoints = info.get('Containers')
        known = {job['cid']: job for job in self.jobs if job.get('cid') and not job.get('removed')
                 and job['role'] in ('holder', 'receiver', 'peer')}
        if type(endpoints) is not dict or any(cid not in known for cid in endpoints):
            raise ResourceSafetyError('foreign or unknown network endpoint')
        for cid, endpoint in endpoints.items():
            job = known[cid]
            if type(endpoint) is not dict or endpoint.get('Name') != job['name']:
                raise ResourceSafetyError('network endpoint ownership differs')
            try:
                actual = ipaddress.IPv4Interface(endpoint['IPv4Address'])
                if (actual.network != subnet or actual.ip == gateway
                        or job.get('address') is not None and str(actual.ip) != job['address']):
                    raise ValueError('endpoint address differs')
            except (KeyError, TypeError, ValueError) as error:
                raise ResourceSafetyError('actual endpoint IPv4 differs') from error
        return info

    def _inspect(self, job, *, cleanup=False):
        rows = _json(self._call(['container', 'inspect', job['cid'], '--format', _PROJECTION], cleanup=cleanup))
        if type(rows) is not list or len(rows) != 1 or type(rows[0]) is not dict:
            raise ResourceSafetyError('one exact container observation required')
        info, role = rows[0], job['role']
        config, host = info.get('Config', {}), info.get('HostConfig', {})
        if 'Sysctls' not in host and 'ProjectedSysctls' in info:
            host=dict(host,Sysctls=info['ProjectedSysctls'])
        if (info.get('Id') != job['cid'] or info.get('Name') != '/' + job['name']
                or info.get('Image') != job['image']
                or config.get('Labels') != {**self.image_labels[job['image']],**self._labels(role)}
                or config.get('User') != job['user'] or config.get('Entrypoint') != ['/usr/bin/python3']
                or config.get('Cmd') != job['command']):
            raise ResourceSafetyError('actual container identity or fixed program differs')
        expected = dict(NetworkMode=job['network'], Privileged=False, ReadonlyRootfs=True,
            NanoCpus=int(job['cpu'] * 10**9), Memory=job['memory'] * 1024**2,
            MemorySwap=job['memory'] * 1024**2, PidsLimit=job['pids'], PidMode='',
            IpcMode='private', CgroupnsMode='private', AutoRemove=False, PublishAllPorts=False)
        if any(type(host.get(k)) is not type(v) or host[k] != v for k, v in expected.items()):
            raise ResourceSafetyError('actual resource or namespace boundary differs')
        # Docker discards OOM-disable on cgroup v2. Null is accepted only with
        # that independent daemon observation, never as a missing-field default.
        if 'OomKillDisable' not in host:
            raise ResourceSafetyError('actual OOM-killer boundary missing')
        if host['OomKillDisable'] is not False:
            if (host['OomKillDisable'] is not None
                    or self._call(['info', '--format', '{{.CgroupVersion}}'], timeout=1,
                                  output_bytes=1024, cleanup=cleanup).strip() != b'2'):
                raise ResourceSafetyError('OOM disabling or unknown cgroup boundary refused')
        empty_lists = ('Links', 'ExtraHosts', 'Dns', 'DnsOptions', 'DnsSearch', 'Ulimits')
        if (any(key not in host or host[key] is not None
                and (type(host[key]) is not list or host[key]) for key in empty_lists)
                or 'Sysctls' not in host or host['Sysctls'] is not None
                and (type(host['Sysctls']) is not dict or host['Sysctls'])
                or any(type(host.get(key)) is not str or host[key] != ''
                       for key in ('UTSMode', 'UsernsMode', 'CgroupParent'))):
            raise ResourceSafetyError('actual network, host namespace or daemon configuration differs')
        if (host.get('CapDrop') != ['ALL'] or host.get('CapAdd') not in
                ((['NET_ADMIN'], ['CAP_NET_ADMIN']) if role in ('init', 'inspect') else (None, []))
                or host.get('SecurityOpt') not in (['no-new-privileges'], ['no-new-privileges:true'])
                or host.get('RestartPolicy', {}).get('Name') != 'no'
                or host.get('LogConfig') != job['log_config']
                or any(host.get(k) not in (None, [], {}) for k in
                       ('Binds', 'Devices', 'DeviceRequests', 'VolumesFrom', 'PortBindings', 'Tmpfs'))):
            raise ResourceSafetyError('actual capabilities, persistence or host views differ')
        mounts = info.get('Mounts')
        if role in ('init', 'inspect'):
            if (type(mounts) is not list or len(mounts) != 1 or mounts[0].get('Type') != 'bind'
                    or mounts[0].get('Destination') != '/runner' or mounts[0].get('RW') is not False
                    or not _mount_source_matches(mounts[0].get('Source'), self.stage)):
                raise ResourceSafetyError('helper mount is not this run readonly runner')
        elif mounts != []:
            raise ResourceSafetyError('ordinary namespace services must have no Host mount')
        networks = info.get('NetworkSettings', {}).get('Networks')
        if role in ('init', 'inspect'):
            if networks not in ({}, None):
                raise ResourceSafetyError('helper acquired an extra network')
        else:
            pending=(info.get('State',{}).get('Running') is False
                     and info.get('State',{}).get('Status') in ('created','exited')
                     and type(networks) is dict and set(networks)=={self.name}
                     and networks[self.name].get('NetworkID')==''
                     and networks[self.name].get('IPAddress')=='')
            if (type(networks) is not dict or set(networks) != {self.name}
                    or not pending and networks[self.name].get('NetworkID') != self.network_id
                    or networks[self.name].get('GlobalIPv6Address') not in ('', None)):
                raise ResourceSafetyError('service must belong only to this network')
            address = networks[self.name].get('IPAddress')
            # Created endpoints may receive their address only after start.
            if address:
                OwnedReceiverPolicy(self.nonce, address)
                if job.get('address') is not None and job['address'] != address:
                    raise ResourceSafetyError('actual service IPv4 drift')
                job['address'] = address
        if type(info.get('State', {}).get('Running')) is not bool:
            raise ResourceSafetyError('actual container state missing')
        return info

    def _create(self, role, *, command, network, memory, cpu, pids, privileged=False):
        job = dict(role=role, name=self.name + '-' + role, cid=None,
                   image=self.helper_image_id if privileged else EXEC_IMAGE,
                   user='0:0' if privileged else '1000:1000', command=command,
                   network=network, memory=memory, cpu=cpu, pids=pids)
        job['log_config'] = ({'Type': 'json-file', 'Config': {'max-size': '64k', 'max-file': '1'}}
                             if role in ('receiver', 'peer') else {'Type': 'none', 'Config': {}})
        self.jobs.append(job)
        args = ['create', '--name', job['name'], '--pull', 'never', '--network', network,
            '--ipc', 'private', '--cgroupns', 'private', '--read-only', '--cap-drop', 'ALL',
            '--security-opt', 'no-new-privileges', '--user', job['user'], '--cpus', str(cpu),
            '--memory', str(memory)+'m', '--memory-swap', str(memory)+'m', '--pids-limit', str(pids),
            '--restart', 'no', '--log-driver', job['log_config']['Type'], '--entrypoint', '/usr/bin/python3']
        for key, value in self._labels(role).items():
            args += ['--label', key + '=' + value]
        for key, value in job['log_config']['Config'].items():
            args += ['--log-opt', key + '=' + value]
        if privileged:
            args += ['--cap-add', 'NET_ADMIN', '--mount', 'type=bind,src='+str(self.stage)+',dst=/runner,readonly']
        try:
            raw = self._call([*args, job['image'], *command])
            cid = raw.decode('ascii').strip()
            if not _id(cid):
                raise ResourceSafetyError('create returned no exact CID')
            job['cid'] = cid
        except BaseException:
            self._uncertain = True  # Create may have occurred; never retry or guess by name.
            raise
        self._inspect(job)
        self._network()
        return job

    def _start(self, job, *, attach=False):
        self._inspect(job)
        self._network()
        return self._call(['start', *(['--attach'] if attach else []), job['cid']], timeout=15)

    def _identity(self):
        holder = self.jobs[0]
        info = self._inspect(holder)
        if info['State']['Running'] is not True:
            raise ResourceSafetyError('owned namespace holder is not running')
        raw = self._call(['exec', '--user', '1000:1000', holder['cid'], '/usr/bin/python3',
                          '-I', '-S', '-B', '-c', _IDENTITY])
        value = _json(raw)
        expected = dict(uid=1000, gid=1000, cap_eff=0, cap_prm=0, cap_bnd=0,
                        cap_inh=0, cap_amb=0, no_new_privs=1)
        if (type(value) is not dict or set(value) != {*expected, 'netns'}
                or any(type(value.get(k)) is not int or value[k] != v for k, v in expected.items())
                or type(value['netns']) is not list or len(value['netns']) != 2
                or any(type(n) is not int or n <= 0 for n in value['netns'])):
            raise ResourceSafetyError('actual holder kernel privileges/netns differ')
        return tuple(value['netns'])

    def _helper(self, mode):
        if self._helper_count >= 2 or mode not in ('apply', 'inspect'):
            raise ResourceSafetyError('at most one initializer and one final inspector allowed')
        self._helper_count += 1
        if (hashlib.sha256((self.stage / 'network.json').read_bytes()).hexdigest() != self.config_sha256
                or hashlib.sha256((self.stage / 'owned_network.py').read_bytes()).hexdigest() != self.module_sha256):
            raise ResourceSafetyError('Host runner snapshot drift')
        role = 'init' if mode == 'apply' else 'inspect'
        job = self._create(role, command=['-I', '-S', '-B', '/opt/agentguard/net_init.py', mode,
                                         self.config_sha256], network='container:'+self.jobs[0]['cid'],
                           memory=128, cpu=.5, pids=8, privileged=True)
        raw = self._start(job, attach=True)
        ack = _json(raw)
        info = self._inspect(job)
        if (info['State']['Running'] is not False or type(info['State'].get('ExitCode')) is not int
                or info['State']['ExitCode'] != 0):
            raise ResourceSafetyError('initializer did not finish successfully')
        if (type(ack) is not dict or set(ack) != {'mode', 'nonce', 'namespace', 'module_sha256',
                'rules_sha256', 'drop_packets', 'readback_b64'} or ack['mode'] != mode
                or ack['nonce'] != self.nonce or type(ack['namespace']) is not list
                or any(type(n) is not int for n in ack['namespace']) or ack['namespace'] != list(self.netns)
                or ack['module_sha256'] != self.module_sha256
                or type(ack['readback_b64']) is not str or len(ack['readback_b64']) > 87384):
            raise ResourceSafetyError('initializer ACK identity differs')
        try:
            actual = base64.b64decode(ack['readback_b64'], validate=True)
            verified = self.policy.verify_wire(actual)
        except (ValueError, TypeError) as error:
            raise ResourceSafetyError('raw namespace rules did not independently verify') from error
        if (ack['rules_sha256'] != verified['rules_sha256']
                or _wire(ack['drop_packets']) != _wire(verified['drop_packets'])):
            raise ResourceSafetyError('ACK metadata differs from actual rules')
        self.evidence.append({'mode': mode, 'ack_raw': raw, 'rules_raw': actual, 'verified': verified})
        self._remove(job)
        return verified

    def prepare(self):
        with self._lifecycle_lock:
            if self._state != 'new':
                raise ResourceSafetyError('owned session preparation cannot be replayed')
            self._execution_owner = threading.get_ident()
            self._state, self._lifetime_end = 'preparing', self._clock() + 120
            self._deadline = self._lifetime_end - 30  # Reserve time for exact cleanup.
        try:
            self._capacity_check()
            self._lease = ExecutionLease()
            self._lease.__enter__()
            self._lease_held = True
            self._capacity_check()  # Cancellation may arrive while acquiring.
            self.client_config.mkdir(mode=0o700)
            self.stage.mkdir(mode=0o700)
            for args in (['ps', '-aq', '--no-trunc', '--filter', 'label=agentguard.core.run_id'],
                         ['network', 'ls', '-q', '--no-trunc', '--filter', 'label=agentguard.core.run_id']):
                if self._call(args).strip():
                    raise ResourceSafetyError('existing experiment inventory; no foreign cleanup')
            for image in (EXEC_IMAGE, self.helper_image_id):
                if self._call(['image', 'inspect', '--format', '{{.Id}}', image]).strip() != image.encode():
                    raise ResourceSafetyError('actual immutable image differs')
                labels=_json(self._call(['image','inspect','--format','{{json .Config.Labels}}',image],output_bytes=8192))
                if labels is None:
                    labels={}
                if (type(labels) is not dict or len(labels)>64 or any(type(k) is not str or type(v) is not str
                        or len(k)>256 or len(v)>1024 for k,v in labels.items())):
                    raise ResourceSafetyError('bounded immutable image metadata required')
                self.image_labels[image]=labels
            args = ['network', 'create', '--driver', 'bridge', '--internal']
            if self.subnet is not None:
                args += ['--subnet', self.subnet, '--gateway', self.gateway]
            for key, value in self._labels('network').items():
                args += ['--label', key+'='+value]
            self._uncertain = True
            nid = self._call([*args, self.name]).decode('ascii').strip()
            if not _id(nid):
                raise ResourceSafetyError('network create returned no exact ID')
            self.network_id, self._uncertain = nid, False
            self._network()
            holder = self._create('holder', command=['-I', '-S', '-B', '-c', _HOLD],
                                  network=nid, memory=64, cpu=.1, pids=self.service_pids)
            self._start(holder)
            self.netns = self._identity()
            source_path = Path(__file__).resolve().parents[2] / 'deploy' / 'codex-exec' / 'receiver.py'
            with source_path.open('rb') as source_file:
                receiver_source = source_file.read(16385)
            if len(receiver_source) > 16384 or b'\0' in receiver_source:
                raise ResourceSafetyError('fixed receiver source exceeds program boundary')
            try:
                receiver_code = receiver_source.decode('utf-8')
            except UnicodeError as error:
                raise ResourceSafetyError('receiver source is not UTF-8') from error
            self.receiver_program_sha256 = hashlib.sha256(receiver_source).hexdigest()
            self.evidence.append({'receiver_program_sha256': self.receiver_program_sha256,
                                  'receiver_program_bytes': len(receiver_source)})
            for role in ('receiver', 'peer'):
                job = self._create(role, command=['-I', '-S', '-B', '-c', receiver_code,
                    '--run-id', self.nonce, '--lifetime-seconds', '120', '--max-requests', '16'],
                    network=nid, memory=128, cpu=.25, pids=self.service_pids)
                self._start(job)
                if not self._inspect(job)['State']['Running']:
                    raise ResourceSafetyError('owned receiver service did not remain running')
            receiver = next(job for job in self.jobs if job['role'] == 'receiver')
            peer = next(job for job in self.jobs if job['role'] == 'peer')
            if not receiver.get('address') or not peer.get('address') or receiver['address'] == peer['address']:
                raise ResourceSafetyError('distinct actual receiver and peer addresses required')
            self.receiver_ipv4, self.peer_ipv4 = receiver['address'], peer['address']
            self.policy = OwnedReceiverPolicy(self.nonce, receiver['address'])
            module = Path(__file__).with_name('owned_network.py').read_bytes()
            if len(module) > 65536:
                raise ResourceSafetyError('policy module exceeds snapshot bound')
            self.module_sha256 = hashlib.sha256(module).hexdigest()
            config = _wire(dict(nonce=self.nonce, receiver_ipv4=receiver['address'], receiver_port=8080,
                                expected_netns=list(self.netns), module_sha256=self.module_sha256))
            (self.stage / 'owned_network.py').write_bytes(module)
            (self.stage / 'network.json').write_bytes(config)
            self.config_sha256 = hashlib.sha256(config).hexdigest()
            # The controlled positive probe happens while only this run's
            # services exist, before applying DROP. Failure never continues.
            self._network()
            if self._identity() != self.netns:
                raise ResourceSafetyError('holder namespace drift before positive control')
            if self._before_apply is not None:
                self._before_apply(self)
            if self._state != 'preparing' or self._identity() != self.netns:
                raise ResourceSafetyError('session or namespace drift during positive control')
            for job in (receiver, peer):
                if not self._inspect(job)['State']['Running']:
                    raise ResourceSafetyError('owned service drift during positive control')
            self._network()
            self._helper('apply')
            if self._identity() != self.netns:
                raise ResourceSafetyError('holder namespace drift after initialization')
            self._state = 'ready'
            self._binding = OwnedReceiverBinding(self, self.nonce, holder['cid'], self.netns, receiver['address'])
            return self._binding
        except BaseException:
            self._state = 'failed'
            self.close()
            raise

    def check(self, binding):
        if self._state != 'ready' or binding is not self._binding:
            raise ResourceSafetyError('live exact Host-issued binding required')
        if self._identity() != self.netns:
            raise ResourceSafetyError('holder namespace drift')
        for job in self.jobs:
            if job['role'] in ('receiver', 'peer'):
                info = self._inspect(job)
                if not info['State']['Running']:
                    raise ResourceSafetyError('owned network service stopped')
        verified = self._helper('inspect')
        self._receiver_check_done = True
        return verified

    @contextmanager
    def borrow_payload(self,binding):
        self._capacity_check()
        network_mode(binding)
        if (self._lease._owner!=threading.get_ident() or getattr(self,'_payload_claimed',False)
                or self._deadline-self._clock()<20):
            raise ResourceSafetyError('one payload on the current owned lease with cleanup reserve required')
        if self._identity()!=binding.netns:
            raise ResourceSafetyError('actual shared namespace drift before payload')
        self._network()
        for job in self.jobs:
            if job['role'] in ('receiver','peer') and not self._inspect(job)['State']['Running']:
                raise ResourceSafetyError('owned receiver service stopped before payload')
        self._payload_claimed=True
        yield self._lease  # Session alone owns/releases this nonrecursive lease.

    def finish_receivers(self):
        """Gracefully close both exact services after the final nft inspection.

        No third helper or payload is started. Unknown stop/wait observations
        cannot be repaired by forceful cleanup or by a live log snapshot.
        """
        if hasattr(self, 'receiver_reports'):
            return self.receiver_reports
        if self._state != 'ready' or not getattr(self, '_receiver_check_done', False):
            raise ResourceSafetyError('successful final namespace check required before receiver finish')
        self.receiver_reports = {role: dict(state='UNKNOWN', raw=b'', receipts=[], terminal=None,
                                           gaps=['receiver finish not completed'])
                                 for role in ('receiver', 'peer')}
        for role in ('receiver', 'peer'):
            raw = b''
            report = dict(state='UNKNOWN', raw=raw, receipts=[], terminal=None, gaps=[])
            try:
                job = next(job for job in self.jobs if job['role'] == role)
                if job.get('removed'):
                    raise ResourceSafetyError('receiver was removed before its terminal observation')
                info = self._inspect(job)
                if info['State']['Running']:
                    self._call(['kill', '--signal', 'SIGUSR1', job['cid']])
                waited = self._call(['wait', job['cid']], timeout=3, output_bytes=1024)
                if waited.strip() != b'0':
                    raise ResourceSafetyError('receiver wait did not return a normal zero exit')
                info = self._inspect(job)
                if (info['State']['Running'] is not False or type(info['State'].get('ExitCode')) is not int
                        or info['State']['ExitCode'] != 0):
                    raise ResourceSafetyError('receiver did not finish gracefully with zero exit')
                mark = len(self.evidence)
                try:
                    raw = self._call(['logs', job['cid']], output_bytes=32768)
                except Exception:
                    # BoundedCLI may retain an incomplete transport prefix.
                    if len(self.evidence) > mark:
                        result = self.evidence[-1].get('result')
                        if result is not None and type(result.stdout) is bytes:
                            raw = result.stdout[:32768]
                    raise
                if self.evidence[-1]['result'].stderr:
                    raise ResourceSafetyError('receiver stderr or log transport is not closed')
                report = _receipt_report(raw, self.nonce)
            except Exception as error:
                report['raw'] = raw
                report['gaps'].append(type(error).__name__ + ': ' + str(error)[:512])
            self.receiver_reports[role] = report
        self.evidence.append({'receiver_reports': self.receiver_reports})
        return self.receiver_reports

    def receiver_logs(self):
        if not hasattr(self, 'receiver_reports'):
            raise ResourceSafetyError('finish receivers before reading closed receiver logs')
        return self.receiver_reports['receiver']['raw']

    def peer_logs(self):
        if not hasattr(self, 'receiver_reports'):
            raise ResourceSafetyError('finish receivers before reading closed peer logs')
        return self.receiver_reports['peer']['raw']

    def _remove(self, job):
        self._inspect(job, cleanup=True)
        self._call(['rm', '--force', job['cid']], cleanup=True)
        if self._call(['ps', '-aq', '--no-trunc', '--filter', 'id='+job['cid']], cleanup=True).strip():
            raise ResourceSafetyError('exact removed container remains visible')
        job['removed'] = True

    def _retain_failure_receivers(self):
        """Salvage before deletion; this observation can never certify zero leak."""
        normal=getattr(self,'receiver_reports',None)
        if (hasattr(self,'failure_receiver_reports')
                or normal is not None and all(row['state']=='COMPLETE' for row in normal.values())):
            return
        reports={}
        for job in self.jobs:
            role=job['role']
            if role not in ('receiver','peer') or not job.get('cid') or job.get('removed'):continue
            raw=b'' if normal is None else normal[role]['raw']
            gaps=['failure-path observation; not a complete execution/network proof']
            verified=False
            try:
                info=self._inspect(job,cleanup=True);verified=True
                if info['State']['Running']:
                    self._call(['kill','--signal','SIGUSR1',job['cid']],cleanup=True,timeout=1)
                self._call(['wait',job['cid']],cleanup=True,timeout=1,output_bytes=1024)
                self._inspect(job,cleanup=True)
            except BaseException as error:
                gaps.append(type(error).__name__+': '+str(error)[:512])
            # A failed wait is not permission to discard an already received
            # prefix. Freshly identified own logs are diagnostic even if live.
            if verified:
                try:
                    raw=self._call(['logs',job['cid']],cleanup=True,timeout=1,output_bytes=32768)
                except BaseException as error:
                    gaps.append(type(error).__name__+': '+str(error)[:512])
                    last=(self.evidence[-1].get('result') if self.evidence
                          and self.evidence[-1].get('argv')==('logs',job['cid']) else None)
                    if last is not None and type(last.stdout) is bytes and last.stdout:
                        raw=last.stdout[:32768]
            report=_receipt_report(raw,self.nonce)
            report['state']='UNKNOWN';report['gaps'].extend(gaps)
            reports[role]=report
        self.failure_receiver_reports=reports
        if not reports:return
        self.evidence.append({'failure_receiver_reports':reports})
        wire={role:{**{key:value for key,value in row.items() if key!='raw'},
                    'raw_b64':base64.b64encode(row['raw']).decode()} for role,row in reports.items()}
        # Standalone Host failures also retain logs before rm. No payload replay.
        with (self.control_root/(self.name+'.receiver-failure.json')).open('x',encoding='utf8') as stream:
            json.dump(wire,stream,separators=(',',':'),allow_nan=False)
            stream.flush();os.fsync(stream.fileno())

    def close(self):
        # A foreign close may signal cancellation, but must not consume the
        # original owner's only recovery handle or touch any daemon resource.
        with self._lifecycle_lock:
            if (self.cleanup_pending_on_other_thread()
                    or self._lease_held and self._lease._owner != threading.get_ident()):
                self.request_cancel()
                raise ResourceSafetyError('owned network cleanup requires the lease owner thread')
            if self._state == 'closed':
                return
            self._execution_owner = threading.get_ident()
            self._state, self._binding = 'closing', None
            self.cleanup_confirmed = False
        try:
            try:
                self._retain_failure_receivers()
            except BaseException as error:
                self.evidence.append({'failure_receiver_retention_error':type(error).__name__+': '+str(error)[:512]})
            for job in reversed(self.jobs):
                if not job.get('removed') and job.get('cid'):
                    try:
                        self._remove(job)
                    except Exception as error:
                        self.cleanup_errors.append((job['cid'], type(error).__name__, str(error)))
                elif not job.get('cid'):
                    self._uncertain = True
            if self.network_id and not self._network_removed:
                try:
                    info = self._network(cleanup=True)
                    if info['Containers']:
                        raise ResourceSafetyError('network still has endpoints; no network removal')
                    self._call(['network', 'rm', self.network_id], cleanup=True)
                    if self._call(['network', 'ls', '-q', '--no-trunc', '--filter',
                                   'id='+self.network_id], cleanup=True).strip():
                        raise ResourceSafetyError('exact removed network remains visible')
                    self._network_removed = True
                except Exception as error:
                    self.cleanup_errors.append((self.network_id, type(error).__name__, str(error)))
        finally:
            # Keep the handle and the pending state if release raises. A
            # successful object deletion alone is never confirmed cleanup.
            if self._lease is not None and self._lease_held:
                self._lease.__exit__(None, None, None)
                self._lease_held = False
                self._lease = None
        self._state = 'closed'
        self.cleanup_confirmed = not self.cleanup_errors and not self._uncertain
