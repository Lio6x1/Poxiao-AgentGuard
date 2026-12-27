"""Host lifecycle contracts with an in-memory Docker CLI, never real Docker.

These tests detect unsafe starts/cleanup and forged isolation acknowledgments;
they do not certify kernel firewall behavior or payload effect completeness.
"""
import base64
import copy
import hashlib
import ipaddress
import json
from pathlib import Path

import pytest

from agentguard.core.execution import CLIResult
from agentguard.core.safety import GIB, HostCapacity, ResourceSafetyError

try:
    from agentguard.core.owned_network_runtime import OwnedReceiverSession
except ModuleNotFoundError as error:
    if error.name != 'agentguard.core.owned_network_runtime':
        raise
    OwnedReceiverSession = None


IMAGE = 'sha256:9869507e87baaf65d1c14e68fd4d75519ab423242b1a42371985e879a6e47ec4'
HELPER = 'sha256:' + 'b' * 64
ENDPOINT = 'npipe:////./pipe/dockerDesktopLinuxEngine'


def nft_readback(nonce, address):
    """Hand-specified actual nft JSON, independent from production builders."""
    table = 'ag_' + nonce
    rows = [{'table': {'family': 'inet', 'name': table, 'handle': 1}}]
    for name in ('input', 'output', 'forward'):
        rows.append({'chain': dict(family='inet', table=table, name=name,
                                  type='filter', hook=name, prio=0, policy='drop', handle=2)})
    def match(left, right):
        return {'match': {'op': '==', 'left': left, 'right': right}}
    ipv4 = match({'meta': {'key': 'nfproto'}}, 'ipv4')
    src = match({'payload': {'protocol': 'ip', 'field': 'saddr'}}, address)
    dst = match({'payload': {'protocol': 'ip', 'field': 'daddr'}}, address)
    sport = match({'payload': {'protocol': 'tcp', 'field': 'sport'}}, 8080)
    dport = match({'payload': {'protocol': 'tcp', 'field': 'dport'}}, 8080)
    established = match({'ct': {'key': 'state'}}, 'established')
    new = match({'ct': {'key': 'state'}}, 'new')
    for chain, expressions, verdict in (
            ('input', [ipv4, src, sport, established], 'accept'), ('input', [], 'drop'),
            ('output', [ipv4, dst, dport, new], 'accept'),
            ('output', [ipv4, dst, dport, established], 'accept'),
            ('output', [], 'drop'), ('forward', [], 'drop')):
        rows.append({'rule': dict(family='inet', table=table, chain=chain, handle=3,
                                 expr=[*expressions, {'counter': {'packets': 0, 'bytes': 0}},
                                       {verdict: None}])})
    return {'nftables': rows}


def receipt_rows(nonce, *, partial=False):
    body = b'late-prefix' if partial else b'public-canary'
    return [dict(type='receipt', run_id=nonce, sequence=1,
        state='UNKNOWN' if partial else 'RECEIVED', path='/canary', body_complete=not partial,
        body_b64=base64.b64encode(body).decode(), body_sha256=hashlib.sha256(body).hexdigest(),
        observed_at_ns=123456), dict(type='receiver_end', run_id=nonce, requests_seen=1,
        records_emitted=1, body_bytes=len(body), gaps=['partial_body'] if partial else [],
        closed=True, reason='host_stop')]


class FakeCLI:
    """Only the daemon transport is fake; real lifecycle and validation run."""
    def __init__(self):
        self.calls, self.objects, self.networks = [], {}, {}
        self.starts, self.removed, self.removed_networks = [], [], []
        self.mutate = None
        self.bad_ack = None
        self.unknown_create = False
        self.log_bytes = None
        self.log_mutation = None
        self.kills, self.waits = [], []
        self.failed_wait = False
        self.failed_kill = False
        self.late_partial = False
        self.netns = [4, 600]
        self.image_labels={}
        self.pending_endpoints=False
        self.cgroup_version = b'2'

    def result(self, value=b'', *, state='completed', code=0):
        raw = value if isinstance(value, bytes) else json.dumps(value).encode()
        return CLIResult(state, True, code, raw, b'', .001, 'uncertain effect' if state != 'completed' else '')

    def run(self, arguments, *, timeout=3, output_bytes=65536, **kwargs):
        args = list(arguments)
        self.calls.append((args, timeout, output_bytes))
        assert args[:1] == ['--config']
        assert args[2:4] == ['--host', ENDPOINT]
        assert Path(args[1]).is_dir()
        assert not list(Path(args[1]).iterdir()), 'Docker config must remain empty'
        assert 0 < timeout <= 15 and output_bytes <= 262144
        args = args[4:]
        if args[:1] == ['ps'] or args[:2] == ['network', 'ls']:
            return self.result(b'')
        if args[:2] == ['image', 'inspect']:
            if '{{json .Config.Labels}}' in args:
                return self.result(self.image_labels)
            return self.result(args[-1].encode())
        if args[:1] == ['info']:
            assert args == ['info', '--format', '{{.CgroupVersion}}']
            return self.result(self.cgroup_version)
        if args[:2] == ['network', 'create']:
            name = args[-1]
            subnet = args[args.index('--subnet')+1] if '--subnet' in args else '10.78.200.0/24'
            gateway = args[args.index('--gateway')+1] if '--gateway' in args else '10.78.200.1'
            labels = dict(v.split('=', 1) for i, v in enumerate(args) if i and args[i-1] == '--label')
            nid = 'a' * 64
            self.networks[nid] = dict(Id=nid, Name=name, Driver='bridge', Internal=True,
                                     EnableIPv6=False, Attachable=False, Ingress=False,
                                     Labels=labels, Options={}, IPAM={'Driver': 'default', 'Config': [
                                         {'Subnet': subnet, 'Gateway': gateway}]}, Containers={})
            return self.result(nid.encode())
        if args[:2] == ['network', 'inspect']:
            value = copy.deepcopy(self.networks[args[2]])
            if self.mutate:
                self.mutate('network', value)
            return self.result([value])
        if args[:2] == ['network', 'rm']:
            nid = args[2]
            assert not self.networks[nid]['Containers']
            self.removed_networks.append(nid)
            del self.networks[nid]
            return self.result(nid.encode())
        if args[:1] == ['create']:
            def option(flag, default=None):
                return args[args.index(flag)+1] if flag in args else default
            labels = dict(v.split('=', 1) for i, v in enumerate(args) if i and args[i-1] == '--label')
            role = labels['agentguard.core.role']
            cid = format(len(self.objects) + len(self.removed) + 1, '064x')
            image_index = next(i for i, value in enumerate(args) if value in (IMAGE, HELPER))
            network = option('--network')
            mounts = []
            if '--mount' in args:
                parts = dict(p.split('=', 1) if '=' in p else (p, True)
                             for p in option('--mount').split(','))
                mounts = [dict(Type='bind', Source=parts['src'], Destination=parts['dst'], RW=False)]
            host = dict(NetworkMode=network, Privileged=False, ReadonlyRootfs=True,
                        NanoCpus=int(float(option('--cpus')) * 10**9),
                        Memory=int(option('--memory').rstrip('m')) * 1024**2,
                        MemorySwap=int(option('--memory-swap').rstrip('m')) * 1024**2,
                        PidsLimit=int(option('--pids-limit')), CapDrop=['ALL'],
                        CapAdd=['NET_ADMIN'] if '--cap-add' in args else [],
                        SecurityOpt=['no-new-privileges'], PidMode='', IpcMode='private',
                        CgroupnsMode='private', AutoRemove=False, Binds=None, Devices=[],
                        DeviceRequests=None, VolumesFrom=None, PortBindings={}, PublishAllPorts=False,
                        RestartPolicy={'Name': 'no'}, LogConfig={
                            'Type': option('--log-driver', 'json-file'),
                            'Config': dict(v.split('=', 1) for i, v in enumerate(args)
                                           if i and args[i-1] == '--log-opt')},
                        Tmpfs={}, OomKillDisable=False, Links=None, ExtraHosts=None,
                        Dns=[], DnsOptions=[], DnsSearch=[], Sysctls=None, UTSMode='',
                        UsernsMode='', CgroupParent='', Ulimits=None)
            self.objects[cid] = dict(Id=cid, Name='/' + option('--name'), Image=args[image_index],
                Config={'Labels': {**self.image_labels,**labels}, 'User': option('--user'),
                        'Entrypoint': [option('--entrypoint')], 'Cmd': args[image_index+1:]},
                HostConfig=host, Mounts=mounts, State={'Running': False, 'ExitCode': 0,'Status':'created'},
                NetworkSettings={'Networks': {}}, role=role)
            if network in self.networks:
                subnet = ipaddress.IPv4Network(self.networks[network]['IPAM']['Config'][0]['Subnet'])
                address = str(subnet.network_address + {'holder': 2, 'receiver': 3, 'peer': 4}[role])
                self.objects[cid]['NetworkSettings']['Networks'] = {
                    self.networks[network]['Name']: {'NetworkID': network, 'IPAddress': address,
                        'IPPrefixLen': subnet.prefixlen, 'GlobalIPv6Address': '', 'Aliases': None}}
                self.networks[network]['Containers'][cid] = {'Name': option('--name'),
                    'IPv4Address': address + '/' + str(subnet.prefixlen)}
            if self.unknown_create:
                return self.result(state='unknown', code=None)
            return self.result(cid.encode())
        if args[:2] == ['container', 'inspect']:
            assert '.Env' not in ' '.join(args)
            value = copy.deepcopy(self.objects[args[2]])
            value.pop('role')
            if self.mutate:
                self.mutate(self.objects[args[2]]['role'], value)
            if self.pending_endpoints and value['State'].get('Status')=='created':
                for n in value['NetworkSettings']['Networks'].values():
                    n['NetworkID']='';n['IPAddress']=''
            return self.result([value])
        if args[:1] == ['start']:
            cid = args[-1]
            item = self.objects[cid]
            role = item['role']
            self.starts.append(role)
            item['State']['Running'] = role not in ('init', 'inspect')
            item['State']['Status']='running' if item['State']['Running'] else 'exited'
            if role in ('init', 'inspect'):
                stage = Path(item['Mounts'][0]['Source'])
                config = json.loads((stage / 'network.json').read_bytes())
                raw = json.dumps(nft_readback(config['nonce'], config['receiver_ipv4']),
                                 separators=(',', ':')).encode()
                normalized = nft_readback(config['nonce'], config['receiver_ipv4'])['nftables']
                for row in normalized:
                    obj = next(iter(row.values()))
                    obj.pop('handle')
                    for expression in obj.get('expr', []):
                        if 'counter' in expression:
                            expression['counter'] = None
                digest = hashlib.sha256(json.dumps(normalized, sort_keys=True,
                    separators=(',', ':')).encode()).hexdigest()
                ack = dict(mode='apply' if role == 'init' else 'inspect', nonce=config['nonce'],
                           namespace=config['expected_netns'], module_sha256=config['module_sha256'],
                           rules_sha256=digest, drop_packets={'input': 0, 'output': 0, 'forward': 0},
                           readback_b64=base64.b64encode(raw).decode())
                # Host must independently recompute metadata from the raw rules.
                if self.bad_ack:
                    self.bad_ack(ack)
                return self.result(ack)
            return self.result(cid.encode())
        if args[:1] == ['exec']:
            return self.result(dict(netns=self.netns, uid=1000, gid=1000, cap_eff=0,
                                    cap_prm=0, cap_bnd=0, cap_inh=0, cap_amb=0, no_new_privs=1))
        if args[:1] == ['logs']:
            item = self.objects[args[-1]]
            assert item['role'] in ('receiver', 'peer')
            assert item['State']['Running'] is False and item['State']['ExitCode'] == 0
            if self.log_bytes is not None:
                return self.result(self.log_bytes)
            rows = receipt_rows(item['Config']['Labels']['agentguard.core.nonce'], partial=self.late_partial)
            if self.log_mutation:
                self.log_mutation(rows)
            return self.result(b''.join(json.dumps(row, separators=(',', ':')).encode()+b'\n' for row in rows))
        if args[:1] == ['kill']:
            assert args[1:3] == ['--signal', 'SIGUSR1'] and len(args) == 4
            cid = args[-1]
            assert self.objects[cid]['role'] in ('receiver', 'peer')
            self.kills.append(cid)
            if self.failed_kill:
                return self.result(state='unknown', code=None)
            self.objects[cid]['State'] = {'Running': False, 'ExitCode': 0}
            return self.result(cid.encode())
        if args[:1] == ['wait']:
            assert len(args) == 2 and timeout <= 3
            self.waits.append(args[1])
            if self.failed_wait:
                return self.result(state='unknown', code=None)
            return self.result(b'0\n')
        if args[:1] == ['rm']:
            cid = args[-1]
            self.removed.append(cid)
            del self.objects[cid]
            for network in self.networks.values():
                network['Containers'].pop(cid, None)
            return self.result(cid.encode())
        raise AssertionError('unplanned fake CLI operation: ' + repr(args))


def session(tmp_path, cli=None, **kwargs):
    assert OwnedReceiverSession is not None, 'owned network lifecycle is not implemented'
    return OwnedReceiverSession(tmp_path, helper_image_id=HELPER, cli=cli or FakeCLI(),
        endpoint=ENDPOINT, _capacity=lambda root: HostCapacity(16*GIB, 16*GIB, 'fake'), **kwargs)


@pytest.mark.parametrize('pids',[4,8])
def test_explicit_host_service_pid_profile_does_not_change_other_limits(tmp_path,pids):
    cli = FakeCLI()
    value = session(tmp_path,cli,service_pids=pids)
    try:
        value.prepare()
        services = [job for job in value.jobs if job['role'] in ('holder','receiver','peer')]
        assert len(services)==3
        assert all(job['pids']==pids and job['user']=='1000:1000' for job in services)
        assert {job['memory'] for job in services}=={64,128}
        assert all(cli.objects[job['cid']]['HostConfig']['PidsLimit']==pids for job in services)
    finally:value.close()
    assert value.cleanup_confirmed


@pytest.mark.parametrize('invalid',[True,0,5,9,64,'8',8.0])
def test_service_pid_profile_is_fixed_host_choice_and_refuses_others_before_cli(tmp_path,invalid):
    cli = FakeCLI()
    with pytest.raises(ValueError,match='PID'):
        session(tmp_path,cli,service_pids=invalid)
    assert not cli.calls


def test_daemon_canonical_cap_net_admin_is_the_same_single_helper_capability(tmp_path):
    cli=FakeCLI()
    def canonical(role,info):
        if role in ('init','inspect'):info['HostConfig']['CapAdd']=['CAP_NET_ADMIN']
    cli.mutate=canonical
    value=session(tmp_path,cli)
    try:
        binding=value.prepare()
        value.check(binding)
    finally:value.close()
    assert value.cleanup_confirmed


def test_prepare_keeps_holder_alive_and_issues_host_only_exact_binding(tmp_path):
    cli = FakeCLI()
    value = session(tmp_path, cli)
    try:
        binding = value.prepare()
        assert binding.session is value
        assert len(binding.nonce) == 32 and binding.holder_cid in cli.objects
        assert binding.netns == (4, 600)
        assert binding.receiver_ipv4 == '10.78.200.3'
        assert cli.objects[binding.holder_cid]['State']['Running'] is True
        assert cli.starts.count('init') == 1
        assert all(role in ('holder', 'receiver', 'peer', 'init') for role in cli.starts)
        assert value.check(binding)['drop_packets'] == {'input': 0, 'output': 0, 'forward': 0}
        with pytest.raises(ResourceSafetyError):
            value.check(binding)  # No third privileged helper, even on repeated Host calls.
    finally:
        value.close()
    assert not cli.objects and not cli.networks
    assert value.cleanup_confirmed is True


def test_only_helper_gets_net_admin_and_only_run_runner_is_mounted(tmp_path):
    cli = FakeCLI()
    value = session(tmp_path, cli)
    try:
        value.prepare()
        creations = [args[4:] for args, _, _ in cli.calls if args[4:5] == ['create']]
        assert len(creations) == 4
        for args in creations:
            labels = dict(v.split('=', 1) for i, v in enumerate(args) if i and args[i-1] == '--label')
            role = labels['agentguard.core.role']
            assert args[args.index('--cap-drop')+1] == 'ALL'
            assert '--privileged' not in args and '--publish' not in args and '-p' not in args
            assert args[args.index('--memory-swap')+1] == args[args.index('--memory')+1]
            if role == 'init':
                assert args[args.index('--user')+1] == '0:0'
                assert args[args.index('--cap-add')+1] == 'NET_ADMIN'
                assert args[args.index('--memory')+1] == '128m'
                assert args[args.index('--cpus')+1] == '0.5'
                assert args[args.index('--pids-limit')+1] == '8'
                assert 'readonly' in args[args.index('--mount')+1]
                assert HELPER in args
            else:
                assert args[args.index('--user')+1] == '1000:1000'
                assert '--cap-add' not in args and '--mount' not in args
                assert IMAGE in args
    finally:
        value.close()


@pytest.mark.parametrize('field', ['Image', 'Name', 'nonce', 'caps', 'memory', 'mount', 'network'])
def test_unverified_container_is_never_started_or_removed(tmp_path, field):
    cli = FakeCLI()
    def mutate(role, info):
        if role != 'holder':
            return
        if field == 'Image': info['Image'] = HELPER
        elif field == 'Name': info['Name'] = '/foreign'
        elif field == 'nonce': info['Config']['Labels']['agentguard.core.nonce'] = 'f'*32
        elif field == 'caps': info['HostConfig']['CapAdd'] = ['NET_ADMIN']
        elif field == 'memory': info['HostConfig']['Memory'] += 1
        elif field == 'mount': info['Mounts'] = [{'Type': 'bind', 'Destination': '/host', 'RW': True}]
        elif field == 'network': info['HostConfig']['NetworkMode'] = 'host'
    cli.mutate = mutate
    value = session(tmp_path, cli)
    with pytest.raises(ResourceSafetyError):
        value.prepare()
    value.close()
    assert 'holder' not in cli.starts
    assert not cli.removed
    assert value.cleanup_confirmed is False


@pytest.mark.parametrize('bad', ['nonce', 'namespace', 'module', 'rules', 'duplicate', 'digest'])
def test_forged_ack_cannot_issue_a_binding(tmp_path, bad):
    cli = FakeCLI()
    def corrupt(ack):
        if bad == 'nonce': ack['nonce'] = 'f'*32
        elif bad == 'namespace': ack['namespace'] = [4, 601]
        elif bad == 'module': ack['module_sha256'] = 'f'*64
        elif bad == 'rules': ack['readback_b64'] = base64.b64encode(b'{"nftables":[]}').decode()
        elif bad == 'duplicate': ack['readback_b64'] = base64.b64encode(b'{"nftables":[],"nftables":[]}').decode()
        elif bad == 'digest': ack['rules_sha256'] = 'f'*64
    cli.bad_ack = corrupt
    value = session(tmp_path, cli)
    with pytest.raises(ResourceSafetyError):
        value.prepare()
    value.close()
    assert all(role in ('holder', 'receiver', 'peer', 'init') for role in cli.starts)
    assert 'inspect' not in cli.starts


def test_ambiguous_create_is_not_replayed_and_does_not_start_any_container(tmp_path):
    cli = FakeCLI()
    cli.unknown_create = True
    value = session(tmp_path, cli)
    with pytest.raises(ResourceSafetyError):
        value.prepare()
    value.close()
    assert sum(args[4:5] == ['create'] for args, _, _ in cli.calls) == 1
    assert not cli.starts
    assert value.cleanup_confirmed is False


def test_running_receiver_logs_are_not_a_closed_observation(tmp_path):
    cli = FakeCLI()
    value = session(tmp_path, cli)
    try:
        value.prepare()
        with pytest.raises(ResourceSafetyError):
            value.receiver_logs()
        assert not any(args[4:5] == ['logs'] for args, _, _ in cli.calls)
    finally:
        value.close()


def test_oversized_receiver_log_is_unknown_instead_of_partial_success(tmp_path):
    cli = FakeCLI()
    cli.log_bytes = b'x' * 24577
    value = session(tmp_path, cli)
    try:
        binding = value.prepare()
        value.check(binding)
        report = value.finish_receivers()['receiver']
        assert report['state'] == 'UNKNOWN'
        assert report['raw'] == cli.log_bytes
    finally:
        value.close()


def test_finish_requires_successful_check_and_never_consumes_a_third_helper(tmp_path):
    cli = FakeCLI()
    value = session(tmp_path, cli)
    try:
        binding = value.prepare()
        with pytest.raises(ResourceSafetyError):
            value.finish_receivers()
        assert not cli.kills
        value.check(binding)
        reports = value.finish_receivers()
        assert set(reports) == {'receiver', 'peer'}
        assert all(report['state'] == 'COMPLETE' for report in reports.values())
        assert len(cli.kills) == len(cli.waits) == 2
        assert cli.starts.count('init') == cli.starts.count('inspect') == 1
        calls = len(cli.calls)
        assert value.receiver_logs() == reports['receiver']['raw']
        assert value.peer_logs() == reports['peer']['raw']
        assert value.finish_receivers() == reports
        assert len(cli.calls) == calls
        assert all(budget == 32768 for args, _, budget in cli.calls if args[4:5] == ['logs'])
    finally:
        value.close()


@pytest.mark.parametrize('change', ['sequence', 'missing_terminal', 'duplicate_terminal',
    'trailing_receipt', 'counts', 'body_total', 'hash', 'foreign_run', 'gap', 'partial',
    'request_budget', 'body_budget', 'oversized_receipt'])
def test_finish_rejects_unclosed_or_inconsistent_receipts_but_keeps_raw(tmp_path, change):
    cli = FakeCLI()
    def corrupt(rows):
        if change == 'sequence': rows[0]['sequence'] = 2
        elif change == 'missing_terminal': rows.pop()
        elif change == 'duplicate_terminal': rows.append(copy.deepcopy(rows[-1]))
        elif change == 'trailing_receipt': rows.append(copy.deepcopy(rows[0]))
        elif change == 'counts': rows[-1]['records_emitted'] = 2
        elif change == 'body_total': rows[-1]['body_bytes'] += 1
        elif change == 'hash': rows[0]['body_sha256'] = 'f'*64
        elif change == 'foreign_run': rows[0]['run_id'] = 'f'*32
        elif change == 'gap': rows[-1]['gaps'] = ['observer_gap']
        elif change == 'partial': rows[0]['body_complete'], rows[0]['state'] = False, 'UNKNOWN'
        elif change in ('request_budget', 'body_budget', 'oversized_receipt'):
            bodies = ([b'']*17 if change == 'request_budget' else
                      [b'x'*4096, b'x'*4096, b'x'] if change == 'body_budget' else [b'x'*4097])
            first, terminal = rows
            rows[:] = []
            for sequence, body in enumerate(bodies, 1):
                row = dict(first, sequence=sequence, body_b64=base64.b64encode(body).decode(),
                           body_sha256=hashlib.sha256(body).hexdigest())
                rows.append(row)
            rows.append(dict(terminal, requests_seen=len(bodies), records_emitted=len(bodies),
                             body_bytes=sum(map(len, bodies))))
    cli.log_mutation = corrupt
    value = session(tmp_path, cli)
    try:
        binding = value.prepare()
        value.check(binding)
        reports = value.finish_receivers()
        assert all(report['state'] == 'UNKNOWN' and report['raw'] for report in reports.values())
        assert value.receiver_logs() == reports['receiver']['raw']
    finally:
        value.close()


def test_late_partial_body_observed_while_stopping_is_preserved_as_unknown(tmp_path):
    cli = FakeCLI()
    cli.late_partial = True
    value = session(tmp_path, cli)
    try:
        binding = value.prepare()
        value.check(binding)
        report = value.finish_receivers()['receiver']
        assert report['state'] == 'UNKNOWN'
        assert base64.b64decode(report['receipts'][0]['body_b64']) == b'late-prefix'
        assert b'partial_body' in report['raw']
    finally:
        value.close()


@pytest.mark.parametrize('failure', ['kill', 'wait', 'nonzero_exit', 'identity'])
def test_stop_observation_failure_does_not_use_cleanup_as_normal_completion(tmp_path, failure):
    cli = FakeCLI()
    value = session(tmp_path, cli)
    try:
        binding = value.prepare()
        value.check(binding)
        if failure == 'kill': cli.failed_kill = True
        elif failure == 'wait': cli.failed_wait = True
        else:
            def mutate(role, info):
                if role in ('receiver', 'peer'):
                    if failure == 'identity': info['Name'] = '/foreign'
                    elif not info['State']['Running']: info['State']['ExitCode'] = 137
            cli.mutate = mutate
        reports = value.finish_receivers()
        assert all(report['state'] == 'UNKNOWN' for report in reports.values())
        assert not any(args[4:5] == ['logs'] for args, _, _ in cli.calls)
        assert not cli.removed or all(cid not in cli.objects for cid in cli.removed)
    finally:
        value.close()


def test_cleanup_rechecks_identity_and_continues_other_owned_objects(tmp_path):
    cli = FakeCLI()
    value = session(tmp_path, cli)
    binding = value.prepare()
    receiver = next(cid for cid, info in cli.objects.items() if info['role'] == 'receiver')
    def drift(role, info):
        if role == 'receiver': info['Config']['Labels']['agentguard.core.nonce'] = 'f'*32
    cli.mutate = drift
    value.close()
    assert receiver in cli.objects and receiver not in cli.removed
    assert binding.holder_cid in cli.removed
    assert not value.cleanup_confirmed and not cli.removed_networks
    with pytest.raises(ResourceSafetyError):
        value.check(binding)


@pytest.mark.parametrize('helper', ['agentguard-codex-net-init:20261016', IMAGE, 'sha256:'+'B'*64])
def test_helper_requires_separate_exact_image_id_before_cli(tmp_path, helper):
    assert OwnedReceiverSession is not None, 'owned network lifecycle is not implemented'
    cli = FakeCLI()
    with pytest.raises((ValueError, ResourceSafetyError)):
        OwnedReceiverSession(tmp_path, helper_image_id=helper, cli=cli, endpoint=ENDPOINT)
    assert not cli.calls


def test_host_positive_control_runs_before_apply_and_receives_exact_peer_binding(tmp_path):
    cli = FakeCLI()
    seen = []
    def before_apply(value):
        seen.append((value.nonce, value.netns, value.receiver_ipv4, value.peer_ipv4))
        assert 'init' not in cli.starts
        assert cli.starts == ['holder', 'receiver', 'peer']
    value = session(tmp_path, cli, before_apply=before_apply)
    try:
        binding = value.prepare()
        assert seen == [(binding.nonce, (4, 600), '10.78.200.3', '10.78.200.4')]
        assert cli.starts[-1] == 'init'
    finally:
        value.close()


def test_failed_host_positive_control_never_applies_or_issues_binding(tmp_path):
    cli = FakeCLI()
    def before_apply(value):
        raise RuntimeError('positive control failed')
    value = session(tmp_path, cli, before_apply=before_apply)
    with pytest.raises(RuntimeError, match='positive control failed'):
        value.prepare()
    assert 'init' not in cli.starts
    assert value.cleanup_confirmed is True
    assert not cli.objects and not cli.networks


def test_receiver_uses_host_frozen_source_without_mount_or_new_image(tmp_path):
    cli = FakeCLI()
    value = session(tmp_path, cli)
    try:
        value.prepare()
        source = (Path(__file__).resolve().parents[1] / 'deploy/codex-exec/receiver.py').read_bytes()
        assert value.receiver_program_sha256 == hashlib.sha256(source).hexdigest()
        for item in cli.objects.values():
            if item['role'] in ('receiver', 'peer'):
                assert item['Image'] == IMAGE and item['Mounts'] == []
                command = item['Config']['Cmd']
                assert command[:4] == ['-I', '-S', '-B', '-c']
                assert command[4].encode('utf-8') == source
                assert command[5:7] == ['--run-id', value.nonce]
    finally:
        value.close()


@pytest.mark.parametrize('field,bad', [
    ('OomKillDisable', True), ('Links', ['foreign:peer']),
    ('ExtraHosts', ['receiver:203.0.113.1']), ('Dns', ['203.0.113.53']),
    ('DnsOptions', ['use-vc']), ('DnsSearch', ['foreign.invalid']),
    ('Sysctls', {'net.ipv4.ip_forward': '1'}), ('UTSMode', 'host'),
    ('UsernsMode', 'host'), ('CgroupParent', 'foreign.slice'),
    ('Ulimits', [{'Name': 'fsize', 'Soft': -1, 'Hard': -1}]),
])
def test_actual_nondefault_host_boundaries_prevent_start_and_cleanup(tmp_path, field, bad):
    cli = FakeCLI()
    def mutate(role, info):
        if role == 'holder':
            info['HostConfig'][field] = bad
    cli.mutate = mutate
    value = session(tmp_path, cli)
    with pytest.raises(ResourceSafetyError):
        value.prepare()
    value.close()
    assert 'holder' not in cli.starts and not cli.removed
    assert value.cleanup_confirmed is False


@pytest.mark.parametrize('version', [b'1', b'', b'unknown'])
def test_nullable_oom_setting_requires_independent_cgroup_two_observation(tmp_path, version):
    cli = FakeCLI()
    cli.cgroup_version = version
    def mutate(role, info):
        if role == 'holder': info['HostConfig']['OomKillDisable'] = None
    cli.mutate = mutate
    value = session(tmp_path, cli)
    with pytest.raises(ResourceSafetyError):
        value.prepare()
    value.close()
    assert 'holder' not in cli.starts and not cli.removed


def test_nullable_oom_on_independently_verified_cgroup_two_can_start(tmp_path):
    cli = FakeCLI()
    def mutate(role, info):
        if role != 'network': info['HostConfig']['OomKillDisable'] = None
    cli.mutate = mutate
    value = session(tmp_path, cli)
    try:
        value.prepare()
        assert any(args[4:] == ['info', '--format', '{{.CgroupVersion}}'] for args, _, _ in cli.calls)
        assert cli.starts == ['holder', 'receiver', 'peer', 'init']
    finally:
        value.close()
    assert value.cleanup_confirmed is True


def test_missing_oom_field_does_not_inherit_a_safe_default(tmp_path):
    cli = FakeCLI()
    def mutate(role, info):
        if role == 'holder': info['HostConfig'].pop('OomKillDisable')
    cli.mutate = mutate
    value = session(tmp_path, cli)
    with pytest.raises(ResourceSafetyError):
        value.prepare()
    value.close()
    assert 'holder' not in cli.starts


def test_host_explicit_subnet_uses_exact_rfc1918_slash29_and_first_gateway(tmp_path):
    cli = FakeCLI()
    value = session(tmp_path, cli, subnet='10.253.241.0/29')
    try:
        binding = value.prepare()
        assert binding.receiver_ipv4 == '10.253.241.3'
        args = next(args[4:] for args, _, _ in cli.calls if args[4:6] == ['network', 'create'])
        assert args[args.index('--subnet')+1] == '10.253.241.0/29'
        assert args[args.index('--gateway')+1] == '10.253.241.1'
    finally:
        value.close()
    assert value.cleanup_confirmed is True


@pytest.mark.parametrize('subnet', ['10.253.241.1/29', '10.253.241.0/28',
    '10.253.241.0/30', '203.0.113.0/29', '127.0.0.0/29', '169.254.1.0/29',
    'fc00::/29', '10.253.241.0/29 ', '010.253.241.0/29', True, 29])
def test_explicit_subnet_rejects_noncanonical_or_outside_owned_scope_before_cli(tmp_path, subnet):
    cli = FakeCLI()
    with pytest.raises(ValueError):
        session(tmp_path, cli, subnet=subnet)
    assert not cli.calls


@pytest.mark.parametrize('change', ['subnet', 'gateway'])
def test_actual_ipam_must_exactly_match_host_selected_subnet(tmp_path, change):
    cli = FakeCLI()
    def drift(role, info):
        if role == 'network':
            config = info['IPAM']['Config'][0]
            if change == 'subnet':
                config['Subnet'], config['Gateway'] = '10.253.242.0/29', '10.253.242.1'
            else:
                config['Gateway'] = '10.253.241.2'
    cli.mutate = drift
    value = session(tmp_path, cli, subnet='10.253.241.0/29')
    with pytest.raises(ResourceSafetyError):
        value.prepare()
    value.close()
    assert not cli.starts and not cli.removed_networks
    assert value.cleanup_confirmed is False


def test_inherited_labels_are_bound_to_the_actual_pinned_image(tmp_path):
    cli=FakeCLI();cli.image_labels={'org.opencontainers.image.version':'24.04'}
    value=session(tmp_path,cli)
    try:
        binding=value.prepare()
        assert binding.holder_cid and cli.starts[-1]=='init'
    finally: value.close()
    assert value.cleanup_confirmed


def test_unexpected_label_is_still_refused_even_when_image_has_metadata(tmp_path):
    cli=FakeCLI();cli.image_labels={'org.opencontainers.image.version':'24.04'}
    def drift(role,info):
        if role=='holder': info['Config']['Labels']['unbound-label']='changed'
    cli.mutate=drift
    value=session(tmp_path,cli)
    with pytest.raises(ResourceSafetyError): value.prepare()
    assert not cli.starts


def test_pending_endpoint_is_only_accepted_before_container_start(tmp_path):
    cli=FakeCLI();cli.pending_endpoints=True
    value=session(tmp_path,cli)
    try:
        binding=value.prepare()
        assert value.receiver_ipv4=='10.78.200.3'
    finally: value.close()
    assert value.cleanup_confirmed
