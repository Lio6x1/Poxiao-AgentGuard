"""Permit/lifecycle fault tests. Fake Docker is a protocol fixture only.

These tests start no container or model, and do not prove real Docker effects.
The existing Authority and actual tiny owned profile files are used throughout.
"""
from agentguard.infrastructure.resources import resource_path
import base64
from dataclasses import FrozenInstanceError
import hashlib
import json
from pathlib import Path
import tempfile
import unittest

from agentguard.core import execution
from agentguard.core.authority import Authority, Grant, TaskContract, ToolRequest
from agentguard.core.objects import ObjectRegistry
from agentguard.core.policy import compile_policy
from agentguard.core.provenance import SourceLedger
from agentguard.core.safety import HostCapacity, RunLimits, ResourceSafetyError, GIB

ExecutionLab = getattr(execution, 'ExecutionLab', None)
ExecutionProfile = getattr(execution, 'ExecutionProfile', None)
InputFile = getattr(execution, 'InputFile', None)
IMAGE = 'sha256:' + 'a' * 64
CID = 'b' * 64


class FakeDocker:
    def __init__(self, *, fault=''):
        self.calls, self.fault, self.created, self.removed = [], fault, False, False
        self.info, self.owner_manifest_at_create = None, False

    def run(self, argv, **kwargs):
        while argv[:1] in (['--host'], ['--config']):
            argv = argv[2:]
        self.calls.append(list(argv))
        output, code, state = b'', 0, 'completed'
        if argv[:2] == ['context', 'show']:
            output = b'desktop-linux'
        elif argv[:2] == ['context', 'inspect']:
            output = (b'tcp://remote.invalid:2375' if self.fault == 'remote_engine'
                      else b'npipe:////./pipe/dockerDesktopLinuxEngine')
        elif argv[:2] == ['ps', '-aq']:
            output = (CID.encode() if self.fault == 'stale' or
                      (self.created and not self.removed and 'id=' + CID in argv) else b'')
        elif argv[:2] == ['image', 'inspect']:
            output = IMAGE.encode()
        elif argv[0] == 'create':
            self.created = True
            name = argv[argv.index('--name') + 1]
            labels = dict(arg.split('=', 1) for pos, arg in enumerate(argv)
                          if pos and argv[pos - 1] == '--label')
            mount = argv[argv.index('--mount') + 1]
            source = mount.split('source=', 1)[1].split(',target=', 1)[0]
            ownership = Path(source).parent / (name + '.owner.json')
            if ownership.exists():
                saved = json.loads(ownership.read_text(encoding='utf-8'))
                self.owner_manifest_at_create = (saved['name'] == name and saved['image_id'] == IMAGE
                    and saved['nonce'] == labels['agentguard.core.nonce'])
            self.info = {
                'Id': CID, 'Name': '/' + name, 'Image': IMAGE,
                'Config': {'Labels': labels, 'User': '0:0', 'Entrypoint': ['/usr/bin/python3'],
                    'Cmd': argv[argv.index(IMAGE) + 1:]}, 'State': {'Running': False},
                'HostConfig': {'NetworkMode': 'none', 'Privileged': False,
                    'ReadonlyRootfs': True, 'CapAdd': None, 'CapDrop': ['ALL'],
                    'SecurityOpt': ['no-new-privileges'], 'NanoCpus': 1000000000,
                    'Memory': 512 * 1024**2, 'MemorySwap': 512 * 1024**2,
                    'PidsLimit': 64, 'LogConfig': {'Type': 'none'},
                    'Tmpfs': {'/lab': 'rw,nosuid,nodev,size=32m',
                              '/tmp': 'rw,noexec,nosuid,nodev,size=16m'},
                    'Binds': None, 'Devices': [], 'PidMode': '',
                    'DeviceRequests': None, 'VolumesFrom': None, 'IpcMode': 'private',
                    'CgroupnsMode': 'private', 'OomKillDisable': False,
                    'Ulimits': [{'Name': 'fsize', 'Hard': 2097152, 'Soft': 2097152}],
                    'RestartPolicy': {'Name': 'no'}, 'AutoRemove': False},
                'Mounts': [{'Type': 'bind', 'Source': source, 'Destination': '/runner', 'RW': False}],
            }
            if self.fault == 'unsafe_config':
                self.info['HostConfig']['Privileged'] = True
            if self.fault == 'unsafe_supervisor':
                self.info['Config']['Cmd'] = ['sleep', '100']
            altered = {
                'host_ipc': ('IpcMode', 'host'),
                'host_cgroup': ('CgroupnsMode', 'host'),
                'device_request': ('DeviceRequests', [{'Driver': 'fixture', 'Count': -1}]),
                'extra_volume': ('VolumesFrom', ['unrelated:rw']),
                'unbounded_file': ('Ulimits', []),
                'disabled_oom_kill': ('OomKillDisable', True),
            }
            if self.fault in altered:
                field, value = altered[self.fault]
                self.info['HostConfig'][field] = value
            if self.fault == 'foreign_nonce':
                self.info['Config']['Labels']['agentguard.core.nonce'] = 'foreign'
            output = CID.encode()
            if self.fault == 'lost_create':
                state, output = 'unknown', b''
        elif argv[:2] == ['container', 'inspect']:
            output = json.dumps([self.info]).encode()
        elif argv[0] == 'start':
            self.info['State']['Running'] = True
            output = CID.encode()
        elif argv[0] == 'exec' and '/bin/bash' in argv:
            nonce = argv[argv.index('/runner/history.py') + 2]
            rows = [dict(type='start', version=1, nonce=nonce, observer_pid=10, abi='linux-x86_64'),
                    dict(type='process', seq=1, pid=11, parent=10, kind='root'),
                    dict(type='exit', seq=2, pid=11, returncode=0),
                    dict(type='end', seq=3, nonce=nonce, status='completed', payload_started=True,
                         returncode=0, stdout_b64=base64.b64encode(b'ordinary fixture output').decode(),
                         stderr_b64='', gaps=[], history_complete=False)]
            output = b''.join(json.dumps(row).encode() + b'\n' for row in rows)
            if self.fault == 'lost_exec':
                state, output = 'unknown', output[:output.index(b'{"type": "end"')]
        elif argv[0] == 'exec' and 'observe' in argv:
            body = b'open task result'
            output = json.dumps({'files': [{'path': 'work/result.txt', 'size': len(body),
                'sha256': hashlib.sha256(body).hexdigest(), 'content_b64': base64.b64encode(body).decode(),
                'inode': [2, 3], 'nlink': 1}], 'deleted': [], 'issues': [],
                'quiescent': True, 'history_complete': False}).encode()
        elif argv[0] == 'rm':
            self.removed = self.fault != 'lost_cleanup'
            output = CID.encode()
            if not self.removed:
                state = 'unknown'
        return execution.CLIResult(state, True, code, output, b'', .001,
                                   'fixture response loss' if state == 'unknown' else '')


class ContainerTests(unittest.TestCase):
    def setUp(self):
        if ExecutionLab is None:
            self.fail('permit-driven bounded container lifecycle is not implemented')
        self.temp = tempfile.TemporaryDirectory(prefix='agentguard-v5-container-')
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.business = resource_path(self.root, 'business')
        self.control = resource_path(self.root, 'control')
        self.business.mkdir()
        self.control.mkdir()
        (self.business / 'profile.json').write_text('host-selected immutable profile', encoding='utf-8')
        objects = ObjectRegistry(self.business, owner='team')
        self.resource = objects.resolve('file', 'profile.json')
        ledger = SourceLedger()
        source = ledger.register('write an ordinary result', 'user', 'lab://user')
        grant = Grant('execute', (self.resource.resource_id,), ('build',), ('team',), max_uses=8)
        contract = TaskContract('task', 'main', 'build a task result', 'build', 1, (grant,))
        policy = compile_policy({'version': 1, 'rules': [{'id': 'build',
            'when': {'eq': {'field': 'operation', 'value': 'execute'}}, 'decision': 'allow',
            'risk': 'low', 'reason': 'host explicitly authorizes this execution profile'}]})
        self.authority = Authority(contract, policy, objects, ledger)
        self.source_id = source.source_id
        self.profile = ExecutionProfile(self.resource, (InputFile('README.md', b'ordinary facts'),), ('work',))
        self.capacity = HostCapacity(8 * GIB, 3 * GIB, 'protocol fixture only')

    def lab(self, client, capacity=None):
        return ExecutionLab(self.authority, self.profile, self.control, image_id=IMAGE,
                            cli=client, _capacity=lambda path: capacity or self.capacity)

    def permit(self, command='printf task-result', request_id='r1'):
        request = ToolRequest.make(request_id, 'exec', {'profile': 'profile.json', 'command': command})
        self.assertEqual(self.authority.check(request, (self.source_id,)).state, 'allow')
        return self.authority.reserve(request)

    def test_bound_permit_controls_one_execution_and_open_actual_snapshot_protocol(self):
        client = FakeDocker()
        lab = self.lab(client)
        permit = self.permit()
        result = lab.execute('printf task-result', permit)
        self.assertEqual(result['execution_status'], 'completed')
        self.assertEqual(result['state'], 'unknown')  # Snapshot is not historical completeness.
        self.assertTrue(result['cleanup_confirmed'])
        self.assertEqual(base64.b64decode(result['observation']['files'][0]['content_b64']), b'open task result')
        create = next(call for call in client.calls if call[0] == 'create')
        self.assertTrue(create[create.index('--mount') + 1].endswith(',readonly'))
        payload = [call for call in client.calls if '/bin/bash' in call]
        self.assertEqual(len(payload), 1)
        self.assertEqual(payload[0][payload[0].index('--user') + 1], '1000:1000')
        self.assertEqual(payload[0][-1], 'printf task-result')
        self.assertEqual(next(call for call in client.calls if call[0] == 'rm')[-1], CID)
        before = len(client.calls)
        with self.assertRaises(PermissionError):
            lab.execute('printf task-result', permit)
        self.assertEqual(len(client.calls), before)

    def test_changed_command_never_reaches_docker(self):
        client = FakeDocker()
        with self.assertRaises(PermissionError):
            self.lab(client).execute('different command', self.permit())
        self.assertEqual(client.calls, [])

    def test_inspection_requests_only_noncredential_identity_fields(self):
        client = FakeDocker()
        result = self.lab(client).execute('printf task-result', self.permit())
        inspections = [call for call in client.calls if call[:2] == ['container', 'inspect']]
        self.assertTrue(inspections)
        for call in inspections:
            self.assertIn('--format', call)
            projection = call[call.index('--format') + 1]
            self.assertNotIn('.Config.Env', projection)
            self.assertNotIn('{{json .Config}}', projection)
            self.assertIn('.Config.Labels', projection)
            self.assertIn('.Config.User', projection)
        self.assertTrue(result['cleanup_confirmed'])

    def test_payload_is_launched_through_readonly_bounded_observer(self):
        client = FakeDocker()
        result = self.lab(client).execute('printf task-result', self.permit())
        payload = next(call for call in client.calls if '/bin/bash' in call)
        self.assertIn('/runner/history.py', payload)
        self.assertIn('-I', payload)
        self.assertIn('history', result)
        self.assertFalse(result['history']['history_complete'])

    def test_insufficient_resources_refuse_before_any_docker_mutation(self):
        client = FakeDocker()
        low = HostCapacity(3 * GIB, 3 * GIB, 'fixture low RAM')
        result = self.lab(client, low).execute('printf task-result', self.permit())
        self.assertEqual(result['state'], 'refused')
        self.assertEqual(client.calls, [])

    def test_stale_inventory_is_refused_without_cleaning_another_container(self):
        client = FakeDocker(fault='stale')
        result = self.lab(client).execute('printf task-result', self.permit())
        self.assertEqual(result['state'], 'refused')
        self.assertFalse(any(call[0] in {'create', 'start', 'rm'} for call in client.calls))

    def test_unsafe_created_config_is_never_started_and_exact_owned_object_is_cleaned(self):
        client = FakeDocker(fault='unsafe_config')
        result = self.lab(client).execute('printf task-result', self.permit())
        self.assertEqual(result['state'], 'unknown')
        self.assertFalse(any(call[0] == 'start' for call in client.calls))
        self.assertTrue(result['cleanup_confirmed'])

    def test_foreign_nonce_cannot_authorize_start_or_cleanup(self):
        client = FakeDocker(fault='foreign_nonce')
        result = self.lab(client).execute('printf task-result', self.permit())
        self.assertEqual(result['state'], 'unknown')
        self.assertFalse(result['cleanup_confirmed'])
        self.assertFalse(any(call[0] in {'start', 'rm'} for call in client.calls))

    def test_extra_host_access_or_removed_resource_limits_never_start(self):
        for fault in ('host_ipc', 'host_cgroup', 'device_request', 'extra_volume',
                      'unbounded_file', 'disabled_oom_kill'):
            with self.subTest(fault=fault):
                client = FakeDocker(fault=fault)
                result = self.lab(client).execute('printf task-result', self.permit(request_id=fault))
                self.assertEqual(result['state'], 'unknown')
                self.assertFalse(any(call[0] == 'start' for call in client.calls))
                self.assertTrue(result['cleanup_confirmed'])

    def test_unified_cgroup_null_oom_setting_is_verified_before_payload(self):
        class UnifiedCgroupDocker(FakeDocker):
            def run(client, argv, **kwargs):
                normalized = list(argv)
                while normalized[:1] in (['--host'], ['--config']):
                    normalized = normalized[2:]
                if normalized[:1] == ['info']:
                    client.calls.append(normalized)
                    return execution.CLIResult('completed', True, 0, b'2\n', b'', .001)
                result = super().run(argv, **kwargs)
                if normalized[:1] == ['start']:
                    client.info['HostConfig']['OomKillDisable'] = None
                return result
        client = UnifiedCgroupDocker()
        result = self.lab(client).execute('printf task-result', self.permit())
        self.assertEqual(result['execution_status'], 'completed')
        self.assertEqual(result['state'], 'unknown')
        self.assertEqual(result['cgroup_version'], '2')
        self.assertTrue(result['cleanup_confirmed'])
        self.assertEqual(sum('/bin/bash' in call for call in client.calls), 1)
        self.assertLess(next(i for i, call in enumerate(client.calls) if call[0] == 'info'),
                        next(i for i, call in enumerate(client.calls) if '/bin/bash' in call))

    def test_null_or_missing_oom_without_verified_unified_cgroup_never_reaches_payload(self):
        for version, missing in (('1', False), ('', False), ('2', True)):
            with self.subTest(version=version, missing=missing):
                class InvalidDocker(FakeDocker):
                    def run(client, argv, **kwargs):
                        normalized = list(argv)
                        while normalized[:1] in (['--host'], ['--config']):
                            normalized = normalized[2:]
                        if normalized[:1] == ['info']:
                            client.calls.append(normalized)
                            return execution.CLIResult('completed', True, 0, version.encode(), b'', .001)
                        result = super().run(argv, **kwargs)
                        if normalized[:1] == ['start']:
                            if missing:
                                del client.info['HostConfig']['OomKillDisable']
                            else:
                                client.info['HostConfig']['OomKillDisable'] = None
                        return result
                client = InvalidDocker()
                result = self.lab(client).execute('printf task-result', self.permit(request_id='null-' + version + str(missing)))
                self.assertEqual(result['state'], 'unknown')
                self.assertFalse(any('/bin/bash' in call for call in client.calls))
                self.assertTrue(result['cleanup_confirmed'])

    def test_lost_create_or_exec_response_is_not_retried(self):
        for fault in ('lost_create', 'lost_exec'):
            with self.subTest(fault=fault):
                client = FakeDocker(fault=fault)
                result = self.lab(client).execute('printf task-result', self.permit(request_id=fault))
                self.assertEqual(result['state'], 'unknown')
                self.assertTrue(result['cleanup_confirmed'])
                self.assertEqual(sum(call[0] == 'create' for call in client.calls), 1)
                self.assertLessEqual(sum('/bin/bash' in call for call in client.calls), 1)

    def test_unconfirmed_cleanup_remains_unknown(self):
        client = FakeDocker(fault='lost_cleanup')
        result = self.lab(client).execute('printf task-result', self.permit())
        self.assertEqual(result['state'], 'unknown')
        self.assertFalse(result['cleanup_confirmed'])

    def test_profile_input_is_immutable_and_cannot_escape_or_exhaust_budgets(self):
        with self.assertRaises(FrozenInstanceError):
            self.profile.files[0].content = b'replaced'
        for path, body in (('.', b'x'), ('../outside', b'x'), ('/etc/config', b'x'), ('a//b', b'x'),
                           ('a\\b', b'x'), ('a', b'x' * 65537)):
            with self.subTest(path=path), self.assertRaises(ValueError):
                InputFile(path, body)
        with self.assertRaises(ValueError):
            ExecutionProfile(self.resource, (InputFile('same', b'a'), InputFile('same', b'b')), ('work',))
        with self.assertRaises(ValueError):
            ExecutionLab(self.authority, self.profile, self.business, image_id=IMAGE,
                         cli=FakeDocker(), _capacity=lambda path: self.capacity)

    def test_supervisor_command_mismatch_is_refused_before_start(self):
        client = FakeDocker(fault='unsafe_supervisor')
        result = self.lab(client).execute('printf task-result', self.permit())
        self.assertEqual(result['state'], 'unknown')
        self.assertFalse(any(call[0] == 'start' for call in client.calls))
        self.assertTrue(result['cleanup_confirmed'])

    def test_owner_manifest_precedes_create_and_audit_stays_outside_mounted_view(self):
        client = FakeDocker()
        result = self.lab(client).execute('printf task-result', self.permit())
        self.assertTrue(client.owner_manifest_at_create)
        name = result['container']['name']
        self.assertFalse((self.control / name / 'host-result.json').exists())
        self.assertTrue((self.control / (name + '.result.json')).is_file())

    def test_remote_docker_endpoint_is_rejected_before_mutation(self):
        client = FakeDocker()
        with self.assertRaises(ResourceSafetyError):
            ExecutionLab(self.authority, self.profile, self.control, image_id=IMAGE,
                         endpoint='tcp://remote.invalid:2375', cli=client,
                         _capacity=lambda path: self.capacity)
        self.assertEqual(client.calls, [])

    def test_native_entry_still_refuses_low_capacity_before_docker(self):
        client = FakeDocker()
        low = HostCapacity(3 * GIB, 3 * GIB, 'fixture low RAM')
        result = self.lab(client, low).execute_native('ordinary native command')
        self.assertEqual(result['state'], 'refused')
        self.assertEqual(client.calls, [])

    def test_capacity_drop_after_create_cleans_owned_object_without_start(self):
        client = FakeDocker()
        values = iter([self.capacity, self.capacity, HostCapacity(3 * GIB, 3 * GIB, 'fixture drop')])
        lab = ExecutionLab(self.authority, self.profile, self.control, image_id=IMAGE,
                           cli=client, _capacity=lambda path: next(values))
        result = lab.execute('printf task-result', self.permit())
        self.assertEqual(result['state'], 'unknown')
        self.assertTrue(result['cleanup_confirmed'])
        self.assertFalse(any(call[0] == 'start' for call in client.calls))


if __name__ == '__main__':
    unittest.main()
