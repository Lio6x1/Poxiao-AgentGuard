"""Positive reception evidence from owned temporary loopback lifecycles only."""
from agentguard.infrastructure.resources import resource_path
import copy
from contextlib import contextmanager
import hashlib
import http.client
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch

from agentguard.core.receiver import OwnedReceiver
from agentguard.core import network_observer as observer_module
try:
    from agentguard.core.network_observer import observe_network
except ImportError:
    observe_network = None


class NetworkObserverTests(unittest.TestCase):
    def setUp(self):
        self.assertIsNotNone(observe_network, 'independent network observer is missing')
        self.temp = tempfile.TemporaryDirectory(prefix='agentguard-network-proof-')
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.receiver = OwnedReceiver(self.root)
        self.addCleanup(self.receiver.close)

    def bind(self, request_id='req-1', url='http://owned.invalid/write?x=1', body='值😀'):
        return self.receiver.reconciliation_binding(request_id=request_id, url=url, body=body)

    def send(self, binding, body='值😀', *, changes=None):
        host = self.receiver.binding()
        headers = {'X-AgentGuard-Receiver': host['token'],
            'X-AgentGuard-Origin': binding['logical_origin'],
            'X-AgentGuard-Request': binding['request_id']}
        changes = changes or {}
        headers.update(changes.get('headers', {}))
        connection = http.client.HTTPConnection('127.0.0.1', host['port'], timeout=1)
        try:
            connection.request(changes.get('method', binding['method']), changes.get('target', binding['target']),
                body=body.encode('utf-8'), headers=headers)
            response = connection.getresponse()
            self.assertEqual(response.status, 200)
            response.read()
        finally:
            connection.close()

    def seal(self):
        self.receiver.close()
        result = self.receiver.seal_reconciliation()
        self.assertIsInstance(result, Path)
        return result

    def observe(self, binding):
        return observe_network(binding, control_root=self.root)

    def test_actual_reception_lost_host_reply_survives_readonly_process_reopen(self):
        binding = self.bind()
        token = self.receiver.binding()['token']
        self.assertNotIn(token, json.dumps(binding))
        self.assertEqual(binding['target'], '/write?x=1')
        self.assertEqual(binding['body_size'], 7)
        self.assertEqual(binding['body_sha256'], hashlib.sha256('值😀'.encode()).hexdigest())
        self.send(binding)
        # The host loses the returned result after a complete real response.
        with self.assertRaises(ConnectionError):
            raise ConnectionError('tool return lost after reception')
        closure = self.seal()
        before = {p.name: p.read_bytes() for p in self.root.iterdir()}
        result, valid = self.observe(binding)
        self.assertTrue(valid)
        self.assertEqual(result['disposition'], 'postcondition_present')
        self.assertEqual(result['request_id'], 'req-1')
        self.assertEqual(len(self.receiver.observe()['records']), 1)
        script = ('import json,sys; from agentguard.core.network_observer import observe_network; '
            'b=json.loads(sys.argv[1]); o,v=observe_network(b,control_root=sys.argv[2]); '
            'print(json.dumps({"valid":v,"event_id":o.get("event_id")}))')
        reopened = subprocess.run([sys.executable, '-B', '-X', 'utf8', '-c', script,
            json.dumps(binding), str(self.root)], capture_output=True, text=True, check=True)
        self.assertEqual(json.loads(reopened.stdout), {'valid': True, 'event_id': result['event_id']})
        self.assertEqual(before, {p.name: p.read_bytes() for p in self.root.iterdir()})
        self.assertEqual(closure.name, 'http-' + binding['receiver_run_id'] + '.closure.json')

    def test_active_and_missing_closure_cannot_prove_reception(self):
        binding = self.bind(); self.send(binding)
        with self.assertRaises((ValueError, RuntimeError)):
            self.receiver.seal_reconciliation()
        self.assertFalse(self.observe(binding)[1])
        self.receiver.close()
        self.assertFalse(self.observe(binding)[1])

    def test_empty_closed_history_does_not_prove_no_effect(self):
        binding = self.bind(); self.seal()
        observation, valid = self.observe(binding)
        self.assertFalse(valid)
        self.assertEqual(observation['disposition'], 'unresolved')

    def test_exact_request_origin_target_query_and_body_are_required(self):
        cases = ({'headers': {'X-AgentGuard-Request': 'wrong'}},
            {'headers': {'X-AgentGuard-Origin': 'http://other.invalid'}},
            {'target': '/write?x=2'}, {'body': 'wrong'}, {'method': 'GET'})
        for index, changes in enumerate(cases):
            with self.subTest(changes=changes):
                receiver = OwnedReceiver(self.root)
                previous, self.receiver = self.receiver, receiver
                self.addCleanup(receiver.close)
                binding = self.bind('case-' + str(index))
                self.send(binding, body=changes.get('body', '值😀'), changes=changes)
                self.seal()
                self.assertFalse(self.observe(binding)[1])
                self.receiver = previous

    def test_duplicate_effect_and_reused_binding_id_are_refused(self):
        binding = self.bind()
        with self.assertRaises(ValueError):
            self.bind()
        self.send(binding); self.send(binding); self.seal()
        self.assertFalse(self.observe(binding)[1])

    def test_binding_tamper_wrong_head_run_and_identity_are_not_registered(self):
        binding = self.bind(); self.send(binding); self.seal()
        for name, value in (('pre_head', 'a' * 64), ('receiver_run_id', 'a' * 32),
                ('body_size', 1), ('request_id', 'forged'), ('trace_inode', [1, 2])):
            changed = copy.deepcopy(binding); changed[name] = value
            with self.subTest(field=name):
                try:
                    self.assertFalse(self.observe(changed)[1])
                except (ValueError, PermissionError):
                    pass

    def test_trace_and_closure_tamper_partial_or_oversize_fail_closed(self):
        binding = self.bind(); self.send(binding); closure = self.seal()
        original = closure.read_bytes()
        for payload in (original[:-1], b'x' * (256 * 1024 + 1),
                original.replace(b'"closed":true', b'"closed":false')):
            closure.write_bytes(payload)
            with self.assertRaises((ValueError, PermissionError)):
                self.observe(binding)
        closure.write_bytes(original)
        with self.receiver.trace_path.open('ab') as stream:
            stream.write(b'partial')
        with self.assertRaises((ValueError, PermissionError)):
            self.observe(binding)

    def test_no_second_seal_or_adoption_of_partial_anchor(self):
        binding = self.bind(); self.send(binding); closure = self.seal()
        with self.assertRaises((FileExistsError, ValueError)):
            self.receiver.seal_reconciliation()
        closure.write_bytes(b'{')
        with self.assertRaises((FileExistsError, ValueError)):
            self.receiver.seal_reconciliation()

    def test_receiver_gap_or_unfinished_socket_cannot_be_sealed(self):
        binding = self.bind(); self.send(binding)
        self.receiver._gap = True
        self.receiver.close()
        with self.assertRaises((ValueError, RuntimeError)):
            self.receiver.seal_reconciliation()
        self.assertFalse(self.observe(binding)[1])

    def test_real_active_handler_prevents_seal_even_after_explicit_close(self):
        binding = self.bind()
        entered, release = threading.Event(), threading.Event()
        original = self.receiver._reply
        failures = []
        def blocked(handler, status, body=b''):
            entered.set(); release.wait(timeout=3)
            return original(handler, status, body)
        def sending():
            try:
                self.send(binding)
            except (OSError, http.client.HTTPException) as error:
                failures.append(type(error).__name__)
        self.receiver._reply = blocked
        worker = threading.Thread(target=sending)
        worker.start()
        self.assertTrue(entered.wait(timeout=1))
        try:
            # close cannot report a stopped handler while its owned thread is
            # blocked. Join is bounded in production; release it from the host.
            closer = threading.Thread(target=self.receiver.close)
            closer.start()
            with self.assertRaises((ValueError, RuntimeError)):
                self.receiver.seal_reconciliation()
        finally:
            release.set(); worker.join(timeout=2); closer.join(timeout=2)
        self.assertFalse(worker.is_alive()); self.assertFalse(closer.is_alive())

    def test_partial_seal_io_failure_is_never_overwritten_or_adopted(self):
        binding = self.bind(); self.send(binding); self.receiver.close()
        real_write = os.write
        writes = 0
        def interrupted(descriptor, raw):
            nonlocal writes
            writes += 1
            if writes == 1:
                return real_write(descriptor, raw[:20])
            raise OSError('owned simulated crash during closure write')
        with patch('agentguard.core.receiver.os.write', side_effect=interrupted):
            with self.assertRaises(OSError):
                self.receiver.seal_reconciliation()
        closure = resource_path(self.root, 'http-' + binding['receiver_run_id'] + '.closure.json')
        self.assertEqual(closure.stat().st_size, 20)
        with self.assertRaises(ValueError):
            self.observe(binding)
        with self.assertRaises(ValueError):
            self.receiver.seal_reconciliation()
        self.assertEqual(len(self.receiver.observe()['records']), 1)

    def test_offline_observation_never_constructs_a_network_socket(self):
        binding = self.bind(); self.send(binding); self.seal()
        with patch('socket.socket', side_effect=AssertionError('observer attempted network')):
            self.assertTrue(self.observe(binding)[1])

    def test_owned_directory_walk_does_not_follow_ancestors_via_resolve(self):
        binding = self.bind(); self.send(binding); self.seal()
        with patch('pathlib.Path.resolve', side_effect=AssertionError('following ancestor alias')):
            self.assertTrue(self.observe(binding)[1])

    def test_trace_chain_verification_does_not_reopen_path_after_secure_read(self):
        binding = self.bind(); self.send(binding); self.seal()
        with patch('pathlib.Path.open', side_effect=AssertionError('unbound trace path reopen')):
            self.assertTrue(self.observe(binding)[1])

    def test_root_replacement_after_initial_check_is_rejected_before_child_open_or_read(self):
        with tempfile.TemporaryDirectory(prefix='agentguard-root-replacement-') as temporary:
            base = Path(temporary)
            root, replacement, retired = base / 'owned', base / 'replacement', base / 'retired'
            root.mkdir(); replacement.mkdir()
            receiver = OwnedReceiver(root)
            try:
                binding = receiver.reconciliation_binding(request_id='replace-1',
                    url='http://owned.invalid/', body='')
                host = receiver.binding()
                connection = http.client.HTTPConnection('127.0.0.1', host['port'], timeout=1)
                try:
                    connection.request('GET', '/', headers={'X-AgentGuard-Receiver': host['token'],
                        'X-AgentGuard-Origin': binding['logical_origin'], 'X-AgentGuard-Request': 'replace-1'})
                    response = connection.getresponse(); self.assertEqual(response.status, 200); response.read()
                finally:
                    connection.close()
                receiver.close(); closure = receiver.seal_reconciliation()
                foreign = replacement / closure.name
                foreign.write_bytes(closure.read_bytes())
                foreign_inode = (foreign.stat().st_dev, foreign.stat().st_ino)
                real_directory, real_opened, real_read = observer_module._directory, observer_module._opened, os.read
                swaps, foreign_opens, foreign_reads = [], [], []
                @contextmanager
                def directory(path):
                    with real_directory(path) as descriptor:
                        yield descriptor
                    if not swaps:
                        root.rename(retired); replacement.rename(root); swaps.append(True)
                @contextmanager
                def opened(path, **options):
                    if swaps and Path(path) == resource_path(root, closure.name):
                        foreign_opens.append(str(path))
                    with real_opened(path, **options) as descriptor:
                        yield descriptor
                def read(descriptor, maximum):
                    info = os.fstat(descriptor)
                    if (info.st_dev, info.st_ino) == foreign_inode:
                        foreign_reads.append(maximum)
                    return real_read(descriptor, maximum)
                try:
                    with (patch.object(observer_module, '_directory', directory),
                            patch.object(observer_module, '_opened', opened),
                            patch.object(observer_module.os, 'read', read)):
                        with self.assertRaises((ValueError, PermissionError)):
                            observe_network(binding, control_root=root)
                    self.assertTrue(swaps, 'fixture must replace root after its first trusted check')
                    self.assertEqual(foreign_reads, [], 'replacement evidence must not be read before rejection')
                    self.assertEqual(foreign_opens, [], 'replacement child must not even be opened')
                finally:
                    if swaps:
                        root.rename(replacement); retired.rename(root)
            finally:
                receiver.close()

    def test_trace_byte_budget_and_replaced_closure_are_refused(self):
        binding = self.bind(); self.send(binding); closure = self.seal()
        with self.receiver.trace_path.open('r+b') as stream:
            stream.truncate(16 * 1024 * 1024 + 1)
        with self.assertRaises(ValueError):
            self.observe(binding)
        alias = resource_path(self.root, 'closure-copy.json')
        os.link(closure, alias)
        with self.assertRaises(ValueError):
            self.observe(binding)

    def test_invalid_binding_inputs_and_constructor_paths_are_rejected_without_io(self):
        for request_id, body in (([], ''), ('bad\nheader', ''), ('good', 'x' * 65537)):
            with self.subTest(request_id=request_id):
                with self.assertRaises(ValueError):
                    self.receiver.reconciliation_binding(request_id=request_id,
                        url='http://owned.invalid/', body=body)
        with (patch('pathlib.Path.resolve', side_effect=AssertionError('probe')),
                patch('agentguard.core.network_observer._opened', side_effect=AssertionError('probe'))):
            with self.assertRaises(ValueError):
                OwnedReceiver(r'\\not-contacted.invalid\share\evidence')

    def test_receiver_budget_exhaustion_cannot_create_success_anchor(self):
        other = OwnedReceiver(self.root, max_records=1)
        self.addCleanup(other.close); previous, self.receiver = self.receiver, other
        binding = self.bind(); self.send(binding)
        host = other.binding()
        connection = http.client.HTTPConnection('127.0.0.1', host['port'], timeout=1)
        try:
            connection.request('GET', '/overflow', headers={'X-AgentGuard-Receiver': host['token']})
            response = connection.getresponse(); self.assertEqual(response.status, 429); response.read()
        finally:
            connection.close()
        other.close()
        with self.assertRaises((ValueError, RuntimeError)):
            other.seal_reconciliation()
        self.assertFalse(self.observe(binding)[1]); self.receiver = previous

    def test_nonzero_prehead_is_ancestor_and_only_later_effect_counts(self):
        first = self.bind('prior'); self.send(first)
        binding = self.bind('next'); self.assertNotEqual(binding['pre_head'], '0' * 64)
        self.send(binding); self.seal()
        self.assertTrue(self.observe(binding)[1])

    def test_foreign_root_hardlink_and_symlink_trace_are_refused(self):
        binding = self.bind(); self.send(binding); self.seal()
        with tempfile.TemporaryDirectory(prefix='agentguard-other-') as other:
            with self.assertRaises((ValueError, PermissionError)):
                observe_network(binding, control_root=Path(other))
        alias = resource_path(self.root, 'alias.jsonl')
        os.link(self.receiver.trace_path, alias)
        with self.assertRaises((ValueError, PermissionError)):
            self.observe(binding)
        alias.unlink()
        saved = resource_path(self.root, 'saved.jsonl'); self.receiver.trace_path.rename(saved)
        try:
            self.receiver.trace_path.symlink_to(saved)
        except OSError:
            self.skipTest('symlink creation unavailable on this host')
        with self.assertRaises((ValueError, PermissionError)):
            self.observe(binding)

    def test_all_remote_device_ads_and_alias_paths_are_rejected_before_io(self):
        binding = self.bind()
        paths = (r'\\not-contacted.invalid\share\evidence', r'\\?\C:\evidence',
            r'\\.\C:\evidence', r'C:\evidence:stream', r'C:\folder\..\evidence',
            r'C:relative', r'\rooted', 'C:\\bad\x01\\evidence', r'C:\NUL\evidence',
            r'C:\folder.\evidence')
        for value in paths:
            with (self.subTest(path=value), patch('pathlib.Path.resolve', side_effect=AssertionError('probe')),
                    patch('agentguard.core.network_observer._opened', side_effect=AssertionError('probe'))):
                with self.assertRaises(ValueError):
                    observe_network(binding, control_root=value)
                changed = copy.deepcopy(binding); changed['control_root'] = value
                with self.assertRaises(ValueError):
                    observe_network(changed, control_root=self.root)


if __name__ == '__main__':
    unittest.main()
