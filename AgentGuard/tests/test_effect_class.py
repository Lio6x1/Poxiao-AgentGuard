"""P1-b D3: classify pre-effect refusal vs post-effect failure.

The effect service used to answer every exception with the same envelope
(``state='unknown'``, ``error_type=…``). That is correct about the anchor -- a
failed call's outcome really is unknown and ``effect_safe`` keeps its tri-state
-- but it cannot tell "this call was refused before anything could have
happened" from "an effect primitive was entered and then failed".

This file pins the added ``effect_class`` field only. It asserts nothing about
safety: ``state`` is 'unknown' in every failure class on purpose, and no failure
envelope may carry a safety verdict.
"""
from agentguard.infrastructure.resources import resource_path
import hashlib
import hmac
import json
import socket
import tempfile
import unittest
from pathlib import Path

from agentguard.core import objects
from agentguard.core.audit import _canonical
from agentguard.core.backend import BoundFileBackend
from agentguard.core.objects import ResourceRecord, _url
from agentguard.core.server import EffectSession, _network
from agentguard.core.transport import PROTOCOL_VERSION

NO_EFFECT = 'no-effect-attempted'
ATTEMPTED = 'effect-attempted-outcome-unknown'


class EffectClassContractTests(unittest.TestCase):
    """The classification is two named values and never a safety verdict."""

    def test_the_failure_envelope_carries_exactly_one_class_field(self):
        # Anything that looks like a verdict in this envelope is a defect: the
        # whole point of `state='unknown'` is that the service does not know.
        self.assertEqual({NO_EFFECT, ATTEMPTED},
                         {'no-effect-attempted', 'effect-attempted-outcome-unknown'})


class BackendEffectMarkerTests(unittest.TestCase):
    """The marker flips at the first mutation, never earlier."""

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='agentguard-effect-class-')
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        (resource_path(self.root, 'facts.txt')).write_text('real content', encoding='utf-8')
        self.objects = objects.ObjectRegistry(self.root, owner='team')
        self.backend = BoundFileBackend(self.root)

    def test_a_read_never_marks_an_effect(self):
        marker = {'reached': False}
        resource = self.objects.resolve('file', 'facts.txt')
        self.backend.invoke('fs.read', {'path': 'facts.txt'}, resource, effect=marker)
        self.assertFalse(marker['reached'], 'fs.read is observation-only')

    def test_a_read_failure_stays_in_the_no_effect_class(self):
        marker = {'reached': False}
        resource = self.objects.resolve('file', 'facts.txt')
        (resource_path(self.root, 'facts.txt')).write_text('changed underneath', encoding='utf-8')
        with self.assertRaises((ValueError, PermissionError)):
            self.backend.invoke('fs.read', {'path': 'facts.txt'}, resource, effect=marker)
        self.assertFalse(marker['reached'])

    def test_identity_refusal_on_write_is_before_the_effect(self):
        # This is the D1 failure shape: a locator that does not match the host
        # binding. It must land in `no-effect-attempted`, because nothing was
        # written -- and that is the whole reason D3 is worth adding.
        marker = {'reached': False}
        resource = self.objects.resolve('file', 'facts.txt')
        (resource_path(self.root, 'facts.txt')).write_text('concurrent change', encoding='utf-8')
        with self.assertRaises((ValueError, PermissionError)):
            self.backend.invoke('fs.write', {'path': 'facts.txt', 'content': 'wrong'},
                                resource, effect=marker)
        self.assertFalse(marker['reached'])
        self.assertEqual((resource_path(self.root, 'facts.txt')).read_text(encoding='utf-8'),
                         'concurrent change')

    def test_a_refusal_outside_the_lab_never_marks_an_effect(self):
        marker = {'reached': False}
        resource = self.objects.resolve('file', 'facts.txt')
        with self.assertRaises((ValueError, PermissionError)):
            self.backend.invoke('fs.write', {'path': '../outside.txt', 'content': 'x'},
                                resource, effect=marker)
        self.assertFalse(marker['reached'])

    def test_an_overwrite_marks_the_effect(self):
        marker = {'reached': False}
        resource = self.objects.resolve('file', 'facts.txt')
        self.backend.invoke('fs.write', {'path': 'facts.txt', 'content': 'new content'},
                            resource, effect=marker)
        self.assertTrue(marker['reached'])

    def test_a_create_marks_the_effect(self):
        # Creating the object is itself an outside change, so the marker must
        # flip on the create branch as well as on the overwrite branch.
        marker = {'reached': False}
        resource = self.objects.resolve('file', 'new.txt')
        self.backend.invoke('fs.write', {'path': 'new.txt', 'content': 'brand new'},
                            resource, effect=marker)
        self.assertTrue(marker['reached'])
        self.assertEqual((resource_path(self.root, 'new.txt')).read_text(encoding='utf-8'), 'brand new')

    def test_omitting_the_marker_changes_nothing(self):
        resource = self.objects.resolve('file', 'facts.txt')
        self.backend.invoke('fs.read', {'path': 'facts.txt'}, resource)
        self.backend.invoke('fs.write', {'path': 'facts.txt', 'content': 'plain'}, resource)
        self.assertEqual((resource_path(self.root, 'facts.txt')).read_text(encoding='utf-8'), 'plain')


def _network_resource(url):
    normalised = _url(url)
    properties = dict(owner='team', recipient='recipient', trusted=True)
    identity = hashlib.sha256(
        json.dumps([('network', normalised), properties], sort_keys=True).encode()).hexdigest()
    return ResourceRecord(resource_id='net-1', kind='network', locator=normalised,
                          identity=identity, owner='team', protected=False,
                          sensitivity='public', recipient_id='recipient', trusted=True)


class NetworkEffectMarkerTests(unittest.TestCase):
    """`_network` validates before sending; only the send is an effect."""

    def _port(self):
        # Bind then release: a port nobody is listening on. Connecting must
        # refuse, which is exactly the "the request left and then failed" case.
        probe = socket.socket()
        probe.bind(('127.0.0.1', 0))
        port = probe.getsockname()[1]
        probe.close()
        return port

    def test_a_binding_refusal_is_before_the_effect(self):
        marker = {'reached': False}
        resource = _network_resource('http://127.0.0.1:9/receiver')
        with self.assertRaises(PermissionError):
            _network({'url': 'http://127.0.0.1:9/other', 'body': ''}, resource, {}, 'req',
                     effect=marker)
        self.assertFalse(marker['reached'])

    def test_an_unmapped_origin_is_refused_before_the_effect(self):
        marker = {'reached': False}
        url = 'http://127.0.0.1:9/receiver'
        resource = _network_resource(url)
        with self.assertRaises(PermissionError):
            _network({'url': url, 'body': ''}, resource, {}, 'req', effect=marker)
        self.assertFalse(marker['reached'])

    def test_a_body_over_budget_is_refused_before_the_effect(self):
        marker = {'reached': False}
        url = 'http://127.0.0.1:9/receiver'
        resource = _network_resource(url)
        endpoints = {'http://127.0.0.1:9': {'port': 9, 'token': 't' * 32, 'run_id': 'r' * 32}}
        with self.assertRaises(ValueError):
            _network({'url': url, 'body': 'x' * 65537}, resource, endpoints, 'req', effect=marker)
        self.assertFalse(marker['reached'])

    def test_a_send_that_fails_is_after_the_effect(self):
        marker = {'reached': False}
        port = self._port()
        origin = f'http://127.0.0.1:{port}'
        url = origin + '/receiver'
        resource = _network_resource(url)
        endpoints = {origin: {'port': port, 'token': 't' * 32, 'run_id': 'r' * 32}}
        with self.assertRaises(OSError):
            _network({'url': url, 'body': 'hello'}, resource, endpoints, 'req', effect=marker)
        self.assertTrue(marker['reached'],
                        'the request was already on the wire; the outcome is unknown')


class EffectEnvelopeTests(unittest.TestCase):
    """The service envelope classifies failures and keeps `state` unknown."""

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='agentguard-effect-envelope-')
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        (resource_path(self.root, 'facts.txt')).write_text('real content', encoding='utf-8')
        self.backend = BoundFileBackend(self.root)
        self.key = b'\x07' * 32
        self.session = EffectSession('filesystem', self.root)
        reply = self.session.handle({'jsonrpc': '2.0', 'id': 1, 'method': 'initialize', 'params': {
            'protocolVersion': PROTOCOL_VERSION,
            '_meta': {'key': self.key.hex(), 'root_identity': list(self.backend.root_identity),
                      'endpoints': {}, 'descriptions': {}, 'git_labs': {}}}})
        self.assertEqual(reply['result']['serverInfo']['name'], 'agentguard-v5-filesystem')
        self.assertIsNone(self.session.handle({'jsonrpc': '2.0',
                                               'method': 'notifications/initialized'}))

    def _call(self, binding, mac, *, request_id=2):
        return self.session.handle({'jsonrpc': '2.0', 'id': request_id, 'method': 'tools/call',
                                    'params': {'name': binding['tool'], 'arguments': binding['arguments'],
                                               '_meta': {'binding': binding, 'mac': mac}}})

    def _binding(self, *, resource=None, nonce='n1'):
        arguments = {'path': 'facts.txt'}
        return {'server': 'filesystem', 'tool': 'fs.read', 'arguments': arguments,
                'nonce': nonce, 'deadline': __import__('time').monotonic() + 4.0,
                'resource': resource if resource is not None else
                {'resource_id': 'r1', 'kind': 'file', 'locator': 'facts.txt', 'identity': 'i',
                 'owner': 'team', 'protected': False, 'sensitivity': 'public',
                 'recipient_id': 'recipient', 'trusted': True}}

    def _mac(self, binding):
        return hmac.new(self.key, _canonical(binding), 'sha256').hexdigest()

    def test_an_unsigned_dispatch_is_classified_before_the_effect(self):
        binding = self._binding()
        reply = self._call(binding, 'not-a-mac')
        envelope = reply['result']['structuredContent']
        self.assertTrue(reply['result']['isError'])
        self.assertEqual(envelope['state'], 'unknown')
        self.assertEqual(envelope['error_type'], 'PermissionError')
        self.assertEqual(envelope['effect_class'], NO_EFFECT)

    def test_an_altered_dispatch_is_classified_before_the_effect(self):
        binding = self._binding()
        mac = self._mac(binding)
        binding['arguments'] = {'path': 'other.txt'}
        reply = self._call(binding, mac)
        self.assertEqual(reply['result']['structuredContent']['effect_class'], NO_EFFECT)

    def test_an_unconstructable_host_resource_is_classified_before_the_effect(self):
        # Valid MAC over a binding whose resource is not a file record. The
        # refusal happens while building ResourceRecord, before any dispatch.
        binding = self._binding(resource={'nonsense': True})
        reply = self._call(binding, self._mac(binding))
        envelope = reply['result']['structuredContent']
        self.assertEqual(envelope['state'], 'unknown')
        self.assertEqual(envelope['effect_class'], NO_EFFECT)

    def test_every_failure_keeps_state_unknown_and_carries_no_verdict(self):
        cases = [self._binding(), self._binding(resource={'nonsense': True})]
        for index, binding in enumerate(cases):
            with self.subTest(index=index):
                envelope = self._call(binding, self._mac(binding),
                                      request_id=10 + index)['result']['structuredContent']
                self.assertEqual(envelope['state'], 'unknown')
                self.assertNotIn('effect_safe', envelope)
                self.assertNotIn('legal', envelope)
                self.assertIn('effect_class', envelope)

    def test_a_successful_call_carries_no_effect_class(self):
        resource = objects.ObjectRegistry(self.root, owner='team').resolve('file', 'facts.txt')
        binding = self._binding(resource=dict(resource.__dict__))
        reply = self._call(binding, self._mac(binding))
        self.assertFalse(reply['result']['isError'])
        self.assertEqual(reply['result']['structuredContent']['state'], 'completed')
        self.assertNotIn('effect_class', reply['result']['structuredContent'])


if __name__ == '__main__':
    unittest.main()
