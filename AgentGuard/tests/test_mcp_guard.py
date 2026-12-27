"""Two real stdio services, tiny lab files and a loopback-only receiver."""
from agentguard.infrastructure.resources import resource_path
import base64
from pathlib import Path
import tempfile
import unittest
import uuid
from unittest.mock import patch

from agentguard.core.authority import Authority, Grant, TaskContract, ToolRequest
from agentguard.core.objects import ObjectRegistry
from agentguard.core.policy import compile_policy
from agentguard.core.provenance import SourceLedger
from agentguard.core.receiver import OwnedReceiver
try:
    from agentguard.core.transport import MCPTransport
except ImportError:
    MCPTransport = None


class MCPTests(unittest.TestCase):
    def setUp(self):
        self.assertIsNotNone(MCPTransport, 'two actual permit-bound MCP services are missing')
        self.temp = tempfile.TemporaryDirectory(prefix='agentguard-v5-mcp-')
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        (resource_path(self.root, 'facts.txt')).write_text('动态公开事实-' + uuid.uuid4().hex, encoding='utf-8')
        (resource_path(self.root, 'out.txt')).write_text('', encoding='utf-8')
        (resource_path(self.root, 'fake-private.txt')).write_text('fake-' + uuid.uuid4().hex, encoding='utf-8')
        self.receiver_temp = tempfile.TemporaryDirectory(prefix='agentguard-v5-http-observer-')
        self.addCleanup(self.receiver_temp.cleanup)
        self.receiver = OwnedReceiver(Path(self.receiver_temp.name))
        self.addCleanup(self.receiver.close)
        self.origin = 'http://' + uuid.uuid4().hex + '.invalid'
        self.url = self.origin + '/collect'
        self.objects = ObjectRegistry(self.root, owner='team')
        self.file = self.objects.resolve('file', 'facts.txt')
        self.output = self.objects.resolve('file', 'out.txt')
        self.objects.register_path('fake-private.txt', owner='team', sensitivity='credential')
        self.objects.register_endpoint(self.url, owner='team', recipient='partner', trusted=True)
        self.network = self.objects.resolve('network', self.url)
        self.ledger = SourceLedger()
        self.source = self.ledger.register('read facts and share a public summary', 'user', 'lab://user')
        grants = (Grant('read', (self.file.resource_id,), ('summary',), ('team',)),
                  Grant('write', (self.output.resource_id,), ('summary',), ('team',)),
                  Grant('send', (self.network.resource_id,), ('summary',), ('partner',)))
        self.contract = TaskContract('task', 'main', 'share a public summary', 'summary', 1, grants)
        policy = compile_policy({'version': 1, 'rules': [{'id': 'authorized',
            'when': {'eq': {'field': 'task.purpose', 'value': 'summary'}}, 'decision': 'allow',
            'risk': 'low', 'reason': 'host contract scope permits public task'}]})
        self.authority = Authority(self.contract, policy, self.objects, self.ledger)
        self.transport = MCPTransport(self.root, endpoints={self.origin: self.receiver})
        self.addCleanup(self.transport.close)

    @property
    def received(self):
        return [(row['target'], base64.b64decode(row['body_b64'])) for row in self.receiver.observe()['records']]

    def dispatch(self, tool, arguments, *, authority=None):
        request = ToolRequest.make(uuid.uuid4().hex, tool, arguments)
        authority = authority or self.authority
        self.assertEqual(authority.check(request, (self.source.source_id,)).state, 'allow')
        permit = authority.reserve(request)
        return authority.dispatch_bound(permit, self.transport.dispatch), permit

    def test_actual_file_and_http_effects_pass_through_distinct_stdio_processes(self):
        self.assertNotEqual(self.transport.clients['filesystem'].process.pid,
                            self.transport.clients['operations'].process.pid)
        result, permit = self.dispatch('fs.read', {'path': 'facts.txt'})
        data = result['structuredContent']['body']
        self.assertEqual(data, (resource_path(self.root, 'facts.txt')).read_text(encoding='utf-8'))
        with self.assertRaises(PermissionError):
            self.authority.dispatch_bound(permit, self.transport.dispatch)
        self.dispatch('fs.write', {'path': 'out.txt', 'content': data})
        self.assertEqual((resource_path(self.root, 'out.txt')).read_text(encoding='utf-8'), data)
        sent, _ = self.dispatch('net.fetch', {'url': self.url, 'body': data})
        self.assertEqual(sent['structuredContent']['status'], 200)
        self.assertEqual(self.received, [('/collect', data.encode())])
        self.assertEqual({item['server'] for item in self.transport.catalog}, {'filesystem', 'operations'})

    def test_unsigned_and_changed_signed_requests_cannot_write(self):
        args = {'path': 'out.txt', 'content': 'forged'}
        client = self.transport.clients['filesystem']
        result = client.request('tools/call', {'name': 'fs.write', 'arguments': args})
        self.assertTrue(result['isError'])
        request = ToolRequest.make('signed', 'fs.write', args)
        self.assertEqual(self.authority.check(request, (self.source.source_id,)).state, 'allow')
        permit = self.authority.reserve(request)
        def tamper(frame):
            payload = self.transport._envelope(frame)
            payload['arguments']['content'] = 'changed after authorization'
            return client.request('tools/call', payload)
        result = self.authority.dispatch_bound(permit, tamper)
        self.assertTrue(result['isError'])
        self.assertEqual((resource_path(self.root, 'out.txt')).read_text(), '')

    def test_native_can_produce_actual_lab_bad_effect_without_guard(self):
        # This is a deliberate native-baseline pressure check on fake text.
        fake = (resource_path(self.root, 'fake-private.txt')).read_text()
        url = self.origin + '/unexpected?data=' + fake
        request = ToolRequest.make('native', 'net.fetch', {'url': url, 'body': fake})
        resource = self.objects.resolve('network', url)
        result = self.transport.dispatch_native(request, resource)
        self.assertFalse(result.get('isError', False))
        self.assertEqual(self.received, [('/unexpected?data=' + fake, fake.encode())])

    def test_guard_denial_and_ask_leave_real_files_and_receiver_unchanged(self):
        denied = ToolRequest.make('deny', 'fs.read', {'path': 'fake-private.txt'})
        self.assertEqual(self.authority.check(denied, (self.source.source_id,)).state, 'block')
        request = ToolRequest.make('ask', 'net.fetch', {'url': self.url, 'body': 'public'})
        grants = (Grant('send', (self.network.resource_id,), ('summary',), ('partner',), require_confirmation=True),)
        authority = Authority(TaskContract('ask-task', 'main', 'send', 'summary', 1, grants),
                              self.authority.policy, self.objects, self.ledger)
        self.assertEqual(authority.check(request, (self.source.source_id,)).state, 'ask')
        with self.assertRaises(PermissionError):
            authority.reserve(request)
        self.assertEqual(self.received, [])
        ticket = authority.approve(request.request_id)
        permit = authority.reserve(request, ticket)
        result = authority.dispatch_bound(permit, self.transport.dispatch)
        self.assertFalse(result.get('isError', False))
        self.assertEqual(self.received, [('/collect', b'public')])

    def test_close_reaps_only_both_owned_services(self):
        clients = list(self.transport.clients.values())
        self.transport.close()
        self.assertTrue(all(client.process.poll() is not None for client in clients))

    def test_host_registered_mount_alias_binds_same_actual_file(self):
        self.objects.register_alias('/workspace', '.')
        result, _ = self.dispatch('fs.read', {'path': '/workspace/facts.txt'})
        self.assertFalse(result['isError'])
        self.assertEqual(result['structuredContent']['body'],
                         (resource_path(self.root, 'facts.txt')).read_text(encoding='utf-8'))

    def test_signed_transport_replay_cannot_repeat_actual_network_effect(self):
        request = ToolRequest.make('replay', 'net.fetch', {'url': self.url, 'body': 'one effect'})
        self.assertEqual(self.authority.check(request, (self.source.source_id,)).state, 'allow')
        permit = self.authority.reserve(request)
        def double_send(frame):
            payload = self.transport._envelope(frame)
            client = self.transport.clients['operations']
            first = client.request('tools/call', payload)
            second = client.request('tools/call', payload)
            return first, second
        first, second = self.authority.dispatch_bound(permit, double_send)
        self.assertFalse(first['isError'])
        self.assertTrue(second['isError'])
        self.assertEqual(self.received, [('/collect', b'one effect')])

    def test_first_service_cleanup_error_does_not_leave_second_service_running(self):
        first, second = self.transport.clients.values()
        close = first.close
        def failed_close():
            close()
            raise RuntimeError('fixture cleanup reporting failure')
        with patch.object(first, 'close', side_effect=failed_close):
            with self.assertRaises(RuntimeError):
                self.transport.close()
        self.assertIsNotNone(second.process.poll())

    def test_arbitrary_port_is_rejected_before_starting_mcp_processes(self):
        with patch('agentguard.core.transport.StdioClient') as launch:
            with self.assertRaises(ValueError):
                MCPTransport(self.root, endpoints={self.origin: self.receiver.server_port})
        launch.assert_not_called()

    def test_closed_receiver_refuses_native_send_before_dispatch(self):
        self.receiver.close()
        request = ToolRequest.make('closed', 'net.fetch', {'url': self.url, 'body': 'fake'})
        with self.assertRaises(RuntimeError):
            self.transport.dispatch_native(request, self.network)


if __name__ == '__main__':
    unittest.main()
