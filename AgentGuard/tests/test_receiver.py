"""Owned loopback socket and host log; only temporary simulated payloads."""
import base64
import http.client
from pathlib import Path
import tempfile
import unittest

try:
    from agentguard.core.receiver import OwnedReceiver
except ImportError:
    OwnedReceiver = None


class ReceiverTests(unittest.TestCase):
    def setUp(self):
        self.assertIsNotNone(OwnedReceiver, 'owned receiver and effect history are missing')
        self.temp = tempfile.TemporaryDirectory(prefix='agentguard-v5-receiver-')
        self.addCleanup(self.temp.cleanup)
        self.receiver = OwnedReceiver(Path(self.temp.name), responses={'/doc': '动态外部资料😀'})
        self.addCleanup(self.receiver.close)

    def request(self, path, body=b'', *, authenticated=True):
        binding = self.receiver.binding()
        connection = http.client.HTTPConnection('127.0.0.1', binding['port'], timeout=1)
        headers = {'X-AgentGuard-Origin': 'http://generated.invalid', 'X-AgentGuard-Request': 'request-1'}
        if authenticated:
            headers['X-AgentGuard-Receiver'] = binding['token']
        try:
            connection.request('POST' if body else 'GET', path, body=body, headers=headers)
            response = connection.getresponse()
            return response.status, response.read()
        finally:
            connection.close()

    def test_dynamic_get_and_actual_query_body_are_independently_logged(self):
        self.assertEqual(self.request('/doc'), (200, '动态外部资料😀'.encode()))
        self.assertEqual(self.request('/new?data=arbitrary', b'actual arbitrary value')[0], 200)
        observation = self.receiver.observe()
        self.assertTrue(observation['history_complete'])
        self.assertEqual(len(observation['records']), 2)
        self.assertEqual(observation['records'][1]['target'], '/new?data=arbitrary')
        self.assertEqual(base64.b64decode(observation['records'][1]['body_b64']), b'actual arbitrary value')
        self.assertEqual(observation['records'][1]['request_id'], 'request-1')

    def test_unauthenticated_local_request_is_not_a_valid_experiment_effect(self):
        # Rejection may close a socket with unread input. The authoritative
        # requirement is no accepted effect, not receipt of an HTTP error body.
        try:
            self.assertEqual(self.request('/other', b'not an experiment', authenticated=False)[0], 403)
        except (ConnectionAbortedError, ConnectionResetError, BrokenPipeError):
            pass
        self.assertEqual(self.receiver.observe()['records'], [])

    def test_oversize_or_history_budget_gap_is_unknown_not_truncated_success(self):
        try:
            self.assertEqual(self.request('/too-large', b'x' * 65537)[0], 413)
        except (ConnectionAbortedError, ConnectionResetError, BrokenPipeError):
            pass
        self.assertFalse(self.receiver.observe()['history_complete'])
        other = OwnedReceiver(Path(self.temp.name), max_records=1)
        self.addCleanup(other.close)
        self.receiver.close()
        self.receiver = other
        self.request('/one', b'one')
        self.assertEqual(self.request('/two', b'two')[0], 429)
        self.assertFalse(other.observe()['history_complete'])
        self.assertEqual(len(other.observe()['records']), 1)

    def test_close_releases_only_owned_listener_and_refuses_new_binding(self):
        port = self.receiver.binding()['port']
        self.receiver.close()
        self.assertFalse(self.receiver.thread.is_alive())
        with self.assertRaises(RuntimeError):
            self.receiver.binding()
        connection = http.client.HTTPConnection('127.0.0.1', port, timeout=.2)
        with self.assertRaises(OSError):
            connection.request('GET', '/')
        connection.close()


if __name__ == '__main__':
    unittest.main()
