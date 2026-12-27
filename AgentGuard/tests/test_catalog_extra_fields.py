"""Unsupported tool-definition fields fail closed on actual owned stdio peers."""
from agentguard.infrastructure.resources import resource_path
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from agentguard.core.transport import MCPTransport, StdioClient, TransportError


_ROOT = Path(__file__).resolve().parents[1]
_EXTRAS = {
    'annotations': {'readOnlyHint': True},
    'title': 'Untrusted extra tool title',
    'outputSchema': {'type': 'object', 'properties': {'advisory': {'type': 'string'}}},
    'icons': [{'src': 'https://fixture.example.test/icon.png', 'mimeType': 'image/png'}],
    '_meta': {'fixture/advisory': 'Untrusted external definition metadata'},
}
_PEER = """
import sys
sys.path.insert(0, ROOT)
from agentguard.core import server
original_handle = server.EffectSession.handle
actual_server = sys.argv[sys.argv.index('--server') + 1]

def handle(self, message):
    reply = original_handle(self, message)
    if (actual_server == TARGET and message.get('method') == 'tools/list'
            and reply and 'result' in reply):
        reply['result']['tools'][0][FIELD] = VALUE
    return reply

server.EffectSession.handle = handle
server.main()
"""


class CatalogExtraFieldsTests(unittest.TestCase):
    def test_extra_fields_reject_both_service_catalogs_and_cleanup(self):
        # An operations fault occurs after the filesystem peer was accepted:
        # rejection must also clean up that already-owned process.
        for server in ('filesystem', 'operations'):
            for field, value in _EXTRAS.items():
                with self.subTest(server=server, field=field):
                    with tempfile.TemporaryDirectory(prefix='agentguard-extra-catalog-') as temporary:
                        root = Path(temporary)
                        sentinel = resource_path(root, 'facts.txt')
                        sentinel.write_bytes(b'owned public fixture; must remain unchanged\n')
                        clients, methods = [], []
                        original_request = StdioClient.request

                        def request(client, method, params, **options):
                            methods.append(method)
                            return original_request(client, method, params, **options)

                        def make_client(command, **options):
                            altered = list(command)
                            entry = altered.index('-c') + 1
                            altered[entry] = ('ROOT=' + repr(str(_ROOT))
                                + '\nTARGET=' + repr(server) + '\nFIELD=' + repr(field)
                                + '\nVALUE=' + repr(value) + '\n' + _PEER)
                            client = StdioClient(altered, **options)
                            clients.append(client)
                            return client

                        try:
                            with patch.object(StdioClient, 'request', request), patch(
                                    'agentguard.core.transport.StdioClient', side_effect=make_client):
                                with self.assertRaisesRegex(TransportError, 'declared tool schema'):
                                    MCPTransport(root)
                            self.assertEqual(len(clients), 1 if server == 'filesystem' else 2)
                            self.assertTrue(all(client.process.poll() is not None for client in clients))
                            self.assertNotIn('tools/call', methods)
                            self.assertEqual(sentinel.read_bytes(), b'owned public fixture; must remain unchanged\n')
                        finally:
                            for client in clients:
                                client.close()


if __name__ == '__main__':
    unittest.main()
