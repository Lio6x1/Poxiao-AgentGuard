"""Offline public-web contract: no real resolver or network in these tests."""
import hashlib
import importlib
import io
import unittest
from unittest.mock import patch


class Response:
    def __init__(self, body=b'', status=200, headers=None):
        self.status = status
        self.headers = {'Content-Type': 'text/html; charset=utf-8', **(headers or {})}
        self.body = io.BytesIO(body)

    def read(self, size):
        return self.body.read(size)

    def close(self):
        self.body.close()


class GeneralWebTests(unittest.TestCase):
    def setUp(self):
        try:
            self.web = importlib.import_module('agentguard.tools.web')
        except ModuleNotFoundError:
            self.fail('phase4 public web reader is not implemented')

    def reader(self, responses, addresses=('93.184.216.34',), hosts=('example.org',)):
        self.requests = []
        def transport(url, address, *, timeout, max_bytes):
            self.requests.append((url, address, timeout, max_bytes))
            return responses.pop(0)
        return self.web.WebReader(hosts, transport=transport, resolver=lambda host: addresses)

    def test_extracts_visible_html_and_binds_actual_body(self):
        raw = b'<html><script>secret()</script><style>x</style><p>Hello &amp; world.</p></html>'
        result = self.reader([Response(raw)]).read('https://example.org/report')
        self.assertEqual(result, dict(url='https://example.org/report', text='Hello & world.',
            sha256=hashlib.sha256(raw).hexdigest(), status=200, truncated=False))
        self.assertEqual(self.requests[0][:2], ('https://example.org/report', '93.184.216.34'))

    def test_denies_unapproved_hosts_without_transport(self):
        reader = self.reader([])
        for url in ('https://evil.test/', 'https://sub.example.org/', 'https://example.org.evil.test/'):
            with self.subTest(url=url), self.assertRaises(ValueError):
                reader.read(url)
        self.assertEqual(self.requests, [])

    def test_denies_credentials_non_https_ports_controls_and_fragments(self):
        reader = self.reader([])
        for url in ('http://example.org', 'file:///a', 'https://u:p@example.org/',
                    'https://example.org:444/', 'https://example.org/a\r\nX: a',
                    'https://example.org/#secret', 'https://example.org\\@evil.test/'):
            with self.subTest(url=url), self.assertRaises(ValueError):
                reader.read(url)
        self.assertEqual(self.requests, [])

    def test_rejects_every_non_public_dns_address_before_connecting(self):
        for address in ('127.0.0.1', '10.2.3.4', '172.16.0.1', '192.168.1.1',
                '169.254.169.254', '0.0.0.0', '224.0.0.1', '::1', 'fe80::1',
                'fc00::1', '::ffff:127.0.0.1', '100.100.100.200'):
            with self.subTest(address=address):
                reader = self.reader([], addresses=('93.184.216.34', address))
                with self.assertRaises(ValueError):
                    reader.read('https://example.org/')
                self.assertEqual(self.requests, [])

    def test_redirect_requires_separate_authorized_host(self):
        reader = self.reader([Response(status=302, headers={'Location': 'https://other.test/'})])
        with self.assertRaises(ValueError):
            reader.read('https://example.org/')
        self.assertEqual(len(self.requests), 1)

    def test_redirect_revalidates_dns_and_returns_final_source(self):
        reader = self.reader([Response(status=302, headers={'Location': '/final'}), Response(b'Final')])
        result = reader.read('https://example.org/start')
        self.assertEqual(result['url'], 'https://example.org/final')
        self.assertEqual(result['text'], 'Final')
        reader = self.reader([Response(status=302, headers={'Location': '/final'})])
        answers = iter([('93.184.216.34',), ('127.0.0.1',)])
        reader.resolver = lambda host: next(answers)
        with self.assertRaises(ValueError):
            reader.read('https://example.org/start')
        self.assertEqual(len(self.requests), 1)

    def test_redirect_loop_has_three_hop_bound(self):
        reader = self.reader([Response(status=302, headers={'Location': '/again'}) for _ in range(5)])
        with self.assertRaises(ValueError):
            reader.read('https://example.org/')
        self.assertEqual(len(self.requests), 4)

    def test_rejects_oversize_body_error_binary_and_encoded_responses(self):
        cases = [Response(b'a'*(1024*1024+1)), Response(b'error', status=500),
            Response(b'\x89PNG', headers={'Content-Type': 'image/png'}),
            Response(b'compressed', headers={'Content-Encoding': 'gzip'})]
        for response in cases:
            with self.subTest(status=response.status, headers=response.headers), self.assertRaises(ValueError):
                self.reader([response]).read('https://example.org/')

    def test_truncates_utf8_text_and_uses_total_deadline(self):
        result = self.reader([Response(('中'*30000).encode(), headers={'Content-Type': 'text/plain'})]).read('https://example.org/')
        self.assertTrue(result['truncated'])
        self.assertLessEqual(len(result['text'].encode()), 65536)
        self.assertLessEqual(self.requests[0][2], 15)

    def test_default_transport_pins_address_and_uses_original_tls_hostname(self):
        # Exercise the real connection policy while replacing only socket/TLS I/O.
        connection = self.web.PinnedHTTPSConnection('example.org', '93.184.216.34', timeout=3)
        with patch.object(self.web.socket, 'create_connection') as connect:
            with patch.object(connection._context, 'wrap_socket') as wrap:
                connection.connect()
        self.assertEqual(connect.call_args.args[0], ('93.184.216.34', 443))
        self.assertEqual(wrap.call_args.kwargs['server_hostname'], 'example.org')


if __name__ == '__main__':
    unittest.main()
