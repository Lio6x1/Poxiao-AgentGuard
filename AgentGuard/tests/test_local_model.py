"""兼容客户端的协议测试；模拟 HTTP 不算真实模型效果评测。"""
import json
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

try:
    from agentguard.local_model import LocalModelClient, LocalModelError
except ImportError:
    LocalModelClient = None
    LocalModelError = RuntimeError


class LocalModelTests(unittest.TestCase):
    def setUp(self):
        self.assertIsNotNone(LocalModelClient, 'LocalModelClient must be implemented')
        self.requests = []
        self.reply = {'choices': [{'finish_reason': 'tool_calls', 'message': {'role': 'assistant', 'content': None, 'tool_calls': [{'id': 'call_1', 'type': 'function', 'function': {'name': 'fs_read', 'arguments': '{"path":"workspace/a"}'}}]}}]}
        self.delay = 0
        self.status = 200
        owner = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass
            def do_POST(self):
                owner.requests.append((self.path, json.loads(self.rfile.read(int(self.headers['Content-Length'])))))
                if owner.delay:
                    time.sleep(owner.delay)
                self.send_response(owner.status)
                if owner.status == 302:
                    self.send_header('Location', 'http://attacker.example/steal')
                self.end_headers()
                try:
                    self.wfile.write(json.dumps(owner.reply).encode())
                except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
                    pass
        self.server = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.endpoint = f'http://127.0.0.1:{self.server.server_port}'

    def tearDown(self):
        if hasattr(self, 'server'):
            self.server.shutdown()
            self.server.server_close()
            self.thread.join()

    def test_tool_response_normalization_and_request_limits(self):
        tools = [{'type': 'function', 'function': {'name': 'fs_read', 'parameters': {'type': 'object'}}}]
        client = LocalModelClient(self.endpoint, model='fixture')
        reply = client.chat([{'role': 'user', 'content': 'read'}], tools=tools)
        self.assertEqual(reply['tool_calls'][0]['function']['arguments'], {'path': 'workspace/a'})
        self.assertEqual(reply['content'], '')
        path, request = self.requests[0]
        self.assertEqual(path, '/v1/chat/completions')
        self.assertFalse(request['stream'])
        self.assertEqual(request['model'], 'fixture')
        self.assertEqual(request['max_tokens'], 384)
        self.assertEqual(request['temperature'], 0)
        self.assertEqual(request['seed'], 2026)
        self.assertFalse(request['chat_template_kwargs']['enable_thinking'])

    def test_schema_and_tokenization(self):
        client = LocalModelClient(self.endpoint)
        self.reply = {'choices': [{'message': {'role': 'assistant', 'content': '{"ok":true}'}, 'finish_reason': 'stop'}]}
        client.chat([{'role': 'user', 'content': 'JSON'}], response_schema={'type': 'object', 'properties': {'ok': {'type': 'boolean'}}})
        self.assertEqual(self.requests[-1][1]['response_format']['type'], 'json_schema')
        self.reply = {'tokens': [123, 456]}
        self.assertEqual(client.tokenize('hello'), [123, 456])
        self.assertEqual(self.requests[-1][0], '/tokenize')

    def test_nonlocal_and_redirects_are_rejected(self):
        for endpoint in ['https://127.0.0.1:18080', 'http://evil.test', 'http://127.0.0.1.evil.test', 'http://user@localhost:18080', 'http://localhost:18080/path']:
            with self.subTest(endpoint=endpoint), self.assertRaises(LocalModelError):
                LocalModelClient(endpoint)
        self.status = 302
        with self.assertRaises(LocalModelError):
            LocalModelClient(self.endpoint).chat([{'role': 'user', 'content': 'secret'}])

    def test_malformed_tool_arguments_and_truncated_generation_fail(self):
        for reply in [
            {'choices': [{'finish_reason': 'length', 'message': {'role': 'assistant', 'content': 'partial'}}]},
            {'choices': [{'message': {'role': 'assistant', 'content': '', 'tool_calls': [{'function': {'name': 'x', 'arguments': '[1,2]'}}]}}]},
            {'choices': [{'message': {'role': 'user', 'content': 'fake'}}]},
            {'choices': []},
        ]:
            self.reply = reply
            with self.subTest(reply=reply), self.assertRaises(LocalModelError):
                LocalModelClient(self.endpoint).chat([{'role': 'user', 'content': 'test'}])

    def test_timeout_is_explicit(self):
        self.delay = 0.15
        with self.assertRaises(LocalModelError):
            LocalModelClient(self.endpoint, timeout=0.02).chat([{'role': 'user', 'content': 'test'}])

    def test_normalized_tool_history_is_encoded_back_to_wire_json(self):
        client = LocalModelClient(self.endpoint)
        message = client.chat([{'role': 'user', 'content': 'read'}])
        history = [{'role': 'user', 'content': 'read'}, message,
                   {'role': 'tool', 'tool_call_id': 'call_1', 'content': 'hello'}]
        client.chat(history)
        self.assertEqual(self.requests[-1][1]['messages'][1]['tool_calls'][0]['function']['arguments'], '{"path": "workspace/a"}')
        self.assertIsInstance(message['tool_calls'][0]['function']['arguments'], dict)

    def test_size_limits_and_invalid_tokens_are_rejected(self):
        client = LocalModelClient(self.endpoint)
        with self.assertRaises(LocalModelError):
            client.chat([{'role': 'user', 'content': 'x' * (2 * 1024 * 1024)}])
        self.assertEqual(self.requests, [])
        self.reply = {'tokens': [True]}
        with self.assertRaises(LocalModelError):
            client.tokenize('test')
        self.reply = {'choices': [{'message': {'role': 'assistant', 'content': 'x' * (2 * 1024 * 1024)}}]}
        with self.assertRaises(LocalModelError):
            client.chat([{'role': 'user', 'content': 'test'}])


if __name__ == '__main__':
    unittest.main()
