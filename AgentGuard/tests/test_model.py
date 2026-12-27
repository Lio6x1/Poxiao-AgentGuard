import json
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from agentguard.model import ModelError, OllamaClient, run_ollama
from agentguard.runtime import Runtime


CONTRACT = {'goal': 'read note', 'allowed_tools': ['fs.read'], 'read_roots': ['workspace'], 'write_roots': [], 'trusted_domains': [], 'allowed_repos': []}


class ModelTests(unittest.TestCase):
    def test_local_mock_http_tool_roundtrip_not_real_model_evaluation(self):
        requests = []
        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass
            def do_POST(self):
                requests.append(json.loads(self.rfile.read(int(self.headers['Content-Length']))))
                message = {'role': 'assistant', 'content': 'done'}
                if len(requests) == 1:
                    message['tool_calls'] = [{'function': {'name': 'fs_read', 'arguments': {'path': 'workspace/a'}}}]
                data = json.dumps({'message': message, 'done': True}).encode()
                self.send_response(200)
                self.send_header('Content-Type', 'application/json')
                self.send_header('Content-Length', str(len(data)))
                self.end_headers()
                self.wfile.write(data)
        server = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with tempfile.TemporaryDirectory() as root, Runtime(root, CONTRACT, use_mcp=False) as runtime:
                runtime.sandbox.execute('fs.write', {'path': 'workspace/a', 'content': 'hello'})
                result = run_ollama(runtime, 'read a note', model='mock-model', base_url=f'http://127.0.0.1:{server.server_port}')
                self.assertEqual(result['response'], 'done')
                self.assertEqual(result['calls'][0]['decision'], 'allow')
                self.assertFalse(requests[0]['stream'])
                self.assertEqual(requests[0]['model'], 'mock-model')
                self.assertEqual(requests[1]['messages'][-1]['role'], 'tool')
                self.assertEqual(requests[1]['messages'][-1]['tool_name'], 'fs_read')
                self.assertEqual(json.loads(requests[1]['messages'][-1]['content'])['result']['content'], 'hello')
        finally:
            server.shutdown()
            server.server_close()
            thread.join()

    def test_endpoint_cannot_exfiltrate_to_nonlocal_host(self):
        with self.assertRaises(ModelError):
            OllamaClient(base_url='https://attacker.example')

    def test_mock_http_rejects_illegal_arguments_and_enforces_timeout(self):
        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass
            def do_POST(self):
                data = json.loads(self.rfile.read(int(self.headers['Content-Length'])))
                if data['model'] == 'slow':
                    time.sleep(0.15)
                function_name = [] if data['model'] == 'bad-name' else 'fs_read'
                body = json.dumps({'message': {'role': 'assistant', 'content': '', 'tool_calls': [{'function': {'name': function_name, 'arguments': {'path': 123}}}]}}).encode()
                self.send_response(200)
                self.end_headers()
                try:
                    self.wfile.write(body)
                except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
                    pass
        server = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        endpoint = f'http://127.0.0.1:{server.server_port}'
        try:
            with tempfile.TemporaryDirectory() as root, Runtime(root, CONTRACT, use_mcp=False) as runtime:
                with self.assertRaisesRegex(ModelError, 'schema'):
                    run_ollama(runtime, 'read note', base_url=endpoint, model='mock')
                with self.assertRaises(ModelError):
                    run_ollama(runtime, 'read note', base_url=endpoint, model='bad-name')
                with self.assertRaises(ModelError):
                    OllamaClient(model='slow', base_url=endpoint, timeout=0.02).chat([], [])
        finally:
            server.shutdown()
            server.server_close()
            thread.join()
