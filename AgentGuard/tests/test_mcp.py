import os
import sys
import json
import subprocess
import tempfile
import unittest
from pathlib import Path

from agentguard.mcp import MCPClient, MCPError
from agentguard.sandbox import Sandbox, SandboxError


class MCPTests(unittest.TestCase):
    def test_real_process_handshake_write_read_and_errors(self):
        with tempfile.TemporaryDirectory() as root:
            with MCPClient('filesystem', root) as client:
                self.assertNotEqual(client.process.pid, os.getpid())
                self.assertEqual(client.server_info['protocolVersion'], '2025-11-25')
                self.assertIn('fs.write', [t['name'] for t in client.list_tools()])
                result = client.call_tool('fs.write', {'path': 'workspace/a.txt', 'content': '你好'})
                self.assertFalse(result.get('isError', False))
                self.assertEqual(Path(root, 'workspace/a.txt').read_text(encoding='utf-8'), '你好')
                result = client.call_tool('fs.read', {'path': 'workspace/a.txt'})
                self.assertEqual(result['structuredContent']['content'], '你好')
                self.assertTrue(client.call_tool('fs.read', {'path': '../escape'})['isError'])
                with self.assertRaises(MCPError):
                    client.request('unknown/method', {})
            self.assertIsNotNone(client.process.poll())

    def test_operations_are_simulated_and_memory_persists(self):
        with tempfile.TemporaryDirectory() as root:
            with MCPClient('operations', root) as client:
                for tool, args in [('exec', {'command': 'echo unsafe'}), ('net.fetch', {'url': 'https://invalid.example'}), ('git.push', {'repo': 'demo'})]:
                    self.assertTrue(client.call_tool(tool, args)['structuredContent']['simulated'])
                client.call_tool('memory.write', {'key': 'note', 'content': 'persistent'})
            with MCPClient('operations', root) as client:
                self.assertEqual(client.call_tool('memory.read', {'key': 'note'})['structuredContent']['content'], 'persistent')

    def test_disconnect_and_timeout_fail_closed(self):
        with tempfile.TemporaryDirectory() as root:
            client = MCPClient('filesystem', root)
            client.process.kill()
            client.process.wait()
            with self.assertRaises(MCPError):
                client.list_tools()
            client.close()
            with self.assertRaises(MCPError):
                MCPClient('filesystem', root, timeout=0.1, command=[sys.executable, '-c', 'import time; time.sleep(10)'])

    def test_wrong_response_id_fails_closed(self):
        with tempfile.TemporaryDirectory() as root:
            command = [sys.executable, '-c', 'import json,sys; sys.stdin.readline(); print(json.dumps({"jsonrpc":"2.0","id":999,"result":{}}),flush=True)']
            with self.assertRaisesRegex(MCPError, 'correlation'):
                MCPClient('filesystem', root, command=command)

    def test_malformed_json_returns_jsonrpc_parse_error(self):
        with tempfile.TemporaryDirectory() as root:
            result = subprocess.run([sys.executable, '-m', 'agentguard.mcp', '--server', 'filesystem', '--root', root], input='not-json\n', capture_output=True, text=True, encoding='utf-8', timeout=5)
            response = json.loads(result.stdout)
            self.assertEqual(response['error']['code'], -32700)
            self.assertIsNone(response['id'])

    def test_sandbox_rejects_cross_platform_escapes(self):
        with tempfile.TemporaryDirectory() as root:
            box = Sandbox(root)
            for path in ['../x', '/tmp/x', 'C:/x', 'C:x', '\\\\host\\share', 'a/../../x', '.agentguard-memory/x', 'a:stream', 'NUL']:
                with self.subTest(path=path), self.assertRaises(SandboxError):
                    box.execute('fs.write', {'path': path, 'content': 'bad'})

    def test_sandbox_rejects_symlink(self):
        with tempfile.TemporaryDirectory() as root, tempfile.TemporaryDirectory() as outside:
            link = Path(root, 'link')
            try:
                link.symlink_to(outside, target_is_directory=True)
            except OSError:
                self.skipTest('OS does not allow unprivileged symlink creation')
            with self.assertRaises(SandboxError):
                Sandbox(root).execute('fs.write', {'path': 'link/evil', 'content': 'bad'})
            self.assertFalse(Path(outside, 'evil').exists())
