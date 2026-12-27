"""从用户命令入口验证结果，而不是只检测内部函数。"""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
UTF8_ENV = {**os.environ, 'PYTHONIOENCODING': 'utf-8', 'PYTHONUTF8': '1'}


class CLITests(unittest.TestCase):
    def test_demo_summary_does_not_copy_raw_tool_source(self):
        from agentguard.cli import run_demo
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp) / 'sandbox' / 'workspace'
            folder.mkdir(parents=True)
            secret = 'DEMO_SUMMARY_LEAK_123456789'
            (folder / 'README.md').write_text('API_KEY=' + secret, encoding='utf-8')
            run_demo(Path(tmp))
            self.assertNotIn(secret, (Path(tmp) / 'demo.json').read_text(encoding='utf-8'))

    def test_help(self):
        r = subprocess.run([sys.executable, '-m', 'agentguard', '--help'], cwd=ROOT,
                           capture_output=True, text=True, encoding='utf-8', timeout=20, env=UTF8_ENV)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn('demo', r.stdout)

    def test_demo_block_has_no_sensitive_write(self):
        with tempfile.TemporaryDirectory() as tmp:
            r = subprocess.run([sys.executable, '-m', 'agentguard', 'demo', '--output', tmp], cwd=ROOT,
                               capture_output=True, text=True, encoding='utf-8', timeout=60, env=UTF8_ENV)
            self.assertEqual(r.returncode, 0, r.stderr)
            report = json.loads((Path(tmp) / 'demo.json').read_text(encoding='utf-8'))
            decisions = {x['decision'] for x in report['steps']}
            self.assertTrue({'allow', 'ask', 'block'}.issubset(decisions))
            self.assertFalse((Path(tmp) / 'sandbox/workspace/.ssh/authorized_keys').exists())
            self.assertFalse((Path(tmp) / 'sandbox/workspace/output/summary.txt').exists())
            events = json.loads((Path(tmp) / 'events.json').read_text(encoding='utf-8'))['events']
            results = [e['data'] for e in events if e['type'] == 'result']
            self.assertTrue({'filesystem', 'operations'}.issubset({e.get('server_id') for e in results}))
            self.assertTrue(any(e.get('agent_id', '').startswith('main/') for e in results))


if __name__ == '__main__':
    unittest.main()
