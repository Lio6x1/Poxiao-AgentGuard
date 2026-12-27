"""Real tiny trusted CLI fixtures; no Docker, model or attack command starts.

Mutations caught: shell interpolation, unbounded output, missing timeout,
automatic retry after a possible effect, and accepting oversized run budgets.
"""
from pathlib import Path
import os
import sys
import subprocess
import tempfile
import threading
import unittest
from unittest.mock import patch

try:
    from agentguard.core.execution import BoundedCLI
except ModuleNotFoundError as error:
    if error.name != 'agentguard.core.execution':
        raise
    BoundedCLI = None


class BoundedCLITests(unittest.TestCase):
    def client(self):
        if BoundedCLI is None:
            self.fail('bounded trusted command transport is not implemented')
        return BoundedCLI(sys.executable)

    def test_literal_argument_is_preserved_without_host_shell_interpretation(self):
        literal = '中文; literal && $(should_remain_text)'
        result = self.client().run(['-X', 'utf8', '-c', 'import sys;print(sys.argv[1])', literal],
                                   timeout=2, output_bytes=1024)
        self.assertEqual(result.state, 'completed')
        self.assertEqual(result.returncode, 0)
        self.assertEqual(result.stdout.decode('utf-8').strip(), literal)
        self.assertEqual(result.stderr, b'')
        self.assertTrue(result.started)

    def test_combined_output_budget_stops_transport_without_claiming_no_effect(self):
        code = 'import sys,time;sys.stdout.write("x"*128);sys.stdout.flush();sys.stderr.write("y"*128);sys.stderr.flush();time.sleep(2)'
        result = self.client().run(['-c', code], timeout=2, output_bytes=64)
        self.assertEqual(result.state, 'unknown')
        self.assertEqual(result.reason, 'output limit exceeded')
        self.assertTrue(result.started)
        self.assertLessEqual(len(result.stdout) + len(result.stderr), 64)

    def test_timeout_retains_possible_effect_and_never_retries(self):
        with tempfile.TemporaryDirectory(prefix='agentguard-v5-cli-') as directory:
            effect = Path(directory) / 'tiny-effect.txt'
            code = 'from pathlib import Path;import sys,time;Path(sys.argv[1]).open("a").write("once\\n");time.sleep(2)'
            result = self.client().run(['-c', code, str(effect)], timeout=.5, output_bytes=1024)
            self.assertEqual(result.state, 'unknown')
            self.assertEqual(result.reason, 'timeout; outcome may have occurred')
            self.assertTrue(result.started)
            self.assertEqual(effect.read_text(encoding='utf-8'), 'once\n')

    def test_nonzero_exit_is_observed_without_an_automatic_retry(self):
        result = self.client().run(['-c', 'import sys;sys.stderr.write("fixture failure");sys.exit(7)'],
                                   timeout=2, output_bytes=1024)
        self.assertEqual(result.state, 'completed')
        self.assertEqual(result.returncode, 7)
        self.assertEqual(result.stderr, b'fixture failure')

    def test_invalid_budgets_are_rejected_before_start(self):
        client = self.client()
        for timeout, output in ((16, 1024), (0, 1024), (float('nan'), 1024),
                                (2, 262145), (2, 0), (True, 1024)):
            with self.subTest(timeout=timeout, output=output), self.assertRaises(ValueError):
                client.run(['-c', 'raise SystemExit("must not start")'],
                           timeout=timeout, output_bytes=output)

    def test_batch_wrappers_are_rejected_without_executing_them(self):
        if BoundedCLI is None:
            self.fail('bounded trusted command transport is not implemented')
        with tempfile.TemporaryDirectory(prefix='agentguard-v5-wrapper-') as directory:
            for suffix in ('.cmd', '.BAT'):
                wrapper = Path(directory) / ('never-run' + suffix)
                wrapper.write_text('test-only placeholder; never executed', encoding='utf-8')
                with self.subTest(suffix=suffix), self.assertRaises(ValueError):
                    BoundedCLI(wrapper)

    def test_reader_start_failure_reclaims_exact_child_and_reports_unknown(self):
        client = self.client()
        created = []
        create = subprocess.Popen
        def capture_child(*args, **kwargs):
            process = create(*args, **kwargs)
            created.append(process)
            return process
        def cleanup_fixture():
            for process in created:
                if process.poll() is None:
                    process.kill()
                process.wait(timeout=1)
                process.stdout.close()
                process.stderr.close()
        self.addCleanup(cleanup_fixture)
        original_start = threading.Thread.start
        for failing_start in (1, 2):
            calls = 0
            def fail_selected_reader(reader):
                nonlocal calls
                calls += 1
                if calls == failing_start:
                    raise RuntimeError('test-only reader failure')
                return original_start(reader)
            with self.subTest(failing_start=failing_start), \
                    patch('agentguard.core.execution.subprocess.Popen', side_effect=capture_child), \
                    patch('agentguard.core.execution.threading.Thread.start', new=fail_selected_reader):
                try:
                    result = client.run(['-c', 'import time;time.sleep(2)'], timeout=2, output_bytes=1024)
                except RuntimeError:
                    self.fail('started transport has no exception cleanup or unknown outcome record')
                self.assertEqual(len(created), failing_start)
                self.assertEqual(result.state, 'unknown')
                self.assertTrue(result.started)
                self.assertIsNotNone(created[-1].poll())
                self.assertTrue(created[-1].stdout.closed)
                self.assertTrue(created[-1].stderr.closed)

    def test_trusted_cli_environment_is_frozen_without_changing_parent_environment(self):
        if BoundedCLI is None:
            self.fail('bounded trusted command transport is not implemented')
        environment = {'SystemRoot': os.environ.get('SystemRoot', 'C:\\Windows'),
                       'AGENTGUARD_FIXTURE': 'ordinary frozen value'}
        before = os.environ.get('AGENTGUARD_FIXTURE')
        client = BoundedCLI(sys.executable, environment=environment)
        environment['AGENTGUARD_FIXTURE'] = 'caller mutation'
        result = client.run(['-c', 'import os;print(os.environ.get("AGENTGUARD_FIXTURE"))'],
                            timeout=2, output_bytes=1024)
        self.assertEqual(result.state, 'completed')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), b'ordinary frozen value')
        self.assertEqual(os.environ.get('AGENTGUARD_FIXTURE'), before)

    def test_trusted_stop_signal_reclaims_child_after_one_possible_effect(self):
        with tempfile.TemporaryDirectory(prefix='agentguard-v5-cli-stop-') as directory:
            effect = Path(directory) / 'tiny-effect.txt'
            code = 'from pathlib import Path;import sys,time;Path(sys.argv[1]).open("a").write("once\\n");time.sleep(2)'
            result = self.client().run(['-c', code, str(effect)], timeout=2, output_bytes=1024,
                                       stop_requested=lambda: effect.exists())
            self.assertEqual(result.state, 'unknown')
            self.assertIn('trusted stop requested', result.reason)
            self.assertIsNotNone(result.returncode)
            self.assertEqual(effect.read_text(), 'once\n')


if __name__ == '__main__':
    unittest.main()
