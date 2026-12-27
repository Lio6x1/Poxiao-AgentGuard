"""Real owned child cleanup, with unrelated processes kept alive (Windows)."""
from agentguard.infrastructure.resources import resource_path
import ctypes
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import Mock, patch

from agentguard.core.execution import BoundedCLI
from agentguard.core.transport import StdioClient, TransportError


@unittest.skipUnless(os.name == 'nt', 'Windows handle/job lifecycle regression')
class OwnedDescendantCleanupTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix='agentguard-process-cleanup-')
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.held = resource_path(self.root, 'held')
        self.held.mkdir()
        self.ready = resource_path(self.root, 'child-ready.json')
        self.kernel = ctypes.WinDLL('kernel32', use_last_error=True)
        for name, args, result in (
                ('OpenProcess', [ctypes.c_uint32, ctypes.c_int, ctypes.c_uint32], ctypes.c_void_p),
                ('WaitForSingleObject', [ctypes.c_void_p, ctypes.c_uint32], ctypes.c_uint32),
                ('TerminateProcess', [ctypes.c_void_p, ctypes.c_uint32], ctypes.c_int),
                ('CloseHandle', [ctypes.c_void_p], ctypes.c_int)):
            function = getattr(self.kernel, name)
            function.argtypes, function.restype = args, result
        self.child_handle = None
        self.addCleanup(self.release_child)
        self.foreign = subprocess.Popen([sys.executable, '-I', '-S', '-c', 'import time; time.sleep(15)'],
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            creationflags=subprocess.CREATE_NO_WINDOW)
        self.addCleanup(self.release_foreign)

    def release_foreign(self):
        if self.foreign.poll() is None:
            self.foreign.kill()
        self.foreign.wait(timeout=2)

    def capture_child(self):
        if self.child_handle is None and self.ready.exists():
            pid = json.loads(self.ready.read_text())['pid']
            self.child_handle = self.kernel.OpenProcess(0x100000 | 0x1000 | 0x1, False, pid)
        return self.child_handle is not None

    def release_child(self):
        self.capture_child()
        if self.child_handle:
            if self.kernel.WaitForSingleObject(self.child_handle, 0) == 258:
                self.kernel.TerminateProcess(self.child_handle, 1)
                self.kernel.WaitForSingleObject(self.child_handle, 2000)
            self.kernel.CloseHandle(self.child_handle)
            self.child_handle = None

    def spawn_code(self):
        # The child's current directory reproduces a real Windows deletion lock.
        child = ('import os,json,time; from pathlib import Path; '
                 'os.chdir(' + repr(str(self.held)) + '); '
                 'Path(' + repr(str(self.ready)) + ').write_text(json.dumps(dict(pid=os.getpid()))); '
                 'time.sleep(15)')
        return ('import subprocess,sys,time; from pathlib import Path\n'
            'child=subprocess.Popen([sys.executable,"-I","-S","-c",' + repr(child) + '], '
            'stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,creationflags=0x08000000)\n'
            'deadline=time.monotonic()+3\n'
            'while not Path(' + repr(str(self.ready)) + ').exists() and time.monotonic()<deadline: time.sleep(.005)\n')

    def assert_released(self):
        self.assertIsNotNone(self.child_handle, 'fixture must observe a real child before shutdown')
        self.assertEqual(self.kernel.WaitForSingleObject(self.child_handle, 0), 0,
                         'owned child survived after its parent transport returned')
        self.assertIsNone(self.foreign.poll(), 'unrelated process must remain alive')
        self.held.rmdir()  # No retry or ignored deletion failure.

    def test_stdio_timeout_reaps_descendant_and_releases_directory_without_replay(self):
        code = ('import json,sys,time\n'
            'for line in sys.stdin:\n'
            ' m=json.loads(line)\n'
            ' if "id" not in m: continue\n'
            ' if m["method"]=="initialize":\n'
            '  print(json.dumps(dict(jsonrpc="2.0",id=m["id"],result=dict(protocolVersion="2025-11-25",'
            'capabilities={},serverInfo=dict(name="owned-fixture",version="1")))),flush=True)\n'
            ' else:\n'
            '  exec(' + repr(self.spawn_code() + 'time.sleep(15)') + ')\n')
        client = StdioClient([sys.executable, '-I', '-S', '-u', '-c', code], timeout=.8)
        self.addCleanup(client.close)
        events = []
        def observe(row):
            events.append(row)
            if row['phase'] == 'sent':
                deadline = time.monotonic() + 2
                while not self.capture_child() and time.monotonic() < deadline:
                    time.sleep(.005)
        with self.assertRaises(TransportError):
            client.request('fixture', {}, observer=observe)
        self.assertEqual([row['phase'] for row in events], ['prepared', 'sent', 'unknown'])
        self.assert_released()
        with self.assertRaises(TransportError):
            client.request('fixture', {})

    def test_cli_timeout_reaps_descendant_and_releases_directory(self):
        def observe_child():
            self.capture_child()
            return False
        result = BoundedCLI(sys.executable).run(['-I', '-S', '-c', self.spawn_code() + 'time.sleep(15)'],
            timeout=.8, output_bytes=1024, stop_requested=observe_child)
        self.assertEqual(result.state, 'unknown')
        self.assertIn('timeout', result.reason)
        self.assert_released()

    def test_cli_root_exit_with_live_descendant_is_unknown_and_reaped(self):
        def observe_child():
            self.capture_child()
            return False
        result = BoundedCLI(sys.executable).run(['-I', '-S', '-c', self.spawn_code() + 'time.sleep(.3)'],
            timeout=2, output_bytes=1024, stop_requested=observe_child)
        self.assertEqual(result.state, 'unknown', 'root exit alone cannot prove descendant completion')
        self.assertIn('descendants', result.reason)
        self.assert_released()

    def test_assignment_or_resume_failure_never_runs_child_code_and_reaps_root(self):
        from agentguard.core.model_process import kernel_api
        from agentguard.core.process_tree import ProcessTree
        from agentguard.core.safety import ResourceSafetyError
        effect = resource_path(self.root, 'must-not-run.txt')
        create = subprocess.Popen
        created = []
        def capture(*args, **options):
            process = create(*args, **options)
            created.append(process)
            return process
        class DeniedAssignment:
            def __init__(self):
                self.real = kernel_api()
            def __getattr__(self, name):
                return getattr(self.real, name)
            def AssignProcessToJobObject(self, job, process):
                return 0
        command = [sys.executable, '-I', '-S', '-c',
                   'from pathlib import Path;Path(' + repr(str(effect)) + ').write_text("unexpected")']
        for mode in ('assign', 'resume'):
            with self.subTest(mode=mode), patch('agentguard.core.process_tree.subprocess.Popen', side_effect=capture):
                target = ('agentguard.core.process_tree.kernel_api' if mode == 'assign'
                          else 'agentguard.core.process_tree.resume_owned_process')
                options = dict(return_value=DeniedAssignment()) if mode == 'assign' else dict(side_effect=ResourceSafetyError('fixture resume failure'))
                with patch(target, **options), self.assertRaises(ResourceSafetyError):
                    ProcessTree(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, creationflags=subprocess.CREATE_NO_WINDOW)
            self.assertIsNotNone(created[-1].poll())
            self.assertTrue(created[-1].stdout.closed and created[-1].stderr.closed)
            self.assertFalse(effect.exists())

    def test_failed_descendant_wait_remains_unconfirmed_on_repeated_close(self):
        from agentguard.core.process_tree import ProcessTree
        from agentguard.core.safety import ResourceSafetyError
        tree = ProcessTree([sys.executable, '-I', '-S', '-c', self.spawn_code() + 'time.sleep(15)'],
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            creationflags=subprocess.CREATE_NO_WINDOW)
        self.addCleanup(tree.close)
        deadline = time.monotonic() + 2
        while not self.capture_child() and time.monotonic() < deadline:
            time.sleep(.005)
        self.assertIsNotNone(self.child_handle)
        with patch.object(tree._kernel, 'WaitForSingleObject', return_value=258):
            for attempt in range(2):
                with self.subTest(attempt=attempt), self.assertRaises(ResourceSafetyError):
                    tree.close()
                self.assertFalse(tree.cleanup_confirmed)
        tree.close()
        self.assertTrue(tree.cleanup_confirmed)
        self.assert_released()


class HTTPConnectionCleanupTests(unittest.TestCase):
    def test_connection_is_closed_when_owned_process_cleanup_raises(self):
        from agentguard.core.mcp_http import OwnedHTTPClient
        client = object.__new__(OwnedHTTPClient)
        client._connection = Mock()
        with patch.object(StdioClient, 'close', side_effect=TransportError('fixture cleanup failure')):
            with self.assertRaises(TransportError):
                client.close()
        client._connection.close.assert_called_once_with()


if __name__ == '__main__':
    unittest.main()
