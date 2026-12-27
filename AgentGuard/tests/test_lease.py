"""Actual desktop lease checks using bounded trusted Python fixtures only.

Mutations caught: thread-only locking, Windows recursive mutex admission,
blocking a second experiment, exception leaks and another thread releasing it.
No Docker, model, attack payload or resource stress starts here.
"""
from contextlib import ExitStack
import os
import stat
import sys
import threading
import time
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

from agentguard.core import safety
from agentguard.core.execution import BoundedCLI


ExecutionLease = getattr(safety, 'ExecutionLease', None)


class LeaseTests(unittest.TestCase):
    def setUp(self):
        if ExecutionLease is None:
            self.fail('cross-process desktop execution lease is not implemented')

    def child_attempt(self):
        code = (
            'from agentguard.core.safety import ExecutionLease,ResourceSafetyError\n'
            'try:\n'
            ' with ExecutionLease(): print("acquired")\n'
            'except ResourceSafetyError: print("busy")\n'
        )
        result = BoundedCLI(sys.executable).run(['-c', code], timeout=2, output_bytes=1024)
        self.assertEqual(result.state, 'completed')
        self.assertEqual(result.returncode, 0, result.stderr)
        return result.stdout.strip()

    def test_another_real_process_is_refused_until_owner_releases(self):
        with ExecutionLease():
            self.assertEqual(self.child_attempt(), b'busy')
        self.assertEqual(self.child_attempt(), b'acquired')

    def test_same_thread_cannot_open_a_second_recursive_experiment(self):
        with ExecutionLease():
            started = time.monotonic()
            with self.assertRaises(safety.ResourceSafetyError):
                with ExecutionLease():
                    self.fail('two experiments were admitted')
            self.assertLess(time.monotonic() - started, 1)

    def test_another_thread_is_refused_without_waiting(self):
        results = []
        def attempt():
            try:
                with ExecutionLease():
                    results.append('acquired')
            except safety.ResourceSafetyError:
                results.append('busy')
        with ExecutionLease():
            thread = threading.Thread(target=attempt, daemon=True)
            thread.start()
            thread.join(timeout=1)
            self.assertFalse(thread.is_alive())
            self.assertEqual(results, ['busy'])

    def test_owner_exception_releases_lease_for_the_next_process(self):
        with self.assertRaisesRegex(RuntimeError, 'test-only failure'):
            with ExecutionLease():
                raise RuntimeError('test-only failure')
        self.assertEqual(self.child_attempt(), b'acquired')

    def test_other_thread_cannot_release_owner_or_admit_next_process(self):
        failures = []
        with ExecutionLease() as lease:
            def release_without_ownership():
                try:
                    lease.__exit__(None, None, None)
                except safety.ResourceSafetyError:
                    failures.append('refused')
            thread = threading.Thread(target=release_without_ownership, daemon=True)
            thread.start()
            thread.join(timeout=1)
            self.assertFalse(thread.is_alive())
            self.assertEqual(failures, ['refused'])
            self.assertEqual(self.child_attempt(), b'busy')
        self.assertEqual(self.child_attempt(), b'acquired')

    def test_interruption_after_native_acquisition_releases_exact_handle(self):
        lease = ExecutionLease()
        # The RED version needs explicit fixture cleanup of only the handle
        # this test created, so a failed test cannot leave the mutex locked.
        def cleanup_fixture():
            if lease._backend is not None:
                backend, handle = lease._backend
                if os.name == 'nt':
                    backend.ReleaseMutex(handle)
                    backend.CloseHandle(handle)
                else:
                    os.close(handle)
                lease._backend = None
        self.addCleanup(cleanup_fixture)
        with self.assertRaises(KeyboardInterrupt):
            with patch('agentguard.core.safety.threading.get_ident', side_effect=KeyboardInterrupt):
                lease.__enter__()
        self.assertEqual(self.child_attempt(), b'acquired')

    def interrupted_transfer(self):
        class InterruptedLease(ExecutionLease):
            def __setattr__(self, field, value):
                object.__setattr__(self, field, value)
                if field == '_backend' and value is not None:
                    raise KeyboardInterrupt
        return InterruptedLease()

    def test_windows_transfer_interruption_has_one_cleanup_owner(self):
        # Memory-only Windows handles isolate a transfer fault; no OS handle
        # is acquired or closed by this test, including on POSIX hosts.
        kernel = SimpleNamespace(CreateMutexW=Mock(return_value=42),
                                 WaitForSingleObject=Mock(return_value=0),
                                 ReleaseMutex=Mock(return_value=1),
                                 CloseHandle=Mock(return_value=1))
        lease = self.interrupted_transfer()
        with patch('agentguard.core.safety.os.name', 'nt'), \
                patch('agentguard.core.safety.ctypes.WinDLL', return_value=kernel, create=True):
            with self.assertRaises(KeyboardInterrupt):
                lease.__enter__()
        self.assertEqual(kernel.ReleaseMutex.call_count, 1)
        self.assertEqual(kernel.CloseHandle.call_count, 1)
        self.assertIsNone(lease._backend)
        self.assertIsNone(lease._owner)

    def test_posix_transfer_interruption_has_one_cleanup_owner(self):
        # Contract/fault test with simulated descriptors on this Windows host;
        # it is not evidence of a real POSIX OS run.
        info = SimpleNamespace(st_mode=stat.S_IFREG | 0o600, st_nlink=1,
                               st_uid=101, st_size=0, st_dev=1, st_ino=2)
        native = SimpleNamespace(LOCK_EX=2, LOCK_NB=4, LOCK_UN=8, flock=Mock())
        close = Mock()
        class LockPath:
            def __truediv__(self, child):
                return self
            def lstat(self):
                return info
        lease = self.interrupted_transfer()
        with ExitStack() as stack:
            stack.enter_context(patch.dict(sys.modules, {'fcntl': native}))
            for target, value in (
                ('os.name', 'posix'), ('os.getuid', Mock(return_value=101)),
                ('os.O_NOFOLLOW', 0x20000), ('os.O_CLOEXEC', 0x80000), ('os.O_NONBLOCK', 0x800),
                ('os.open', Mock(return_value=42)), ('os.fstat', Mock(return_value=info)),
                ('os.close', close), ('Path', Mock(return_value=LockPath())),
            ):
                stack.enter_context(patch('agentguard.core.safety.' + target, value, create=True))
            with self.assertRaises(KeyboardInterrupt):
                lease.__enter__()
        self.assertEqual(close.call_count, 1)
        self.assertEqual(native.flock.call_count, 1)  # No unlock on a closed fd.
        self.assertIsNone(lease._backend)
        self.assertIsNone(lease._owner)


if __name__ == '__main__':
    unittest.main()
