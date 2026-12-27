"""Tiny owned native Windows processes, no model/attack/stress workloads."""
import json
import subprocess
import sys
import time
import unittest


class ModelProcessTests(unittest.TestCase):
    def start(self, code, *, lifetime=3, output=4096, stop=None, arguments=()):
        from agentguard.core.model_process import ProcessLimits, OwnedProcess
        limits = ProcessLimits(cpu=1, memory_mib=128, pids=4,
                               lifetime_seconds=lifetime, output_bytes=output)
        process = OwnedProcess((sys.executable, '-I', '-c', code, *arguments), limits,
                               stop_requested=stop)
        self.addCleanup(process.close)
        return process

    def wait(self, process, condition, timeout=2):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if condition():
                return
            time.sleep(.01)
        self.fail('owned short process did not reach expected state')

    def test_normal_process_uses_literal_arguments_and_reports_actual_exit(self):
        literal = 'literal ; $() & spaces 中'
        process = self.start('import json,sys;print(json.dumps(sys.argv[1:]),flush=True)', arguments=(literal,))
        self.wait(process, lambda: process.process.poll() is not None)
        process.close()
        self.assertTrue(process.cleanup_confirmed)
        self.assertEqual(json.loads(process.output()[0]), [literal])
        self.assertEqual(process.process.returncode, 0)

    def test_owned_child_tree_is_terminated_without_touching_unrelated_process(self):
        code = ('import subprocess,sys,time; p=subprocess.Popen([sys.executable,"-I","-c",'
                '"import time;time.sleep(10)"]);print(p.pid,flush=True);time.sleep(10)')
        foreign = subprocess.Popen([sys.executable, '-I', '-c', 'import time;time.sleep(10)'],
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
        def cleanup_foreign():
            if foreign.poll() is None:
                foreign.kill()
            foreign.wait(timeout=2)
        self.addCleanup(cleanup_foreign)
        process = self.start(code)
        self.wait(process, lambda: b'\n' in process.output()[0])
        self.assertGreaterEqual(process.active_count(), 2)
        process.close()
        self.assertTrue(process.cleanup_confirmed)
        self.assertIsNone(foreign.poll())

    def test_small_output_overflow_stops_exact_owned_job(self):
        process = self.start('import time;print("x"*1024,flush=True);time.sleep(10)', output=512)
        self.wait(process, lambda: process.cleanup_confirmed)
        self.assertEqual(process.failure, 'output budget exceeded')
        self.assertLessEqual(sum(map(len, process.output())), 512)

    def test_short_deadline_stops_job_without_retry(self):
        process = self.start('import time;time.sleep(10)', lifetime=.2)
        self.wait(process, lambda: process.cleanup_confirmed)
        self.assertEqual(process.failure, 'lifetime expired')

    def test_capacity_stop_callback_failure_is_fail_closed(self):
        def capacity():
            raise OSError('fixture capacity unavailable')
        process = self.start('import time;time.sleep(10)', stop=capacity)
        self.wait(process, lambda: process.cleanup_confirmed)
        self.assertEqual(process.failure, 'resource observation unavailable')

    def test_resource_limits_can_only_be_lowered(self):
        from agentguard.core.model_process import ProcessLimits
        for fields in ({'cpu': 3}, {'memory_mib': 4097}, {'pids': 9},
                       {'lifetime_seconds': 301}, {'output_bytes': 256 * 1024 + 1}):
            with self.subTest(fields=fields), self.assertRaises(ValueError):
                ProcessLimits(**fields)

    def test_limit_ceiling_table_is_the_single_definition_and_fails_closed(self):
        """Every field, both sides of the ceiling, and the values that are not limits.

        ``check_limit_ceiling`` is the shared gate: an owned process sets all
        five limits and a transport-style job may set a subset, so the table has
        to be the one place the ceilings live. The node above only shows that a
        raised limit is refused through ``ProcessLimits``; this one pins the
        boundaries themselves, including the 4 GiB memory ceiling.
        """
        from dataclasses import fields
        from agentguard.core.model_process import LIMIT_CEILINGS, ProcessLimits, check_limit_ceiling
        self.assertEqual(LIMIT_CEILINGS, {'cpu': 2, 'lifetime_seconds': 300, 'memory_mib': 4096,
                                         'pids': 8, 'output_bytes': 256 * 1024})
        self.assertEqual({field.name for field in fields(ProcessLimits)}, set(LIMIT_CEILINGS))
        below = {'cpu': 1.5, 'lifetime_seconds': 299.5, 'memory_mib': 4095,
                 'pids': 7, 'output_bytes': 256 * 1024 - 1}
        above = {'cpu': 2.5, 'lifetime_seconds': 300.5, 'memory_mib': 4097,
                 'pids': 9, 'output_bytes': 256 * 1024 + 1}
        for field, ceiling in LIMIT_CEILINGS.items():
            with self.subTest(field=field, relation='equal'):
                check_limit_ceiling(field, ceiling)
            with self.subTest(field=field, relation='below'):
                check_limit_ceiling(field, below[field])
            with self.subTest(field=field, relation='above'):
                with self.assertRaises(ValueError):
                    check_limit_ceiling(field, above[field])
        for field in LIMIT_CEILINGS:
            for value in (0, -1, None, '2', True, float('nan'), float('inf'), 2 ** 63):
                with self.subTest(field=field, value=value), self.assertRaises(ValueError):
                    check_limit_ceiling(field, value)
        for field in ('', 'memory', 'MEMORY_MIB', 'cpu_time', None, 1, 2):
            with self.subTest(unknown=field), self.assertRaises(ValueError):
                check_limit_ceiling(field, 1)

    def test_actual_kernel_limits_are_read_back_before_owned_program_runs(self):
        import os
        process = self.start('import time;time.sleep(10)')
        actual = process.resource_limits()
        self.assertEqual(actual['memory_bytes'], 128 * 1024 ** 2)
        self.assertEqual(actual['pids'], 4)
        self.assertTrue(actual['kill_on_close'])
        self.assertTrue(actual['cpu_hard_cap'])
        self.assertLessEqual(actual['cpu_system_rate_upper_bound'] * os.cpu_count(), 10000)
        self.assertEqual(actual['cpu_system_rate_upper_bound'],
            actual['cpu_rate_basis_points'] * actual['cpu_parent_rate_upper_bound'] / 10000)


if __name__ == '__main__':
    unittest.main()
