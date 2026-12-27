"""Windows-owned native process tree, bounded before any user code resumes.

Host adapters alone choose argv. This is not a model-facing exec API. An unnamed
Job Object owns the new suspended process and its descendants; no foreign PID
is enumerated for termination. CPU/commit/pid limits are kernel-enforced, while
available physical RAM/disk and elapsed/output limits are monitored separately.
"""
import ctypes
from dataclasses import dataclass
import math
import os
from pathlib import Path
import subprocess
import threading
import time

from .safety import ResourceSafetyError


def minimal_child_environment():
    """OS transport variables only; arbitrary credential names never propagate.

    A regression descendant must retain the paid-request refusal even when its
    caller used the default environment. Explicit environments remain a trusted
    adapter's responsibility.
    """
    env = {name: os.environ[name] for name in
           ('SystemRoot', 'WINDIR', 'PATH', 'TEMP', 'TMP', 'USERPROFILE', 'LOCALAPPDATA')
           if name in os.environ}
    if os.environ.get('AGENTGUARD_REGRESSION_NO_PAID_API') == '1':
        env['AGENTGUARD_REGRESSION_NO_PAID_API'] = '1'
    return env


# The ceilings a host may not raise. One definition, because more than one
# ownership path checks its limits against it: an owned process sets all five,
# and a transport-style job may set a subset.
LIMIT_CEILINGS = {'cpu': 2, 'lifetime_seconds': 300, 'memory_mib': 4096,
                  'pids': 8, 'output_bytes': 256 * 1024}


def check_limit_ceiling(field, value):
    """Refuse a limit that raises the ceiling for that field."""
    if field not in LIMIT_CEILINGS:
        raise ValueError('unknown process limit: %r' % (field,))
    ceiling = LIMIT_CEILINGS[field]
    if field in {'cpu', 'lifetime_seconds'}:
        allowed = (type(value) in {int, float} and math.isfinite(value)
                   and 0 < value <= ceiling)
    else:
        allowed = type(value) is int and 1 <= value <= ceiling
    if not allowed:
        raise ValueError('process limits can only be lowered')


@dataclass(frozen=True)
class ProcessLimits:
    cpu: float = 2
    memory_mib: int = 4096
    pids: int = 8
    lifetime_seconds: float = 300
    output_bytes: int = 256 * 1024

    def __post_init__(self):
        for field in LIMIT_CEILINGS:
            check_limit_ceiling(field, getattr(self, field))


U32, U64, SIZE, HANDLE = ctypes.c_uint32, ctypes.c_uint64, ctypes.c_size_t, ctypes.c_void_p


class BasicLimits(ctypes.Structure):
    _fields_ = [('process_time', U64), ('job_time', U64), ('flags', U32),
                ('min_working_set', SIZE), ('max_working_set', SIZE), ('active_process_limit', U32),
                ('affinity', SIZE), ('priority', U32), ('scheduling', U32)]


class ExtendedLimits(ctypes.Structure):
    _fields_ = [('basic', BasicLimits), ('io', U64 * 6), ('process_memory', SIZE),
                ('job_memory', SIZE), ('peak_process_memory', SIZE), ('peak_job_memory', SIZE)]


class CpuLimits(ctypes.Structure):
    _fields_ = [('flags', U32), ('rate', U32)]


class Accounting(ctypes.Structure):
    _fields_ = [('times', U64 * 4), ('faults', U32), ('total', U32),
                ('active', U32), ('terminated', U32)]


class ThreadEntry(ctypes.Structure):
    _fields_ = [('size', U32), ('usage', U32), ('thread_id', U32), ('process_id', U32),
                ('base_priority', ctypes.c_int32), ('delta_priority', ctypes.c_int32), ('flags', U32)]


def kernel_api():
    if os.name != 'nt':
        raise ResourceSafetyError('owned model process backend currently requires Windows')
    kernel = ctypes.WinDLL('kernel32', use_last_error=True)
    signatures = {
        'CreateJobObjectW': ([HANDLE, ctypes.c_wchar_p], HANDLE),
        'SetInformationJobObject': ([HANDLE, ctypes.c_int, HANDLE, U32], ctypes.c_int),
        'QueryInformationJobObject': ([HANDLE, ctypes.c_int, HANDLE, U32, HANDLE], ctypes.c_int),
        'AssignProcessToJobObject': ([HANDLE, HANDLE], ctypes.c_int),
        'TerminateJobObject': ([HANDLE, U32], ctypes.c_int),
        'CloseHandle': ([HANDLE], ctypes.c_int),
        'CreateToolhelp32Snapshot': ([U32, U32], HANDLE),
        'Thread32First': ([HANDLE, ctypes.POINTER(ThreadEntry)], ctypes.c_int),
        'Thread32Next': ([HANDLE, ctypes.POINTER(ThreadEntry)], ctypes.c_int),
        'OpenThread': ([U32, ctypes.c_int, U32], HANDLE),
        'ResumeThread': ([HANDLE], U32),
        'GetProcessIdOfThread': ([HANDLE], U32),
        'OpenProcess': ([U32, ctypes.c_int, U32], HANDLE),
        'IsProcessInJob': ([HANDLE, HANDLE, ctypes.POINTER(ctypes.c_int)], ctypes.c_int),
        'GetCurrentProcess': ([], HANDLE),
        'WaitForSingleObject': ([HANDLE, U32], U32),
    }
    for name, (arguments, result) in signatures.items():
        function = getattr(kernel, name)
        function.argtypes, function.restype = arguments, result
    return kernel


def _nested_cpu_rate(kernel, cores, cpu_count):
    """Return a parent-relative hard cap and its conservative system base.

    Windows nested CPU rates multiply the enclosing Job's allocation. Query
    only our own immediate Job; any additional ancestor can only lower this
    upper bound. An uncapped immediate Job keeps the old conservative base.
    """
    if type(cpu_count) is not int or cpu_count < 1:
        raise ResourceSafetyError('CPU capacity is unknown')
    target = min(10000, int(cores * 10000 / cpu_count))
    if target < 1:
        raise ResourceSafetyError('CPU ceiling is below kernel rate resolution')
    belongs = ctypes.c_int()
    if not kernel.IsProcessInJob(kernel.GetCurrentProcess(), None, ctypes.byref(belongs)):
        raise ResourceSafetyError('enclosing job membership unavailable')
    parent_rate = 10000
    if belongs.value:
        inheritance = ExtendedLimits()
        if not kernel.QueryInformationJobObject(None, 9, ctypes.byref(inheritance), ctypes.sizeof(inheritance), None):
            raise ResourceSafetyError('enclosing job inheritance unavailable')
        # A new process may leave this parent. Its rate must then remain safe
        # even as a root Job; never compensate a breakaway-capable parent.
        if inheritance.basic.flags & (0x800 | 0x1000):
            return target, parent_rate
        parent = CpuLimits()
        if not kernel.QueryInformationJobObject(None, 15, ctypes.byref(parent), ctypes.sizeof(parent), None):
            raise ResourceSafetyError('enclosing job CPU limit unavailable')
        if parent.flags:
            if parent.flags & 0x5 != 0x5 or parent.flags & ~0xD or not 1 <= parent.rate <= 10000:
                raise ResourceSafetyError('unsupported enclosing job CPU limit')
            parent_rate = parent.rate
    return min(10000, target * 10000 // parent_rate), parent_rate


def resume_owned_process(kernel, process):
    """Resume only the sole primary thread of this still-suspended Popen."""
    snapshot = kernel.CreateToolhelp32Snapshot(0x4, 0)
    if not snapshot or snapshot == ctypes.c_void_p(-1).value:
        raise ResourceSafetyError('suspended thread snapshot unavailable')
    thread = None
    try:
        entry, identities = ThreadEntry(), []
        entry.size = ctypes.sizeof(entry)
        available = kernel.Thread32First(snapshot, ctypes.byref(entry))
        while available:
            if entry.process_id == process.pid:
                identities.append(entry.thread_id)
            available = kernel.Thread32Next(snapshot, ctypes.byref(entry))
        if len(identities) != 1:
            raise ResourceSafetyError('primary suspended thread is ambiguous')
        thread = kernel.OpenThread(0x2 | 0x800, False, identities[0])
        if (not thread or kernel.GetProcessIdOfThread(thread) != process.pid
                or kernel.ResumeThread(thread) != 1):
            raise ResourceSafetyError('owned primary thread could not be resumed exactly once')
    finally:
        if thread:
            kernel.CloseHandle(thread)
        kernel.CloseHandle(snapshot)


class OwnedProcess:
    def __init__(self, arguments, limits, *, environment=None, cwd=None, stop_requested=None):
        if (not isinstance(limits, ProcessLimits) or type(arguments) not in {tuple, list}
                or not 1 <= len(arguments) <= 128
                or any(type(value) is not str or '\0' in value for value in arguments)
                or sum(len(value.encode('utf-8')) for value in arguments) > 32768):
            raise ValueError('bounded trusted native argv required')
        executable = Path(arguments[0]).resolve(strict=True)
        if not executable.is_file() or executable.suffix.lower() in {'.bat', '.cmd'}:
            raise ValueError('native executable required')
        if stop_requested is not None and not callable(stop_requested):
            raise ValueError('trusted stop callback required')
        self.limits, self.failure, self.cleanup_confirmed = limits, None, False
        # ``close`` holds this lock while it queries and releases the job handle;
        # the watcher queries the same handle from its own thread, so the lock is
        # re-entrant (close calls active_count itself).
        self._lock, self._close_lock = threading.Lock(), threading.RLock()
        self._stop = threading.Event()
        self._streams, self._readers, self._monitor = [bytearray(), bytearray()], [], None
        self._kernel, self._job, self.process = kernel_api(), None, None
        self._stop_requested = stop_requested
        self._started = time.monotonic()
        try:
            self._job = self._kernel.CreateJobObjectW(None, None)
            if not self._job:
                raise ResourceSafetyError('private job creation failed')
            extended = ExtendedLimits()
            extended.basic.flags = 0x2000 | 0x200 | 0x8  # kill-on-close, total commit, process count
            extended.basic.active_process_limit = limits.pids
            extended.job_memory = limits.memory_mib * 1024 ** 2
            rate, self._cpu_parent_rate = _nested_cpu_rate(self._kernel, limits.cpu, os.cpu_count())
            cpu = CpuLimits(0x1 | 0x4, rate)
            for kind, data in ((9, extended), (15, cpu)):
                if not self._kernel.SetInformationJobObject(self._job, kind, ctypes.byref(data), ctypes.sizeof(data)):
                    raise ResourceSafetyError('kernel resource limits could not be set')
            actual = self.resource_limits()
            if (actual['memory_bytes'] != extended.job_memory or actual['pids'] != limits.pids
                    or not actual['kill_on_close'] or not actual['cpu_hard_cap']
                    or actual['cpu_rate_basis_points'] != cpu.rate):
                raise ResourceSafetyError('kernel resource limits did not read back exactly')
            self.process = subprocess.Popen([str(executable), *arguments[1:]], shell=False,
                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                close_fds=True, env=(minimal_child_environment() if environment is None
                                    else environment), cwd=cwd,
                creationflags=0x4 | subprocess.CREATE_NO_WINDOW | subprocess.BELOW_NORMAL_PRIORITY_CLASS)
            if not self._kernel.AssignProcessToJobObject(self._job, int(self.process._handle)):
                raise ResourceSafetyError('suspended process could not join its private job')
            for index, pipe in enumerate((self.process.stdout, self.process.stderr)):
                reader = threading.Thread(target=self._read, args=(pipe, index), daemon=True)
                self._readers.append(reader)
                reader.start()
            self._resume()
            self._monitor = threading.Thread(target=self._watch, daemon=True)
            self._monitor.start()
        except BaseException:
            self.close()
            raise

    def _resume(self):
        resume_owned_process(self._kernel, self.process)

    def _read(self, pipe, index):
        try:
            while True:
                chunk = os.read(pipe.fileno(), 4096)
                if not chunk:
                    return
                with self._lock:
                    remaining = self.limits.output_bytes - sum(map(len, self._streams))
                    self._streams[index].extend(chunk[:remaining])
                    if len(chunk) > remaining:
                        self.failure = self.failure or 'output budget exceeded'
                        self._stop.set()
        except (OSError, ValueError):
            if not self._stop.is_set():
                self.failure = self.failure or 'output observation unavailable'
                self._stop.set()

    def _watch(self):
        try:
            while not self._stop.wait(.02):
                if time.monotonic() - self._started >= self.limits.lifetime_seconds:
                    self.failure = self.failure or 'lifetime expired'
                    break
                if self.active_count() == 0:
                    break
                if self._stop_requested is not None:
                    try:
                        requested = self._stop_requested()
                        if type(requested) is not bool:
                            raise ValueError('stop callback must return a boolean')
                    except Exception:
                        self.failure = self.failure or 'resource observation unavailable'
                        break
                    if requested:
                        # The boolean callback also carries operator and
                        # controller cancellation, not just a resource probe.
                        self.failure = self.failure or 'stop requested'
                        break
        except Exception:
            self.failure = self.failure or 'process-tree observation unavailable'
        finally:
            self.close()

    def active_count(self):
        # The watcher thread and ``close`` both read this handle. A query that
        # lost the race with the handle release reported "observation
        # unavailable" for a job that had, in fact, been cleaned up; the
        # lock makes the read see either the live handle or its released state.
        with self._close_lock:
            if self._job is None:
                return 0 if self.cleanup_confirmed else None
            data = Accounting()
            if not self._kernel.QueryInformationJobObject(self._job, 1, ctypes.byref(data), ctypes.sizeof(data), None):
                raise ResourceSafetyError('actual job membership unavailable')
            return data.active

    def resource_limits(self):
        if self._job is None:
            raise ResourceSafetyError('active owned job required for resource readback')
        extended, cpu = ExtendedLimits(), CpuLimits()
        for kind, data in ((9, extended), (15, cpu)):
            if not self._kernel.QueryInformationJobObject(self._job, kind, ctypes.byref(data), ctypes.sizeof(data), None):
                raise ResourceSafetyError('actual kernel resource limits unavailable')
        flags = extended.basic.flags
        return {'memory_bytes': extended.job_memory if flags & 0x200 else None,
                'pids': extended.basic.active_process_limit if flags & 0x8 else None,
                'kill_on_close': bool(flags & 0x2000),
                'cpu_hard_cap': cpu.flags & 0x5 == 0x5,
                'cpu_rate_basis_points': cpu.rate,
                'cpu_parent_rate_upper_bound': self._cpu_parent_rate,
                'cpu_system_rate_upper_bound': cpu.rate * self._cpu_parent_rate / 10000}

    def owns_pid(self, pid):
        if type(pid) is not int or pid < 1 or self._job is None:
            return False
        process = self._kernel.OpenProcess(0x1000, False, pid)
        if not process:
            return False
        try:
            belongs = ctypes.c_int()
            return bool(self._kernel.IsProcessInJob(process, self._job, ctypes.byref(belongs)) and belongs.value)
        finally:
            self._kernel.CloseHandle(process)

    def output(self):
        with self._lock:
            return tuple(bytes(stream) for stream in self._streams)

    def close(self):
        with self._close_lock:
            if self.cleanup_confirmed:
                return
            self._stop.set()
            empty = self._job is None
            if self._job is not None:
                active = self.active_count()
                empty = active == 0
                if active and not self._kernel.TerminateJobObject(self._job, 1):
                    raise ResourceSafetyError('owned job termination unconfirmed')
                deadline = time.monotonic() + 2
                while not empty and time.monotonic() < deadline:
                    if self.active_count() == 0:
                        empty = True
                        break
                    time.sleep(.01)
                # Preserve the ownership handle on observation/termination
                # failure. A second close must obtain fresh exit evidence.
                if not empty:
                    raise ResourceSafetyError('owned descendants have not been confirmed exited')
                if not self._kernel.CloseHandle(self._job):
                    raise ResourceSafetyError('owned job handle cleanup unconfirmed')
                self._job = None
            # Also covers failure before job assignment: this is our suspended
            # Popen handle, never a foreign PID selected from an inventory.
            if self.process is not None:
                if self.process.poll() is None:
                    self.process.kill()
                self.process.wait(timeout=2)
                for reader in self._readers:
                    if reader.ident is not None and reader is not threading.current_thread():
                        reader.join(timeout=.25)
                for pipe in (self.process.stdout, self.process.stderr):
                    pipe.close()
            self.cleanup_confirmed = empty and all(not reader.is_alive() for reader in self._readers)
