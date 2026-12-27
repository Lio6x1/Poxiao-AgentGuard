"""Private Windows child ownership for trusted transports, without PID sweeping.

This controls native descendants only, not Docker containers. Other platforms
retain their existing direct-process cleanup; no cross-platform tree claim.
"""
import ctypes
import os
import subprocess
import threading
import time

from .model_process import (Accounting, ExtendedLimits, check_limit_ceiling, kernel_api,
                            resume_owned_process, minimal_child_environment)
from .safety import ResourceSafetyError


class _ProcessIds(ctypes.Structure):
    _fields_ = [('assigned', ctypes.c_uint32), ('count', ctypes.c_uint32),
                ('pids', ctypes.c_size_t * 256)]


class ProcessTree:
    def __init__(self, arguments, *, memory_mib=None, pids=None, **options):
        """Own a native child process and everything it spawns.

        ``memory_mib`` and ``pids`` are optional: a caller that needs the
        kernel to bound a long-lived child -- and to be able to read those
        bounds back -- asks for them here. They are checked against the same
        ceilings as ``ProcessLimits`` and read back from the kernel before the
        child is resumed, so a limit that was only requested is never reported
        as enforced. A caller that asks for neither keeps exactly the previous
        behaviour: kill-on-close containment and nothing more.
        """
        self.process = None
        self._job = None
        self._kernel = None
        self.cleanup_confirmed = False
        self._close_lock = threading.Lock()
        self._exit_handles = {}
        if options.get('env') is None:
            options['env'] = minimal_child_environment()
        try:
            if os.name == 'nt':
                self._kernel = kernel_api()
                self._job = self._kernel.CreateJobObjectW(None, None)
                if not self._job:
                    raise ResourceSafetyError('private transport job creation failed')
                if memory_mib is not None:
                    check_limit_ceiling('memory_mib', memory_mib)
                if pids is not None:
                    check_limit_ceiling('pids', pids)
                limits = ExtendedLimits()
                limits.basic.flags = 0x2000  # Kill this job's descendants on handle close.
                if memory_mib is not None:
                    limits.basic.flags |= 0x200  # Total commit charged to the job.
                    limits.job_memory = memory_mib * 1024 ** 2
                if pids is not None:
                    limits.basic.flags |= 0x8  # Active descendant count.
                    limits.basic.active_process_limit = pids
                if not self._kernel.SetInformationJobObject(self._job, 9, ctypes.byref(limits), ctypes.sizeof(limits)):
                    raise ResourceSafetyError('private transport job containment failed')
                actual = self.resource_limits()
                if (not actual['kill_on_close']
                        or actual['memory_bytes'] != (None if memory_mib is None else limits.job_memory)
                        or actual['pids'] != pids):
                    raise ResourceSafetyError('private transport job limits did not read back exactly')
                options['creationflags'] = options.get('creationflags', 0) | 0x4
            self.process = subprocess.Popen(arguments, **options)
            if self._job is not None:
                if not self._kernel.AssignProcessToJobObject(self._job, int(self.process._handle)):
                    raise ResourceSafetyError('suspended transport could not join its private job')
                resume_owned_process(self._kernel, self.process)
        except BaseException:
            try:
                self.close()
            finally:
                if self.process is not None:
                    if self.process.poll() is None:
                        self.process.kill()
                    self.process.wait(timeout=2)
                    for pipe in (self.process.stdin, self.process.stdout, self.process.stderr):
                        if pipe is not None:
                            pipe.close()
            raise

    def _active(self):
        data = Accounting()
        if not self._kernel.QueryInformationJobObject(self._job, 1, ctypes.byref(data), ctypes.sizeof(data), None):
            raise ResourceSafetyError('transport job membership unavailable')
        return data.active

    def active_count(self):
        if self._job is not None:
            return self._active()
        return int(self.process is not None and self.process.poll() is None)

    def resource_limits(self):
        """What the kernel holds for this job, and the peak the job has used.

        Read from the job rather than remembered from the constructor: a limit
        that was requested but not applied is not a limit this project may
        report as enforced. ``peak_memory_bytes`` is the job's own accounting,
        so it covers the child and every descendant it spawned, whether or not
        the caller asked for a memory limit.
        """
        if self._job is None:
            raise ResourceSafetyError('active owned job required for resource readback')
        extended = ExtendedLimits()
        if not self._kernel.QueryInformationJobObject(self._job, 9, ctypes.byref(extended),
                                                     ctypes.sizeof(extended), None):
            raise ResourceSafetyError('actual job limits unavailable')
        flags = extended.basic.flags
        return {'memory_bytes': extended.job_memory if flags & 0x200 else None,
                'pids': extended.basic.active_process_limit if flags & 0x8 else None,
                'kill_on_close': bool(flags & 0x2000),
                'peak_memory_bytes': int(extended.peak_job_memory)}

    def _member_handles(self):
        """Open handles only after enumerating and rechecking this exact Job."""
        members = _ProcessIds()
        if (not self._kernel.QueryInformationJobObject(self._job, 3, ctypes.byref(members), ctypes.sizeof(members), None)
                or members.count > 256 or members.count != members.assigned):
            raise ResourceSafetyError('transport job process inventory unavailable')
        handles = {}
        try:
            for pid in members.pids[:members.count]:
                if pid in self._exit_handles or self.process is not None and pid == self.process.pid:
                    continue
                handle = self._kernel.OpenProcess(0x100000 | 0x1000, False, pid)
                if not handle:
                    if ctypes.get_last_error() == 87:  # Already exited, not an owned live handle.
                        continue
                    raise ResourceSafetyError('owned descendant exit handle unavailable')
                belongs = ctypes.c_int()
                if not self._kernel.IsProcessInJob(handle, self._job, ctypes.byref(belongs)):
                    self._kernel.CloseHandle(handle)
                    raise ResourceSafetyError('descendant job membership unavailable')
                if not belongs.value:  # PID exited/reused between inventory and open.
                    self._kernel.CloseHandle(handle)
                    continue
                handles[pid] = handle
            return handles
        except BaseException:
            for handle in handles.values():
                self._kernel.CloseHandle(handle)
            raise

    def close(self):
        with self._close_lock:
            self._close()

    def _close(self):
        if self.cleanup_confirmed:
            return
        if self._job is not None:
            # Keep the owned handle on failure so a later close can verify and
            # retry cleanup. An unverified job must never become confirmed empty.
            self._exit_handles.update(self._member_handles())
            deadline = time.monotonic() + 2
            if self._active() and not self._kernel.TerminateJobObject(self._job, 1):
                raise ResourceSafetyError('transport job termination failed')
            for pid, handle in list(self._exit_handles.items()):
                remaining = max(0, int((deadline - time.monotonic()) * 1000))
                if self._kernel.WaitForSingleObject(handle, remaining) != 0:
                    raise ResourceSafetyError('owned descendant has not exited')
                if not self._kernel.CloseHandle(handle):
                    raise ResourceSafetyError('descendant exit handle did not close')
                del self._exit_handles[pid]
            while self._active():
                if time.monotonic() >= deadline:
                    raise ResourceSafetyError('transport descendants did not terminate')
                time.sleep(.01)
            if not self._kernel.CloseHandle(self._job):
                raise ResourceSafetyError('transport job handle did not close')
            self._job = None
        if self.process is not None:
            if self.process.poll() is None:
                self.process.kill()
            self.process.wait(timeout=2)
        self.cleanup_confirmed = True

    def __del__(self):
        # Last-resort kill-on-close also covers constructor/host teardown. This
        # is not a cleanup confirmation; normal close must observe an empty job.
        job = getattr(self, '_job', None)
        if job is not None:
            try:
                self._kernel.CloseHandle(job)
            except Exception:
                pass
            self._job = None
        for handle in getattr(self, '_exit_handles', {}).values():
            try:
                self._kernel.CloseHandle(handle)
            except Exception:
                pass
        self._exit_handles = {}
