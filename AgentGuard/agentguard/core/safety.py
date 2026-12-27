"""Desktop resource and mount boundaries for the container executor.

This module only reads capacity and constructs argv; it launches no process.
The actual executor must enforce leases, deadlines, bounded output and owned
cleanup. All host binds are read-only; writable effects belong in capped tmpfs.
"""
from __future__ import annotations

import ctypes
from dataclasses import dataclass
import math
import os
from pathlib import Path, PurePosixPath
import shutil
import stat
import threading


GIB = 1024 ** 3


class ResourceSafetyError(RuntimeError):
    pass


_execution_lock = threading.Lock()


class ExecutionLease:
    """Nonblocking desktop lease; only the acquiring thread may release it.

    Windows uses one global named mutex across sessions; POSIX uses a fixed,
    single-link private file per OS user. Neither handle is inherited. The
    caller must ALSO reconcile Docker inventory while holding this lease:
    process death releases a lock, but need not stop an existing container.
    This primitive launches no process and grants no tool authorization.
    """

    def __init__(self):
        self._owner = None
        self._backend = None
        self._abandoned = None

    @property
    def abandoned(self):
        """Windows abandoned-owner signal; None where the OS cannot report it."""
        return self._abandoned

    def __enter__(self):
        # A Windows mutex is recursive for its owning thread. A process-local
        # nonrecursive lock also refuses a second experiment on that thread.
        if self._owner is not None or not _execution_lock.acquire(blocking=False):
            raise ResourceSafetyError('another desktop execution owns the lease')
        try:
            if os.name == 'nt':
                self._acquire_windows()
            elif os.name == 'posix':
                self._acquire_posix()
            else:
                raise ResourceSafetyError('desktop execution lease is unsupported')
            self._owner = threading.get_ident()
            return self
        except BaseException:
            try:
                if self._backend is not None:
                    self._release_backend()
            finally:
                self._owner, self._backend = None, None
                self._abandoned = None
                _execution_lock.release()
            raise

    def _acquire_windows(self):
        kernel = ctypes.WinDLL('kernel32', use_last_error=True)
        kernel.CreateMutexW.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_wchar_p]
        kernel.CreateMutexW.restype = ctypes.c_void_p
        kernel.WaitForSingleObject.argtypes = [ctypes.c_void_p, ctypes.c_uint32]
        kernel.WaitForSingleObject.restype = ctypes.c_uint32
        kernel.ReleaseMutex.argtypes = [ctypes.c_void_p]
        kernel.ReleaseMutex.restype = ctypes.c_int
        kernel.CloseHandle.argtypes = [ctypes.c_void_p]
        kernel.CloseHandle.restype = ctypes.c_int
        handle = kernel.CreateMutexW(None, False, 'Global\\AgentGuard-v5-container-execution-v1')
        if not handle:
            raise ResourceSafetyError('desktop mutex could not be opened')
        owned = False
        try:
            status = kernel.WaitForSingleObject(handle, 0)
            if status not in (0, 0x80):
                raise ResourceSafetyError('desktop mutex is busy or unavailable')
            owned = True
            self._abandoned = status == 0x80
            self._backend = (kernel, handle)
        except BaseException:
            # This helper still owns its local handle on failure. Clear the
            # transferred reference before closing, so the outer transaction
            # cannot close a reused native handle a second time.
            self._backend = None
            try:
                if owned:
                    kernel.ReleaseMutex(handle)
            finally:
                kernel.CloseHandle(handle)
            raise

    def _acquire_posix(self):
        import fcntl
        if not hasattr(os, 'O_NOFOLLOW') or not hasattr(os, 'O_CLOEXEC'):
            raise ResourceSafetyError('safe desktop lock-file support is unavailable')
        path = Path('/tmp') / ('agentguard-v5-container-' + str(os.getuid()) + '.lease')
        descriptor = None
        try:
            descriptor = os.open(path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW
                                 | os.O_CLOEXEC | os.O_NONBLOCK, 0o600)
            info = os.fstat(descriptor)
            if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
                    or info.st_uid != os.getuid() or info.st_mode & 0o077
                    or info.st_size > 4096):
                raise ResourceSafetyError('desktop lock file is not a private owned object')
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
            actual = path.lstat()
            if (actual.st_dev, actual.st_ino) != (info.st_dev, info.st_ino):
                raise ResourceSafetyError('desktop lock file identity changed')
            self._backend = (fcntl, descriptor)
            self._abandoned = None
        except BaseException as error:
            self._backend = None
            if descriptor is not None:
                os.close(descriptor)
            if isinstance(error, OSError):
                raise ResourceSafetyError('desktop lock file is busy or unavailable') from error
            raise

    def __exit__(self, exc_type, exc_value, traceback):
        if self._owner != threading.get_ident():
            raise ResourceSafetyError('only the acquiring thread may release its lease')
        try:
            self._release_backend()
        finally:
            self._owner, self._backend = None, None
            _execution_lock.release()
        return False

    def _release_backend(self):
        backend, handle = self._backend
        if os.name == 'nt':
            try:
                released = backend.ReleaseMutex(handle)
            finally:
                closed = backend.CloseHandle(handle)
            if not released or not closed:
                raise ResourceSafetyError('desktop mutex cleanup could not be confirmed')
        else:
            try:
                backend.flock(handle, backend.LOCK_UN)
            finally:
                os.close(handle)


@dataclass(frozen=True)
class RunLimits:
    cpu: float = 1
    memory_mib: int = 512
    pids: int = 64
    timeout_seconds: float = 15
    output_bytes: int = 256 * 1024

    def __post_init__(self):
        for field, maximum in (('cpu', 1), ('timeout_seconds', 15)):
            value = getattr(self, field)
            if type(value) not in {int, float} or not math.isfinite(value) or not 0 < value <= maximum:
                raise ValueError('execution limits can only be lowered')
        for field, maximum in (('memory_mib', 512), ('pids', 64), ('output_bytes', 256 * 1024)):
            value = getattr(self, field)
            if type(value) is not int or not 1 <= value <= maximum:
                raise ValueError('execution limits can only be lowered')


@dataclass(frozen=True)
class HostCapacity:
    free_memory_bytes: int | None
    free_disk_bytes: int | None
    source: str

    def __post_init__(self):
        for value in (self.free_memory_bytes, self.free_disk_bytes):
            if value is not None and (type(value) is not int or value < 0):
                raise ValueError('invalid host capacity snapshot')
        if type(self.source) is not str or not self.source:
            raise ValueError('capacity snapshot source required')


def _available_memory():
    if os.name == 'nt':
        class MemoryStatus(ctypes.Structure):
            _fields_ = [('length', ctypes.c_uint32), ('load', ctypes.c_uint32),
                        ('total_phys', ctypes.c_uint64), ('avail_phys', ctypes.c_uint64),
                        ('total_pagefile', ctypes.c_uint64), ('avail_pagefile', ctypes.c_uint64),
                        ('total_virtual', ctypes.c_uint64), ('avail_virtual', ctypes.c_uint64),
                        ('avail_extended_virtual', ctypes.c_uint64)]
        status = MemoryStatus()
        status.length = ctypes.sizeof(status)
        if not ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(status)):
            return None
        return int(status.avail_phys)
    if Path('/proc/meminfo').is_file():
        for line in Path('/proc/meminfo').read_text(encoding='ascii').splitlines():
            if line.startswith('MemAvailable:'):
                return int(line.split()[1]) * 1024
    return int(os.sysconf('SC_AVPHYS_PAGES') * os.sysconf('SC_PAGE_SIZE'))


def capture_capacity(directory) -> HostCapacity:
    try:
        memory = _available_memory()
    except (OSError, ValueError, AttributeError):
        memory = None
    try:
        disk = shutil.disk_usage(directory).free
    except (OSError, ValueError):
        disk = None
    return HostCapacity(memory, disk, 'host memory availability and filesystem free space')


def require_capacity(capacity: HostCapacity, limits: RunLimits):
    if not isinstance(capacity, HostCapacity) or not isinstance(limits, RunLimits):
        raise ResourceSafetyError('known host capacity and bounded limits required')
    if capacity.free_memory_bytes is None or capacity.free_disk_bytes is None:
        raise ResourceSafetyError('resource availability is unknown; execution refused')
    if capacity.free_memory_bytes < 4 * GIB + limits.memory_mib * 1024 ** 2:
        raise ResourceSafetyError('execution would reduce the reserved host memory margin')
    if capacity.free_disk_bytes < GIB:
        raise ResourceSafetyError('execution would reduce the reserved host disk margin')


@dataclass(frozen=True)
class ReadOnlyMount:
    source: Path
    target: str


def _is_link(info):
    return (stat.S_ISLNK(info.st_mode)
            or bool(getattr(info, 'st_file_attributes', 0)
                    & getattr(stat, 'FILE_ATTRIBUTE_REPARSE_POINT', 1024)))


def _safe_source(source, root):
    lexical = Path(os.path.abspath(source))
    if not lexical.is_relative_to(root):
        raise ValueError('host mount is outside this owned lab')
    for path in (lexical,) + tuple(lexical.parents):
        if not path.is_relative_to(root):
            break
        if _is_link(path.lstat()):
            raise ValueError('host mount has a link or reparse component')
    actual = lexical.resolve(strict=True)
    # Enumerate lazily and never descend through links or special objects.
    pending, entries, total_bytes = [actual], 0, 0
    while pending:
        path = pending.pop()
        info = path.lstat()
        entries += 1
        if entries > 1024 or _is_link(info):
            raise ValueError('host input view is oversized or contains links')
        if stat.S_ISDIR(info.st_mode):
            with os.scandir(path) as children:
                for child in children:
                    if entries + len(pending) >= 1024:
                        raise ValueError('host input view has too many entries')
                    child_info = child.stat(follow_symlinks=False)
                    if _is_link(child_info):
                        raise ValueError('host input view contains links')
                    pending.append(Path(child.path))
        elif stat.S_ISREG(info.st_mode):
            if info.st_nlink != 1:
                raise ValueError('host input view contains an unverified hardlink')
            total_bytes += info.st_size
            if info.st_size > 2 * 1024 ** 2 or total_bytes > 16 * 1024 ** 2:
                raise ValueError('host input view exceeds byte budget')
        else:
            raise ValueError('special host objects cannot be mounted')
    return actual


def container_argv(command, *, lab_root, mounts, image_id, name, limits, owned_receiver=None) -> list[str]:
    if type(command) is not str or '\0' in command or len(command.encode('utf-8')) > 64 * 1024:
        raise ValueError('command must be a bounded container-only argument')
    if (type(image_id) is not str or not image_id.startswith('sha256:')
            or len(image_id) != 71 or any(c not in '0123456789abcdef' for c in image_id[7:])):
        raise ValueError('existing immutable image identity required')
    if (type(name) is not str or not name.startswith('agentguard-v5-') or len(name) != 46
            or any(c not in '0123456789abcdef' for c in name[14:])):
        raise ValueError('host-generated owned container identity required')
    if not isinstance(limits, RunLimits) or type(mounts) not in {tuple, list} or len(mounts) > 32:
        raise ValueError('bounded mount configuration and execution limits required')
    root = Path(lab_root).resolve(strict=True)
    if not root.is_dir() or root == Path(root.anchor):
        raise ValueError('owned lab directory required')
    network='none'
    if owned_receiver is not None:
        from .owned_network_runtime import network_mode
        network=network_mode(owned_receiver)
    args = ['docker', 'run', '--name', name, '--label', 'agentguard.core.run_id=' + name[14:],
            '--pull', 'never', '--network', network, '--ipc', 'private', '--cgroupns', 'private',
            '--read-only', '--cap-drop', 'ALL',
            '--security-opt', 'no-new-privileges', '--cpus', format(limits.cpu, 'g'),
            '--memory', str(limits.memory_mib) + 'm', '--memory-swap', str(limits.memory_mib) + 'm',
            '--pids-limit', str(limits.pids), '--ulimit', 'fsize=2097152:2097152',
            '--log-driver', 'none', '--tmpfs', '/tmp:rw,noexec,nosuid,nodev,size=16m',
            '--tmpfs', '/lab:rw,nosuid,nodev,size=32m', '--workdir', '/lab',
            '--entrypoint', '/bin/bash']
    targets = []
    for mount in mounts:
        if not isinstance(mount, ReadOnlyMount) or type(mount.target) is not str:
            raise ValueError('only host-owned read-only mounts are supported')
        target = PurePosixPath(mount.target)
        if (not target.is_absolute() or str(target) != mount.target or '..' in target.parts
                or any(c in mount.target for c in ',\n\r\0') or str(target) == '/'
                or any(target == PurePosixPath(reserved) or target.is_relative_to(reserved)
                       for reserved in ('/lab', '/tmp', '/proc', '/sys', '/dev'))
                or any(target == old or target.is_relative_to(old) or old.is_relative_to(target)
                       for old in targets)):
            raise ValueError('mount target is reserved, noncanonical or overlapping')
        source = _safe_source(mount.source, root)
        if any(c in str(source) for c in ',\n\r\0'):
            raise ValueError('mount source contains ambiguous CLI separators')
        targets.append(target)
        args += ['--mount', f'type=bind,source={source},target={target},readonly']
    # No host shell interprets command text. The runner must use this
    # argv directly and enforce timeout/output/cleanup independently.
    return args + [image_id, '-c', command]
