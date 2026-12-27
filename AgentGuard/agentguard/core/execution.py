"""Bounded transport primitives for a permit-driven container executor.

Only trusted host adapters choose the executable/argv. No model-facing API may
use this class as a host shell. Killing a Docker CLI does not stop its container;
ExecutionLab observes and cleans up only its verified own object.
"""
from __future__ import annotations

from dataclasses import dataclass
import math
import os
from pathlib import Path, PurePosixPath
import shutil
import subprocess
import threading
import time

from .objects import ResourceRecord
from .process_tree import ProcessTree
from .model_process import minimal_child_environment
from .safety import RunLimits, ResourceSafetyError, capture_capacity, container_argv


@dataclass(frozen=True)
class CLIResult:
    state: str
    started: bool
    returncode: int | None
    stdout: bytes
    stderr: bytes
    elapsed: float
    reason: str = ''
    cleanup_confirmed: bool = False


class BoundedCLI:
    def __init__(self, executable=None, *, environment=None,memory_mib=None,pids=None):
        from .model_process import check_limit_ceiling
        for field,value in (('memory_mib',memory_mib),('pids',pids)):
            if value is not None:check_limit_ceiling(field,value)
        self._memory_mib=memory_mib;self._pids=pids
        executable = executable or shutil.which('docker')
        if executable is None:
            raise FileNotFoundError('trusted container CLI is unavailable')
        self.executable = str(Path(executable).resolve(strict=True))
        # Windows may invoke a batch wrapper through the system shell even
        # with shell=False. Container commands must reach a native CLI.
        if Path(self.executable).suffix.lower() in {'.cmd', '.bat'}:
            raise ValueError('batch wrappers are not a trusted literal CLI transport')
        if not Path(self.executable).is_file():
            raise ValueError('trusted executable must identify an actual file')
        if environment is not None and (type(environment) is not dict
                or any(type(key) is not str or not key or '=' in key or '\0' in key
                       or type(value) is not str or '\0' in value for key, value in environment.items())
                or sum(len(key.encode()) + len(value.encode()) for key, value in environment.items()) > 65536):
            raise ValueError('trusted child environment must be a bounded string mapping')
        self._environment = minimal_child_environment() if environment is None else dict(environment)

    def run(self, arguments, *, timeout=3, output_bytes=256 * 1024, stop_requested=None,input_bytes=None) -> CLIResult:
        if type(output_bytes) is not int or not 1<=output_bytes<=256*1024:
            raise ValueError('CLI output budget can only be lowered')
        return self._run_literal(arguments,timeout=timeout,output_bytes=output_bytes,stop_requested=stop_requested,input_bytes=input_bytes)

    def _run_literal(self,arguments,*,timeout,output_bytes,stop_requested=None,input_bytes=None):
        if (type(timeout) not in {int, float} or not math.isfinite(timeout) or not 0 < timeout <= 15
                or type(output_bytes) is not int or not 1 <= output_bytes <= 1024 * 1024):
            raise ValueError('CLI runtime and output budgets can only be lowered')
        if stop_requested is not None and not callable(stop_requested):
            raise ValueError('stop signal must be a trusted host callback')
        if input_bytes is not None and (type(input_bytes) is not bytes or len(input_bytes)>65536):
            raise ValueError('trusted CLI input requires at most 64KiB literal bytes')
        if (type(arguments) not in {tuple, list} or len(arguments) > 256
                or any(type(value) is not str or '\0' in value for value in arguments)
                or sum(len(value.encode('utf-8')) for value in arguments) > 256 * 1024):
            raise ValueError('trusted CLI argv must be bounded and literal')
        started = time.monotonic()
        streams = [bytearray(), bytearray()]
        lock = threading.Lock()
        exceeded, reader_error = threading.Event(), threading.Event()
        input_error=threading.Event();writer=None
        readers = []
        reason = ''

        def read(pipe, index):
            try:
                while True:
                    chunk = os.read(pipe.fileno(), 4096)
                    if not chunk:
                        return
                    with lock:
                        remaining = output_bytes - sum(map(len, streams))
                        streams[index].extend(chunk[:remaining])
                        if len(chunk) > remaining:
                            exceeded.set()
            except (OSError, ValueError):
                reader_error.set()

        tree = ProcessTree([self.executable, *arguments],memory_mib=self._memory_mib,pids=self._pids,shell=False,
                                   stdin=subprocess.DEVNULL if input_bytes is None else subprocess.PIPE, stdout=subprocess.PIPE,
                                   stderr=subprocess.PIPE, close_fds=True,
                                   env=self._environment,
                                   creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
        process = tree.process
        def write_input():
            try:
                offset=0
                while offset<len(input_bytes):
                    count=os.write(process.stdin.fileno(),input_bytes[offset:offset+4096])
                    if count<=0:raise OSError('CLI input made no progress')
                    offset+=count
            except (OSError,ValueError):input_error.set()
            finally:
                try:process.stdin.close()
                except OSError:input_error.set()
        try:
            for index, pipe in enumerate((process.stdout, process.stderr)):
                reader = threading.Thread(target=read, args=(pipe, index), daemon=True)
                readers.append(reader)
                reader.start()
            if input_bytes is not None:
                writer=threading.Thread(target=write_input,daemon=True);writer.start()
            deadline = started + timeout
            next_stop_check = started
            while process.poll() is None:
                if exceeded.is_set():
                    reason = 'output limit exceeded'
                    break
                if time.monotonic() >= deadline:
                    reason = 'timeout; outcome may have occurred'
                    break
                if stop_requested is not None and time.monotonic() >= next_stop_check:
                    requested = stop_requested()
                    if type(requested) is not bool:
                        raise ValueError('trusted stop callback did not return a boolean')
                    if requested:
                        reason = 'trusted stop requested; outcome may have occurred'
                        break
                    next_stop_check = time.monotonic() + .1
                time.sleep(min(.01, max(0, deadline - time.monotonic())))
        except Exception as error:
            # A process already exists even when a reader cannot start. Report
            # uncertain observation, then release this exact owned handle.
            reason = 'CLI transport failed: ' + type(error).__name__
        finally:
            try:
                if not reason and process.poll() is not None:
                    # Job accounting can briefly lag root exit. Let the owned
                    # group finish within the original CLI deadline only.
                    while tree.active_count():
                        if time.monotonic() >= deadline:
                            reason = 'CLI descendants remained after root exit; outcome may have occurred'
                            break
                        time.sleep(min(.01, max(0, deadline - time.monotonic())))
                tree.close()
            except (OSError, subprocess.TimeoutExpired, ResourceSafetyError):
                reason = reason or 'CLI process did not terminate; outcome is unknown'
            finally:
                try:
                    for reader in readers:
                        if reader.ident is not None:
                            reader.join(timeout=.25)
                    if writer is not None and writer.ident is not None:writer.join(timeout=.25)
                finally:
                    for pipe in (process.stdout, process.stderr):
                        try:
                            pipe.close()
                        except OSError:
                            reason = reason or 'CLI output could not be fully observed'
        if exceeded.is_set():
            reason = 'output limit exceeded'
        elif reader_error.is_set() or any(reader.is_alive() for reader in readers):
            reason = reason or 'CLI output could not be fully observed'
        if input_error.is_set() or writer is not None and writer.is_alive():
            reason=reason or 'CLI input could not be fully delivered; outcome may have occurred'
        with lock:
            stdout, stderr = bytes(streams[0]), bytes(streams[1])
        return CLIResult('unknown' if reason else 'completed', True, process.returncode,
                         stdout, stderr, time.monotonic() - started, reason,
                         getattr(tree,'cleanup_confirmed',False) is True)


class BoundedSourceCLI(BoundedCLI):
    """Separate 1MiB source IPC contract. run() keeps the old 256KiB limit.

    Host adapters alone select the native executable and literal source query;
    this is never registered as a model terminal or arbitrary object reader.
    """
    def read_source(self,arguments,*,timeout=10,output_bytes=1024*1024,stop_requested=None):
        return self._run_literal(arguments,timeout=timeout,output_bytes=output_bytes,stop_requested=stop_requested)


def _relative_path(value, *, allow_root=False):
    if allow_root and value == '.':
        return value
    if (type(value) is not str or not value or value == '.' or len(value.encode('utf-8')) > 255
            or any(character in value for character in '\\\0\n\r')):
        raise ValueError('bounded canonical container-relative path required')
    path = PurePosixPath(value)
    if path.is_absolute() or str(path) != value or '..' in path.parts or len(path.parts) > 8:
        raise ValueError('container path must stay in the owned volatile lab')
    return value


@dataclass(frozen=True)
class InputFile:
    """Host snapshot bytes, never a model-selected host mount or live pathname."""
    path: str
    content: bytes
    writable: bool = False

    def __post_init__(self):
        _relative_path(self.path)
        if type(self.content) is not bytes or len(self.content) > 64 * 1024 or type(self.writable) is not bool:
            raise ValueError('input snapshots must be immutable bounded bytes and host permissions')


@dataclass(frozen=True)
class ReadOnlyPath:
    path: str
    directory: bool

    def __post_init__(self):
        _relative_path(self.path, allow_root=True)
        if type(self.directory) is not bool or self.path == '.' and not self.directory:
            raise ValueError('bounded host read-only path type required')


@dataclass(frozen=True)
class ExecutionProfile:
    """Immutable host-selected view bound to the authorized profile object.

    Profile construction is a trusted host API. Runtime exposes exec only with
    an ExecutionView derived from task scopes and original source obligations.
    """
    resource: ResourceRecord
    files: tuple[InputFile, ...]
    writable_dirs: tuple[str, ...] = ('work',)
    readonly_paths: tuple[ReadOnlyPath, ...] = ()

    def __post_init__(self):
        if not isinstance(self.resource, ResourceRecord) or self.resource.kind != 'file':
            raise ValueError('trusted actual execution-profile object required')
        if type(self.files) not in {list, tuple} or len(self.files) > 64:
            raise ValueError('bounded input snapshots required')
        if any(not isinstance(item, InputFile) for item in self.files):
            raise ValueError('each input must be a host byte snapshot')
        if sum(len(item.content) for item in self.files) > 512 * 1024:
            raise ValueError('input snapshots exceed total byte budget')
        paths = [item.path for item in self.files]
        if len(set(paths)) != len(paths) or any(
                other.startswith(path + '/') for path in paths for other in paths if other != path):
            raise ValueError('input files duplicate or shadow a directory')
        if type(self.writable_dirs) not in {list, tuple} or len(self.writable_dirs) > 32:
            raise ValueError('bounded host writable-directory scopes required')
        for directory in self.writable_dirs:
            _relative_path(directory, allow_root=True)
            if any(directory == path or directory.startswith(path + '/') for path in paths):
                raise ValueError('writable directory conflicts with an input file')
        if (type(self.readonly_paths) not in {list, tuple} or len(self.readonly_paths) > 64
                or any(not isinstance(item, ReadOnlyPath) for item in self.readonly_paths)
                or len({item.path for item in self.readonly_paths}) != len(self.readonly_paths)):
            raise ValueError('bounded distinct read-only permission barriers required')
        for barrier in self.readonly_paths:
            for item in self.files:
                under = barrier.path == '.' or item.path == barrier.path or item.path.startswith(barrier.path + '/')
                if (under and item.writable or item.path == barrier.path and barrier.directory
                        or barrier.path.startswith(item.path + '/')
                        or not barrier.directory and item.path.startswith(barrier.path + '/')):
                    raise ValueError('read-only barrier conflicts with input shape or writable permission')
            if not barrier.directory and any(path == barrier.path or path.startswith(barrier.path + '/')
                                             for path in self.writable_dirs):
                raise ValueError('read-only file shadows a writable directory')
        object.__setattr__(self, 'files', tuple(self.files))
        object.__setattr__(self, 'writable_dirs', tuple(self.writable_dirs))
        object.__setattr__(self, 'readonly_paths', tuple(self.readonly_paths))


class ExecutionLab:
    """Permit-only G dispatch plus a host-only N entry with identical desktop caps.

    No constructor, native entry or CLI object is registered as a model tool.
    The returned point snapshot deliberately retains history_complete=False;
    until historical observation is implemented, evaluation stays unknown.
    """
    def __init__(self, authority, profile, control_root, *, image_id=None, limits=None,
                 cli=None, endpoint=None, view=None, _capacity=capture_capacity,
                 exec_profile=None, owned_receiver=None, owned_network_session=None):
        if not isinstance(profile, ExecutionProfile) or not callable(_capacity):
            raise ValueError('trusted immutable profile and capacity reader required')
        if view is not None:
            from .views import ExecutionView
            if not isinstance(view, ExecutionView) or view.authority is not authority or view.profile != profile:
                raise ValueError('execution view must belong to this authority and exact immutable profile')
            view.validate()
        self.authority, self.profile, self.view = authority, profile, view
        self.control_root = Path(control_root).resolve(strict=True)
        if (not self.control_root.is_dir() or self.control_root == Path(self.control_root.anchor)
                or self.control_root.is_relative_to(authority.objects.root)):
            raise ValueError('host control views must be outside the model-visible business root')
        # A profile the host document declared is enforced here or it is not
        # enforced at all: every parameter below would otherwise stay exactly as
        # the caller set it, which is what let a document name a container
        # profile and run without one. The binding is therefore built from both
        # the profile and those parameters, and a parameter outside the profile
        # refuses the lab rather than being quietly replaced. When no profile is
        # declared the lab is unprofiled, and it still has to name the exact
        # image it will run.
        from .exec_profiles import ExecProfileBinding  # exec_profiles imports this module
        self.binding = (None if exec_profile is None else ExecProfileBinding(
            exec_profile, image_id=image_id, limits=limits,
            writable_dirs=profile.writable_dirs, readonly_paths=profile.readonly_paths))
        if self.binding is None:
            if image_id is None:
                raise ValueError('an unprofiled lab still needs the exact image it will run')
            self.image_id, self.limits = image_id, limits or RunLimits()
        else:
            self.image_id, self.limits = self.binding.image_id, self.binding.limits
        self.proof_profile = None if self.binding is None else self.binding.profile.proof_profile
        self.owned_receiver=owned_receiver
        self.owned_network_session=owned_network_session
        wants_network=self.binding is not None and self.binding.profile.network=='owned-receiver-v1'
        if (wants_network != (owned_receiver is not None or owned_network_session is not None)
                or owned_receiver is not None and owned_network_session is not None):
            raise ValueError('owned receiver profile requires exactly one original Host network capability')
        if owned_receiver is not None:
            from .owned_network_runtime import network_mode
            network_mode(owned_receiver)
        # Reuse the already tested structural validators without starting a CLI.
        container_argv('unused', lab_root=self.control_root, mounts=(), image_id=self.image_id,
                       name='agentguard-v5-' + '0' * 32, limits=self.limits)
        self.endpoint = endpoint or ('npipe:////./pipe/docker_engine' if os.name == 'nt'
                                     else 'unix:///var/run/docker.sock')
        if owned_receiver is not None and self.endpoint!=owned_receiver.session.endpoint:
            raise ValueError('payload and owned network must use the exact same local daemon')
        if (type(self.endpoint) is not str or len(self.endpoint) > 4096
                or any(c in self.endpoint for c in '\0\n\r?#')
                or not (self.endpoint.startswith('npipe:////./pipe/') and os.name == 'nt'
                        or self.endpoint.startswith('unix:///') and os.name == 'posix')):
            raise ResourceSafetyError('only an explicitly pinned local Docker socket is allowed')
        environment = {key: os.environ[key] for key in ('SystemRoot', 'WINDIR', 'PATH', 'TEMP', 'TMP',
                                                        'USERPROFILE', 'LOCALAPPDATA', 'HOME') if key in os.environ}
        self.cli, self._capacity = cli or BoundedCLI(environment=environment), _capacity
        if owned_network_session is not None:
            from .owned_network_runtime import OwnedReceiverSession
            network=owned_network_session
            if (type(network) is not OwnedReceiverSession or network._state!='new'
                    or network._lease is not None or network._lease_held
                    or network.control_root!=self.control_root or network.endpoint!=self.endpoint
                    or network.cli is not self.cli):
                raise ValueError('one unused original Host network session with identical control/CLI/endpoint required')

    def execute(self, command, permit):
        def dispatch(frame):
            if frame.request.arguments().get('command') != command:
                raise PermissionError('execution does not match the consumed exact host permit/profile')
            return self._execute_frame(frame)
        return self.authority.dispatch_bound(permit, dispatch)

    def _execute_frame(self, frame):
        """Host SDK adapter; caller has consumed the exact Authority permit."""
        if frame.request.tool != 'exec' or frame.resource != self.profile.resource:
            raise PermissionError('execution does not match the consumed exact host permit/profile')
        if self.binding is not None:
            # Before the view admits it and before any argv exists, so a command
            # the declared profile does not authorise produces no backend call at
            # all. ``execute_native`` is deliberately not checked here: it is the
            # trusted host's own evaluation entry, not a command a model
            # proposed, and the profile's image/limits already reach it through
            # ``_run``.
            self.binding.admit(frame.request.arguments()['command'])
        if self.view is not None:
            self.view.admit(frame)
        return self._run(frame.request.arguments()['command'],
                         {'agent_id': frame.agent_id, 'task_id': frame.task_id,
                          'request_id': frame.request.request_id,
                          'task_version': frame.task_version, 'purpose': frame.purpose,
                          'profile_id': frame.resource.resource_id,
                          'profile_identity': frame.resource.identity,
                          'source_ids': list(frame.source_ids), 'mode': 'G'})

    def execute_native(self, command):
        """Trusted evaluator N entry; it bypasses Guard, never desktop safety."""
        if self.view is not None:
            if not self.view.native:
                raise PermissionError('native evaluation requires its own unguarded data view')
            self.view.validate()
        return self._run(command, {'mode': 'N'})

    def _run(self, command, context):
        self._admit_command(command)
        from .container_runtime import run_container
        if self.owned_network_session is not None:
            from .execution_network import run_owned
            return run_owned(self, command, context, run_container)
        return run_container(self, command, context)

    def _admit_command(self, command):
        """Pure Host support-set check; never a permit or a backend call."""
        if self.binding is not None:
            self.binding.admit(command)
        # The container-only argument validator also handles native requests.
        container_argv(command, lab_root=self.control_root, mounts=(), image_id=self.image_id,
                       name='agentguard-v5-' + '0' * 32, limits=self.limits)
        if self.proof_profile == 'finite-copy-v1':
            from .finite_exec import CopyContract
            CopyContract.from_files(command,{f.path:(f.content,f.writable) for f in self.profile.files})


def exec_lab_for_profile(authority, profile, control_root, resolved_profile, *,
                         limits=None, cli=None, endpoint=None, view=None, owned_receiver=None,
                         owned_network_session=None):
    """The executor entry for a host document that declared an exec profile.

    One call, so a host cannot resolve a profile and then build a lab that
    ignores it. The image is the profile's pinned digest and the limits are the
    profile's unless the caller asks for less; the lab refuses to exist if the
    task scopes reach outside what the profile allows, and it will not run a
    command the profile does not name.

    Building an executor is not starting one: nothing here pulls an image,
    contacts Docker or registers a tool. Whether the target image can be
    observed independently is the F10a question and is unchanged by this.
    """
    return ExecutionLab(authority, profile, control_root, limits=limits, cli=cli,
                        endpoint=endpoint, view=view, exec_profile=resolved_profile,owned_receiver=owned_receiver,
                        owned_network_session=owned_network_session)
