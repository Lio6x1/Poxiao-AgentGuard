"""Host-only CPU model sessions with resource gates and owned loopback I/O.

No downloads, shell commands, GPU allocation, existing-server adoption or
foreign-process cleanup. Test injection is a trusted Python boundary, not a
model-facing configuration API. Owning a session grants no tool permission.
"""
from __future__ import annotations

import ctypes
import copy
from dataclasses import asdict, dataclass
import hashlib
import json
import math
import os
from pathlib import Path
import secrets
import socket
import struct
import threading
import time
from urllib.error import HTTPError, URLError
from urllib.request import Request
import uuid

from ..local_model import LocalModelClient, LocalModelError, _NoRedirect
from .http_transport import loopback_http_opener
from .model_process import OwnedProcess, ProcessLimits, kernel_api
from .safety import GIB, HostCapacity, ResourceSafetyError, capture_capacity
from .runtime_bundle import RuntimeBundle


@dataclass(frozen=True)
class ModelSpec:
    executable: Path
    weight: Path
    executable_sha256: str
    weight_sha256: str
    runtime_bundle: RuntimeBundle | None = None

    def __post_init__(self):
        for field in ('executable', 'weight'):
            path = Path(getattr(self, field)).resolve(strict=True)
            if not path.is_file() or path.stat().st_size < 1:
                raise ValueError('existing nonempty model artifacts required')
            object.__setattr__(self, field, path)
        if self.executable.suffix.lower() != '.exe':
            raise ValueError('fixed native model executable required')
        if self.runtime_bundle is not None and not isinstance(self.runtime_bundle, RuntimeBundle):
            raise ValueError('host runtime bundle identity required')
        for field in ('executable_sha256', 'weight_sha256'):
            digest = getattr(self, field)
            if type(digest) is not str or len(digest) != 64 or any(c not in '0123456789abcdef' for c in digest):
                raise ValueError('expected SHA-256 identity required')


@dataclass(frozen=True)
class ModelLimits:
    threads: int = 1
    memory_mib: int = 1024
    context: int = 2048
    max_tokens: int = 384
    request_seconds: float = 45
    startup_seconds: float = 60
    lifetime_seconds: float = 180

    def __post_init__(self):
        for field, maximum in (('threads', 2), ('memory_mib', 4096), ('context', 8192), ('max_tokens', 1024)):
            value = getattr(self, field)
            if type(value) is not int or not 1 <= value <= maximum:
                raise ValueError('model limits can only be lowered')
        if self.context % 256 or self.max_tokens >= self.context:
            raise ValueError('bounded aligned context and generation budget required')
        # CPU-only full-history reviews may need a host-selected slow profile.
        # The default stays 45s; every request is also clipped to the remaining
        # nonrenewable session lifetime below. CPU/RAM limits are unchanged.
        for field, maximum in (('request_seconds', 240), ('startup_seconds', 60), ('lifetime_seconds', 300)):
            value = getattr(self, field)
            if type(value) not in {int, float} or not math.isfinite(value) or not 0 < value <= maximum:
                raise ValueError('model time limits can only be lowered')


def require_model_capacity(capacity, limits, *, weight_bytes=0, starting=False):
    if not isinstance(capacity, HostCapacity) or not isinstance(limits, ModelLimits):
        raise ResourceSafetyError('known model capacity and limits required')
    if type(weight_bytes) is not int or weight_bytes < 0:
        raise ValueError('known model file size required')
    if capacity.free_memory_bytes is None or capacity.free_disk_bytes is None:
        raise ResourceSafetyError('model resource availability is unknown; startup refused')
    # File mappings and private committed memory are different budgets. Reserve
    # both before loading; a Job memory limit alone is not a physical-RAM cap.
    reserve = 4 * GIB + (weight_bytes + limits.memory_mib * 1024 ** 2 if starting else 0)
    if capacity.free_memory_bytes < reserve:
        raise ResourceSafetyError('model would exhaust the reserved host memory margin')
    if capacity.free_disk_bytes < GIB:
        raise ResourceSafetyError('model would exhaust the reserved host disk margin')


_model_lock = threading.Lock()


class ModelLease:
    """A separate nonrecursive model lease; Docker has its own smaller budget."""
    def __init__(self):
        self._kernel, self._handle, self._owner = None, None, None

    def __enter__(self):
        if self._owner is not None or not _model_lock.acquire(blocking=False):
            raise ResourceSafetyError('another model session owns the desktop lease')
        acquired = False
        try:
            self._kernel = kernel_api()
            for name, arguments, result in (
                ('CreateMutexW', [ctypes.c_void_p, ctypes.c_int, ctypes.c_wchar_p], ctypes.c_void_p),
                ('WaitForSingleObject', [ctypes.c_void_p, ctypes.c_uint32], ctypes.c_uint32),
                ('ReleaseMutex', [ctypes.c_void_p], ctypes.c_int)):
                function = getattr(self._kernel, name)
                function.argtypes, function.restype = arguments, result
            self._handle = self._kernel.CreateMutexW(None, False, 'Global\\AgentGuard-v5-model-session-v1')
            if not self._handle:
                raise ResourceSafetyError('model mutex unavailable')
            status = self._kernel.WaitForSingleObject(self._handle, 0)
            acquired = status in (0, 0x80)
            if status != 0:
                raise ResourceSafetyError('model lease busy, abandoned or unavailable')
            self._owner = threading.get_ident()
            return self
        except BaseException:
            try:
                if self._handle:
                    if acquired:
                        self._kernel.ReleaseMutex(self._handle)
                    self._kernel.CloseHandle(self._handle)
            finally:
                self._handle, self._owner = None, None
                _model_lock.release()
            raise

    def close(self):
        if self._owner is None:
            return
        if self._owner != threading.get_ident():
            raise ResourceSafetyError('model lease can only be released by its owner thread')
        try:
            released = self._kernel.ReleaseMutex(self._handle)
            closed = self._kernel.CloseHandle(self._handle)
            if not released or not closed:
                raise ResourceSafetyError('model lease cleanup not confirmed')
        finally:
            self._handle, self._owner = None, None
            _model_lock.release()


def tcp_listener_pids(port):
    """Read Windows' actual IPv4 loopback LISTEN owners; never terminate PIDs."""
    if os.name != 'nt' or type(port) is not int or not 1 <= port <= 65535:
        raise ResourceSafetyError('native loopback listener ownership unavailable')
    api = ctypes.WinDLL('iphlpapi', use_last_error=True).GetExtendedTcpTable
    api.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_uint32), ctypes.c_int,
                    ctypes.c_uint32, ctypes.c_int, ctypes.c_uint32]
    api.restype = ctypes.c_uint32
    length = ctypes.c_uint32()
    status = api(None, ctypes.byref(length), False, 2, 3, 0)  # AF_INET, OWNER_PID_LISTENER
    if status != 122 or not 4 <= length.value <= 2 * 1024 ** 2:
        raise ResourceSafetyError('bounded TCP ownership table unavailable')
    buffer = ctypes.create_string_buffer(length.value)
    if api(buffer, ctypes.byref(length), False, 2, 3, 0) != 0:
        raise ResourceSafetyError('TCP ownership changed during observation')
    raw = buffer.raw[:length.value]
    count = struct.unpack_from('=I', raw)[0]
    if 4 + count * 24 > len(raw):
        raise ResourceSafetyError('invalid TCP ownership table')
    result = set()
    for index in range(count):
        state, address, local_port, _, _, pid = struct.unpack_from('=6I', raw, 4 + index * 24)
        if state == 2 and socket.ntohs(local_port & 0xffff) == port:
            if socket.inet_ntoa(struct.pack('=I', address)) != '127.0.0.1':
                raise ResourceSafetyError('model port has a non-loopback listener')
            result.add(pid)
    return result


class OwnedModelClient(LocalModelClient):
    def __init__(self, session, *, seed, temperature):
        if not isinstance(session, ModelSession):
            raise LocalModelError('owned host model session required')
        if type(seed) is not int or not 0 <= seed <= 2**32 - 1:
            raise LocalModelError('seed must be an unsigned 32-bit integer')
        if (type(temperature) not in {int, float} or not math.isfinite(temperature)
                or not 0 <= temperature <= 2):
            raise LocalModelError('temperature must be between 0 and 2')
        self._session = session
        self.last_input_receipt = None
        # URL, alias and budgets are generated by this host-owned session.
        # Keep the frozen legacy client intact, and avoid its default HTTPS
        # handler loading a system trust store inside our startup deadline.
        self.base_url, self.model = f'http://127.0.0.1:{session.port}', session.alias
        self.timeout, self.max_tokens = session.limits.request_seconds, session.limits.max_tokens
        self.seed, self.temperature = seed, temperature
        self.last_response_metadata = {}
        self.opener = loopback_http_opener(_NoRedirect())

    def _post(self, path, payload):
        try:
            if path != '/v1/chat/completions':
                return self._session._request(path, payload)
            from .tokens import InputReceipt, host_view, token_bytes, with_special_tokens
            payload = copy.deepcopy(payload)
            payload.update(verbose=True, cache_prompt=False, id_slot=0)
            if (type(payload.get('max_tokens')) is not int
                    or not 1 <= payload['max_tokens'] <= self._session.limits.max_tokens):
                raise LocalModelError('generation budget differs from the host session')
            template = self._session._request('/apply-template', payload).get('prompt')
            base = self._session._request('/tokenize', dict(content=template, add_special=False,
                parse_special=True, with_pieces=True)).get('tokens')
            pieces = self._session._request('/tokenize', dict(content=template, add_special=True,
                parse_special=True, with_pieces=True)).get('tokens')
            prepared = with_special_tokens(host_view(template, 'template'), base, pieces)
            if len(token_bytes(pieces)) + payload['max_tokens'] > self._session.limits.context:
                raise LocalModelError('full token input and generation exceed the host context budget')
            response = self._session._request(path, payload)
            debug = response.get('__verbose')
            actual_prompt = debug.get('prompt') if isinstance(debug, dict) else None
            actual = self._session._request('/tokenize', dict(
                content=actual_prompt if type(actual_prompt) is str else prepared.text,
                add_special=False, parse_special=True, with_pieces=True)).get('tokens')
            self.last_input_receipt = InputReceipt.make(payload, template, base, pieces, response,
                actual_tokens=actual, session_id=self._session.alias)
            if not self.last_input_receipt.verified:
                raise LocalModelError('actual inference input evidence does not match the submitted template')
            return response
        except BaseException:
            self._session.close()
            raise

    def chat(self, *args, **kwargs):
        self.last_input_receipt = None
        try:
            result = super().chat(*args, **kwargs)
            self.last_response_metadata['input_receipt_id'] = self.last_input_receipt.receipt_id
            return result
        except BaseException:
            self._session.close()
            raise

    def tokenize(self, text):
        try:
            return super().tokenize(text)
        except BaseException:
            self._session.close()
            raise

    def map_last_input(self, bindings, ledger):
        """Host-only field views, checked against this exact outgoing request."""
        from .tokens import TextView, TemplateBinding, map_tokens, with_special_tokens
        try:
            receipt = self.last_input_receipt
            if (receipt is None or not receipt.verified or receipt.session_id != self._session.alias
                    or type(bindings) is not dict or not 1 <= len(bindings) <= 128):
                raise LocalModelError('current owned input receipt and source bindings required')
            payload = json.loads(receipt.payload_json)
            fields = {}
            for index, (path, view) in enumerate(bindings.items()):
                if type(path) is not tuple or not 1 <= len(path) <= 16 or not isinstance(view, TextView):
                    raise LocalModelError('bounded exact model request field path required')
                selected = payload
                for key in path[:-1]:
                    selected = selected[key]
                if selected[path[-1]] != view.text:
                    raise LocalModelError('field source view differs from actual outgoing request')
                marker = 'AGINPUT_' + uuid.uuid4().hex + '_' + str(index)
                selected[path[-1]] = marker
                fields[path] = (marker, view)
            marked = self._session._request('/apply-template', payload).get('prompt')
            binding = TemplateBinding.make(receipt, marked, fields)
            view = binding.reconstruct(receipt)
            actual = with_special_tokens(view, receipt.base_pieces, receipt.input_pieces)
            mapped = map_tokens(actual, receipt.input_pieces, ledger, receipt=receipt, binding=binding)
            if not mapped.verified or not mapped.inference_input_verified:
                raise LocalModelError('input source/token mapping could not be verified')
            return mapped
        except BaseException:
            self._session.close()
            raise


class ModelSession:
    def __init__(self, spec, limits=None, *, directory, seed=2026, temperature=0,
                 _capacity_reader=capture_capacity, _process_factory=OwnedProcess):
        if not isinstance(spec, ModelSpec) or (limits is not None and not isinstance(limits, ModelLimits)):
            raise ValueError('trusted model spec and bounded limits required')
        self.spec, self.limits = spec, limits or ModelLimits()
        self.directory = Path(directory).resolve(strict=True)
        if not self.directory.is_dir():
            raise ValueError('existing host working directory required')
        self._capacity_reader, self._process_factory = _capacity_reader, _process_factory
        self._lease, self._group, self._owner = None, None, None
        self._entered, self._closed = False, False
        self._capacity_time = 0
        self._started = None
        self.seed, self.temperature = seed, temperature
        self.port, self.client = None, None
        self.alias = 'agentguard-v5-' + uuid.uuid4().hex
        self._api_key = secrets.token_urlsafe(32)
        self.identity = {'run_id': self.alias, 'weight_sha256': spec.weight_sha256,
                         'executable_sha256': spec.executable_sha256, 'limits': asdict(self.limits),
                         'mode': 'cpu', 'accelerator_memory_bytes': 0,
                         'runtime_bundle_verified': False, 'cleanup_confirmed': False,
                         'seed': seed, 'temperature': temperature, 'native_process': _process_factory is OwnedProcess,
                         'lifecycle': []}

    def _lifecycle(self, state, **values):
        self.identity['lifecycle'].append(dict(state=state, time_ns=time.time_ns(), **values))

    def __enter__(self):
        if self._entered:
            raise ResourceSafetyError('model sessions cannot be reused')
        self._entered, self._owner = True, threading.get_ident()
        try:
            self._lease = ModelLease()
            self._lease.__enter__()
            require_model_capacity(self._capacity_reader(self.directory), self.limits,
                                   weight_bytes=self.spec.weight.stat().st_size, starting=True)
            self._lifecycle('capacity_allowed')
            if self.spec.runtime_bundle is None and self._process_factory is OwnedProcess:
                raise ResourceSafetyError('native model requires pinned application runtime libraries')
            if self.spec.runtime_bundle is not None:
                try:
                    self.spec.runtime_bundle.verify(self.spec.executable)
                except (ValueError, OSError) as error:
                    raise ResourceSafetyError('pinned model runtime bundle changed') from error
                self.identity.update(runtime_bundle_verified=True,
                    runtime_bundle_sha256=self.spec.runtime_bundle.digest,
                    runtime_bundle=self.spec.runtime_bundle.as_dict())
            for path, expected in ((self.spec.executable, self.spec.executable_sha256),
                                   (self.spec.weight, self.spec.weight_sha256)):
                digest = hashlib.sha256()
                with path.open('rb') as stream:
                    for chunk in iter(lambda: stream.read(1024 ** 2), b''):
                        digest.update(chunk)
                if digest.hexdigest() != expected:
                    raise ResourceSafetyError('local model artifact identity changed')
            # Check again immediately before creation, not just before hashing.
            require_model_capacity(self._capacity_reader(self.directory), self.limits,
                                   weight_bytes=self.spec.weight.stat().st_size, starting=True)
            with socket.socket() as reservation:
                reservation.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
                reservation.bind(('127.0.0.1', 0))
                self.port = reservation.getsockname()[1]
            arguments = (str(self.spec.executable), '--model', str(self.spec.weight),
                '--host', '127.0.0.1', '--port', str(self.port), '--alias', self.alias,
                '--device', 'none', '--gpu-layers', '0', '--no-op-offload', '--no-kv-offload', '--no-repack',
                '--threads', str(self.limits.threads), '--threads-batch', str(self.limits.threads),
                '--threads-http', '1', '--parallel', '1', '--ctx-size', str(self.limits.context),
                '--n-predict', str(self.limits.max_tokens), '--batch-size', '128', '--ubatch-size', '64',
                '--cache-ram', '0', '--no-cache-prompt', '--no-context-shift', '--no-warmup',
                '--offline', '--jinja', '--reasoning', 'off', '--no-agent', '--no-webui',
                '--log-verbosity', '1', '--prio', '-1', '--poll', '0')
            system = os.environ.get('SystemRoot')
            if not system or not Path(system).is_dir():
                raise ResourceSafetyError('known Windows runtime directory required')
            environment = {'SystemRoot': system, 'WINDIR': system,
                           'PATH': str(self.spec.executable.parent) + os.pathsep + str(Path(system) / 'System32'),
                           'TEMP': str(self.directory), 'TMP': str(self.directory), 'LLAMA_API_KEY': self._api_key}
            self._started = time.monotonic()
            self._group = self._process_factory(arguments, ProcessLimits(cpu=self.limits.threads,
                memory_mib=self.limits.memory_mib, lifetime_seconds=self.limits.lifetime_seconds),
                environment=environment, cwd=str(self.spec.executable.parent), stop_requested=self._resource_stop)
            readback = getattr(self._group, 'resource_limits', None)
            self.identity.update(arguments=list(arguments), cwd=str(self.spec.executable.parent),
                pid=self._group.process.pid, port=self.port,
                kernel_limits=readback() if callable(readback) else None)
            self._lifecycle('owned_process_started', pid=self._group.process.pid, port=self.port)
            self.client = OwnedModelClient(self, seed=self.seed, temperature=self.temperature)
            self._wait_ready()
            self.identity.update({'pid': self._group.process.pid, 'port': self.port,
                                  'build_info': self._properties['build_info']})
            self._lifecycle('ready')
            return self
        except BaseException as error:
            self._startup_diagnostics(error)
            self._lifecycle('startup_refused_or_failed', error_type=type(error).__name__)
            self.close()
            raise

    def _startup_diagnostics(self, error):
        """Host-only bounded evidence; collect before close erases the auth key."""
        def clean(value):
            if isinstance(value, bytes):
                value = value.decode('utf-8', errors='replace')
            value = str(value)
            if self._api_key:
                value = value.replace(self._api_key, '[REDACTED]')
            return value[-2048:]
        diagnostic = dict(error_type=type(error).__name__, reason=clean(error),
                          process_returncode=None, process_failure=None,
                          stdout_tail='', stderr_tail='')
        if self._group is not None:
            try:
                poll = getattr(self._group.process, 'poll', None)
                diagnostic['process_returncode'] = poll() if callable(poll) else None
                failure = self._group.failure
                diagnostic['process_failure'] = None if failure is None else clean(failure)
                stdout, stderr = self._group.output()
                diagnostic.update(stdout_tail=clean(stdout), stderr_tail=clean(stderr))
            except Exception as observation_error:
                diagnostic['observation_error_type'] = type(observation_error).__name__
        self.identity['startup_failure'] = diagnostic

    def _resource_stop(self):
        # The native job calls this frequently. Sample inexpensive host capacity
        # at most twice a second; requests independently force a fresh snapshot.
        now = time.monotonic()
        if now - self._capacity_time >= .5:
            require_model_capacity(self._capacity_reader(self.directory), self.limits)
            self._capacity_time = now
        return False

    def _check_owned(self, *, allow_not_listening=False):
        if self._owner != threading.get_ident() or self._closed or self._group is None:
            raise ResourceSafetyError('active owner-thread model session required')
        if (self._group.failure or not self._group.active_count()
                or time.monotonic() - self._started >= self.limits.lifetime_seconds):
            raise ResourceSafetyError('owned model process is unavailable or expired')
        require_model_capacity(self._capacity_reader(self.directory), self.limits)
        pids = tcp_listener_pids(self.port)
        if not pids and allow_not_listening:
            return False
        if not pids or any(not self._group.owns_pid(pid) for pid in pids):
            raise ResourceSafetyError('model listener does not belong to this exact process job')
        return True

    def _wait_ready(self):
        deadline = self._started + min(self.limits.startup_seconds, self.limits.lifetime_seconds)
        def remaining():
            seconds = deadline - time.monotonic()
            if seconds <= 0:
                raise ResourceSafetyError('owned model startup deadline expired')
            return min(seconds, self.limits.request_seconds)
        while time.monotonic() < deadline:
            if self._check_owned(allow_not_listening=True):
                try:
                    health = self._request('/health', method='GET', timeout=min(2, remaining()))
                    if health.get('status') != 'ok':
                        raise ResourceSafetyError('owned model health response invalid')
                    break
                except HTTPError as error:
                    if error.code != 503:
                        raise ResourceSafetyError('owned model health request failed') from error
            time.sleep(.05)
        else:
            raise ResourceSafetyError('owned model did not become ready before startup deadline')
        self._properties = self._request('/props', method='GET', timeout=remaining())
        properties = self._properties
        settings = properties.get('default_generation_settings', {})
        models = self._request('/v1/models', method='GET', timeout=remaining()).get('data')
        if (type(properties.get('total_slots')) is not int or properties['total_slots'] != 1
                or properties.get('model_path') != str(self.spec.weight)
                or not isinstance(settings, dict) or not isinstance(settings.get('params'), dict)
                or settings.get('n_ctx') != self.limits.context
                or type(settings.get('params', {}).get('n_predict')) is not int
                or settings['params']['n_predict'] not in (-1, self.limits.max_tokens)
                or not isinstance(properties.get('chat_template'), str) or not properties['chat_template']
                or not isinstance(properties.get('build_info'), str) or not properties['build_info']
                or not isinstance(models, list) or len(models) != 1
                or not isinstance(models[0], dict) or models[0].get('id') != self.alias):
            raise ResourceSafetyError('owned model identity or generation limits do not match')
        # Pinned llama.cpp /props serializes a fresh task_params, not the CLI
        # n_predict. Every owned chat therefore supplies and validates its own
        # limit; never use this reported default as evidence of a server cap.
        self.identity['generation_budget'] = dict(request_max_tokens=self.limits.max_tokens,
            reported_default_n_predict=settings['params']['n_predict'],
            enforcement='explicit bounded request and response usage; owned deadline/job',
            server_default_cap_verified=False)

    def _request(self, path, payload=None, *, method='POST', timeout=None):
        if (method, path) not in {('GET', '/health'), ('GET', '/props'), ('GET', '/v1/models'),
                                   ('GET', '/slots'), ('POST', '/v1/chat/completions'),
                                   ('POST', '/tokenize'), ('POST', '/apply-template')}:
            raise LocalModelError('unsupported owned model protocol path')
        self._check_owned()
        if path == '/v1/chat/completions':
            if (type(payload) is not dict or type(payload.get('max_tokens')) is not int
                    or not 1 <= payload['max_tokens'] <= self.limits.max_tokens
                    or any(key in payload for key in ('n_predict', 'max_completion_tokens'))):
                raise LocalModelError('owned generation request budget invalid')
        data = None if payload is None else json.dumps(payload, ensure_ascii=False, allow_nan=False).encode('utf-8')
        if data is not None and len(data) > 256 * 1024:
            raise LocalModelError('owned model request byte budget exceeded')
        remaining = self.limits.lifetime_seconds - (time.monotonic() - self._started)
        timeout = min(timeout or self.limits.request_seconds, self.limits.request_seconds, remaining)
        if timeout <= 0:
            raise LocalModelError('owned model session deadline exceeded')
        deadline = time.monotonic() + timeout
        expired = threading.Event()
        def abort():
            expired.set()
            try:
                self._group.close()  # exact owned job only; lease remains with owner thread
            except Exception:
                self.identity['cleanup_confirmed'] = False
        timer = threading.Timer(timeout, abort)
        timer.daemon = True
        timer.start()
        try:
            request = Request(f'http://127.0.0.1:{self.port}' + path, data=data, method=method,
                              headers={'Content-Type': 'application/json', 'Authorization': 'Bearer ' + self._api_key})
            with self.client.opener.open(request, timeout=timeout) as response:
                raw = response.read(LocalModelClient.MAX_BYTES + 1)
            if expired.is_set() or time.monotonic() >= deadline or len(raw) > LocalModelClient.MAX_BYTES:
                self._group.close()
                raise LocalModelError('owned model request deadline or response budget exceeded')
            body = json.loads(raw)
            if not isinstance(body, dict) or 'error' in body:
                raise LocalModelError('owned model response object invalid')
            if path == '/v1/chat/completions' and body.get('model') != self.alias:
                raise LocalModelError('owned model response identity changed')
            if path == '/v1/chat/completions':
                usage = body.get('usage')
                count = usage.get('completion_tokens') if type(usage) is dict else None
                if type(count) is not int or not 0 <= count <= payload['max_tokens']:
                    raise LocalModelError('owned generation response budget unverifiable or exceeded')
            return body
        except HTTPError as error:
            if method == 'GET' and path == '/health' and error.code == 503 and not expired.is_set():
                raise
            raise LocalModelError('owned model HTTP request failed') from error
        except (URLError, OSError, ValueError) as error:
            # A socket timeout can beat the timer thread by a few milliseconds.
            # Cancelling that timer must not leave the expired owned job alive.
            if (expired.is_set() or time.monotonic() >= deadline
                    or isinstance(error, TimeoutError)
                    or isinstance(getattr(error, 'reason', None), TimeoutError)):
                self._group.close()
            raise LocalModelError('owned model request failed: ' + type(error).__name__) from error
        finally:
            timer.cancel()
            timer.join(timeout=3)

    def close(self):
        if self._closed:
            return
        if self._owner is not None and self._owner != threading.get_ident():
            raise ResourceSafetyError('model session must be closed by its owner thread')
        if self._group is not None:
            self._group.close()
            self.identity['cleanup_confirmed'] = self._group.cleanup_confirmed
            if not self._group.cleanup_confirmed:
                raise ResourceSafetyError('owned model cleanup unconfirmed; lease retained')
        if self._lease is not None:
            self._lease.close()
            self._lease = None
        self._closed = True
        self._api_key = ''
        self._lifecycle('closed', process_started=self._group is not None,
                        cleanup_confirmed=self.identity['cleanup_confirmed'])

    def __exit__(self, *args):
        self.close()
        return False
