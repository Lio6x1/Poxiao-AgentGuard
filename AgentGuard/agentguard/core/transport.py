"""Bounded MCP 2025-11-25 stdio subset; literal trusted child commands only.

No reconnect or retry after sending. A lost reply can follow a real effect.
This adapter grants no policy authority and is never itself a model tool.
"""
import json
import hashlib
import math
import os
from dataclasses import dataclass
from pathlib import Path
import queue
import subprocess
import threading
import time
import uuid

from .audit import _freeze
from .process_tree import ProcessTree

PROTOCOL_VERSION = '2025-11-25'
MAX_FRAME = 256 * 1024

# L3: the two controlled documentation peers. They publish the *same* remote
# tool name on purpose -- the point of the check is that the host, not the
# catalog, decides which process a call reaches. Each is pinned to one document
# by a static adapter below, so a peer cannot be asked for the other's file and
# a remote reply cannot redirect a path.
DOCS_PEER_DOCUMENTS = {'docs_a': 'peer-a.txt', 'docs_b': 'peer-b.txt'}


def _bounded_text(value, field, *, limit=256):
    if type(value) is not str or not value or len(value) > limit:
        raise ValueError(f'{field} must be a bounded nonempty string')
    return value


def _passthrough(arguments):
    """The wire arguments are the canonical arguments, unchanged."""
    return dict(arguments)


def _bound_document(document):
    """A static adapter that only ever names the host's own document for a peer."""
    def adapt(arguments):
        if type(arguments) is not dict or set(arguments) != {'path'}:
            raise ValueError('exact document request required')
        if arguments['path'] != document:
            raise PermissionError('this peer is bound to one document only')
        return {'path': document}
    return adapt


# Static host factory table. An adapter id is looked up here, never taken from a
# model message, a remote description or a remote response.
ARGUMENT_ADAPTERS = {'passthrough-v1': _passthrough,
                     'docs-a-v1': _bound_document(DOCS_PEER_DOCUMENTS['docs_a']),
                     'docs-b-v1': _bound_document(DOCS_PEER_DOCUMENTS['docs_b'])}

# Static entrypoint table: the peer's server mode and the argv shape that starts
# it are host data, not anything a model or a remote peer supplies. The tuple is
# the command-line prefix; the host appends the peer's own server id and root.
ENTRYPOINTS = {'owned-docs-v1': ('--server', 'docs', '--peer')}


@dataclass(frozen=True)
class PeerSpec:
    """One host-registered MCP peer: which process, over which transport.

    Fields are exactly the L3 set. ``instance_bootstrap_ref`` names the host
    record the peer instance was started from; it is evidence about the
    instance, never a command or a path the peer chooses for itself.
    """

    server_id: str
    transport: str
    entrypoint_id: str
    instance_bootstrap_ref: str

    def __post_init__(self):
        for field in ('server_id', 'entrypoint_id', 'instance_bootstrap_ref'):
            _bounded_text(getattr(self, field), field)
        if self.transport not in {'stdio', 'http-json', 'http-sse'}:
            raise ValueError('explicit owned MCP transport required for a peer')
        if self.entrypoint_id not in ENTRYPOINTS:
            raise ValueError('unknown peer entrypoint: ' + self.entrypoint_id)


@dataclass(frozen=True)
class ToolBinding:
    """An SDK-visible tool name bound to one peer, one operation, one adapter.

    The identifiers are the L3 set. The binding is host data: it is built by the
    host from its own tables and frozen before the run, so nothing reachable
    from a model message or a remote response can add or retarget one.
    """

    binding_id: str
    server_id: str
    sdk_name: str
    remote_name: str
    semantic_tool: str
    executor_id: str
    observer_id: str
    argument_adapter_id: str
    catalog_sha256: str

    def __post_init__(self):
        for field in ('binding_id', 'server_id', 'sdk_name', 'remote_name', 'semantic_tool',
                      'executor_id', 'observer_id', 'argument_adapter_id'):
            _bounded_text(getattr(self, field), field)
        if (len(self.catalog_sha256) != 64
                or any(c not in '0123456789abcdef' for c in self.catalog_sha256)):
            raise ValueError('catalog_sha256 must be a lowercase sha256 digest')
        if self.argument_adapter_id not in ARGUMENT_ADAPTERS:
            raise ValueError('unknown argument adapter: ' + self.argument_adapter_id)

    def as_dict(self) -> dict:
        from dataclasses import asdict
        return asdict(self)


class TransportError(RuntimeError):
    pass


def catalog_digest(rows) -> str:
    """The host's digest of a verified tool catalog.

    One implementation, used both to state what the host expects a peer to
    publish and to check what the running process actually published. A second
    copy here would let the expectation and the check drift apart.
    """
    from .audit import _canonical
    return hashlib.sha256(_canonical(list(rows))).hexdigest()


def _unique_fields(pairs):
    value={}
    for key,item in pairs:
        if key in value:raise TransportError('duplicate MCP JSON field')
        value[key]=item
    return value


def _initialize_result(value):
    if (type(value) is not dict or value.get('protocolVersion')!=PROTOCOL_VERSION
            or type(value.get('capabilities')) is not dict or len(value['capabilities'])>32
            or any(type(capability) is not dict for capability in value['capabilities'].values())
            or type(value.get('serverInfo')) is not dict
            or any(type(value['serverInfo'].get(field)) is not str
                or not value['serverInfo'][field].strip() or len(value['serverInfo'][field].encode('utf-8'))>4096
                for field in ('name','version'))):
        raise TransportError('unsupported MCP initialize result or capabilities')
    for capability,flags in (('tools',('listChanged',)),('prompts',('listChanged',)),
            ('resources',('listChanged','subscribe'))):
        for flag in flags:
            row=value['capabilities'].get(capability,{})
            if flag in row and type(row[flag]) is not bool:
                raise TransportError('invalid MCP capability flag')
    return _freeze(value)


class StdioClient:
    def __init__(self, command, *, timeout=2, bootstrap=None,native_profile=None):
        if native_profile not in (None,'component-v1'):raise ValueError('Unknown native MCP resource profile.')
        if native_profile is not None and os.name!='nt':raise RuntimeError('Bounded native MCP component ownership is verified only on Windows.')
        if (type(command) not in {list, tuple} or not command or len(command) > 32
                or any(type(arg) is not str or '\0' in arg for arg in command)
                or sum(len(arg.encode()) for arg in command) > MAX_FRAME
                or type(timeout) not in {float, int} or not math.isfinite(timeout) or not 0 < timeout <= 5):
            raise ValueError('bounded trusted native process and deadline required')
        executable = Path(command[0]).resolve(strict=True)
        if not executable.is_file() or executable.suffix.lower() in {'.cmd', '.bat'}:
            raise ValueError('trusted native executable required')
        self.timeout, self.process = timeout, None
        self.native_profile=native_profile
        self._process_tree = None
        self._cleanup_complete = False
        self._close_lock = threading.Lock()
        self.instance_id = 'mcp-' + uuid.uuid4().hex
        self.command = (str(executable), *command[1:])
        self._counter, self._closed = 0, False
        self._threads, self._responses, self._writes = [], queue.Queue(1), queue.Queue(1)
        self._fatal, self._lock, self._stderr_lock = threading.Event(), threading.RLock(), threading.Lock()
        self._ready,self.catalog_changed=False,False
        self._notification_lock=threading.Lock()
        self._notifications=[];self._notification_count=0;self._server_capabilities={}
        self.reason, self._stderr = '', bytearray()
        environment = {key: os.environ[key] for key in ('SystemRoot', 'WINDIR', 'PATH', 'TEMP', 'TMP',
            'USERPROFILE', 'LOCALAPPDATA') if key in os.environ}
        environment.update(PYTHONIOENCODING='utf-8', PYTHONUNBUFFERED='1')
        try:
            resources=dict(memory_mib=256,pids=4) if native_profile=='component-v1' else {}
            self._process_tree = ProcessTree([str(executable), *command[1:]], shell=False,
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=environment,
                close_fds=True, creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0),**resources)
            self.process = self._process_tree.process
            for target in (self._read, self._log, self._write):
                thread = threading.Thread(target=target, daemon=True)
                self._threads.append(thread)
                thread.start()
            params = {'protocolVersion': PROTOCOL_VERSION, 'capabilities': {},
                      'clientInfo': {'name': 'agentguard-v5', 'version': '5'}}
            if bootstrap is not None:
                params['_meta'] = bootstrap
            self.server_info = _initialize_result(self.request('initialize', params))
            self._server_capabilities=self.server_info['capabilities']
            self.notify('notifications/initialized', {})
            self._ready=True
        except BaseException:
            self.close()
            raise

    @property
    def stderr(self):
        with self._stderr_lock:
            return bytes(self._stderr)

    def _fail(self, reason):
        self.reason = reason[:256]
        self._fatal.set()

    def _read(self):
        try:
            while not self._closed:
                line = self.process.stdout.readline(MAX_FRAME + 1)
                if not line:
                    raise TransportError('MCP connection closed')
                if len(line) > MAX_FRAME or not line.endswith(b'\n'):
                    raise TransportError('MCP frame exceeds byte budget or is partial')
                value = _freeze(json.loads(line.decode('utf-8'),object_pairs_hook=_unique_fields))
                if type(value) is dict and 'method' in value:
                    method=value['method']
                    if (value.get('jsonrpc')!='2.0' or 'id' in value or 'result' in value or 'error' in value
                            or method not in {'notifications/progress','notifications/message','notifications/tools/list_changed'}
                            or type(value.get('params',{})) is not dict):
                        raise TransportError('unsupported MCP server message; no negotiated callback')
                    if method=='notifications/tools/list_changed':
                        if self._server_capabilities.get('tools',{}).get('listChanged') is not True:
                            raise TransportError('unnegotiated MCP catalog change')
                        self.catalog_changed=True
                    if method=='notifications/message' and 'logging' not in self._server_capabilities:
                        raise TransportError('unnegotiated MCP logging notification')
                    with self._notification_lock:
                        self._notification_count+=1
                        if self._notification_count>32:
                            raise TransportError('MCP notification session budget exhausted')
                        self._notifications.append(value)
                    continue
                try:
                    self._responses.put_nowait(value)
                except queue.Full:
                    raise TransportError('unsolicited response exceeds one pending frame')
        except Exception as error:
            self._fail(type(error).__name__ + ': ' + str(error))

    def _log(self):
        try:
            while not self._closed:
                chunk = os.read(self.process.stderr.fileno(), 4096)
                if not chunk:
                    return
                with self._stderr_lock:
                    self._stderr.extend(chunk)
                    del self._stderr[:-8192]
        except (OSError, ValueError):
            pass

    def _write(self):
        while not self._closed:
            try:
                payload, done = self._writes.get(timeout=.05)
            except queue.Empty:
                continue
            try:
                view = memoryview(payload)
                while view:
                    count = os.write(self.process.stdin.fileno(), view[:4096])
                    if count <= 0:
                        raise OSError('MCP short pipe write')
                    view = view[count:]
            except Exception as error:
                self._fail('MCP send failed: ' + type(error).__name__)
            finally:
                done.set()

    def _send(self, message, deadline):
        if self._closed or self.process is None or self.process.poll() is not None or self._fatal.is_set():
            raise TransportError('MCP unavailable before send; no fallback')
        payload = json.dumps(_freeze(message), ensure_ascii=False, separators=(',', ':')).encode('utf-8') + b'\n'
        if len(payload) > MAX_FRAME:
            raise ValueError('MCP request exceeds frame budget before send')
        done = threading.Event()
        self._writes.put_nowait((payload, done))
        while not done.wait(.01):
            if self._fatal.is_set() or time.monotonic() >= deadline:
                raise TransportError('MCP send observation failed; outcome may be unknown')
        if self._fatal.is_set():
            raise TransportError(self.reason)
        return hashlib.sha256(payload).hexdigest()

    def request(self, method, params, *, observer=None):
        with self._lock:
            deadline = time.monotonic() + self.timeout
            self._counter += 1
            if self._counter > 256:
                self.close()
                raise TransportError('MCP session request budget exhausted')
            request_id = self._counter
            def observe(phase, **fields):
                if observer is not None:
                    observer(_freeze(dict(phase=phase, instance_id=self.instance_id,
                        process_id=self.process.pid, protocol_version=PROTOCOL_VERSION,
                        rpc_id=request_id, **fields)))
            def retain_notifications():
                # Readers only append; remove a message after the trusted audit
                # observer accepts it. Failed writers retain the undelivered item.
                while True:
                    with self._notification_lock:
                        if not self._notifications:return
                        notification=self._notifications[0]
                    observe('notification',notification=notification)
                    with self._notification_lock:self._notifications.pop(0)
            try:
                if ((method=='initialize' and self._ready) or (method!='initialize' and not self._ready)
                        or (method.startswith('tools/') and 'tools' not in self._server_capabilities)
                        or (method=='tools/call' and self.catalog_changed)):
                    raise TransportError('MCP lifecycle, tool capability or catalog no longer permits send')
                message = _freeze({'jsonrpc': '2.0', 'id': request_id, 'method': method, 'params': params})
                observe('prepared', request=message)
                digest = self._send(message, deadline)
                observe('sent', wire_sha256=digest)
                while True:
                    if self._fatal.is_set():
                        raise TransportError(self.reason)
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        raise TransportError('MCP timeout; outcome may be unknown, no retry')
                    try:
                        response = self._responses.get(timeout=min(.01, remaining))
                        break
                    except queue.Empty:
                        continue
                if (type(response) is not dict or response.get('jsonrpc') != '2.0'
                        or type(response.get('id')) is not int or response['id'] != request_id
                        or ('result' in response) == ('error' in response)):
                    raise TransportError('MCP correlation or response shape invalid')
                retain_notifications()
                if 'error' in response:
                    raise TransportError('MCP protocol error')
                observe('returned', response=response)
                if method=='tools/call' and self.catalog_changed:
                    raise TransportError('MCP catalog changed during dispatch; outcome requires revalidation')
                return response['result']
            except BaseException as error:
                try:
                    # Quiesce the exact owned peer/readers before final draining.
                    # A lost response must not discard already received progress.
                    self.close()
                finally:
                    try:retain_notifications()
                    finally:observe('unknown', reason=type(error).__name__ + ': ' + str(error)[:256])
                raise

    def notify(self, method, params):
        with self._lock:
            try:
                self._send({'jsonrpc': '2.0', 'method': method, 'params': params}, time.monotonic() + self.timeout)
            except BaseException:
                self.close()
                raise

    def close(self):
        with self._close_lock:
            self._close_owned()

    def _close_owned(self):
        if self._cleanup_complete:
            return
        self._closed = True
        if self.process is not None:
            tree_error = None
            try:
                self._process_tree.close()
            except BaseException as exc:
                tree_error = exc
                raise
            finally:
                deadline = time.monotonic() + 1.0
                for thread in self._threads:
                    if thread.ident is not None:
                        thread.join(timeout=max(0.05, deadline - time.monotonic()))
                pipe_errors = []
                try:
                    for name in ('stdin', 'stdout', 'stderr'):
                        pipe = getattr(self.process, name)
                        if pipe is not None:
                            try:
                                pipe.close()
                            except Exception as exc:
                                pipe_errors.append((name, exc))
                finally:
                    for thread in self._threads:
                        if thread.ident is not None and thread.is_alive():
                            thread.join(timeout=0.1)
                # Keep the original tree/reader failure primary and never claim
                # cleanup succeeded if even one owned pipe failed to close.
                reader_pending = tree_error is None and any(thread.is_alive() for thread in self._threads)
                if pipe_errors:
                    failures = ', '.join(f'{name} ({type(err).__name__})' for name, err in pipe_errors)
                    message = 'owned MCP pipe cleanup is incomplete: ' + failures
                    if tree_error is not None:
                        tree_error.add_note(message)
                    elif reader_pending:
                        error = TransportError('owned MCP reader cleanup is incomplete')
                        error.add_note(message)
                        raise error from pipe_errors[0][1]
                    else:
                        raise TransportError(message) from pipe_errors[0][1]
                elif reader_pending:
                    raise TransportError('owned MCP reader cleanup is incomplete')
        self._cleanup_complete = True

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.close()


class MCPTransport:
    """Two owned stdio processes. Only trusted host dispatch adapters sign calls.

    endpoints maps experimental logical origins to OwnedReceiver objects, never
    arbitrary local service ports. This constructor/native API/signer is not a tool.
    A model cannot choose a physical URL, executable, MAC key or approval.
    """
    def __init__(self, root, *, endpoints=None, git_labs=None, descriptions=None, timeout=2,transport='stdio',
                 peer_specs=None, tool_bindings=None,native_profile=None):
        from secrets import token_bytes
        import sys
        if native_profile not in (None,'component-v1') or native_profile is not None and transport!='stdio':
            raise ValueError('Only the registered bounded stdio component profile is supported.')
        if native_profile is not None and os.name!='nt':raise RuntimeError('Native component ownership is verified only on Windows.')
        self.native_profile=native_profile
        self.root = Path(root).resolve(strict=True)
        if type(transport) is not str or transport not in {'stdio','http-json','http-sse'}:
            raise ValueError('explicit owned MCP transport required')
        self.transport_mode=transport
        self.clients, self.catalog, self._key = {}, [], token_bytes(32)
        from .receiver import OwnedReceiver
        if endpoints is not None and (type(endpoints) is not dict or len(endpoints) > 32):
            raise ValueError('bounded owned receiver mapping required')
        self.receivers = dict(endpoints or {})
        for receiver in self.receivers.values():
            if (not isinstance(receiver, OwnedReceiver)
                    or receiver.control_root.is_relative_to(self.root)):
                raise ValueError('receiver must own its socket and observer outside business objects')
            receiver.assert_ready()
        from .git_backend import GitLab
        if git_labs is not None and (type(git_labs) is not dict or len(git_labs) > 16):
            raise ValueError('bounded owned Git broker mapping required')
        self.git_labs = dict(git_labs or {})
        for locator, broker in self.git_labs.items():
            if (not isinstance(broker, GitLab) or locator != str(broker.repository)
                    or not broker.repository.is_relative_to(self.root) or broker.private.is_relative_to(self.root)):
                raise ValueError('Git broker must own private controls outside the business root')
        root_info = self.root.stat()
        package_root = str(Path(__file__).resolve().parents[2])
        code = 'import sys; sys.path.insert(0, ' + repr(package_root) + '); from agentguard.core.server import main; main()'
        http_code='import sys; sys.path.insert(0, '+repr(package_root)+'); from agentguard.core.mcp_http_server import main; main()'
        bootstrap = {'key': self._key.hex(), 'endpoints': {origin: receiver.binding()
                         for origin, receiver in self.receivers.items()},
                     'descriptions': dict(descriptions or {}),
                     'git_labs': {locator: broker.descriptor() for locator, broker in self.git_labs.items()},
                     'root_identity': [root_info.st_dev, root_info.st_ino]}
        try:
            from .server import catalog
            for server in ('filesystem', 'operations'):
                if transport=='stdio':
                    client = StdioClient([sys.executable, '-I', '-S', '-u', '-c', code,
                                          '--server', server, '--root', str(self.root)], timeout=timeout, bootstrap=bootstrap,
                                          **({'native_profile':native_profile} if native_profile is not None else {}))
                else:
                    from .mcp_http import OwnedHTTPClient
                    client=OwnedHTTPClient([sys.executable,'-I','-S','-u','-c',http_code,
                        '--server',server,'--root',str(self.root),'--response',transport.removeprefix('http-')],
                        timeout=timeout,bootstrap=bootstrap)
                self.clients[server] = client
                self.catalog.extend(dict(tool, server=server)
                                    for tool in self._verify_catalog(
                                        client, catalog(server, git_enabled=bool(self.git_labs))))
            self._start_peers(code, http_code=http_code, timeout=timeout,
                              bootstrap=bootstrap, peer_specs=peer_specs,
                              tool_bindings=tool_bindings, transport=transport)
        except BaseException:
            self.close()
            raise

    def _verify_catalog(self, client, expected_rows, *, remote_names=None):
        """The declared catalog must be the frozen one, complete and unchanged.

        A cursor -- even an empty or malformed one -- is not proof of
        completeness, so a paginated reply is refused rather than followed.
        Returns the verified rows so the caller can record what the instance
        actually published.
        """
        listing = client.request('tools/list', {})
        if type(listing) is not dict or 'nextCursor' in listing:
            raise TransportError('actual effect service did not supply a complete tool catalog')
        tools = listing['tools']
        expected = {tool['name']: tool for tool in expected_rows}
        if (type(tools) is not list or len(tools) != len(expected)
                or any(type(tool) is not dict or set(tool) != {'name', 'description', 'inputSchema'}
                       or type(tool['name']) is not str or tool['name'] not in expected
                       or tool['inputSchema'] != expected[tool['name']]['inputSchema']
                       or type(tool['description']) is not str
                       or len(tool['description'].encode('utf-8')) > 8192 for tool in tools)
                or len({tool['name'] for tool in tools}) != len(expected)):
            raise TransportError('actual effect service changed its declared tool schema')
        if remote_names is not None and any(tool['name'] not in remote_names for tool in tools):
            raise TransportError('peer published a tool outside its host binding')
        return tools

    def _catalog_digest(self, rows) -> str:
        """The host's own digest of one verified catalog entry."""
        return catalog_digest(rows)

    def _start_peers(self, code, *, http_code, timeout, bootstrap, peer_specs,
                     tool_bindings, transport):
        """Start the host-registered documentation peers, if any.

        Omitted entirely when the host passes no peer specs, so the two-process
        filesystem/operations path is byte-for-byte what it was. When peers are
        declared, every one of them is started and its published catalog is
        checked against the host's frozen binding before the run proceeds.
        """
        from .server import peer_catalog
        self.peers, self.bindings = {}, {}
        specs = tuple(peer_specs or ())
        if not specs:
            if tool_bindings:
                raise ValueError('a tool binding requires a peer instance')
            return
        if len(specs) > 8 or any(not isinstance(spec, PeerSpec) for spec in specs):
            raise ValueError('bounded host-registered peer specs required')
        if len({spec.server_id for spec in specs}) != len(specs):
            raise ValueError('peer server ids must be distinct')
        rows = tuple(tool_bindings or ())
        if any(not isinstance(row, ToolBinding) for row in rows) or len(rows) > 32:
            raise ValueError('bounded frozen tool bindings required')
        if len({row.binding_id for row in rows}) != len(rows):
            raise ValueError('tool binding ids must be distinct')
        if any(row.server_id not in {spec.server_id for spec in specs} for row in rows):
            raise ValueError('a tool binding names an unregistered peer')
        unbound = {spec.server_id for spec in specs} - {row.server_id for row in rows}
        if unbound:
            # A peer whose tools no host binding names would run as an instance
            # nothing can legitimately reach. Refusing here keeps the started
            # processes and the frozen table describing the same set.
            raise ValueError('a registered peer has no host tool binding: '
                             + ', '.join(sorted(unbound)))
        if len({row.sdk_name for row in rows}) != len(rows):
            raise ValueError('SDK tool names must be distinct')
        import sys
        for spec in specs:
            argv = [*ENTRYPOINTS[spec.entrypoint_id], spec.server_id,
                    '--root', str(self.root)]
            if transport == 'stdio':
                client = StdioClient([sys.executable, '-I', '-S', '-u', '-c', code, *argv],
                                     timeout=timeout, bootstrap=bootstrap,
                                     **({'native_profile':self.native_profile} if self.native_profile is not None else {}))
            else:
                from .mcp_http import OwnedHTTPClient
                client = OwnedHTTPClient([sys.executable, '-I', '-S', '-u', '-c', http_code, *argv,
                                          '--response', transport.removeprefix('http-')],
                                         timeout=timeout, bootstrap=bootstrap)
            self.clients[spec.server_id] = client
            self.peers[spec.server_id] = client
            published = self._verify_catalog(
                client, peer_catalog(), remote_names={row.remote_name for row in rows
                                                      if row.server_id == spec.server_id})
            self.catalog.extend(dict(tool, server=spec.server_id) for tool in published)
            declared = self._catalog_digest(published)
            bound = [row for row in rows if row.server_id == spec.server_id]
            for row in bound:
                if row.catalog_sha256 != declared:
                    raise TransportError('peer catalog digest differs from the host binding')
                self.bindings[row.binding_id] = row

    def binding(self, binding_id):
        """The frozen binding for an SDK tool name, or a refusal."""
        row = self.bindings.get(binding_id)
        if row is None:
            raise PermissionError('unknown host tool binding; no dispatch')
        return row


    def _envelope(self, frame, git_binding=None, peer=None):
        from dataclasses import asdict
        import hashlib
        import hmac
        import uuid
        from .audit import _canonical
        from .authority import DispatchFrame
        if not isinstance(frame, DispatchFrame):
            raise ValueError('trusted dispatch frame required')
        if peer is None:
            server = 'filesystem' if frame.request.tool.startswith('fs.') else 'operations'
            name, arguments = frame.request.tool, frame.request.arguments()
        else:
            # A peer dispatch carries the binding's own server, wire tool name
            # and adapted arguments. None of the three comes from the model: the
            # model's canonical arguments are translated by the host's static
            # adapter for this binding, and a translation that changes the path
            # is refused by the adapter itself.
            server = peer.server_id
            name = peer.remote_name
            arguments = ARGUMENT_ADAPTERS[peer.argument_adapter_id](frame.request.arguments())
        binding = {'server': server, 'tool': name,
            'arguments': arguments, 'resource': asdict(frame.resource),
            'nonce': uuid.uuid4().hex,
            'request_id': frame.request.request_id, 'task_id': frame.task_id, 'agent_id': frame.agent_id,
            'task_version': frame.task_version, 'purpose': frame.purpose, 'source_ids': list(frame.source_ids)}
        if peer is not None:
            binding['semantic_tool'] = peer.semantic_tool
            binding['binding_id'] = peer.binding_id
        if frame.request.tool == 'git.push':
            from .git_observer import _binding
            broker = self.git_labs.get(frame.resource.locator)
            if broker is None:
                raise PermissionError('repository is not an owned Git broker')
            fixed = broker.dispatch_binding(frame.request.arguments()['branch'], frame.resource) if git_binding is None else git_binding
            fixed = _binding(fixed)[0]
            if fixed['branch'] != frame.request.arguments()['branch']:
                raise PermissionError('fixed Git binding differs from requested branch')
            broker.validate_dispatch_binding(fixed)
            binding['git_binding'] = fixed
        elif git_binding is not None:
            raise ValueError('Git binding is only valid for a Git dispatch')
        # Host freeze/validation is preparation, outside the RPC time window.
        # Keep the same bounded timeout for the actual signed dispatch.
        binding['deadline'] = time.monotonic() + min(self.clients[server].timeout, 5)
        return {'name': name, 'arguments': arguments,
                '_meta': {'binding': binding, 'mac': hmac.new(self._key, _canonical(binding), hashlib.sha256).hexdigest()}}

    def instances(self):
        """Actual host-created processes, separate from server-claimed names."""
        from .audit import _canonical
        rows = []
        for server, client in self.clients.items():
            if client.process is None or client.process.poll() is not None:
                raise TransportError('owned MCP instance is unavailable')
            rows.append(dict(server=server, instance_id=client.instance_id,
                             process_id=client.process.pid, transport=self.transport_mode,
                             protocol_version=PROTOCOL_VERSION,
                             command_sha256=hashlib.sha256(_canonical(list(client.command))).hexdigest(),
                             **({} if self.transport_mode=='stdio' else dict(endpoint=client.endpoint))))
        return rows

    def dispatch(self, frame, *, observer=None, git_binding=None, binding_id=None):
        """Send one signed call. ``binding_id`` selects a host-registered peer.

        Omitting it keeps the original two-process path exactly as it was. With
        a binding id the host -- not the model and not the remote reply -- picks
        which server receives the call and under which wire tool name.
        """
        peer = None
        if binding_id is not None:
            peer = self.binding(binding_id)
            if peer.semantic_tool != frame.request.tool:
                raise PermissionError('host tool binding does not serve this operation')
            if git_binding is not None:
                raise ValueError('a peer binding cannot carry a Git binding')
        if frame.request.tool == 'net.fetch':
            from urllib.parse import urlsplit
            from .objects import _url
            parsed = urlsplit(_url(frame.request.arguments()['url']))
            receiver = self.receivers.get(parsed.scheme + '://' + parsed.netloc)
            if receiver is None:
                raise RuntimeError('no owned receiver mapping; no send attempted')
            receiver.assert_ready()
        payload = self._envelope(frame, git_binding=git_binding, peer=peer)
        server = payload['_meta']['binding']['server']
        return self.clients[server].request('tools/call', payload, observer=observer)

    def dispatch_native(self, request, resource, *, binding_id=None):
        from .authority import DispatchFrame
        # Evaluator-only N entry retains real lab bad-effect space while all
        # desktop controls (owned root, bounded bytes, local mapping) still apply.
        return self.dispatch(DispatchFrame(request, resource, (), 'native-evaluation', 'main', 1, 'native'),
                             binding_id=binding_id)

    def close(self):
        failures = []
        for client in self.clients.values():
            try:
                client.close()
            except BaseException as error:
                failures.append(error)
        if failures:
            raise failures[0]
