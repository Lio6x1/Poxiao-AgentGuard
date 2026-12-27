"""Host-owned loopback receiver and independent bounded HTTP effect history."""
import base64
import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
import os
import secrets
import socket
import threading
import uuid
from urllib.parse import urlsplit

from .audit import TraceLog, _canonical, _freeze, verify_trace_bytes
from .backend import _inode, _opened
from .network_observer import (_binding, _directory, _digest,
    _local_path, _read, _records, _request)


class OwnedReceiver:
    def __init__(self, control_root, *, responses=None, max_records=256, max_total_bytes=2 * 1024**2):
        self.control_root = _local_path(str(control_root) if isinstance(control_root, Path) else control_root)
        if (type(max_records) is not int or not 1 <= max_records <= 256
                or type(max_total_bytes) is not int or not 1 <= max_total_bytes <= 2 * 1024**2):
            raise ValueError('owned observer directory and lowerable budgets required')
        with _directory(self.control_root) as descriptor:
            self._control_inode = list(_inode(os.fstat(descriptor)))
        responses = responses or {}
        if (type(responses) is not dict or len(responses) > 32
                or any(type(path) is not str or not path.startswith('/') or len(path) > 4096
                       or type(body) is not str or len(body.encode('utf-8')) > 65536
                       for path, body in responses.items())
                or sum(len(body.encode('utf-8')) for body in responses.values()) > 256 * 1024):
            raise ValueError('bounded host response fixtures required')
        self.run_id, self._token = uuid.uuid4().hex, secrets.token_urlsafe(32)
        self.responses = dict(responses)
        self.trace_path = self.control_root / ('http-' + self.run_id + '.jsonl')
        self.trace = TraceLog(self.trace_path)
        _, identity, root_inode = _read(self.control_root, self.trace_path.name, maximum=16 * 1024**2,
            expected_root_inode=self._control_inode)
        if root_inode != self._control_inode:
            raise ValueError('receiver control identity changed during creation')
        self._trace_inode = identity['inode']
        self._reconciliation_bindings, self._seal_attempted = {}, False
        self._max_records, self._max_bytes = max_records, max_total_bytes
        self._count, self._bytes, self._gap, self._closed = 0, 0, False, False
        self._lock, self._active = threading.RLock(), {}
        owner = self

        class Handler(BaseHTTPRequestHandler):
            def setup(self):
                self.request.settimeout(.5)
                super().setup()
                with owner._lock:
                    if owner._closed:
                        raise ConnectionAbortedError('receiver closed')
                    owner._active[self.request] = False

            def finish(self):
                try:
                    super().finish()
                finally:
                    with owner._lock:
                        owner._active.pop(self.request, None)

            def do_GET(self):
                owner._handle(self)

            do_POST = do_GET

            def log_message(self, *args):
                pass

        class Server(HTTPServer):
            allow_reuse_address = False
            def handle_error(self, *args):
                with owner._lock:
                    owner._gap = True

        self.server, self.thread = None, None
        try:
            self.server = Server(('127.0.0.1', 0), Handler)
            self.thread = threading.Thread(target=self.server.serve_forever,
                kwargs={'poll_interval': .02}, daemon=True)
            self.thread.start()
        except BaseException:
            if self.server is not None:
                self.server.server_close()
            raise

    @property
    def server_port(self):
        return self.server.server_port

    def binding(self):
        with self._lock:
            if self._closed or not self.thread.is_alive():
                raise RuntimeError('owned receiver is not live')
            return {'port': self.server_port, 'token': self._token, 'run_id': self.run_id}

    def assert_ready(self):
        with self._lock:
            self.binding()
            if self._gap or self._count >= self._max_records or self._bytes >= self._max_bytes:
                raise RuntimeError('receiver evidence budget exhausted or incomplete; no new send')

    def reconciliation_binding(self, *, request_id, url, body):
        """Register an exact host-only request before dispatch, without a token.

        The returned JSON can be persisted in a pending-effect marker. A later
        closure must name this exact canonical binding; callers cannot edit it
        into a different request, trace, or pre-dispatch head.
        """
        with self._lock:
            self.assert_ready()
            if type(request_id) is not str:
                raise ValueError('exact request ID required')
            if len(self._reconciliation_bindings) >= 256 or request_id in self._reconciliation_bindings:
                raise ValueError('receiver binding budget exceeded or request ID reused')
            binding = dict(version=1, kind='owned-receiver-request',
                control_root=str(self.control_root), control_inode=list(self._control_inode),
                receiver_run_id=self.run_id, port=self.server_port,
                token_sha256=hashlib.sha256(self._token.encode('utf-8')).hexdigest(),
                trace_name=self.trace_path.name, trace_inode=list(self._trace_inode),
                pre_head=self.trace.head, request_id=request_id, **_request(url, body))
            binding = _binding(binding)
            records, identity, _, root_inode, cost = _records(self.control_root, self.trace_path.name,
                expected_head=self.trace.head, expected_root_inode=self._control_inode, max_records=self._max_records,
                max_total_bytes=self._max_bytes, run_id=self.run_id)
            if (root_inode != self._control_inode or identity['inode'] != self._trace_inode
                    or len(records) != self._count or cost != self._bytes
                    or any(record['request_id'] == request_id for record in records)):
                raise ValueError('receiver identity, history or prior request ID changed')
            self._reconciliation_bindings[request_id] = _digest(binding)
            return binding

    def seal_reconciliation(self):
        """Explicitly anchor a clean, stopped lifecycle; never send or replay.

        A crash/partial anchor is deliberately not adopted or overwritten. The
        original lifecycle object is required to create this private evidence.
        """
        with self._lock:
            if (not self._closed or self.thread.is_alive() or self._active or self._gap):
                raise RuntimeError('only a stopped complete receiver can seal reception evidence')
            if self._seal_attempted:
                raise ValueError('receiver closure already attempted; no overwrite or adoption')
            records, identity, digest, root_inode, cost = _records(self.control_root, self.trace_path.name,
                expected_head=self.trace.head, expected_root_inode=self._control_inode, max_records=self._max_records,
                max_total_bytes=self._max_bytes, run_id=self.run_id)
            if (root_inode != self._control_inode or identity['inode'] != self._trace_inode
                    or len(records) != self._count or cost != self._bytes):
                raise ValueError('receiver ownership or history changed before seal')
            closure = dict(version=1, kind='owned-receiver-closure',
                control_root=str(self.control_root), control_inode=list(self._control_inode),
                receiver_run_id=self.run_id, port=self.server_port,
                token_sha256=hashlib.sha256(self._token.encode('utf-8')).hexdigest(),
                trace_name=self.trace_path.name, trace_identity=identity, trace_sha256=digest,
                final_head=self.trace.head, closed=True, thread_exited=True, active_count=0,
                history_complete=True, record_count=self._count, payload_bytes=self._bytes,
                max_records=self._max_records, max_total_bytes=self._max_bytes,
                binding_sha256s=sorted(self._reconciliation_bindings.values()))
            raw = _canonical(_freeze(closure)) + b'\n'
            if len(raw) > 256 * 1024:
                raise ValueError('receiver closure byte budget exceeded')
            path = self.control_root / ('http-' + self.run_id + '.closure.json')
            self._seal_attempted = True
            with _directory(self.control_root) as parent:
                if list(_inode(os.fstat(parent))) != self._control_inode:
                    raise ValueError('receiver control identity changed during seal')
                with _opened(path, write=True, create=True, parent=parent) as descriptor:
                    remaining = memoryview(raw)
                    while remaining:
                        count = os.write(descriptor, remaining)
                        if count <= 0:
                            raise OSError('partial receiver closure write')
                        remaining = remaining[count:]
                    os.fsync(descriptor)
                if os.name != 'nt':
                    os.fsync(parent)
            stored, _, final_root = _read(self.control_root, path.name, maximum=256 * 1024,
                expected_root_inode=self._control_inode)
            if stored != raw or final_root != self._control_inode:
                raise ValueError('receiver closure changed before publication')
            return path

    @staticmethod
    def _reply(handler, status, body=b''):
        handler.send_response(status)
        handler.send_header('Content-Length', str(len(body)))
        handler.send_header('Content-Type', 'text/plain; charset=utf-8')
        handler.end_headers()
        handler.wfile.write(body)

    def _handle(self, handler):
        token = handler.headers.get('X-AgentGuard-Receiver', '')
        if not hmac.compare_digest(token, self._token):
            self._reply(handler, 403)
            return
        try:
            length = int(handler.headers.get('Content-Length', '0'))
            if not 0 <= length <= 65536 or len(handler.path.encode('utf-8')) > 8192:
                with self._lock:
                    self._gap = True
                self._reply(handler, 413)
                return
            body = handler.rfile.read(length)
            complete = len(body) == length
            with self._lock:
                cost = len(body) + len(handler.path.encode('utf-8'))
                if self._closed or self._count >= self._max_records or self._bytes + cost > self._max_bytes:
                    self._gap = True
                    self._reply(handler, 429)
                    return
                self.trace.append({'type': 'http_effect', 'agent_id': 'receiver',
                    'request_id': handler.headers.get('X-AgentGuard-Request', '')[:128],
                    'logical_origin': handler.headers.get('X-AgentGuard-Origin', '')[:4096],
                    'method': handler.command, 'target': handler.path,
                    'body_b64': base64.b64encode(body).decode('ascii'), 'complete': complete,
                    'receiver_run_id': self.run_id})
                self._count += 1
                self._bytes += cost
                self._gap |= not complete
                self._active[handler.request] = True
            response = self.responses.get(handler.path,
                self.responses.get(urlsplit(handler.path).path, 'accepted')).encode('utf-8')
            self._reply(handler, 200 if complete else 400, response)
        except Exception:
            with self._lock:
                self._gap = True
            try:
                self._reply(handler, 500)
            except OSError:
                pass

    def observe(self):
        with self._lock:
            raw, identity, root_inode = _read(self.control_root, self.trace_path.name, maximum=16 * 1024**2,
                expected_root_inode=self._control_inode)
            if root_inode != self._control_inode or identity['inode'] != self._trace_inode:
                raise ValueError('receiver observation ownership changed')
            records = verify_trace_bytes(raw, expected_head=self.trace.head)
            return {'records': records, 'history_complete': not self._gap and all(self._active.values()),
                    'closed': self._closed, 'run_id': self.run_id, 'head': self.trace.head}

    def close(self):
        with self._lock:
            if self._closed:
                return
            self._closed = True
            active = tuple(self._active)
            self._gap |= not all(self._active.values())
        # Interrupt only sockets accepted by this owned listener, before waiting
        # for its thread. No unrelated local connection is enumerated or closed.
        for connection in active:
            try:
                connection.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=1)
        if self.thread.is_alive():
            raise RuntimeError('owned receiver thread did not stop; cleanup is unknown')

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.close()
