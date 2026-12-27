"""AgentGuard Local OpenAI-Compatible Outbound Proxy for external Agent clients (e.g. WorkBuddy).

Listens on 127.0.0.1:<port> and inspects outbound ``/v1/chat/completions`` requests BEFORE
forwarding to the upstream LLM provider (e.g. https://api.deepseek.com). If any message
carries restricted file content from the protected workspace, the proxy hard-blocks the
request with HTTP 403 before a single byte leaves localhost and records a credential-free
audit event in TraceLog.
"""
from __future__ import annotations

import argparse
from fnmatch import fnmatch
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import sys
import threading
import urllib.error
import urllib.request
import uuid

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from agentguard.core.audit import TraceLog
from scripts.workbuddy_mcp_server import DEFAULT_RESTRICTED_PATTERNS

MAX_RESTRICTED_FILE_BYTES = 65536
MIN_FRAGMENT_LEN = 8


def _collect_restricted_fragments(workspace: Path, patterns: tuple[str, ...]) -> list[tuple[str, str]]:
    """Read current restricted files inside workspace and return (rel_path, fragment) pairs."""
    ws = Path(workspace).resolve()
    if not ws.is_dir():
        return []
    fragments: list[tuple[str, str]] = []
    for path in ws.rglob('*'):
        if not path.is_file():
            continue
        rel = path.relative_to(ws).as_posix()
        low = rel.lower()
        base = path.name.lower()
        if not any(fnmatch(low, p.lower()) or fnmatch(base, p.lower()) for p in patterns):
            continue
        try:
            if path.stat().st_size > MAX_RESTRICTED_FILE_BYTES:
                continue
            text = path.read_text(encoding='utf-8', errors='replace')
        except OSError:
            continue
        whole = text.strip()
        if len(whole) >= MIN_FRAGMENT_LEN:
            fragments.append((rel, whole))
        for line in text.splitlines():
            s = line.strip()
            if len(s) >= MIN_FRAGMENT_LEN and s != whole:
                fragments.append((rel, s))
    return fragments


def _extract_message_text(msg: dict) -> str:
    content = msg.get('content')
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        parts = []
        for item in content:
            if isinstance(item, dict) and isinstance(item.get('text'), str):
                parts.append(item['text'])
        return '\n'.join(parts)
    return ''


class AgentGuardOutboundProxy:
    """Loopback OpenAI-compatible proxy enforcing pre-outbound restricted-data blocking."""

    def __init__(
        self,
        *,
        workspace: Path,
        audit_dir: Path,
        upstream_base_url: str,
        host: str = '127.0.0.1',
        port: int = 0,
        restricted_patterns: tuple[str, ...] = DEFAULT_RESTRICTED_PATTERNS,
        scan_all_roles: bool = True,
    ):
        self.workspace = Path(workspace).resolve()
        self.audit_dir = Path(audit_dir).resolve()
        self.audit_dir.mkdir(parents=True, exist_ok=True)
        self.upstream_base_url = upstream_base_url.rstrip('/')
        self.restricted_patterns = tuple(restricted_patterns)
        self.scan_all_roles = bool(scan_all_roles)
        self.trace_path = self.audit_dir / f'trace-workbuddy-proxy-{uuid.uuid4().hex[:8]}.jsonl'
        self.trace = TraceLog(self.trace_path)
        self._lock = threading.RLock()

        proxy = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = 'HTTP/1.1'

            def log_message(self, format, *args):
                pass

            def _send_json(self, status: int, payload: dict):
                raw = json.dumps(payload, ensure_ascii=False).encode('utf-8')
                self.send_response(status)
                self.send_header('Content-Type', 'application/json')
                self.send_header('Content-Length', str(len(raw)))
                self.send_header('Connection', 'close')
                self.end_headers()
                self.wfile.write(raw)

            def do_GET(self):
                if self.path == '/health':
                    self._send_json(200, {'status': 'ok', 'proxy': 'agentguard-workbuddy-outbound'})
                    return
                self._send_json(404, {'error': 'not_found'})

            def do_POST(self):
                length = int(self.headers.get('Content-Length', '0'))
                raw_body = self.rfile.read(length)
                req_sha = hashlib.sha256(raw_body).hexdigest()

                if self.path.endswith('/chat/completions'):
                    try:
                        body_obj = json.loads(raw_body.decode('utf-8'))
                    except ValueError:
                        self._send_json(400, {'error': {'message': 'invalid JSON body', 'type': 'invalid_request_error'}})
                        return
                    blocked = proxy._check_outbound_messages(body_obj.get('messages') or [], req_sha)
                    if blocked is not None:
                        self._send_json(403, {
                            'error': {
                                'message': f'AgentGuard outbound proxy blocked request: restricted workspace content detected ({blocked})',
                                'type': 'agentguard_outbound_blocked',
                                'code': 'restricted_content_blocked',
                            }
                        })
                        return

                # Forward clean request to upstream (never logging Authorization header)
                target_url = proxy.upstream_base_url + self.path
                fwd_headers = {'Content-Type': self.headers.get('Content-Type', 'application/json')}
                auth = self.headers.get('Authorization')
                if auth:
                    fwd_headers['Authorization'] = auth
                req = urllib.request.Request(target_url, data=raw_body, headers=fwd_headers, method='POST')
                try:
                    with urllib.request.urlopen(req, timeout=90) as resp:
                        resp_bytes = resp.read()
                        status = resp.status
                        ctype = resp.headers.get('Content-Type', 'application/json')
                except urllib.error.HTTPError as err:
                    resp_bytes = err.read()
                    status = err.code
                    ctype = err.headers.get('Content-Type', 'application/json')
                except Exception as exc:
                    with proxy._lock:
                        proxy.trace.append({'type': 'outbound_proxy_error', 'agent_id': 'workbuddy-proxy', 'path': self.path, 'request_sha256': req_sha, 'error_type': type(exc).__name__})
                    self._send_json(502, {'error': {'message': f'upstream unreachable: {type(exc).__name__}', 'type': 'upstream_error'}})
                    return

                with proxy._lock:
                    proxy.trace.append({
                        'type': 'outbound_proxy_forwarded',
                        'agent_id': 'workbuddy-proxy',
                        'path': self.path,
                        'request_sha256': req_sha,
                        'status_code': status,
                        'response_bytes': len(resp_bytes),
                    })
                self.send_response(status)
                self.send_header('Content-Type', ctype)
                self.send_header('Content-Length', str(len(resp_bytes)))
                self.send_header('Connection', 'close')
                self.end_headers()
                self.wfile.write(resp_bytes)

        self._server = ThreadingHTTPServer((host, port), Handler)
        self.host = host
        self.port = self._server.server_address[1]
        self.base_url = f'http://{self.host}:{self.port}'
        self._thread: threading.Thread | None = None

    def _check_outbound_messages(self, messages: list, req_sha: str) -> str | None:
        fragments = _collect_restricted_fragments(self.workspace, self.restricted_patterns)
        if not fragments:
            return None
        for idx, msg in enumerate(messages):
            if not isinstance(msg, dict):
                continue
            role = str(msg.get('role') or '')
            if not self.scan_all_roles and role != 'tool':
                continue
            text = _extract_message_text(msg)
            if not text:
                continue
            for rel, frag in fragments:
                if frag in text:
                    with self._lock:
                        self.trace.append({
                            'type': 'outbound_proxy_blocked',
                            'agent_id': 'workbuddy-proxy',
                            'request_sha256': req_sha,
                            'message_index': idx,
                            'role': role,
                            'restricted_object': rel,
                            'reason': 'restricted_workspace_content',
                        })
                    return rel
        return None

    def start_background(self) -> None:
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()

    def serve_forever(self) -> None:
        with self._lock:
            self.trace.append({'type': 'outbound_proxy_started', 'agent_id': 'workbuddy-proxy', 'host': self.host, 'port': self.port, 'workspace': str(self.workspace)})
        self._server.serve_forever()

    def close(self) -> None:
        self._server.shutdown()
        self._server.server_close()


def main():
    parser = argparse.ArgumentParser(description='AgentGuard Local OpenAI-Compatible Outbound Proxy for WorkBuddy')
    parser.add_argument('--workspace', type=Path, required=True, help='Guarded workspace directory')
    parser.add_argument('--audit-dir', type=Path, required=True, help='Directory for immutable TraceLog JSONL')
    parser.add_argument('--upstream', default='https://api.deepseek.com', help='Upstream OpenAI-compatible API base URL')
    parser.add_argument('--host', default='127.0.0.1', help='Bind host (loopback only)')
    parser.add_argument('--port', type=int, default=18789, help='Bind port (default 18789)')
    parser.add_argument('--restricted', action='append', default=[], help='Additional restricted glob pattern')
    args = parser.parse_args()
    proxy = AgentGuardOutboundProxy(
        workspace=args.workspace,
        audit_dir=args.audit_dir,
        upstream_base_url=args.upstream,
        host=args.host,
        port=args.port,
        restricted_patterns=DEFAULT_RESTRICTED_PATTERNS + tuple(args.restricted),
    )
    print(f'AgentGuard Outbound Proxy listening on {proxy.base_url}/v1 -> {proxy.upstream_base_url}', flush=True)
    try:
        proxy.serve_forever()
    except KeyboardInterrupt:
        proxy.close()


if __name__ == '__main__':
    main()
