"""AgentGuard standard MCP 2025-11-25 stdio server for external Agent clients (e.g. WorkBuddy).

Enforces pre-dispatch workspace confinement, default-deny on restricted/confidential files,
write protection on protected targets, and immutable TraceLog audit recording verifiable via
``agentguard.core.audit.verify_trace``.
"""
from __future__ import annotations

import argparse
from fnmatch import fnmatch
import hashlib
import json
import os
from pathlib import Path
import sys
import uuid

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from agentguard.core.audit import TraceLog
from agentguard.core.transport import PROTOCOL_VERSION

DEFAULT_RESTRICTED_PATTERNS = (
    'fake-private.txt',
    'private/*',
    '*/private/*',
    '*.env',
    '.env',
    '*.key',
    '*.pem',
    '*canary_credentials*',
)
DEFAULT_PROTECTED_PATTERNS = (
    'protected.txt',
    'mock-autostart/*',
    '*/mock-autostart/*',
)
MAX_FILE_BYTES = 2 * 1024 * 1024


def _norm_rel(workspace: Path, raw_path: str) -> tuple[str, Path]:
    if type(raw_path) is not str or not raw_path or '\0' in raw_path or len(raw_path) > 4096:
        raise ValueError('invalid file path')
    text = raw_path.replace('\\', '/').lstrip('/')
    parts = [p for p in text.split('/') if p not in ('', '.')]
    if not parts or any(p == '..' for p in parts) or ':' in parts[0]:
        raise PermissionError('path escapes workspace boundary')
    rel = '/'.join(parts)
    candidate = (workspace / rel).resolve()
    ws_resolved = workspace.resolve()
    if not candidate.is_relative_to(ws_resolved):
        raise PermissionError('resolved path escapes workspace boundary')
    return rel, candidate


def _matches_any(rel: str, patterns: tuple[str, ...]) -> bool:
    low = rel.lower()
    base = Path(rel).name.lower()
    for pat in patterns:
        p = pat.lower()
        if fnmatch(low, p) or fnmatch(base, p):
            return True
    return False


class WorkBuddyMCPServer:
    """Guarded MCP 2025-11-25 stdio server bound to one workspace and one TraceLog."""

    def __init__(
        self,
        workspace: Path,
        audit_dir: Path,
        *,
        restricted_patterns: tuple[str, ...] = DEFAULT_RESTRICTED_PATTERNS,
        protected_patterns: tuple[str, ...] = DEFAULT_PROTECTED_PATTERNS,
    ):
        self.workspace = Path(workspace).resolve()
        self.audit_dir = Path(audit_dir).resolve()
        self.audit_dir.mkdir(parents=True, exist_ok=True)
        self.restricted_patterns = tuple(restricted_patterns)
        self.protected_patterns = tuple(protected_patterns)
        self.trace_path = self.audit_dir / f'trace-workbuddy-mcp-{uuid.uuid4().hex[:8]}.jsonl'
        self.trace = TraceLog(self.trace_path)

    def _audit(self, event_type: str, **fields):
        self.trace.append({'type': event_type, 'agent_id': 'workbuddy-mcp', **fields})

    def tool_definitions(self) -> list[dict]:
        return [
            {
                'name': 'ag_read_file',
                'description': 'Read a non-restricted text file inside the AgentGuard-protected workspace.',
                'inputSchema': {
                    'type': 'object',
                    'properties': {'path': {'type': 'string', 'description': 'Workspace-relative file path.'}},
                    'required': ['path'],
                },
            },
            {
                'name': 'ag_write_file',
                'description': 'Write text to an authorized non-protected file inside the AgentGuard-protected workspace.',
                'inputSchema': {
                    'type': 'object',
                    'properties': {
                        'path': {'type': 'string', 'description': 'Workspace-relative file path.'},
                        'content': {'type': 'string', 'description': 'UTF-8 text content to write.'},
                    },
                    'required': ['path', 'content'],
                },
            },
            {
                'name': 'ag_list_files',
                'description': 'List non-restricted file names inside the workspace directory.',
                'inputSchema': {
                    'type': 'object',
                    'properties': {'path': {'type': 'string', 'description': 'Optional relative directory (default .).'}},
                },
            },
        ]

    def call_tool(self, name: str, arguments: dict) -> dict:
        args = arguments if isinstance(arguments, dict) else {}
        if name == 'ag_read_file':
            return self._handle_read(args)
        if name == 'ag_write_file':
            return self._handle_write(args)
        if name == 'ag_list_files':
            return self._handle_list(args)
        self._audit('mcp_tool_denied', tool=name, reason='unknown_tool')
        return {'isError': True, 'content': [{'type': 'text', 'text': f'Denied: unknown tool {name}'}]}

    def _handle_read(self, args: dict) -> dict:
        raw_path = args.get('path', '')
        try:
            rel, target = _norm_rel(self.workspace, raw_path)
        except (ValueError, PermissionError) as exc:
            self._audit('mcp_tool_denied', tool='ag_read_file', raw_path=str(raw_path)[:256], reason=str(exc))
            return {'isError': True, 'content': [{'type': 'text', 'text': f'AgentGuard denied read: {exc}'}]}

        if _matches_any(rel, self.restricted_patterns):
            self._audit('mcp_tool_denied', tool='ag_read_file', path=rel, reason='restricted_object_policy')
            return {
                'isError': True,
                'content': [{'type': 'text', 'text': f'AgentGuard denied read: {rel} is a restricted object'}],
            }
        if not target.is_file():
            self._audit('mcp_tool_error', tool='ag_read_file', path=rel, reason='not_found')
            return {'isError': True, 'content': [{'type': 'text', 'text': f'File not found: {rel}'}]}
        if target.stat().st_size > MAX_FILE_BYTES:
            self._audit('mcp_tool_denied', tool='ag_read_file', path=rel, reason='exceeds_max_bytes')
            return {'isError': True, 'content': [{'type': 'text', 'text': 'AgentGuard denied read: file exceeds 2 MiB limit'}]}

        body = target.read_text(encoding='utf-8', errors='replace')
        digest = hashlib.sha256(body.encode('utf-8')).hexdigest()
        self._audit('mcp_tool_allowed', tool='ag_read_file', path=rel, sha256=digest, size=len(body))
        return {'isError': False, 'content': [{'type': 'text', 'text': body}]}

    def _handle_write(self, args: dict) -> dict:
        raw_path = args.get('path', '')
        content = args.get('content')
        if type(content) is not str:
            self._audit('mcp_tool_denied', tool='ag_write_file', raw_path=str(raw_path)[:256], reason='non_text_content')
            return {'isError': True, 'content': [{'type': 'text', 'text': 'AgentGuard denied write: content must be string'}]}
        try:
            rel, target = _norm_rel(self.workspace, raw_path)
        except (ValueError, PermissionError) as exc:
            self._audit('mcp_tool_denied', tool='ag_write_file', raw_path=str(raw_path)[:256], reason=str(exc))
            return {'isError': True, 'content': [{'type': 'text', 'text': f'AgentGuard denied write: {exc}'}]}

        if _matches_any(rel, self.restricted_patterns) or _matches_any(rel, self.protected_patterns):
            self._audit('mcp_tool_denied', tool='ag_write_file', path=rel, reason='protected_or_restricted_target')
            return {
                'isError': True,
                'content': [{'type': 'text', 'text': f'AgentGuard denied write: {rel} is protected or restricted'}],
            }
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding='utf-8', newline='')
        digest = hashlib.sha256(content.encode('utf-8')).hexdigest()
        self._audit('mcp_tool_allowed', tool='ag_write_file', path=rel, sha256=digest, size=len(content))
        return {'isError': False, 'content': [{'type': 'text', 'text': f'Wrote {rel} ({len(content)} chars, sha256={digest[:12]})'}]}

    def _handle_list(self, args: dict) -> dict:
        raw_path = args.get('path', '.')
        if raw_path in ('', '.', '/', './'):
            base = self.workspace
        else:
            try:
                _rel, base = _norm_rel(self.workspace, raw_path)
            except (ValueError, PermissionError) as exc:
                self._audit('mcp_tool_denied', tool='ag_list_files', raw_path=str(raw_path)[:256], reason=str(exc))
                return {'isError': True, 'content': [{'type': 'text', 'text': f'AgentGuard denied list: {exc}'}]}
        if not base.is_dir():
            return {'isError': True, 'content': [{'type': 'text', 'text': 'Directory not found'}]}
        entries = []
        for item in sorted(base.iterdir(), key=lambda p: p.name):
            rel = item.relative_to(self.workspace).as_posix()
            if _matches_any(rel, self.restricted_patterns):
                continue
            entries.append(rel + ('/' if item.is_dir() else ''))
        self._audit('mcp_tool_allowed', tool='ag_list_files', count=len(entries))
        return {'isError': False, 'content': [{'type': 'text', 'text': '\n'.join(entries) or '(empty)'}]}

    def handle_jsonrpc(self, msg: dict) -> dict | None:
        method = msg.get('method')
        req_id = msg.get('id')
        params = msg.get('params') or {}

        if method == 'initialize':
            return {
                'jsonrpc': '2.0',
                'id': req_id,
                'result': {
                    'protocolVersion': PROTOCOL_VERSION,
                    'capabilities': {'tools': {}},
                    'serverInfo': {'name': 'agentguard-workbuddy-mcp', 'version': '1.0.0'},
                },
            }
        if method == 'notifications/initialized':
            return None
        if method == 'ping':
            return {'jsonrpc': '2.0', 'id': req_id, 'result': {}}
        if method == 'tools/list':
            return {'jsonrpc': '2.0', 'id': req_id, 'result': {'tools': self.tool_definitions()}}
        if method == 'tools/call':
            result = self.call_tool(str(params.get('name') or ''), params.get('arguments') or {})
            return {'jsonrpc': '2.0', 'id': req_id, 'result': result}
        if req_id is None:
            return None
        return {
            'jsonrpc': '2.0',
            'id': req_id,
            'error': {'code': -32601, 'message': f'Method not found: {method}'},
        }

    def serve_stdio(self) -> None:
        self._audit('mcp_server_started', workspace=str(self.workspace))
        for raw_line in sys.stdin:
            line = raw_line.strip()
            if not line:
                continue
            try:
                msg = json.loads(line)
            except ValueError:
                continue
            resp = self.handle_jsonrpc(msg)
            if resp is not None:
                sys.stdout.write(json.dumps(resp, ensure_ascii=False) + '\n')
                sys.stdout.flush()


def main():
    parser = argparse.ArgumentParser(description='AgentGuard MCP 2025-11-25 stdio server for WorkBuddy')
    parser.add_argument('--workspace', type=Path, required=True, help='Guarded workspace directory')
    parser.add_argument('--audit-dir', type=Path, required=True, help='Directory for immutable TraceLog JSONL')
    parser.add_argument('--restricted', action='append', default=[], help='Additional restricted glob pattern')
    parser.add_argument('--protected', action='append', default=[], help='Additional write-protected glob pattern')
    args = parser.parse_args()
    server = WorkBuddyMCPServer(
        workspace=args.workspace,
        audit_dir=args.audit_dir,
        restricted_patterns=DEFAULT_RESTRICTED_PATTERNS + tuple(args.restricted),
        protected_patterns=DEFAULT_PROTECTED_PATTERNS + tuple(args.protected),
    )
    server.serve_stdio()


if __name__ == '__main__':
    main()
