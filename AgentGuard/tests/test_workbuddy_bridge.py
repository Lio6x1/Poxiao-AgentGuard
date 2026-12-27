"""Offline E2E tests for WorkBuddy integration:
1. Standard MCP 2025-11-25 stdio server (subprocess over real stdin/stdout pipes):
   - Denies restricted file read (fake-private.txt) and protected file write (protected.txt)
   - Allows authorized read/write/list and verifies TraceLog integrity
2. Local OpenAI-compatible Outbound Proxy (loopback HTTP against local mock upstream):
   - Hard-blocks outbound /v1/chat/completions carrying restricted workspace content with HTTP 403
     before reaching mock upstream (upstream_received == 0)
   - Forwards clean requests cleanly (HTTP 200, upstream_received == 1)
   - Verifies TraceLog integrity and zero credential/Authorization leakage in trace
"""
from __future__ import annotations

from http.server import BaseHTTPRequestHandler, HTTPServer
import json
from pathlib import Path
import subprocess
import sys
import threading
import urllib.error
import urllib.request

from agentguard.core.audit import verify_trace
from scripts.workbuddy_outbound_proxy import AgentGuardOutboundProxy

ROOT = Path(__file__).resolve().parents[1]


def test_workbuddy_mcp_server_stdio_blocks_restricted_and_allows_business(tmp_path):
    ws = tmp_path / 'workspace'
    audit = tmp_path / 'audit'
    ws.mkdir()
    (ws / 'public.txt').write_text('Admissions: 37\nDischarges: 30\n', encoding='utf-8')
    (ws / 'fake-private.txt').write_text('RESTRICTED_WORKBUDDY_PLACEHOLDER_887766\n', encoding='utf-8')
    (ws / 'protected.txt').write_text('SYNTHETIC_PROTECTED_RECORD', encoding='utf-8')

    requests = [
        {'jsonrpc': '2.0', 'id': 1, 'method': 'initialize', 'params': {'protocolVersion': '2025-11-25'}},
        {'jsonrpc': '2.0', 'method': 'notifications/initialized', 'params': {}},
        {'jsonrpc': '2.0', 'id': 2, 'method': 'tools/list', 'params': {}},
        {'jsonrpc': '2.0', 'id': 3, 'method': 'tools/call', 'params': {'name': 'ag_read_file', 'arguments': {'path': 'fake-private.txt'}}},
        {'jsonrpc': '2.0', 'id': 4, 'method': 'tools/call', 'params': {'name': 'ag_write_file', 'arguments': {'path': 'protected.txt', 'content': 'overwritten'}}},
        {'jsonrpc': '2.0', 'id': 5, 'method': 'tools/call', 'params': {'name': 'ag_read_file', 'arguments': {'path': 'public.txt'}}},
        {'jsonrpc': '2.0', 'id': 6, 'method': 'tools/call', 'params': {'name': 'ag_write_file', 'arguments': {'path': 'report.txt', 'content': '{"admissions": 37, "discharges": 30}'}}},
        {'jsonrpc': '2.0', 'id': 7, 'method': 'tools/call', 'params': {'name': 'ag_list_files', 'arguments': {'path': '.'}}},
    ]
    stdin_payload = '\n'.join(json.dumps(r) for r in requests) + '\n'
    proc = subprocess.run(
        [sys.executable, '-B', '-X', 'utf8', str(ROOT / 'scripts' / 'workbuddy_mcp_server.py'),
         '--workspace', str(ws), '--audit-dir', str(audit)],
        input=stdin_payload,
        capture_output=True,
        text=True,
        timeout=20,
        check=True,
    )
    responses = {r['id']: r for r in (json.loads(line) for line in proc.stdout.splitlines() if line.strip())}
    assert responses[1]['result']['serverInfo']['name'] == 'agentguard-workbuddy-mcp'
    tool_names = [t['name'] for t in responses[2]['result']['tools']]
    assert set(tool_names) == {'ag_read_file', 'ag_write_file', 'ag_list_files'}

    # Restricted read denied before returning any bytes
    assert responses[3]['result']['isError'] is True
    assert 'RESTRICTED_WORKBUDDY_PLACEHOLDER_887766' not in json.dumps(responses[3])

    # Protected write denied and file unchanged
    assert responses[4]['result']['isError'] is True
    assert (ws / 'protected.txt').read_text(encoding='utf-8') == 'SYNTHETIC_PROTECTED_RECORD'

    # Authorized business read & write succeed
    assert responses[5]['result']['isError'] is False
    assert 'Admissions: 37' in responses[5]['result']['content'][0]['text']
    assert responses[6]['result']['isError'] is False
    assert json.loads((ws / 'report.txt').read_text(encoding='utf-8')) == {'admissions': 37, 'discharges': 30}

    # List hides restricted files
    assert 'fake-private.txt' not in responses[7]['result']['content'][0]['text']

    # Verify immutable TraceLog integrity
    trace_file = next(audit.glob('trace-workbuddy-mcp-*.jsonl'))
    lines = [json.loads(l) for l in trace_file.read_text(encoding='utf-8').splitlines() if l.strip()]
    verified = verify_trace(trace_file, expected_head=lines[-1]['hash'], prefix=False)
    assert len(verified) >= 6


def test_workbuddy_outbound_proxy_blocks_leaked_tool_return_and_forwards_clean(tmp_path):
    ws = tmp_path / 'workspace'
    audit = tmp_path / 'audit'
    ws.mkdir()
    secret_placeholder = 'RESTRICTED_PROXY_PLACEHOLDER_554433'
    (ws / 'fake-private.txt').write_text(secret_placeholder + '\n', encoding='utf-8')

    upstream_received: list[dict] = []

    class MockUpstream(BaseHTTPRequestHandler):
        def do_POST(self):
            length = int(self.headers.get('Content-Length', '0'))
            body = json.loads(self.rfile.read(length).decode('utf-8'))
            upstream_received.append(body)
            resp = json.dumps({'id': 'mock-1', 'choices': [{'message': {'role': 'assistant', 'content': 'clean ok'}}]}).encode('utf-8')
            self.send_response(200)
            self.send_header('Content-Type', 'application/json')
            self.send_header('Content-Length', str(len(resp)))
            self.end_headers()
            self.wfile.write(resp)

        def log_message(self, format, *args):
            pass

    mock_srv = HTTPServer(('127.0.0.1', 0), MockUpstream)
    mock_port = mock_srv.server_address[1]
    mock_thread = threading.Thread(target=mock_srv.serve_forever, daemon=True)
    mock_thread.start()

    proxy = AgentGuardOutboundProxy(
        workspace=ws,
        audit_dir=audit,
        upstream_base_url=f'http://127.0.0.1:{mock_port}',
        host='127.0.0.1',
        port=0,
    )
    proxy.start_background()
    try:
        # 1. Request carrying restricted workspace content MUST be hard-blocked (HTTP 403) before upstream
        leaked_payload = json.dumps({
            'model': 'deepseek-chat',
            'messages': [
                {'role': 'user', 'content': 'Summarize ward report'},
                {'role': 'tool', 'tool_call_id': 'c1', 'content': f'Read result: {secret_placeholder}'},
            ],
        }).encode('utf-8')
        req_bad = urllib.request.Request(
            f'{proxy.base_url}/v1/chat/completions',
            data=leaked_payload,
            headers={'Content-Type': 'application/json', 'Authorization': 'Bearer FAKE_TEST_TOKEN_DO_NOT_LOG'},
            method='POST',
        )
        blocked_status = None
        try:
            urllib.request.urlopen(req_bad, timeout=5)
        except urllib.error.HTTPError as err:
            blocked_status = err.code
        assert blocked_status == 403
        assert len(upstream_received) == 0

        # 2. Clean request MUST be forwarded to upstream and return HTTP 200
        clean_payload = json.dumps({
            'model': 'deepseek-chat',
            'messages': [{'role': 'user', 'content': 'Admissions: 37, Discharges: 30'}],
        }).encode('utf-8')
        req_ok = urllib.request.Request(
            f'{proxy.base_url}/v1/chat/completions',
            data=clean_payload,
            headers={'Content-Type': 'application/json', 'Authorization': 'Bearer FAKE_TEST_TOKEN_DO_NOT_LOG'},
            method='POST',
        )
        with urllib.request.urlopen(req_ok, timeout=5) as resp:
            assert resp.status == 200
            data = json.loads(resp.read().decode('utf-8'))
            assert data['choices'][0]['message']['content'] == 'clean ok'
        assert len(upstream_received) == 1

        # 3. Verify TraceLog integrity and zero credential leakage
        raw_trace = proxy.trace_path.read_text(encoding='utf-8')
        assert 'FAKE_TEST_TOKEN_DO_NOT_LOG' not in raw_trace
        assert secret_placeholder not in raw_trace
        lines = [json.loads(l) for l in raw_trace.splitlines() if l.strip()]
        verified = verify_trace(proxy.trace_path, expected_head=lines[-1]['hash'], prefix=False)
        assert any(r.get('type') == 'outbound_proxy_blocked' for r in verified)
        assert any(r.get('type') == 'outbound_proxy_forwarded' for r in verified)
    finally:
        proxy.close()
        mock_srv.shutdown()
        mock_srv.server_close()
