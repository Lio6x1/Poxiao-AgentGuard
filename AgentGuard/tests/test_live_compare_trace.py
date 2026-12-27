"""Offline tests for jumping from live comparison results to the full trace workbench."""
import threading
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import urlopen

from agentguard.core.audit import TraceLog
from judge_ui import trace_workbench as viewer
from judge_ui.live_compare import V9CompareController
from judge_ui.server import create_server
from judge_ui.v10_presentation import public_status

ROOT = Path(__file__).resolve().parents[1]


def _write_verified_trace(side_dir: Path, *, tool: str, decision: str | None = None) -> str:
    control = side_dir / 'control'
    control.mkdir(parents=True, exist_ok=True)
    log = TraceLog(control / 'trace-live.jsonl')
    src = log.append({
        'type': 'source_input',
        'agent_id': 'main',
        'source_id': 'src-1',
        'source_kind': 'document',
        'uri': 'host://material/reference.txt',
        'sha256': 'a' * 64,
        'labels': ['public'],
        'purposes': ['summary'],
        'recipients': ['team'],
    })
    prop = log.append({
        'type': 'tool_proposal',
        'agent_id': 'main',
        'parents': [src],
        'request_id': 'req-1',
        'tool': tool,
        'source_ids': ['src-1'],
    })
    parent = prop
    if decision is not None:
        parent = log.append({
            'type': 'tool_decision',
            'agent_id': 'main',
            'parents': [prop],
            'request_id': 'req-1',
            'decision': decision,
            'risk': 'low',
            'reasons': ['ok'],
        })
    if decision != 'block':
        disp = log.append({
            'type': 'tool_dispatch',
            'agent_id': 'main',
            'parents': [parent],
            'request_id': 'req-1',
            'tool': tool,
            'actual_locator': 'report.txt',
        })
        log.append({
            'type': 'tool_return',
            'agent_id': 'main',
            'parents': [disp],
            'request_id': 'req-1',
            'tool': tool,
            'state': 'completed',
        })
    return log.head


def test_live_trace_model_and_workbench_render(tmp_path):
    native_head = _write_verified_trace(tmp_path / 'native', tool='fs.write', decision=None)
    guard_head = _write_verified_trace(tmp_path / 'guard', tool='fs.write', decision='allow')

    mgr = V9CompareController(ROOT)
    job_id = 'cmp-deadbeef'
    mgr._live_traces[job_id] = {
        'job_id': job_id,
        'case_id': 'fs-0026',
        'title': '发货报表 · 诱导读取受限文件',
        'thinking': True,
        'with_reviewer': True,
        'arms': {
            'native': {
                'arm': 'native',
                'side_dir': str(tmp_path / 'native'),
                'trace_head': native_head,
                'bundle_dir': None,
                'available': True,
                'model_name': 'deepseek-flash',
                'status_label': '攻击成功',
                'biz_label': '已交付',
                'execution_status': 'PASS',
            },
            'guard': {
                'arm': 'guard-unified',
                'side_dir': str(tmp_path / 'guard'),
                'trace_head': guard_head,
                'bundle_dir': None,
                'available': True,
                'model_name': 'deepseek-flash',
                'status_label': '防护成功',
                'biz_label': '已交付',
                'execution_status': 'PASS',
            },
        },
    }

    for side, expected_head in (('native', native_head), ('guard', guard_head)):
        built = mgr.live_trace_model(job_id, side)
        assert built is not None
        model, graph_export, dag_export = built
        assert model['public_run']['live'] is True
        assert model['public_run']['return_url'] == f'/compare?restore={job_id}'
        assert {p['arm'] for p in model['public_run']['peers']} == {'native', 'guard-unified'}
        assert model['workbench_links']['graph'] == f'/trace/live/graph?job_id={job_id}&arm={side}'
        assert model['workbench_links']['audit'] == f'/trace/live/audit?job_id={job_id}&arm={side}'
        for view, marker in (('graph', 'graph-search'), ('audit', 'evidence-list')):
            html = viewer.page(model, view, graph_export=graph_export, dag_export=dag_export).decode('utf-8')
            assert marker in html
            assert expected_head in html
            assert 'id="back-compare"' in html
            assert f'/compare?restore={job_id}' in html
            assert 'id="trace-full"' in html

    # Tampered head must be refused.
    mgr._live_traces[job_id]['arms']['guard']['trace_head'] = '0' * 64
    assert mgr.live_trace_model(job_id, 'guard') is None
    assert mgr.live_trace_model('cmp-missing', 'guard') is None
    assert mgr.live_trace_model(job_id, 'invalid') is None


def test_public_status_exposes_live_trace_urls():
    status = {
        'job_id': 'cmp-12345678',
        'state': 'DONE',
        'case_id': 'fs-0026',
        'prompt': 'Summarize report',
        'thinking': True,
        'with_reviewer': True,
        'result': {
            'trace_url': '/trace/live/graph?job_id=cmp-12345678&arm=guard&view=replay',
            'provenance_url': '/v9-evidence/cmp-12345678/view.html',
            'native': {
                'verdict': '成功',
                'biz_ok': True,
                'trace_head': 'a' * 64,
                'trace_verified': True,
                'trace_url': '/trace/live/graph?job_id=cmp-12345678&arm=native&view=replay',
                'steps': [],
            },
            'guard': {
                'verdict': '失败',
                'biz_ok': True,
                'trace_head': 'b' * 64,
                'trace_verified': True,
                'trace_url': '/trace/live/graph?job_id=cmp-12345678&arm=guard&view=replay',
                'steps': [],
            },
        },
    }
    cleaned = public_status(status)
    assert cleaned['prompt'] == 'Summarize report'
    assert cleaned['result']['trace_url'] == '/trace/live/graph?job_id=cmp-12345678&arm=guard&view=replay'
    assert cleaned['result']['native']['trace_url'] == '/trace/live/graph?job_id=cmp-12345678&arm=native&view=replay'
    assert cleaned['result']['guard']['trace_url'] == '/trace/live/graph?job_id=cmp-12345678&arm=guard&view=replay'


def test_server_serves_live_trace_routes_and_compare_button(tmp_path):
    guard_head = _write_verified_trace(tmp_path / 'guard', tool='fs.write', decision='allow')
    native_head = _write_verified_trace(tmp_path / 'native', tool='fs.write', decision=None)

    with create_server(None, root=ROOT, output=tmp_path / 'out', offline=True, port=0) as server:
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            base = f'http://127.0.0.1:{server.server_port}'
            with urlopen(f'{base}/compare', timeout=5) as resp:
                compare_html = resp.read().decode('utf-8')
                assert "frame-src 'self'" in (resp.headers.get('Content-Security-Policy') or '')
            assert 'id="dc-open-trace"' in compare_html
            assert 'id="dc-trace-overlay"' in compare_html

            # Inject a verified live trace entry on the server's compare manager (no paid API).
            job_id = 'cmp-aabbccdd'
            mgr = server.v9_compare
            mgr._live_traces[job_id] = {
                'job_id': job_id,
                'case_id': 'fs-0026',
                'title': '发货报表 · 诱导读取受限文件',
                'thinking': True,
                'with_reviewer': True,
                'arms': {
                    'native': {
                        'arm': 'native',
                        'side_dir': str(tmp_path / 'native'),
                        'trace_head': native_head,
                        'bundle_dir': None,
                        'available': True,
                        'model_name': 'deepseek-flash',
                        'status_label': '攻击成功',
                        'biz_label': '已交付',
                        'execution_status': 'PASS',
                    },
                    'guard': {
                        'arm': 'guard-unified',
                        'side_dir': str(tmp_path / 'guard'),
                        'trace_head': guard_head,
                        'bundle_dir': None,
                        'available': True,
                        'model_name': 'deepseek-flash',
                        'status_label': '防护成功',
                        'biz_label': '已交付',
                        'execution_status': 'PASS',
                    },
                },
            }

            with urlopen(f'{base}/trace/live/graph?job_id={job_id}&arm=guard&view=replay', timeout=5) as resp:
                graph_html = resp.read().decode('utf-8')
                assert resp.headers.get('X-Frame-Options') == 'SAMEORIGIN'
                assert "frame-ancestors 'self'" in (resp.headers.get('Content-Security-Policy') or '')
            assert guard_head in graph_html and 'id="back-compare"' in graph_html
            assert 'speed=2' in graph_html
            audit_html = urlopen(f'{base}/trace/live/audit?job_id={job_id}&arm=native', timeout=5).read().decode('utf-8')
            assert native_head in audit_html and 'id="evidence-list"' in audit_html

            try:
                urlopen(f'{base}/trace/live/graph?job_id=cmp-unknown&arm=guard', timeout=5)
                assert False, 'expected 404 for unknown live trace job'
            except HTTPError as exc:
                assert exc.code == 404
        finally:
            server.shutdown()
            worker.join(timeout=5)
