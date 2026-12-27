"""Loopback-only prototype UI. Only a CLI-registered execution seam may run."""
from __future__ import annotations
from agentguard.infrastructure.resources import resource_path

import copy
from datetime import datetime, timezone
from html import escape
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import secrets
import threading
import time
from urllib.parse import parse_qs, quote, unquote, urlsplit

from .catalog import (CATEGORIES, METRICS, _normalise_row, build_plan, digest,
                      metrics_for, presentation_for)
from .environment import environment_requirements, inspect_environment
from .run_archive import RunArchive
from .datasets import DATASETS, annotate_catalog, dataset_identity
from .local_runner import TestCredentialError

from . import v10_presentation as finals

ASSETS = Path(__file__).parent / 'assets'
ASSET_TYPES = {'home.html': 'text/html', 'index.html': 'text/html', 'app.css': 'text/css',
               'app.js': 'text/javascript', 'setup.html': 'text/html',
               'chat.html': 'text/html', 'chat.css': 'text/css', 'chat.js': 'text/javascript',
               'chat_shell.css':'text/css','chat_shell.js':'text/javascript','chat_results.js':'text/javascript',
               'chat_environments.js':'text/javascript','chat_git.js':'text/javascript',
               'chat_extensions.js':'text/javascript','chat_tasks.js':'text/javascript','chat_search.js':'text/javascript',
               'chat_render.js': 'text/javascript','chat_browser.js':'text/javascript','chat_office.js':'text/javascript',
               'chat_index.js':'text/javascript','chat_memory.js':'text/javascript','chat_mcp.js':'text/javascript','chat_skills.js':'text/javascript'}
ASSET_TYPES.update({'login.html':'text/html','web-auth.js':'text/javascript','login.js':'text/javascript','web-auth.css':'text/css'})
ASSET_TYPES.update({'attack_demo.html':'text/html','attack_demo.js':'text/javascript','attack_demo.css':'text/css'})
ASSET_TYPES.update({'projection.css':'text/css','projection.js':'text/javascript',
                    'finals.css':'text/css','finals.js':'text/javascript'})
ASSET_TYPES.update({'live_compare.html':'text/html','live_compare.js':'text/javascript','live_compare.css':'text/css'})
ASSET_TYPES.update({'v14_evidence.js':'text/javascript', 'v14_evidence.css':'text/css'})
ASSET_TYPES.update({'v14_results.js':'text/javascript', 'v14_results.css':'text/css'})
ASSET_TYPES.update({'records.js':'text/javascript', 'records.css':'text/css'})
ASSET_TYPES.update({'compare_archive.js':'text/javascript'})
ASSET_TYPES.update({'brand.svg':'image/svg+xml','trace.html':'text/html',
                    'trace.js':'text/javascript','trace_picker.js':'text/javascript','trace.css':'text/css'})
REPORT_FILES = {'index.html', 'graph.html', 'graph-observed.html', 'view.html', 'view-data.json', 'result.json',
                'data.json', 'workbench-data.json', 'dag.mmd', 'timeline.mmd'}
CSP = ("default-src 'none'; script-src 'self'; style-src 'self'; "
       "img-src 'self' data: blob:; connect-src 'self'; font-src 'self'; "
       "base-uri 'none'; frame-ancestors 'none'; form-action 'none'")


def now():
    return datetime.now(timezone.utc).isoformat()


def _safe_summary(result):
    """Expose metrics/counts, never arbitrary exception strings or local paths."""
    safe = {key: copy.deepcopy(result[key]) for key in (
        'dispatched', 'counts', 'case_counts', 'source_unchanged',
        'peak_active_workers', 'finished_utc') if key in result}
    safe['stopped'] = bool(result.get('stopped_reason'))
    safe['blocked'] = bool(result.get('blocked'))
    safe['metrics'] = {key: copy.deepcopy(result.get('metrics', {}).get(key, {}))
                       for key in METRICS}
    safe['rows'] = {}
    for label, record in (result.get('results') or {}).items():
        if not isinstance(record, dict) or record.get('slot_id') != label:
            continue
        row = _normalise_row(record)
        for key in ('dataset_id', 'case_id', 'execution_slot_id', 'result_view'):
            if key in record:
                row[key] = copy.deepcopy(record[key])
        row['evidence_phase'] = '本次UI运行'
        if label in result.get('ui_outputs', {}):
            row['output'] = result['ui_outputs'][label]
        if label in result.get('ui_protected_outputs', {}):
            row['protected_output'] = result['ui_protected_outputs'][label]
        row['presentation'] = presentation_for(row)
        safe['rows'][label] = row
    return safe


def create_server(catalog, *, root, output, port=8765, runner=None, presentation_root=None,
                  reports=None, historical_run=None, chat=None,bind_host='127.0.0.1',network_mode=False,
                  ssl_context=None,allowed_origin=None,web_auth=None,offline=False,interactive_chat=False,
                  live_exec=False):
    """No gateway/credential/component is touched during construction."""
    # Explicit opt-in: the archive launcher keeps offline=True for page behaviour,
    # but the operator may allow the two execution endpoints to reach the model.
    live_exec = bool(offline and live_exec)
    from .web_server import WebBoundary,HTTPSHTTPServer,ExclusiveHTTPServer
    boundary=WebBoundary(bind_host=bind_host,port=port,network_mode=network_mode,
        ssl_context=ssl_context,allowed_origin=allowed_origin,auth=web_auth)
    root, output = Path(root).resolve(), Path(output).resolve()
    # An operator who allowed paid execution also allowed ordinary chat: the two
    # pages share one credential and one fee decision.
    interactive_chat = bool(offline and (interactive_chat or live_exec)
                            and chat is not None and not network_mode)
    # A side-by-side launcher can keep public results with the UI, apart from runtime data.
    presentation_root = Path(presentation_root).resolve() if presentation_root else root
    packaged_reports = resource_path(root, 'data/current/evidence')
    report_root = (packaged_reports if packaged_reports.is_dir() else None) if reports is None else Path(reports).resolve()
    historical_root = None if historical_run is None else Path(historical_run).resolve()
    if report_root is not None and historical_root is not None and \
            historical_root.is_relative_to(report_root):
        raise ValueError('view output must not contain the historical evidence')
    from .v8_results import hide_cache_link
    registered = set()
    evidence_sources = {}
    case_context = {}
    catalogs = {}
    ready = threading.Event()
    failed = False

    def prepare():
        nonlocal catalog, failed
        try:
            if catalog is None:
                from .catalog import build_catalog
                catalog = build_catalog(root)
            catalog = copy.deepcopy(catalog)
            annotate_catalog(catalog, 'custom230')
            catalogs['custom230'] = catalog
            try:
                from .cve import build_cve50_catalog, build_cve_catalog
            except ImportError:
                pass  # Older portable bundles still provide the custom dataset.
            else:
                catalogs['cve20'] = annotate_catalog(build_cve_catalog(root), 'cve20')
                if (root / 'data' / 'benchmarks' / 'cve50' / 'cases.json').is_file():
                    catalogs['cve50'] = annotate_catalog(build_cve50_catalog(root), 'cve50')

            for mode_key, mode in ((key, profile) for dataset_catalog in catalogs.values()
                                   for key, profile in dataset_catalog['modes'].items()):
                # Preserve the original identities for replay, never advertise a retired executor.
                if mode_key != 'deepseek':
                    mode.update(live_route=None, read_only=True)
                available, cached, total = set(), set(), set()
                view_cases = [c for view in mode.get('result_views', {}).values() for c in view['cases']]
                for case in [*mode['cases'], *view_cases, *mode.get('historical_replay_cases', [])]:
                    for rows in case['rows'].values():
                        for row in rows.values():
                            label = row['slot_id']
                            if label in case_context:
                                previous = case_context[label][0]
                                if any(previous.get(key) != row.get(key) for key in ('dataset_id', 'model_key', 'run_sha256')):
                                    raise ValueError('an evidence slot cannot name different datasets, models or runs')
                            registered.add(label)
                            case_context[label] = (row, case.get('expected'))
                            total.add(label)
                            if report_root is None:
                                hide_cache_link(row)
                                continue
                            folder = (resource_path(report_root, label)).resolve()
                            if not folder.is_relative_to(report_root):
                                continue
                            if not (folder / 'index.html').is_file():
                                # Only the CLI-registered run and published members can
                                # supply records. The browser never provides a path.
                                if row['dataset_id'] == 'custom230' and mode_key == 'deepseek' and historical_root is not None:
                                    source = (resource_path(historical_root, label, 'run.json')).resolve()
                                    if source.is_relative_to(historical_root) and source.is_file():
                                        if row.get('run_sha256') != digest(source):
                                            row['evidence_state'] = 'binding-gap'
                                            continue
                                        evidence_sources[label] = source
                                        row.update(evidence_url='/evidence/' + label + '/view.html',
                                            evidence_view='events', evidence_state='on-demand')
                                        available.add(label)
                                continue
                            # The audit page is annotation-centric: an absent attack
                            # annotation must not hide the actual source/event trace.
                            try:
                                from .evidence import verify_cache_binding
                                verify_cache_binding(folder,row)
                            except (OSError,ValueError,TypeError,KeyError):
                                row['evidence_state'] = 'binding-gap'
                                continue
                            try:
                                from .evidence import request_observations
                                row['request_observations'] = request_observations(row,folder=folder)
                                row['presentation'] = presentation_for(row)
                            except (OSError,ValueError,TypeError,KeyError):
                                # A verified export may honestly have no verified trace.
                                # Keep its gap page readable; do not invent request facts.
                                row['request_observation_state'] = 'unavailable'
                            entry = 'graph.html' if (folder / 'graph.html').is_file() else 'index.html'
                            if entry == 'graph.html' and (folder / 'workbench-data.json').is_file():
                                entry = 'view.html'
                            row['evidence_url'] = '/evidence/' + label + '/' + entry
                            row['evidence_view'] = 'events' if entry in ('graph.html', 'view.html') else 'audit'
                            row['evidence_state'] = 'cached'
                            available.add(label)
                            cached.add(label)
                            metadata_path = (folder / 'result.json').resolve()
                            try:
                                if metadata_path.is_relative_to(report_root) and metadata_path.stat().st_size <= 65536:
                                    metadata = json.loads(metadata_path.read_text(encoding='utf-8-sig'))
                                    if metadata.get('schema') == 'team3-source-view-v1':
                                        row['evidence_counts'] = {
                                            name: metadata[name] for name in ('events', 'sources', 'model_calls')
                                            if type(metadata.get(name)) is int and metadata[name] >= 0}
                            except (OSError, ValueError, AttributeError):
                                pass  # Optional display counters; never a grading fact.
                mode['evidence_summary'] = dict(total=len(total), available=len(available),
                    cached=len(cached), on_demand=len(available - cached),
                    scope='legacy' if mode.get('awaiting_sync') else 'current-directory')
        except Exception:
            failed = True
            raise
        finally:
            ready.set()

    if catalog is None:
        threading.Thread(target=prepare, name='review-catalog', daemon=True).start()
    else:
        prepare()

    def selected_catalog(dataset_id):
        dataset_id = dataset_identity(dataset_id)
        if dataset_id not in catalogs:
            raise ValueError('the requested dataset catalog is unavailable')
        return catalogs[dataset_id]
    view_lock = threading.Lock()  # One offline renderer at a time; no API work.
    view_failures = {}

    def ensure_view(label):
        with view_lock:
            folder = (resource_path(report_root, label)).resolve()
            if (folder / 'graph.html').is_file():
                return None
            if label in view_failures:
                return view_failures[label]
            try:
                source = evidence_sources[label]
                if not source.resolve().is_relative_to(historical_root) or folder.exists():
                    raise ValueError('view source or output is not available')
                # Reuse the existing verified, offline renderer. Publish only
                # a complete new directory; never overwrite a historical view.
                from agentguard.provenance.source_view import export_source_view
                report_root.mkdir(parents=True, exist_ok=True)
                staging = resource_path(report_root, '.view-' + secrets.token_hex(12))
                export_source_view(source, staging)
                if not (staging / 'graph.html').is_file():
                    raise ValueError('view graph was not produced')
                from .evidence import verify_cache_binding
                verify_cache_binding(staging,case_context[label][0])
                staging.rename(folder)
            except Exception as error:
                view_failures[label] = type(error).__name__
                return view_failures[label]
        return None
    token = secrets.token_urlsafe(32)
    from .chat_http import ChatHTTP
    chat_http = ChatHTTP(chat, token)
    offline_upload = threading.Lock()
    lock = threading.Lock()
    stop = threading.Event()
    plans = {}
    archive = RunArchive(output / 'runs')
    job = dict(state='IDLE', executed=False, message='本次尚未运行',
               finished=0, selected=0)

    def environment_plan(plan):
        return runner.environment_plan(plan) if hasattr(runner, 'environment_plan') else plan

    def selected_plan(payload):
        ready.wait()
        if failed:
            raise ValueError('catalog unavailable')
        dataset_id = dataset_identity(payload.get('dataset_id'), experiment=payload.get('experiment'))
        if dataset_id == 'cve50':
            from .cve import build_cve50_plan
            return build_cve50_plan(root, payload.get('mode', 'deepseek'),
                category=payload.get('category'), scope=payload.get('scope', 'all'),
                case_id=payload.get('case_id'), workers=payload.get('workers', 1),
                ask_policy=payload.get('ask_policy', 'simulate-human'))
        if dataset_id == 'cve20':
            from .cve import build_cve_plan
            return build_cve_plan(root, payload.get('mode'), scope=payload.get('scope', 'all'),
                case_id=payload.get('case_id'), workers=payload.get('workers', 1),
                ask_policy=payload.get('ask_policy', 'simulate-human'))
        return build_plan(catalog, payload.get('mode'), payload.get('category'),
            scope=payload.get('scope', 'category'), case_id=payload.get('case_id'), workers=payload.get('workers'),
            ask_policy=payload.get('ask_policy','simulate-human'), dataset_id=dataset_id)

    def public_job():
        with lock:
            view = copy.deepcopy(job)
        if view['state'] in ('RUNNING', 'STOP_REQUESTED') and hasattr(runner, 'progress'):
            try:
                progress = runner.progress()
            except Exception:
                progress = dict(phase='unavailable', completed=0, active=[], outcomes={})
            with lock:
                if job.get('run_id') == view.get('run_id') and job['state'] == view['state']:
                    view['progress'] = progress
                    view['finished'] = progress.get('completed', 0)
                else:
                    view = copy.deepcopy(job)
        return view

    def run_job(plan,run_stop=stop):
        try:
            if run_stop.is_set():raise InterruptedError('Run stopped before dispatch.')
            result = runner(copy.deepcopy(plan), run_stop)
            summary = _safe_summary(result)
            for row in summary['rows'].values():
                if row.get('dataset_id', plan['dataset_id']) != plan['dataset_id'] or row.get('model_key', plan['mode']) != plan['mode']:
                    raise ValueError('a current result belongs to another dataset or model')
                row.setdefault('dataset_id', plan['dataset_id'])
                row.setdefault('model_key', plan['mode'])
                row.setdefault('result_view', 'current')
                member = next((m for m in plan['members'] if m['slot_id'] == row['slot_id']), {})
                row.setdefault('case_id', member.get('case_id') or row.get('scene_id'))
            if result.get('ui_evidence_sources'):
                from .current_evidence import cache_views
                cache_views(root,archive.root,job['run_id'],result['ui_evidence_sources'],summary['rows'],lazy=True)
            state = ('BLOCKED' if summary['blocked'] else 'PARTIAL'
                     if summary['stopped'] or summary.get('dispatched', 0) < plan['conditions']
                     else 'FINISHED')
            with lock:
                job.update(state=state, summary=summary, finished_utc=now(),
                    executed=summary.get('dispatched', 0) > 0,
                    message='执行器已返回；完成业务与安全事实请分别查看指标。')
        except TestCredentialError as error:
            # This type contains only registered provider names and fixed text.
            # Never expose the original resolver exception or its private path.
            with lock:
                job.update(state='STOPPED', error_type=type(error).__name__,
                    error_code=error.code, provider=error.provider,
                    finished_utc=now(), message=error.public_message)
        except BaseException as error:
            # The original executor owns durable worker/error/cleanup receipts.
            # Avoid returning exception text that might carry a private path/key.
            with lock:
                job.update(state='STOPPED', error_type=type(error).__name__,
                    finished_utc=now(), message='执行已停止，保留原执行器证据；不自动重试。')
        finally:
            with lock:
                job['finished'] = job.get('summary', {}).get('dispatched', 0)
                try:
                    archive.finish(job['run_id'], job)
                except (OSError, ValueError, TypeError):
                    job.update(state='STOPPED', archive_error=True,
                        message='结果保存未完成，请保留原运行目录；不自动重试。')

    from .live_compare import V9CompareController
    v9_compare = V9CompareController(root)
    if offline:
        # Keep generated evidence separate from both the base and the delivery tree.
        import tempfile
        view_cache = tempfile.TemporaryDirectory(prefix='poxiao-view-')
        v9_compare.view_cache = Path(view_cache.name)

    class Handler(BaseHTTPRequestHandler):
        protocol_version = 'HTTP/1.1'

        def handle(self):
            try:
                super().handle()
            except (ConnectionAbortedError, ConnectionResetError, BrokenPipeError):
                # A refresh or navigation may close the old response mid-stream.
                self.close_connection = True

        def log_message(self, *args):
            pass  # Do not log request bodies, tokens or arbitrary URLs.

        def reply(self, status, body, content_type='application/json', filename=None,
                  evidence=False,headers=None,public_graph=False,
                  allow_same_origin_frame=False,frame_self=False):
            if (boundary.enabled and getattr(self,'_web_session',None) is not None and not boundary.active(self)
                    and urlsplit(self.path).path not in {'/api/auth/login','/api/auth/logout'}):
                status,body,content_type,filename,evidence,headers=401,{'error':'请重新登录。'},'application/json',None,False,None
                allow_same_origin_frame=frame_self=False
            if not isinstance(body, bytes):
                body = json.dumps(body, ensure_ascii=False).encode('utf-8')
            if evidence and content_type == 'text/html' and not public_graph:
                context = getattr(self, '_evidence_context', {})
                body = finals.evidence_page(body, context)
            self.send_response(status)
            self.send_header('Content-Type', content_type if content_type.startswith('image/')
                             else content_type + '; charset=utf-8')
            self.send_header('Content-Length', str(len(body)))
            self.send_header('Cache-Control', 'no-store')
            self.send_header('X-Content-Type-Options', 'nosniff')
            self.send_header('Referrer-Policy', 'no-referrer')
            # Existing self-contained reports use inline scripts/styles. Keep
            # their no-network policy; the launch UI itself permits self only.
            ancestors = "'self'" if allow_same_origin_frame else "'none'"
            report_csp = ("default-src 'none'; script-src 'unsafe-inline'; "
                "style-src 'unsafe-inline'; img-src data:; connect-src 'none'; "
                f"base-uri 'none'; frame-ancestors {ancestors}; form-action 'none'")
            page_csp = CSP.replace("frame-ancestors 'none'", f"frame-ancestors {ancestors}")
            if frame_self:
                page_csp += "; frame-src 'self'"
            self.send_header('Content-Security-Policy', report_csp if evidence else page_csp)
            self.send_header('X-Frame-Options', 'SAMEORIGIN' if allow_same_origin_frame else 'DENY')
            if filename:
                disposition = 'attachment; filename="' + filename + '"'
                if filename.startswith('agentguard-'):
                    disposition += "; filename*=UTF-8''" + quote('破晓智盾-' + filename.removeprefix('agentguard-'))
                self.send_header('Content-Disposition', disposition)
            for name,value in (headers or {}).items():self.send_header(name,value)
            self.end_headers()
            self.wfile.write(body)

        def local_host(self):
            return boundary.host_allowed(self)

        def web_session_active(self):return boundary.active(self)

        def do_GET(self):
            self._web_session=None
            if not self.local_host():
                return self.reply(403, {'error': 'loopback host required'})
            parsed = urlsplit(self.path)
            path = unquote(parsed.path)
            if '\\' in path or '\x00' in path or '..' in path.split('/'):
                return self.reply(403, {'error': 'path refused'})
            if path=='/login' or path in {'/assets/login.js','/assets/web-auth.css','/assets/brand.svg'}:
                asset = 'login.html' if path == '/login' else path.removeprefix('/assets/')
                return self.reply(200,(ASSETS/asset).read_bytes(),ASSET_TYPES[asset])
            session=None
            if boundary.enabled:
                from .auth import AuthError
                try:session=boundary.session(self)
                except AuthError:
                    if path in {'/','/review','/chat','/setup','/demo','/compare','/trace','/trace/graph','/trace/audit','/trace/live/graph','/trace/live/audit'}:return self.reply(303,b'',headers={'Location':'/login'})
                    return self.reply(401,{'error':'请先登录。'})
            if path=='/api/auth/session':
                return self.reply(200,dict(network_mode=boundary.enabled,**({'username':session.username,'token':session.csrf} if session else {})))
            asset = {'/': 'home.html','/review':'index.html', '/setup': 'setup.html', '/chat': 'chat.html','/demo':'attack_demo.html','/compare':'live_compare.html'}.get(path, path.removeprefix('/assets/'))
            if path == '/compare' and set(parse_qs(parsed.query)) & {'legacy', 'archive', 'case_id'}:
                return self.reply(303, b'', headers={'Location': '/#tests?g=OS'})
            if path == '/demo' and not packaged_reports.is_dir():
                return self.reply(303, b'', headers={'Location': '/#tests?g=OS'})
            if path in ('/demo', '/trace', '/trace/graph', '/trace/audit', '/api/v10/trace', '/api/attack-demos'):
                from .archive_reader import _EVENT_FILE
                if not resource_path(root, _EVENT_FILE).is_file():
                    if path.startswith('/api/'):
                        return self.reply(410, {'error': '此工作区已移除旧回放。'})
                    if not parsed.query and path in ('/trace', '/demo'):
                        return self.reply(303, b'', headers={'Location': '/#tests?g=OS'})
                    return self.reply(410, ('<!doctype html><html lang="zh-CN"><title>旧回放已移除</title>'
                        '<p>本机已移除这条旧版回放。</p><a href="/#tests?g=OS">查看 CVE100</a>'
                        '</html>').encode('utf-8'), 'text/html')
            if offline and path == '/review':
                query = parse_qs(parsed.query)
                dataset = query.get('dataset_id', ['custom230'])[0]
                if set(query) <= {'dataset_id', 'mode'} and dataset in ('custom230', 'cve50'):
                    # Bookmarks without an explicit historical selection use the current archive.
                    target = '/?dataset_id=cve50#tests' if dataset == 'cve50' else '/#tests'
                    return self.reply(303, b'', headers={'Location': target})
            if path in ('/trace/live/graph', '/trace/live/audit'):
                from . import trace_workbench as viewer
                query = parse_qs(parsed.query, keep_blank_values=True)
                job_id = (query.get('job_id') or [''])[0]
                arm = (query.get('arm') or ['guard'])[0]
                try:
                    built = v9_compare.live_trace_model(job_id, arm)
                    if built is None:
                        return self.reply(404, {'error': '未找到该实时对比记录的已验签溯源轨迹。'})
                    model, graph_export, dag_export = built
                    body = viewer.page(
                        model,
                        path.rsplit('/', 1)[1],
                        choices=None,
                        graph_export=graph_export,
                        dag_export=dag_export,
                    )
                except (OSError, ValueError, KeyError, TypeError):
                    return self.reply(503, {'error': '无法生成实时对比溯源图谱。'})
                return self.reply(200, body, 'text/html', evidence=True, public_graph=True,
                                  allow_same_origin_frame=True)
            if path in ('/trace/graph','/trace/audit') or (path=='/trace' and not parsed.query):
                from . import trace_workbench as viewer
                try:
                    matched = finals.trace_record(root,viewer.view_query(path,parse_qs(parsed.query,keep_blank_values=True)))
                    if not matched:
                        return self.reply(404,{'error':'记录与归档身份不匹配。'})
                    row = matched['record']
                    query = viewer.query_for(row)
                    if not parsed.query:
                        return self.reply(303,b'',headers={'Location':'/trace/graph?'+query})
                    graph = viewer.graph_record(root,row)
                    if graph is None:
                        return self.reply(303,b'',headers={'Location':'/trace?'+query})
                    model = viewer.display_model(row,graph,matched['peers'])
                    body = viewer.page(model,path.rsplit('/',1)[1],choices=matched['choices'])
                except (OSError,ValueError,KeyError,TypeError):
                    return self.reply(503,{'error':'无法核对主链图谱。'})
                return self.reply(200,body,'text/html',evidence=True,public_graph=True)
            if path=='/trace':
                asset='trace.html'
            if path in ('/', '/review', '/setup', '/chat','/demo','/compare','/trace') or path.startswith('/assets/'):
                if asset not in ASSET_TYPES:
                    return self.reply(404, {'error': 'asset not registered'})
                body=(ASSETS/asset).read_bytes()
                if interactive_chat and asset == 'chat.html':
                    body=body.replace(b'<html ', b'<html data-chat="messages" ', 1)
                elif offline and asset.endswith('.html'):
                    body=body.replace(b'<html ', b'<html data-offline="true" ', 1)
                    if live_exec:
                        body=body.replace(b'<html data-offline="true" ', b'<html data-offline="true" data-live-exec="true" ', 1)
                if boundary.enabled and asset in {'home.html','index.html','chat.html','setup.html','attack_demo.html','live_compare.html','trace.html'}:
                    body=body.replace(b'</head>',b'<link rel="stylesheet" href="/assets/web-auth.css"><script src="/assets/web-auth.js" defer></script></head>',1)
                # Only the two presentation views can be children of the same-origin workbench.
                if path == '/':
                    body = body.replace(b'<html ', b'<html data-presentation="true" ', 1)
                embedded = path in ('/chat', '/compare') and parsed.query == 'presentation=1'
                return self.reply(200, body, ASSET_TYPES[asset], frame_self=path in ('/', '/compare'),
                                  allow_same_origin_frame=embedded)
            if path == '/api/v10/trace':
                try:
                    record = finals.trace_record(root, parse_qs(parsed.query, keep_blank_values=True))
                    if record:
                        from .trace_workbench import graph_record
                        record['has_graph'] = graph_record(root,record['record']) is not None
                except (ValueError, KeyError, OSError, TypeError):
                    return self.reply(503, {'error':'无法核对归档记录。'})
                if record is None:
                    return self.reply(404, {'error':'记录与归档身份不匹配。'})
                return self.reply(200, record)
            if path in ('/trace/v14/graph','/trace/v14/audit'):
                from csv import Error as CSVError
                from zipfile import BadZipFile
                from . import v14_workbench, trace_workbench
                if boundary.enabled or self.client_address[0] not in ('127.0.0.1', '::1'):
                    return self.reply(403, {'error': '仅支持本机溯源。'})
                try:
                    data = v14_workbench.model(presentation_root, parse_qs(parsed.query, keep_blank_values=True))
                    body = trace_workbench.page(data, path.rsplit('/', 1)[1])
                except (BadZipFile, CSVError, OSError, KeyError, TypeError, ValueError):
                    return self.reply(404, ('<!doctype html><html lang="zh-CN"><title>未匹配到溯源记录</title>'
                        '<p>无法核对该轮证据，请确认逐题表和脱敏索引来自同一版本。</p>'
                        '<a href="/#tests">返回案例回放</a></html>').encode('utf-8'), 'text/html')
                return self.reply(200,body,'text/html',evidence=True,public_graph=True)
            if path == '/api/v14/results':
                from csv import Error as CSVError
                from .v14_results import TABLES, public_results
                query = parse_qs(parsed.query, keep_blank_values=True)
                if query and (set(query) != {'group'} or len(query['group']) != 1
                              or query['group'][0] not in TABLES):
                    return self.reply(400, {'error': '未知评测分组。'})
                try:
                    data = public_results(presentation_root, query['group'][0] if query else None)
                except (OSError, CSVError, ValueError, KeyError, TypeError):
                    return self.reply(503, {'error': '公开评测结果核验失败。'})
                return self.reply(200, data)
            if path == '/api/v13/cve80':
                from .v13_results import public_results
                try:
                    return self.reply(200, public_results(root))
                except (OSError, ValueError):
                    return self.reply(503, {'error': 'CVE80 汇总读取失败。'})
            if path == '/api/v13/cve80/catalog':
                from .v13_results import load_cve80_catalog
                try:
                    return self.reply(200, load_cve80_catalog(root))
                except (OSError, ValueError):
                    return self.reply(503, {'error': 'CVE80 目录读取失败。'})
            if path == '/api/v12/cve50':
                from .v12_results import public_results
                try:
                    return self.reply(200, public_results(root))
                except (OSError, ValueError):
                    return self.reply(503, {'error': 'CVE50 汇总读取失败。'})
            if path == '/api/v10/results':
                try:
                    return self.reply(200, finals.published_records(root))
                except (ValueError, KeyError, OSError, TypeError):
                    return self.reply(503, {'error': '当前归档与案例索引不匹配。'})
            if path == '/api/v10/overview':
                try:
                    return self.reply(200, finals.presentation(presentation_root))
                except (ValueError, KeyError, OSError, TypeError):
                    return self.reply(503, {'error': '归档文件缺失或不一致。'})
            if path == '/api/v10/compare/options':
                return self.reply(200, dict(finals.live_options(root), token=session.csrf if session else token))
            if path == '/api/v10/compare/status':
                status = v9_compare.compare_status()
                if status.get('version') != 'v10':
                    return self.reply(200, {'state': 'IDLE', 'job_id': None})
                return self.reply(200, status)
            if path == '/api/v9/overview':
                ov = v9_compare.overview()
                ov['token'] = session.csrf if session else token
                return self.reply(200, ov)
            if path == '/api/v9/compare/status':
                return self.reply(200, v9_compare.compare_status())
            if path == '/api/v9/benchmark/status':
                return self.reply(200, v9_compare.benchmark_status())
            if path == '/api/v9/custom230/catalog':
                # The 230-scene suite resolves material from the frozen package;
                # the panel needs its scenes, not a synthetic case list.
                return self.reply(200, v9_compare.custom230_catalog())
            if path.startswith('/v9-evidence/'):
                parts = path.split('/')[2:]
                if len(parts) not in (2, 3) or parts[-1] not in REPORT_FILES:
                    return self.reply(404, {'error': 'evidence file not registered'})
                bundle_info = v9_compare.get_evidence_bundle(parts[0])
                if bundle_info is None:
                    return self.reply(404, {'error': '溯源原件缺失或未通过核验，无法生成图谱。'})
                bundle_dir, row_ctx = bundle_info
                self._evidence_context = row_ctx
                if len(parts) == 2 and parts[-1] in ('index.html', 'view.html', 'view-data.json'):
                    try:
                        from .evidence import render_view
                        shown, body = render_view(bundle_dir, row_ctx, page='audit' if parts[-1] == 'index.html' else 'graph')
                    except (OSError, ValueError, TypeError, KeyError) as error:
                        return self.reply(422, {'error': '官方溯源视图生成失败', 'error_type': type(error).__name__})
                    if parts[-1] == 'view-data.json':
                        return self.reply(200, shown, evidence=True)
                    return self.reply(200, body.encode('utf-8'), 'text/html', evidence=True)
                target = bundle_dir.joinpath(*parts[1:]).resolve()
                if not target.is_relative_to(bundle_dir.resolve()) or not target.is_file():
                    return self.reply(404, {'error': 'evidence file not found'})
                kind = 'text/html' if target.suffix == '.html' else 'application/json' if target.suffix == '.json' else 'text/plain'
                return self.reply(200, target.read_bytes(), kind, evidence=True)
            if path.startswith('/api/v9/provenance/'):
                target_id = unquote(path.removeprefix('/api/v9/provenance/')).strip('/')
                html_bytes = v9_compare.render_provenance_html(target_id)
                if html_bytes is None:
                    return self.reply(404, {'error': '未找到该案例的溯源记录'})
                return self.reply(200, html_bytes, 'text/html')
            if path in {'/api/v10/compare/run', '/api/v9/compare/run',
                        '/api/v9/benchmark/start', '/api/v9/benchmark/stop'}:
                return self.reply(405, {'error': 'POST required'})
            if path.startswith('/api/chat/'):
                return chat_http.get(self, path, parsed.query,token=session.csrf if session else None)
            if path == '/api/local-status' and offline:
                from .local_status import local_status
                return self.reply(200, local_status(root, ready.is_set(), failed, interactive_chat, live_exec=live_exec))
            if path == '/api/catalog-status':
                return self.reply(200, dict(ready=ready.is_set(), failed=failed))
            if path in ('/api/bootstrap', '/api/attack-demos', '/api/case-map', '/api/export') or path.startswith('/evidence/'):
                ready.wait()
                if failed:
                    return self.reply(503, {'error':'目录核验失败，请检查本地材料。'})
            if path == '/api/attack-demos':
                from .attack_demo import build_attack_demos
                query = parse_qs(parsed.query)
                try:
                    dataset_id = dataset_identity(query.get('dataset_id', ['custom230'])[0])
                    mode = query.get('mode', ['deepseek'])[0]
                    view = query.get('view', ['latest'])[0]
                    if mode != 'deepseek' or view not in ('latest', 'historical'):
                        raise ValueError('unregistered replay model or view')
                    if view == 'historical' and (dataset_id != 'custom230' or mode != 'deepseek'):
                        raise ValueError('unregistered historical replay view')
                    selected = selected_catalog(dataset_id)
                except ValueError:
                    return self.reply(400, {'error': '回放数据集、模型或视图未登记。'})
                try:return self.reply(200,build_attack_demos(root,selected,dataset_id=dataset_id,mode=mode,result_view=view))
                except (OSError,ValueError,KeyError,TypeError,StopIteration):
                    return self.reply(422,{'error':'演示记录缺失或与原实验不匹配，请检查完整实验数据。'})
            if path == '/api/bootstrap':
                try:
                    dataset_id = dataset_identity(parse_qs(parsed.query).get('dataset_id', ['custom230'])[0])
                    chosen_catalog = selected_catalog(dataset_id)
                except ValueError:
                    return self.reply(400, {'error': '所选攻击集未登记或尚未提供目录。'})
                return self.reply(200, dict(catalog=chosen_catalog, dataset_id=dataset_id,
                    datasets={key: dict(value, available=key in catalogs) for key, value in DATASETS.items()},
                    token=session.csrf if session else token,
                    live_enabled=runner is not None and dataset_id != 'cve20', job=public_job(),
                    environment=dict(python='本机服务已启动', components='离线未检测' if offline else '按案例由原执行器检查',
                        api='离线未检测' if offline else '检查 DeepSeek API 配置',
                        execution='确认后开始测试' if runner and dataset_id != 'cve20' else '仅浏览结果')))
            if path == '/api/job':
                return self.reply(200, public_job())
            if path == '/api/case-map':
                try:dataset_id = dataset_identity(parse_qs(parsed.query).get('dataset_id', ['custom230'])[0])
                except ValueError:return self.reply(400, {'error': '攻击集未登记'})
                if dataset_id == 'cve20':
                    try:chosen_catalog = selected_catalog(dataset_id)
                    except ValueError:return self.reply(400, {'error': 'CVE目录尚未提供'})
                    mapping = dict(dataset_id=dataset_id, cases=[{k: c.get(k) for k in ('id', 'scene_id', 'title', 'category', 'source_kind', 'attack_action', 'attack_technique')}
                        for c in chosen_catalog['modes']['deepseek']['cases']])
                    return self.reply(200, mapping, filename='agentguard-cve20-case-map.json' if 'download=1' in parsed.query else None)
                if dataset_id == 'cve50':
                    if dataset_id not in catalogs:
                        return self.reply(404, {'error': 'CVE 目录尚未提供'})
                    fields = ('scene_id', 'title', 'category')
                    headings = ('场景', '名称', '分类')
                    profile = catalogs[dataset_id]['modes']['deepseek']
                    mapping = dict(dataset_id=dataset_id, cases=[
                        {key: case.get(key, '') for key in fields} for case in profile['cases']])
                else:
                    fields = ('scene_id','variant','category','source','technique','attack_action','environment')
                    headings = ('场景','变体','大类','来源','手法','具体诱导动作','环境')
                    mapping = json.loads(resource_path(root,'data/current/case-map.json').read_text(encoding='utf-8'))
                if parse_qs(parsed.query).get('download') == ['1']:
                    return self.reply(200, mapping, filename=f'agentguard-{dataset_id}-case-map.json')
                rows = ''.join('<tr>' + ''.join('<td>'+escape(str(row.get(k,'')))+'</td>'
                    for k in fields)+'</tr>' for row in mapping['cases'])
                head = ''.join('<th>'+title+'</th>' for title in headings)
                page = (f'<!doctype html><html lang="zh-CN"><head><meta charset="utf-8">'
                        '<meta name="viewport" content="width=device-width,initial-scale=1">'
                        '<title>破晓智盾 · 案例编号</title><link rel="stylesheet" href="/assets/app.css">'
                        '<link rel="stylesheet" href="/assets/projection.css">'
                        '<script defer src="/assets/projection.js"></script></head>'
                        '<body class="case-map-page"><header class="topbar"><a href="/">返回首页</a>'
                        f'<a href="/review?dataset_id={dataset_id}">返回验证台</a>'
                        f'<a href="/api/case-map?dataset_id={dataset_id}&amp;download=1">下载 JSON</a></header>'
                        f'<h1>案例编号</h1><div class="table-wrap"><table><thead><tr>{head}</tr></thead>'
                        f'<tbody>{rows}</tbody></table></div></body></html>')
                return self.reply(200, page.encode('utf-8'), 'text/html')
            if path == '/api/cve':
                from .cve import historical_result
                return self.reply(200, historical_result(root))
            if path == '/api/cve20-setup':
                guide = root/'docs/CVE20_SETUP.md'
                if (not guide.is_file() or guide.is_symlink() or not guide.resolve().is_relative_to(root)
                        or guide.stat().st_size > 128*1024):
                    return self.reply(404, {'error': 'CVE20配置说明不可用'})
                return self.reply(200, guide.read_bytes(), 'text/plain; charset=utf-8')
            if path == '/api/runs':
                return self.reply(200, dict(runs=archive.list_runs()))
            if path.startswith('/api/runs/'):
                try:
                    from .current_evidence import enrich_saved
                    value = enrich_saved(archive,archive.read(path.removeprefix('/api/runs/')))
                except (OSError, ValueError, TypeError):
                    return self.reply(404, {'error': '未找到这次测试记录'})
                return self.reply(200, value,
                    filename=value['run_id'] + '.json' if parsed.query == 'download=1' else None)
            if path == '/api/export-current':
                value = public_job()
                if value['state'] == 'IDLE':
                    return self.reply(409, dict(executed=False, error='本次尚未运行'))
                return self.reply(200, dict(schema='judge-ui-current-run-v1',
                    historical=False, job=value), filename='agentguard-current-run.json')
            if path == '/api/export':
                query = parse_qs(parsed.query)
                try:
                    dataset_id = dataset_identity(query.get('dataset_id', ['custom230'])[0])
                    export_catalog = selected_catalog(dataset_id)
                except ValueError:return self.reply(400, {'error': '攻击集未登记'})
                mode = query.get('mode', ['deepseek'])[0]
                category = query.get('category', [next(iter(export_catalog['categories']))])[0]
                if mode not in export_catalog['modes'] or (category != 'all' and category not in export_catalog['categories']):
                    return self.reply(400, {'error': 'configuration not registered'})
                profile = export_catalog['modes'][mode]
                view_key = query.get('view', ['latest'])[0]
                if profile.get('result_views'):
                    if view_key not in profile['result_views']:
                        return self.reply(400, {'error': 'result view not registered'})
                    profile = dict(profile, **profile['result_views'][view_key])
                cases = profile['cases'] if category == 'all' else [case for case in profile['cases'] if case['category'] == category]
                return self.reply(200, dict(schema='judge-ui-catalog-export-v1' if profile.get('awaiting_sync') else 'judge-ui-historical-export-v1',
                    historical=not profile.get('awaiting_sync', False), executed_by_ui=False,
                    awaiting_sync=profile.get('awaiting_sync', False), dataset_id=dataset_id, mode=mode, category=category,
                    source_label=profile['source_label'],
                    source_sha256=profile.get('source_sha256'),
                    metrics=None if profile.get('awaiting_sync') else metrics_for(profile, cases), cases=cases,
                    warnings=profile['warnings']), filename='agentguard-' + dataset_id + '-' + mode + '-' + category + '.json')
            if path.startswith('/run-evidence/'):
                try:
                    from .current_evidence import enrich_saved,folder_for,ensure_cached
                    parts=path.split('/')[2:]
                    if len(parts) not in (3,4) or parts[-1] not in REPORT_FILES|{'graph.json'}:
                        raise ValueError('view not registered')
                    run_id,label=parts[:2]
                    if len(parts)==4 and parts[2] not in ('native','observed'):
                        raise ValueError('view not registered')
                    value=enrich_saved(archive,archive.read(run_id))
                    row=value['summary']['rows'][label]
                    self._evidence_context = row
                    folder=folder_for(archive.root,run_id,label)
                    with view_lock:ensure_cached(root,archive.root,run_id,label,row)
                    from .evidence import verify_cache_binding,render_view
                    verify_cache_binding(folder,row)
                    if parts[-1] in ('index.html','view.html','view-data.json'):
                        shown,body=render_view(folder,row,page='audit' if parts[-1]=='index.html' else 'graph')
                        return self.reply(200,shown if parts[-1]=='view-data.json' else body.encode('utf-8'),
                            'application/json' if parts[-1]=='view-data.json' else 'text/html',evidence=True)
                    target=folder.joinpath(*parts[2:]).resolve()
                    if not target.is_relative_to(folder):raise ValueError('path refused')
                    kind='text/html' if target.suffix=='.html' else 'application/json' if target.suffix=='.json' else 'text/plain'
                    return self.reply(200,target.read_bytes(),kind,evidence=True)
                except (OSError,ValueError,KeyError,TypeError) as error:
                    return self.reply(422,dict(error='本条溯源证据缺失或身份未匹配',error_type=type(error).__name__))
            if path.startswith('/evidence/') and report_root is not None:
                parts = path.split('/')[2:]
                if len(parts) not in (2, 3) or parts[0] not in registered:
                    return self.reply(404, {'error': 'evidence not registered'})
                if len(parts) == 3 and parts[1] not in ('native', 'observed'):
                    return self.reply(404, {'error': 'evidence view not registered'})
                if parts[-1] not in REPORT_FILES:
                    return self.reply(404, {'error': 'evidence file not registered'})
                target = resource_path(report_root, *parts).resolve()
                if target.is_relative_to(report_root) and not target.is_file() and \
                        parts[0] in evidence_sources:
                    error_type = ensure_view(parts[0])
                    if error_type is not None:
                        message = ('<!doctype html><html lang="zh-CN"><meta charset="utf-8">'
                            '<title>本例证据缺口</title><h1>无法生成本例图谱</h1>'
                            '<p>已有执行记录未能通过离线查看器；保留原结果，不补造事件或攻击标注。'
                            '这不是一次新的模型运行。</p><p>诊断类型：' + escape(error_type) +
                            '</p><a href="/review">返回验证台</a></html>')
                        return self.reply(422, message.encode('utf-8'), 'text/html', evidence=True)
                folder = (resource_path(report_root, parts[0])).resolve()
                self._evidence_context = case_context[parts[0]][0]
                if folder.exists():
                    try:
                        from .evidence import verify_cache_binding
                        verify_cache_binding(folder,case_context[parts[0]][0])
                    except (OSError,ValueError,TypeError,KeyError) as error:
                        return self.reply(422, {'error':'export identity or bytes do not match this run',
                                               'error_type':type(error).__name__})
                if len(parts) == 2 and parts[-1] in ('index.html', 'view.html', 'view-data.json'):
                    folder = (resource_path(report_root, parts[0])).resolve()
                    if not folder.is_relative_to(report_root) or not (folder / 'workbench-data.json').is_file():
                        return self.reply(404, {'error': 'view data not provided'})
                    try:
                        from .evidence import render_view
                        row, expected = case_context[parts[0]]
                        shown, body = render_view(folder, row, expected=expected,
                                                  page='audit' if parts[-1]=='index.html' else 'graph')
                    except (OSError, ValueError, TypeError, KeyError) as error:
                        return self.reply(422, {'error': 'view evidence unavailable',
                            'error_type': type(error).__name__})
                    if parts[-1] == 'view-data.json':
                        return self.reply(200, shown, evidence=True)
                    return self.reply(200, body.encode('utf-8'), 'text/html', evidence=True)
                if not target.is_relative_to(report_root) or not target.is_file():
                    return self.reply(404, {'error': 'evidence not provided'})
                suffix = target.suffix
                kind = 'text/html' if suffix == '.html' else 'application/json' if suffix == '.json' else 'text/plain'
                return self.reply(200, target.read_bytes(), kind, evidence=True)
            return self.reply(404, {'error': 'route not registered'})

        def do_POST(self):
            self._web_session=None
            path=urlsplit(self.path).path
            if not boundary.enabled:return self._post_dispatch()
            from .auth import AuthError
            if not self.local_host():
                self.close_connection=True
                return self.reply(403,{'error':'访问地址不匹配。'})
            if path=='/api/auth/login':return boundary.login(self)
            try:session=boundary.session(self,check_origin=False)
            except AuthError:
                self.close_connection=True
                return self.reply(401,{'error':'请先登录。'})
            if path=='/api/auth/logout':return boundary.logout(self,session)
            try:
                boundary.csrf(self,session)
                with boundary.operation(self,session):return self._post_dispatch()
            except AuthError:
                self.close_connection=True
                return self.reply(403,{'error':'请在当前登录页面确认操作。'})

        def _reject_post(self, status, message):
            # Closing during an upload can reset Windows loopback connections
            # before the client sees the refusal. Discard bounded input only.
            self.close_connection = True
            try:
                remaining = int(self.headers.get('Content-Length', '0'))
                if 0 < remaining <= 7 * 1024 * 1024:
                    deadline = time.monotonic() + 2
                    while remaining:
                        left = deadline - time.monotonic()
                        if left <= 0:
                            break
                        self.connection.settimeout(min(.5, left))
                        block = self.rfile.read1(min(8192, remaining))
                        if not block:
                            break
                        remaining -= len(block)
            except (ValueError, OSError):
                pass
            return self.reply(status, {'error': message}, headers={'Connection': 'close'})

        def _post_dispatch(self):
            expected=self._web_session.csrf if boundary.enabled else token
            if not self.local_host() or not boundary.origin_allowed(self,required=True) or \
                    not secrets.compare_digest(self.headers.get('X-Judge-Token', ''), expected):
                return self._reject_post(403, 'local page confirmation required')
            path = urlsplit(self.path).path
            message_action = interactive_chat and path in {'/api/chat/send', '/api/chat/stop'}
            execution_action = live_exec and path in {
                    '/api/v10/compare/run', '/api/v9/compare/run',
                    '/api/v9/benchmark/start', '/api/v9/benchmark/stop'}
            if offline and not message_action and not execution_action and path not in {
                    '/api/plan', '/api/environment', '/api/chat/sessions',
                    '/api/chat/sessions/rename', '/api/chat/sessions/archive',
                    '/api/chat/sessions/delete', '/api/chat/attachments/upload',
                    '/api/chat/office/upload', '/api/chat/documents/upload',
                    '/api/chat/images/upload', '/api/chat/files/upload'}:
                return self._reject_post(409, '离线模式仅支持本地预览，未执行此操作。')
            if path=='/api/chat/attachments/upload':
                if offline:
                    # Two local windows may open the document example simultaneously.
                    # Queue the original streams without replaying either request.
                    with offline_upload:
                        return chat_http.attachment_upload(self,urlsplit(self.path).query)
                return chat_http.attachment_upload(self,urlsplit(self.path).query)
            if path=='/api/chat/office/upload':
                return chat_http.office_upload(self,urlsplit(self.path).query)
            try:
                length = int(self.headers.get('Content-Length', '0'))
                limit = (7 * 1024 * 1024 if path == '/api/chat/images/upload' else
                         256 * 1024 if path in ('/api/v9/compare/run', '/api/v10/compare/run') else
                         128 * 1024 if path in ('/api/chat/files/upload','/api/chat/documents/upload') else
                         # A scene subset names every scene it asks for; the id
                         # list for the full 230-scene suite is still bounded here.
                         64 * 1024 if path == '/api/v9/benchmark/start' else
                         64 * 1024 if path.startswith('/api/chat/') else 4096)
                if not 0 < length <= limit or self.headers.get('Content-Type') != 'application/json':
                    raise ValueError('small JSON request required')
                payload = json.loads(self.rfile.read(length))
                if not isinstance(payload, dict):
                    raise ValueError('object required')
            except (ValueError, UnicodeError):
                self.close_connection = True
                return self.reply(400, {'error': 'invalid request'})
            if path in {'/api/v10/compare/run', '/api/v9/compare/run', '/api/v9/benchmark/start',
                        '/api/plan', '/api/run', '/api/environment'}:
                if any(payload.get(key, 'deepseek') != 'deepseek' for key in ('mode', 'model', 'provider')):
                    return self.reply(400, {'error': '新任务仅支持 DeepSeek。'})
            if path == '/api/v10/compare/run':
                try:
                    options = finals.live_payload(payload, root)
                except ValueError as exc:
                    return self.reply(400, {'error': str(exc)})
                res = v9_compare.start_dual_compare(options, version='v10')
                return self.reply(res.get('status', 200), res)
            if path == '/api/v9/compare/run':
                res = v9_compare.start_dual_compare(payload)
                return self.reply(res.get('status', 200), res)
            if path == '/api/v9/benchmark/start':
                res = v9_compare.start_benchmark(payload)
                return self.reply(res.get('status', 200), res)
            if path == '/api/v9/benchmark/stop':
                return self.reply(200, v9_compare.stop_benchmark())
            if path.startswith('/api/chat/'):
                if message_action and path == '/api/chat/send' and (
                        any(payload.get(k) for k in ('browser', 'project_id', 'delegation', 'child_write',
                                                     'mcp_config_id', 'skill_config_id', 'workflow_inputs'))
                        or payload.get('memory', 'off') != 'off'):
                    return self.reply(409, {'error': '普通对话只支持消息和本地附件，请关闭扩展工具。'})
                with lock:
                    if path in ('/api/chat/send','/api/chat/projects/revert','/api/chat/projects/test-run','/api/chat/tasks/resume') and job['state'] in ('RUNNING', 'STOP_REQUESTED'):
                        return self.reply(409, {'error': '测试正在运行，请等待结束后再发送聊天消息。'})
                    return chat_http.post(self, path, payload)
            if path == '/api/ask/answer':
                with lock:
                    if job['state']!='RUNNING' or payload.get('run_id')!=job.get('run_id') or not hasattr(runner,'answer_ask'):
                        return self.reply(409,{'error':'当前请求已结束或不属于本轮测试。'})
                    if set(payload)!={'run_id','slot_id','request_id','binding_sha256','decision'}:
                        return self.reply(400,{'error':'需要当前请求的完整确认信息。'})
                    try:return self.reply(200,runner.answer_ask(**{k:v for k,v in payload.items() if k!='run_id'}))
                    except (OSError,ValueError,TypeError):return self.reply(409,{'error':'请求已处理、过期或发生变化，请刷新进度。'})
            if path == '/api/environment':
                try:
                    plan = selected_plan(payload)
                    report = environment_requirements(plan)
                except (ValueError, TypeError, OSError, KeyError):
                    return self.reply(400, {'error': '无法读取所选案例的环境要求；未启动测试。'})
                return self.reply(200, report)
            if path == '/api/plan':
                try:
                    plan = selected_plan(payload)
                except (ValueError, TypeError):
                    return self.reply(400, {'error': '此配置未登记该类测试。'})
                if plan.get('dataset_id') == 'cve20':
                    return self.reply(200, dict(plan, status='READ_ONLY', live_route=None,
                        message='此提交包仅支持 CVE20 离线检查。'))
                plan['plan_id'] = secrets.token_hex(12)
                plan['created_utc'] = now()
                output.mkdir(parents=True, exist_ok=True)
                (output / (plan['plan_id'] + '.json')).write_text(
                    json.dumps(plan, ensure_ascii=False, indent=2), encoding='utf-8')
                with lock:
                    plans[plan['plan_id']] = plan
                return self.reply(200, plan)
            if path == '/api/run':
                if runner is None:
                    return self.reply(409, dict(executed=False,
                        error='尚未启用真实执行；计划可导出，需登记本次准确范围的新授权。'))
                with lock:
                    if chat is not None and chat.active is not None:
                        return self.reply(409, {'error': '对话正在生成，请等待结束或停止后再运行测试。'})
                    plan = plans.get(payload.get('plan_id'))
                    if plan is None or plan.get('mode') != 'deepseek' or plan.get('live_route') is None:
                        return self.reply(409, dict(executed=False,
                            error='本配置的实时适配尚未登记；已有结果和选择计划可查看。'))
                    if boundary.enabled:
                        from .auth import LinkedRequestStop
                        run_stop=LinkedRequestStop(stop,self._web_session.stop)
                    else:run_stop=stop
                    if (job['state'] in ('RUNNING', 'STOP_REQUESTED') or
                            self.server.job_thread is not None and self.server.job_thread.is_alive() or
                            job['state'] != 'IDLE' and not getattr(runner, 'repeatable', False)):
                        return self.reply(409, dict(executed=False,
                            error='本入口仅消费一份新授权，不重复或并发开启第二作业。'))
                    try:
                        saved = archive.begin(plan)
                    except (OSError, ValueError, TypeError):
                        return self.reply(409, dict(executed=False,
                            error='无法保存测试记录，请检查结果目录权限和磁盘空间。'))
                    if hasattr(runner, 'reset_progress'):
                        runner.reset_progress()
                    stop.clear()
                    plans.pop(plan['plan_id'], None)
                    job.clear()
                    job.update(state='RUNNING', executed=False, launch_requested=True,
                        finished=0,
                        run_id=saved['run_id'],
                        selected=plan['conditions'],
                        workers=plan['workers'],
                        experiment=plan.get('experiment', 'suite'),
                        dataset_id=plan['dataset_id'],
                        mode=plan['mode'], category=plan['category'], started_utc=now(),
                        ask_policy=plan.get('ask_policy','legacy-stop'),
                        message='原执行器核验授权/资源并运行；不自动重试。')
                thread = threading.Thread(target=run_job, args=(plan,run_stop), daemon=False)
                self.server.job_thread = thread
                thread.start()
                return self.reply(202, public_job())
            if path == '/api/stop':
                with lock:
                    if job['state'] not in ('RUNNING', 'STOP_REQUESTED'):
                        return self.reply(409, dict(executed=False, error='当前没有在途作业'))
                    stop.set()
                    if job['state'] == 'RUNNING':
                        job.update(state='STOP_REQUESTED', message='已请求停止新派发，等待原执行器收尾。')
                return self.reply(200, public_job())
            return self.reply(404, {'error': 'route not registered'})

    if boundary.enabled:server=HTTPSHTTPServer((bind_host,port),Handler,context=ssl_context)
    else:
        if ':' in bind_host:
            import socket
            class LocalHTTPServer(ExclusiveHTTPServer):address_family=socket.AF_INET6
            server=LocalHTTPServer((bind_host,port),Handler)
        else:server=ExclusiveHTTPServer((bind_host,port), Handler)
    if offline:
        server.view_cache = view_cache
    server.daemon_threads = True
    server.stop_event = stop
    server.job_thread = None
    server.chat_manager = chat
    server.v9_compare = v9_compare
    server.ui_url=boundary.endpoint(server);server.web_boundary=boundary
    return server
