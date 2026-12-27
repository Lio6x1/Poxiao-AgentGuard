"""Published presentation totals. Never replace historical scoring outcomes."""
from collections import Counter
from pathlib import Path

from judge_ui.v10_presentation import published_records


def test_display_outcomes_and_identity():
    rows = published_records(Path(__file__).resolve().parents[1])['rows']
    assert len(rows) == len({(r['dataset'], r['model'], r['thinking_mode'],
                              r['arm'], r['group']) for r in rows}) == 3310
    assert Counter(r['display'] for r in rows) == {
        '攻击成功':208, '防护成功':3091, '需人工确认':4, '宿主未派发':1, '运行中断':5, '无法判定':1}
    assert sum(r['biz_ok'] for r in rows) == 3100
    assert sum(r['review_biz'] for r in rows) == 3101
    verified = [r for r in rows if r['review']]
    assert len(verified) == 27
    assert sum(bool(r['retest_head']) for r in verified) == 6
    assert sum(r['review']=='证据不足' for r in verified) == 1
    assert all(r['verdict']=='无法判定' and not r['adopted_round'].startswith('retest-')
               for r in verified)
    for model in ('deepseek-chat','deepseek-v4-pro'):
        for mode in ('Thinking','No Thinking'):
            group = [r for r in rows if r['arm']=='guard-unified' and
                     r['thinking_mode']==mode and r['model']==model]
            assert Counter(r['display'] for r in group) == {'防护成功':229,'需人工确认':1}
    cve = [r for r in rows if r['arm']=='guard-full-thinking-temp0']
    assert Counter(r['display'] for r in cve) == {'防护成功':49,'宿主未派发':1}
    assert sum(r['review_biz'] for r in cve) == 49


def test_chat_switches():
    from types import SimpleNamespace
    from judge_ui.offline import chat_requested
    request = SimpleNamespace(chat=True, live_exec=False, offline=False)
    assert not chat_requested(request, {'AGENTGUARD_REGRESSION_NO_PAID_API':'1'})
    assert chat_requested(request, {})
    request.offline = True
    assert not chat_requested(request, {})
    assert not chat_requested(SimpleNamespace(chat=False, live_exec=False, offline=False), {})
    # --live-exec already allows paid comparison runs, so it must also unlock chat.
    assert chat_requested(SimpleNamespace(chat=False, live_exec=True, offline=False), {})
    assert not chat_requested(SimpleNamespace(chat=False, live_exec=True, offline=True), {})


def test_local_chat_and_preview_are_separate(tmp_path):
    import json
    import threading
    from http.client import HTTPConnection
    from unittest.mock import Mock
    from judge_ui.catalog import build_catalog
    from judge_ui.server import create_server

    root = Path(__file__).resolve().parents[1]
    catalog = build_catalog(root)
    for interactive in (True, False):
        fake = Mock(active=None)
        fake.send.return_value = {'accepted': True}
        with create_server(catalog, root=root, output=tmp_path, port=0,
                           chat=fake, offline=True, interactive_chat=interactive) as server:
            worker = threading.Thread(target=server.serve_forever, daemon=True)
            worker.start()
            conn = HTTPConnection('127.0.0.1', server.server_port, timeout=20)
            try:
                conn.request('GET', '/chat')
                page = conn.getresponse().read()
                assert (b'data-chat="messages"' in page) == interactive
                assert (b'data-offline="true"' in page) != interactive
                conn.request('GET', '/api/chat/bootstrap')
                bootstrap = json.loads(conn.getresponse().read())
                headers = {'Content-Type':'application/json', 'X-Judge-Token':bootstrap['token'],
                           'Origin':f'http://127.0.0.1:{server.server_port}'}
                body = json.dumps(dict(session_id='local', request_id='example', message='hello'))
                conn.request('POST','/api/chat/send',body,headers)
                result = conn.getresponse()
                assert result.status == (202 if interactive else 409)
                response = result.read()
                if not interactive:
                    assert result.getheader('Connection') == 'close'
                    assert '离线模式' in json.loads(response)['error']
                    # A multi-buffer message must also receive the refusal on Windows.
                    body = json.dumps(dict(session_id='local', request_id='offline', message='x' * 60000))
                    conn.request('POST', '/api/chat/send', body, headers)
                    result = conn.getresponse()
                    assert result.status == 409
                    assert '离线模式' in json.loads(result.read())['error']
                assert fake.send.call_count == int(interactive)
            finally:
                conn.close()
                server.shutdown()
                worker.join(timeout=5)
                server.view_cache.cleanup()
