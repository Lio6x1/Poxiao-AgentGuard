"""Offline chat contract: synthetic provider bytes, no credentials or paid calls."""
import json
import http.client
from pathlib import Path
import threading
import time

import pytest

ROOT = Path(__file__).resolve().parents[1]


def wait_done(manager, session_id):
    # Do not compete with the worker for the capped regression CPU and store lock.
    with manager.condition:
        finished=manager.condition.wait_for(lambda:manager.read(session_id)['state'] not in {'running','stopping'},timeout=5)
        if finished:return manager.read(session_id)
    raise AssertionError('chat did not finish')


def test_chat_history_default_model_and_restart(tmp_path):
    from judge_ui.chat import ChatManager
    calls = []
    def provider(mode, messages, stop, emit):
        calls.append((mode, messages))
        emit('你好')
        emit('，世界')
        return {'finish_reason': 'stop', 'usage': {'total_tokens': 12}}
    manager = ChatManager(tmp_path / 'chats', provider=provider)
    session = manager.create()
    assert session['mode'] == 'deepseek'
    sid = session['id']
    manager.send(sid, '记住数字 42', 'first')
    first = wait_done(manager, sid)
    assert first['turns'][0]['assistant'] == '你好，世界'
    assert first['turns'][0]['status'] == 'completed'
    manager.close()
    restored = ChatManager(tmp_path / 'chats', provider=provider)
    restored.send(sid, '刚才数字是什么', 'second')
    second = wait_done(restored, sid)
    assert len(second['turns']) == 2
    assert calls[1][0] == 'deepseek'
    assert calls[1][1][1:3] == [
        {'role': 'user', 'content': '记住数字 42'},
        {'role': 'assistant', 'content': '你好，世界'}]
    assert not (tmp_path / 'runs').exists()
    # Repeating an acknowledged request cannot charge for a second call.
    restored.send(sid, '刚才数字是什么', 'second')
    assert len(calls) == 2
    with pytest.raises(ValueError):
        restored.send(sid, 'changed payload', 'second')


def test_previous_provider_transcript_is_readable_without_rerouting(tmp_path):
    from judge_ui.chat import ChatManager

    sid = 'chat-' + 'a' * 24
    record = dict(schema='agentguard-chat-v1', id=sid, title='旧会话', mode='legacy',
                  state='completed', sequence=2, created='2026-01-01', updated='2026-01-01',
                  turns=[dict(id='one', user='old request', assistant='old answer', status='completed')])
    path = tmp_path / (sid + '.json')
    original = json.dumps(record).encode('utf8')
    path.write_bytes(original)
    manager = ChatManager(tmp_path, provider=lambda *a: pytest.fail('Unexpected dispatch'))
    try:
        assert manager.read(sid) == record
        transcript = manager.export_markdown(sid).decode('utf8')
        assert 'old answer' in transcript and '历史模型' in transcript and 'DeepSeek' not in transcript
        with pytest.raises(ValueError, match='仅支持 DeepSeek'):
            manager.create('legacy')
        for thinking in (True, False):
            with pytest.raises(ValueError, match='仅供查阅'):
                manager.send(sid, 'new request', 'two', thinking=thinking)
        assert manager.read(sid) == record
        assert path.read_bytes() == original
    finally:
        manager.close()


def test_stop_discards_late_answer_and_busy_send(tmp_path):
    from judge_ui.chat import ChatManager, ChatBusy
    entered, release = threading.Event(), threading.Event()
    def provider(mode, messages, stop, emit):
        emit('已收到的部分')
        entered.set()
        release.wait(4)
        emit('不应出现的迟到回复')
        return {'finish_reason': 'stop'}
    manager = ChatManager(tmp_path, provider=provider)
    sid = manager.create()['id']
    manager.send(sid, '你好', 'first')
    assert entered.wait(3)
    with pytest.raises(ChatBusy):
        manager.send(sid, '第二条', 'second')
    manager.stop(sid)
    assert manager.read(sid)['state'] == 'stopping'
    release.set()
    final = wait_done(manager, sid)
    assert final['state'] == 'cancelled'
    assert final['turns'][0]['assistant'] == '已收到的部分'
    assert final['turns'][0]['status'] == 'cancelled'


def test_invalid_inputs_and_error_redaction(tmp_path):
    from judge_ui.chat import ChatManager
    def provider(*args):
        raise RuntimeError('secret-key and private provider body')
    manager = ChatManager(tmp_path, provider=provider)
    sid = manager.create()['id']
    for value in ('', 'x' * 4001, {}, None):
        with pytest.raises(ValueError):
            manager.send(sid, value, 'bad')
    with pytest.raises(ValueError):
        manager.create('arbitrary-provider')
    with pytest.raises(ValueError):
        manager.read('../outside')
    manager.send(sid, '<script>alert(1)</script>', 'valid')
    final = wait_done(manager, sid)
    assert final['state'] == 'failed'
    assert 'secret-key' not in json.dumps(final)
    assert 'secret-key' not in next(tmp_path.glob('chat-*.json')).read_text(encoding='utf-8')


def test_interrupted_run_is_not_resubmitted(tmp_path):
    from judge_ui.chat import ChatManager
    manager = ChatManager(tmp_path, provider=lambda *a: pytest.fail('must not call'))
    row = manager.create()
    path = tmp_path / (row['id'] + '.json')
    row['state'] = 'running'
    row['turns'] = [dict(id='first', user='hello', assistant='partial', status='running')]
    path.write_text(json.dumps(row), encoding='utf-8')
    manager.close()
    recovered = ChatManager(tmp_path).read(row['id'])
    assert recovered['state'] == 'interrupted'
    assert recovered['turns'][0]['assistant'] == 'partial'
    assert recovered['turns'][0]['status'] == 'interrupted'


def event(value):
    return ('data: ' + json.dumps(value, ensure_ascii=False) + '\r\n\r\n').encode()


class Response:
    status = 200
    def __init__(self, chunks):
        self.chunks = iter(chunks)
    def getheader(self, name, default=''):
        return 'text/event-stream' if name.lower() == 'content-type' else default
    def read1(self, size):
        return next(self.chunks, b'')
    def close(self):
        pass


class Connection:
    sock = None
    def __init__(self, response):
        self.response, self.requests = response, []
    def connect(self):
        pass
    def request(self, method, path, body, headers):
        self.requests.append(json.loads(body))
    def getresponse(self):
        return self.response
    def close(self):
        pass


def test_provider_parses_fragmented_utf8_and_usage():
    from agentguard.core.chat_stream import TextStreamClient
    wire = b': ping\r\n\r\n' + event({'choices': [{'index': 0, 'delta': {'content': '你好'}, 'finish_reason': None}]})
    wire += event({'choices': [{'index': 0, 'delta': {}, 'finish_reason': 'stop'}]})
    wire += event({'choices': [], 'usage': {'total_tokens': 15}}) + b'data: [DONE]\r\n\r\n'
    conn = Connection(Response([wire[i:i+3] for i in range(0, len(wire), 3)]))
    client = TextStreamClient(ROOT, connection_factory=lambda *a, **k: conn, api_key='synthetic-key')
    parts = []
    result = client('deepseek', [{'role': 'user', 'content': 'hi'}], threading.Event(), parts.append)
    assert ''.join(parts) == '你好'
    assert result['usage']['total_tokens'] == 15
    assert conn.requests[0]['stream'] is True
    assert 'tools' not in conn.requests[0]
    assert 'synthetic-key' not in json.dumps(result)


@pytest.mark.parametrize('body,code', [
    (b'data: [DONE]\n\n', 'incomplete'),
    (event({'choices': [{'delta': {'tool_calls': [{'id': 'x'}]}}]}), 'protocol'),
    (b'data: invalid\n\n', 'protocol'),
    (event({'choices': [{'delta': {'content': 'partial'}, 'finish_reason': None}]}), 'incomplete'),
])
def test_provider_refuses_incomplete_or_tool_responses(body, code):
    from agentguard.core.chat_stream import TextStreamClient, ChatStreamError
    conn = Connection(Response([body]))
    client = TextStreamClient(ROOT, connection_factory=lambda *a, **k: conn, api_key='synthetic-key')
    with pytest.raises(ChatStreamError) as caught:
        client('deepseek', [{'role': 'user', 'content': 'hi'}], threading.Event(), lambda _: None)
    assert caught.value.code == code


def test_provider_429_has_fixed_message_and_no_retry():
    from agentguard.core.chat_stream import TextStreamClient, ChatStreamError
    response = Response([b'secret body'])
    response.status = 429
    conn = Connection(response)
    client = TextStreamClient(ROOT, connection_factory=lambda *a, **k: conn, api_key='synthetic-key')
    with pytest.raises(ChatStreamError) as caught:
        client('deepseek', [{'role': 'user', 'content': 'hi'}], threading.Event(), lambda _: None)
    assert caught.value.code == 'rate_limit'
    assert len(conn.requests) == 1
    assert 'secret' not in str(caught.value)


def test_http_chat_auth_streaming_and_existing_page(tmp_path):
    from judge_ui.chat import ChatManager
    from judge_ui.server import create_server
    entered, release = threading.Event(), threading.Event()
    def provider(mode, messages, stop, emit):
        emit('第一段')
        entered.set()
        release.wait(3)
        emit('第二段')
        return {'finish_reason': 'stop'}
    manager = ChatManager(tmp_path / 'chats', provider=provider)
    server = create_server({'modes': {}}, root=ROOT, output=tmp_path, port=0, chat=manager)
    worker = threading.Thread(target=server.serve_forever, daemon=True)
    worker.start()
    origin = f'http://127.0.0.1:{server.server_port}'
    def request(method, path, payload=None, headers=None):
        conn = http.client.HTTPConnection('127.0.0.1', server.server_port, timeout=5)
        conn.request(method, path, None if payload is None else json.dumps(payload), headers or {})
        response = conn.getresponse()
        body = response.read()
        conn.close()
        return response.status, body
    try:
        status, data = request('GET', '/api/chat/bootstrap')
        bootstrap = json.loads(data)
        assert status == 200 and bootstrap['enabled'] is True
        headers = {'Content-Type': 'application/json', 'X-Judge-Token': bootstrap['token'], 'Origin': origin}
        assert request('POST', '/api/chat/sessions', {}, {})[0] == 403
        assert request('POST', '/api/chat/sessions', {}, {**headers, 'Origin': 'https://foreign.test'})[0] == 403
        status, data = request('POST', '/api/chat/sessions', {}, headers)
        assert status == 201
        sid = json.loads(data)['id']
        assert request('GET', '/api/chat/sessions/' + sid)[0] == 403
        assert request('POST', '/api/chat/send', dict(session_id=sid, message='hi', request_id='first'), headers)[0] == 202
        assert entered.wait(3)
        conn = http.client.HTTPConnection('127.0.0.1', server.server_port, timeout=5)
        conn.request('GET', '/api/chat/events?session_id=' + sid + '&after=-1', headers=headers)
        response = conn.getresponse()
        assert response.status == 200 and response.getheader('Content-Type').startswith('text/event-stream')
        event_lines = [response.readline(), response.readline(), response.readline(), response.readline()]
        assert '第一段' in b''.join(event_lines).decode()
        assert manager.read(sid)['state'] == 'running'  # delivered before completion
        release.set()
        assert '第二段' in response.read().decode()
        conn.close()
        for path in ('/', '/chat', '/assets/chat.js', '/assets/chat.css',
                     '/assets/chat_shell.js', '/assets/chat_shell.css'):
            assert request('GET', path)[0] == 200
        assert b'/chat' in request('GET', '/')[1]
        assert request('GET', '/api/job')[0] == 200
    finally:
        release.set()
        manager.close()
        server.shutdown()
        server.server_close()
        worker.join(3)


def test_read_only_server_does_not_enable_chat_calls(tmp_path):
    from judge_ui.server import create_server
    server = create_server({'modes': {}}, root=ROOT, output=tmp_path, port=0)
    worker = threading.Thread(target=server.serve_forever, daemon=True)
    worker.start()
    conn = http.client.HTTPConnection('127.0.0.1', server.server_port, timeout=15)
    try:
        conn.request('GET', '/api/chat/bootstrap')
        bootstrap = json.loads(conn.getresponse().read())
        assert bootstrap['enabled'] is False
        conn.request('POST', '/api/chat/sessions', '{}', {
            'Content-Type': 'application/json', 'X-Judge-Token': bootstrap['token'],
            'Origin': f'http://127.0.0.1:{server.server_port}'})
        response = conn.getresponse()
        assert response.status == 409
        response.read()
        assert not (tmp_path / 'chats').exists()
    finally:
        conn.close()
        server.shutdown()
        server.server_close()
        worker.join(3)


def test_stop_interrupts_a_stalled_provider_socket():
    from agentguard.core.chat_stream import TextStreamClient, ChatStreamError
    reading, interrupted = threading.Event(), threading.Event()
    class WireSocket:
        def settimeout(self, value):
            pass
        def shutdown(self, how):
            interrupted.set()
    class Stalled(Response):
        def read1(self, size):
            reading.set()
            assert interrupted.wait(3), 'cancellation did not close the socket'
            return b''
    conn = Connection(Stalled([]))
    conn.sock = WireSocket()
    client = TextStreamClient(ROOT, connection_factory=lambda *a, **k: conn, api_key='synthetic')
    stop, result = threading.Event(), []
    def run():
        try:
            client('deepseek', [{'role': 'user', 'content': 'hi'}], stop, lambda _: None)
        except ChatStreamError as error:
            result.append(error.code)
    thread = threading.Thread(target=run)
    thread.start()
    assert reading.wait(3)
    stop.set()
    thread.join(3)
    assert not thread.is_alive()
    assert result == ['cancelled']


def test_failed_partial_response_is_not_used_as_complete_context(tmp_path):
    from judge_ui.chat import ChatManager
    from agentguard.core.chat_stream import ChatStreamError
    calls = []
    def provider(mode, messages, stop, emit):
        calls.append(messages)
        if len(calls) == 1:
            emit('没有完成的回复')
            raise ChatStreamError('incomplete')
        emit('完整回复')
        return {'finish_reason': 'stop'}
    manager = ChatManager(tmp_path, provider=provider)
    sid = manager.create()['id']
    manager.send(sid, '失败的那轮', 'first')
    assert wait_done(manager, sid)['state'] == 'failed'
    manager.send(sid, '新一轮', 'second')
    assert wait_done(manager, sid)['state'] == 'completed'
    assert len(calls[1]) == 2
    assert calls[1][-1]['content'] == '新一轮'


def test_storage_failure_prevents_provider_dispatch(tmp_path, monkeypatch):
    from judge_ui.chat import ChatManager
    manager = ChatManager(tmp_path, provider=lambda *a: pytest.fail('must not dispatch'))
    sid = manager.create()['id']
    monkeypatch.setattr(manager, '_save', lambda _: (_ for _ in ()).throw(OSError('disk full')))
    with pytest.raises(OSError):
        manager.send(sid, 'hello', 'first')
    assert manager.active is None
    assert manager.read(sid)['turns'] == []


def test_chat_transcript_limit_and_history_isolation(tmp_path):
    from judge_ui.chat import ChatManager
    seen = []
    def provider(mode, messages, stop, emit):
        seen.append(messages)
        emit('A' * 42000)
        return {'finish_reason': 'stop'}
    manager = ChatManager(tmp_path, provider=provider)
    first, second = manager.create()['id'], manager.create()['id']
    manager.send(first, 'first session', 'one')
    wait_done(manager, first)
    manager.send(second, 'second session', 'one')
    wait_done(manager, second)
    assert len(seen[-1]) == 2
    assert seen[-1][-1]['content'] == 'second session'
    manager.send(first, 'followup', 'two')
    wait_done(manager, first)
    manager.send(first, 'continue with compacted history', 'three')
    assert wait_done(manager,first)['state']=='completed'
    assert len(json.dumps(seen[-1],ensure_ascii=False).encode('utf-8'))<=80*1024
    assert 'second session' not in json.dumps(seen[-1])


def test_two_servers_cannot_rewrite_the_same_conversation_directory(tmp_path):
    from judge_ui.chat import ChatManager, ChatBusy
    first = ChatManager(tmp_path)
    sid = first.create()['id']
    second = ChatManager(tmp_path)
    try:
        with pytest.raises(ChatBusy, match='另一个'):
            second.read(sid)
    finally:
        first.close()
    try:
        assert second.read(sid)['state'] == 'idle'
    finally:
        second.close()
