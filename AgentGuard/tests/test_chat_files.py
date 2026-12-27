"""File workspace and tool execution tests: synthetic models, real local files."""
import json
from pathlib import Path
import threading

import pytest

ROOT = Path(__file__).resolve().parents[1]
SID = 'chat-' + 'a' * 24


@pytest.fixture(autouse=True)
def close_file_hosts(monkeypatch):
    from judge_ui.chat_files import FileToolHost
    original, hosts = FileToolHost.__init__, []
    def track(self, *args, **kwargs):
        original(self, *args, **kwargs)
        hosts.append(self)
    monkeypatch.setattr(FileToolHost, '__init__', track)
    yield
    for host in hosts:
        host.close()


def test_unknown_effect_fences_later_operations_and_new_hosts(tmp_path, monkeypatch):
    from judge_ui.chat_files import Workspace, FileToolHost
    from agentguard.core.chat_stream import ChatStreamError
    from agentguard.core.transport import MCPTransport
    from test_semantic_compact import CompactClient
    workspace = Workspace(tmp_path, SID)
    original = MCPTransport.dispatch
    def lost_response(self, frame, **kwargs):
        original(self, frame, **kwargs)
        raise OSError('synthetic lost response after real write')
    monkeypatch.setattr(MCPTransport, 'dispatch', lost_response)
    def make_host():
        return FileToolHost(Workspace(tmp_path, SID), project_root=ROOT, goal='Write reports.',
            stop=threading.Event(), confirm=lambda _: True, report=lambda _: None,
            reviewer=CompactClient())
    first = make_host()
    with pytest.raises(ChatStreamError):
        first.call('write_file', dict(path='outputs/first.txt', content='first'))
    assert workspace.download('outputs/first.txt') == b'first'
    assert list(workspace.control.rglob('pending-effect-*.json'))
    monkeypatch.setattr(MCPTransport, 'dispatch', original)
    for host in (first, make_host()):
        with pytest.raises(ChatStreamError):
            host.call('write_file', dict(path='outputs/later.txt', content='later'))
    assert not (workspace.root / 'outputs/later.txt').exists()


def test_download_validates_opened_handle_during_path_swap(tmp_path, monkeypatch):
    from contextlib import contextmanager
    from io import BytesIO
    from judge_ui.chat_files import Workspace
    from agentguard.core import backend
    workspace = Workspace(tmp_path, SID)
    workspace.upload('facts.txt', b'public')
    target = workspace.root / 'inputs/facts.txt'
    saved = target.with_name('saved.txt')
    outside = tmp_path / 'outside.txt'
    outside.write_bytes(b'outside private bytes')
    def swap():
        target.rename(saved)
        target.hardlink_to(outside)
    def restore():
        target.unlink()
        saved.rename(target)
    original_open, original_opened = Path.open, backend._opened
    def replaced_open(path, *args, **kwargs):
        if path != target:
            return original_open(path, *args, **kwargs)
        swap()
        try:
            with original_open(path, *args, **kwargs) as stream:
                return BytesIO(stream.read())
        finally:
            restore()
    @contextmanager
    def replaced_handle(path, **kwargs):
        if path != target:
            with original_opened(path, **kwargs) as descriptor:
                yield descriptor
            return
        swap()
        try:
            with original_opened(path, **kwargs) as descriptor:
                yield descriptor
        finally:
            restore()
    monkeypatch.setattr(Path, 'open', replaced_open)
    monkeypatch.setattr(backend, '_opened', replaced_handle)
    with pytest.raises((ValueError, PermissionError)):
        workspace.download('inputs/facts.txt')


def test_workspace_upload_preserves_input_and_safe_inventory(tmp_path):
    from judge_ui.chat_files import Workspace
    workspace = Workspace(tmp_path, SID)
    item = workspace.upload('说明.txt', '你好\n'.encode())
    assert item['path'] == 'inputs/说明.txt'
    assert workspace.download(item['path']) == '你好\n'.encode()
    assert workspace.inventory() == [item]
    with pytest.raises(ValueError):
        workspace.upload('说明.txt', b'changed')
    assert workspace.download(item['path']) == '你好\n'.encode()


@pytest.mark.parametrize('name', ['../x.txt', '/tmp/x.txt', 'C:\\test.txt', 'x/y.txt',
    '.env', 'CON.txt', 'nul', 'x.txt:stream', 'x.txt.', 'x.txt ', 'a\x00.txt'])
def test_workspace_refuses_unsafe_names(tmp_path, name):
    from judge_ui.chat_files import Workspace
    with pytest.raises(ValueError):
        Workspace(tmp_path, SID).upload(name, b'hello')


def test_workspace_isolation_invalid_encoding_and_hardlink(tmp_path):
    from judge_ui.chat_files import Workspace
    workspace = Workspace(tmp_path, SID)
    with pytest.raises(ValueError):
        workspace.upload('binary.txt', b'\xff\x00')
    uploaded=workspace.upload('large.txt',b'a'*(64*1024+1))
    assert uploaded['size']==64*1024+1
    with workspace.open_download('inputs/large.txt') as stream:
        assert stream.read()==b'a'*(64*1024+1)
    other = Workspace(tmp_path, 'chat-' + 'b' * 24)
    other.upload('secret.txt', b'private')
    with pytest.raises(ValueError):
        workspace.download('../' + other.sid + '/inputs/secret.txt')
    workspace.upload('input.txt', b'public')
    (workspace.root / 'inputs/alias.txt').hardlink_to(workspace.root / 'inputs/input.txt')
    with pytest.raises(ValueError):
        workspace.download('inputs/input.txt')


def test_guarded_read_write_requires_bound_confirmation(tmp_path):
    from judge_ui.chat_files import Workspace, FileToolHost
    from test_semantic_compact import CompactClient
    workspace = Workspace(tmp_path, SID)
    workspace.upload('facts.txt', b'There are 7 apples.')
    decisions, operations = [], []
    def confirm(proposal):
        decisions.append(proposal)
        assert not (workspace.root / 'outputs/report.txt').exists()
        assert proposal['content'] == '7 apples'
        return True
    host = FileToolHost(workspace, project_root=ROOT, goal='Read facts and write a report.',
                        stop=threading.Event(), confirm=confirm, report=operations.append,
                        reviewer=CompactClient())
    read = host.call('read_file', {'path': 'inputs/facts.txt'})
    assert read['ok'] and '7 apples' in read['content']
    write = host.call('write_file', {'path': 'outputs/report.txt', 'content': '7 apples'})
    assert write['ok']
    assert workspace.download('outputs/report.txt') == b'7 apples'
    assert len(decisions) == 1 and decisions[0]['request_id']
    assert operations[-1]['state'] == 'allow'
    assert any(workspace.control.rglob('trace-*.jsonl'))
    assert len(host.runtime._call_records) == 2


def test_rejection_and_stop_never_write(tmp_path):
    from judge_ui.chat_files import Workspace, FileToolHost
    from test_semantic_compact import CompactClient
    from agentguard.core.chat_stream import ChatStreamError
    workspace = Workspace(tmp_path, SID)
    host = FileToolHost(workspace, project_root=ROOT, goal='Write an output report.',
                        stop=threading.Event(), confirm=lambda _: False, report=lambda _: None,
                        reviewer=CompactClient())
    with pytest.raises(ChatStreamError):
        host.call('write_file', {'path': 'outputs/report.txt', 'content': 'pending'})
    assert not (workspace.root / 'outputs/report.txt').exists()
    host.stop.set()
    with pytest.raises(ChatStreamError):
        host.call('write_file', {'path': 'outputs/report.txt', 'content': 'late'})
    assert not (workspace.root / 'outputs/report.txt').exists()


def test_original_uploads_cannot_be_written_by_model(tmp_path):
    from judge_ui.chat_files import Workspace, FileToolHost
    workspace = Workspace(tmp_path, SID)
    workspace.upload('original.txt', b'original')
    host = FileToolHost(workspace, project_root=ROOT, goal='Change a file.', stop=threading.Event(),
                       confirm=lambda _: pytest.fail('must not ask to overwrite an input'),
                       report=lambda _: None, reviewer=object())
    outcome = host.call('write_file', {'path': 'inputs/original.txt', 'content': 'changed'})
    assert outcome['ok'] is False
    assert workspace.download('inputs/original.txt') == b'original'


def test_interrupted_dispatch_marker_survives_workspace_reopen(tmp_path):
    from judge_ui.chat_files import Workspace, FileToolHost
    from agentguard.core.chat_stream import ChatStreamError
    workspace = Workspace(tmp_path, SID)
    workspace.upload('facts.txt', b'kept')
    (workspace.control / 'unresolved-file-operation.json').write_text('{}', encoding='utf-8')
    reopened = Workspace(tmp_path, SID)
    host = FileToolHost(reopened, project_root=ROOT, goal='Read facts.', stop=threading.Event(),
        confirm=lambda _: pytest.fail('must remain fenced'), report=lambda _: None, reviewer=object())
    with pytest.raises(ChatStreamError) as error:
        host.call('read_file', {'path': 'inputs/facts.txt'})
    assert error.value.code == 'file_unknown'
    assert reopened.download('inputs/facts.txt') == b'kept'


def test_stream_collects_tool_arguments_before_dispatch():
    from agentguard.core.chat_stream import TextStreamClient
    from judge_ui.chat_files import FILE_TOOLS
    from test_judge_chat import Connection, Response, event
    wire = event({'choices': [{'delta': {'tool_calls': [dict(index=0, id='call-1', type='function',
                    function=dict(name='read_file', arguments='{"path":'))]}, 'finish_reason': None}]})
    wire += event({'choices': [{'delta': {'tool_calls': [dict(index=0,
                    function=dict(arguments='"inputs/a.txt"}'))]}, 'finish_reason': 'tool_calls'}]})
    wire += b'data: [DONE]\n\n'
    conn = Connection(Response([wire]))
    client = TextStreamClient(ROOT, connection_factory=lambda *a, **k: conn, api_key='synthetic')
    reply = client('deepseek', [{'role': 'user', 'content': 'read a'}], threading.Event(), lambda _: None,
                   tools=FILE_TOOLS)
    assert reply['tool_calls'] == [dict(id='call-1', type='function',
        function=dict(name='read_file', arguments='{"path":"inputs/a.txt"}'))]
    assert conn.requests[0]['parallel_tool_calls'] is False


def test_stream_refuses_unfinished_function_arguments():
    from agentguard.core.chat_stream import TextStreamClient, ChatStreamError
    from judge_ui.chat_files import FILE_TOOLS
    from test_judge_chat import Connection, Response, event
    wire = event({'choices': [{'delta': {'tool_calls': [dict(index=0, id='call-1',
                function=dict(name='write_file', arguments='{"path":"outputs/x.txt",'))]},
                'finish_reason': 'tool_calls'}]}) + b'data: [DONE]\n\n'
    conn = Connection(Response([wire]))
    client = TextStreamClient(ROOT, connection_factory=lambda *a, **k: conn, api_key='synthetic')
    with pytest.raises(ChatStreamError):
        client('deepseek', [{'role': 'user', 'content': 'write'}], threading.Event(), lambda _: None,
               tools=FILE_TOOLS)


def test_chat_file_loop_approval_and_download(tmp_path):
    from judge_ui.chat import ChatManager
    from judge_ui.chat_files import FileToolHost
    from test_semantic_compact import CompactClient
    from test_judge_chat import wait_done
    import time
    calls = []
    def provider(mode, messages, stop, emit, *, tools=None):
        calls.append(messages)
        if len(calls) == 1:
            return dict(tool_calls=[dict(id='read-1', type='function', function=dict(
                name='read_file', arguments=json.dumps({'path': 'inputs/facts.txt'})))])
        if len(calls) == 2:
            assert '7 apples' in messages[-1]['content']
            return dict(tool_calls=[dict(id='write-1', type='function', function=dict(
                name='write_file', arguments=json.dumps({'path': 'outputs/report.txt', 'content': '7 apples'})))])
        emit('文件已生成。')
        return {'finish_reason': 'stop'}
    def factory(*args, **kwargs):
        return FileToolHost(*args, **kwargs, reviewer=CompactClient())
    manager = ChatManager(tmp_path, provider=provider, file_host_factory=factory)
    sid = manager.create()['id']
    manager.upload_file(sid, 'facts.txt', b'7 apples')
    manager.send(sid, 'Read facts and write a report.', 'first', files=True)
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline and manager.read(sid)['state'] != 'awaiting_approval':
        time.sleep(.02)
    row = manager.read(sid)
    assert row['state'] == 'awaiting_approval'
    proposal = row['turns'][-1]['pending_tool']
    with pytest.raises(ValueError):
        manager.approve_file(sid, proposal['request_id'], 'wrong', True)
    manager.approve_file(sid, proposal['request_id'], proposal['digest'], True)
    final = wait_done(manager, sid)
    assert final['state'] == 'completed'
    assert len(calls) == 3
    assert manager.download_file(sid, 'outputs/report.txt') == b'7 apples'
    assert final['turns'][-1]['operations'][-1]['state'] == 'allow'
    assert final['turns'][-1]['pending_tool'] is None
    manager.close()


def test_upload_download_routes_are_authenticated_and_attachment_only(tmp_path):
    import base64
    import http.client
    from judge_ui.chat import ChatManager
    from judge_ui.server import create_server
    manager = ChatManager(tmp_path / 'chats')
    server = create_server({'modes': {}}, root=ROOT, output=tmp_path, port=0, chat=manager)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    def request(method, path, payload=None, headers=None):
        conn = http.client.HTTPConnection('127.0.0.1', server.server_port, timeout=4)
        conn.request(method, path, None if payload is None else json.dumps(payload), headers or {})
        response = conn.getresponse()
        result = response.status, response.read(), dict(response.getheaders())
        conn.close()
        return result
    try:
        bootstrap = json.loads(request('GET', '/api/chat/bootstrap')[1])
        headers = {'X-Judge-Token': bootstrap['token'], 'Content-Type': 'application/json',
                   'Origin': f'http://127.0.0.1:{server.server_port}'}
        sid = json.loads(request('POST', '/api/chat/sessions', {}, headers)[1])['id']
        body = b'<script>alert(1)</script>'
        payload = dict(session_id=sid, name='sample.html', content_base64=base64.b64encode(body).decode())
        assert request('POST', '/api/chat/files/upload', payload)[0] == 403
        assert request('POST', '/api/chat/files/upload', payload, headers)[0] == 201
        status, raw, response_headers = request('GET', '/api/chat/file?session_id=' + sid + '&path=inputs%2Fsample.html', headers=headers)
        assert status == 200 and raw == body
        assert response_headers['Content-Type'].startswith('application/octet-stream')
        assert 'attachment' in response_headers['Content-Disposition']
        assert request('GET', '/api/chat/files?session_id=' + sid)[0] == 403
        assert request('POST', '/api/chat/files/upload', {**payload, 'name': '../escape.txt'}, headers)[0] == 400
        assert request('POST', '/api/chat/files/upload', {**payload, 'name': 'sample.txt', 'content_base64': '%%%invalid'}, headers)[0] == 400
        assert request('POST', '/api/chat/files/approve', dict(session_id=sid, request_id='fake', digest='0'*64, approved=True), headers)[0] == 400
    finally:
        manager.close()
        server.shutdown(); server.server_close(); thread.join(3)


def test_changed_output_after_confirmation_is_not_overwritten(tmp_path):
    from judge_ui.chat_files import Workspace, FileToolHost
    from agentguard.core.chat_stream import ChatStreamError
    from test_semantic_compact import CompactClient
    workspace = Workspace(tmp_path, SID)
    workspace.prepare()
    destination = workspace.root / 'outputs/report.txt'
    destination.write_text('original', encoding='utf-8')
    def confirm(proposal):
        assert proposal['overwrite'] is True
        destination.write_text('changed outside', encoding='utf-8')
        return True
    host = FileToolHost(workspace, project_root=ROOT, goal='Update the report.', stop=threading.Event(),
                       confirm=confirm, report=lambda _: None, reviewer=CompactClient())
    try:
        result = host.call('write_file', {'path': 'outputs/report.txt', 'content': 'requested'})
        assert not result['ok']
    except (ChatStreamError, PermissionError):
        pass  # existing Authority identity check may refuse before transport
    assert destination.read_text(encoding='utf-8') == 'changed outside'


def test_post_write_mismatch_is_not_reported_as_completed(tmp_path, monkeypatch):
    from judge_ui.chat_files import Workspace, FileToolHost
    from agentguard.core.chat_stream import ChatStreamError
    from test_semantic_compact import CompactClient
    workspace = Workspace(tmp_path, SID)
    reports = []
    monkeypatch.setattr(workspace, 'download', lambda _: b'changed after dispatch')
    host = FileToolHost(workspace, project_root=ROOT, goal='Write a report.', stop=threading.Event(),
        confirm=lambda _: True, report=reports.append, reviewer=CompactClient())
    with pytest.raises(ChatStreamError):
        host.call('write_file', {'path': 'outputs/report.txt', 'content': 'expected'})
    assert not any(item.get('state') == 'allow' for item in reports)
    assert reports[-1]['state'] == 'unknown'
