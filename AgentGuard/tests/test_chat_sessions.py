"""Offline conversation lifecycle contracts; never call external providers."""
import json
import http.client
from pathlib import Path
import threading

import pytest

from judge_ui.chat import ChatManager, ChatBusy
from test_judge_chat import wait_done

ROOT = Path(__file__).resolve().parents[1]


def answer(mode, messages, stop, emit):
    emit('A searchable answer about oranges.\n```python\nprint(7)\n```')
    return {'finish_reason': 'stop'}


def test_renamed_empty_session_keeps_title_on_send_and_restart(tmp_path):
    manager = ChatManager(tmp_path, provider=answer)
    try:
        sid = manager.create()['id']
        manager.rename(sid, 'My notes')
        manager.send(sid, 'First question', 'one')
        assert wait_done(manager, sid)['title'] == 'My notes'
    finally:
        manager.close()
    restored = ChatManager(tmp_path, provider=answer)
    try:
        assert restored.read(sid)['title'] == 'My notes'
        assert restored.read(sid)['title_custom'] is True
    finally:
        restored.close()


@pytest.mark.parametrize('title', ['', '  ', 'x'*81, 'bad\nheading', 'bad\x00name', 7])
def test_invalid_titles_do_not_modify_saved_conversation(tmp_path, title):
    manager = ChatManager(tmp_path)
    try:
        row = manager.create()
        with pytest.raises(ValueError):
            manager.rename(row['id'], title)
        assert manager.read(row['id'])['title'] == row['title']
    finally:
        manager.close()


def test_content_search_archive_restore_preserve_files(tmp_path):
    manager = ChatManager(tmp_path, provider=answer)
    try:
        sid = manager.create()['id']
        manager.upload_file(sid, 'notes.txt', b'original')
        manager.send(sid, 'First question', 'one')
        wait_done(manager, sid)
        assert [x['id'] for x in manager.list_sessions(query='ORANGES')] == [sid]
        assert manager.list_sessions(query='not present') == []
        manager.archive(sid, True)
        assert manager.list_sessions() == []
        assert manager.list_sessions(archived=True)[0]['id'] == sid
        with pytest.raises(ValueError):
            manager.send(sid, 'More', 'two')
        with pytest.raises(ValueError):
            manager.upload_file(sid, 'new.txt', b'no')
        assert manager.download_file(sid, 'inputs/notes.txt') == b'original'
        manager.archive(sid, False)
        assert manager.list_sessions()[0]['id'] == sid
        assert manager.read(sid)['turns'][0]['assistant'].startswith('A searchable')
    finally:
        manager.close()


def test_active_conversation_cannot_be_archived(tmp_path):
    entered, release = threading.Event(), threading.Event()
    def provider(mode, messages, stop, emit):
        entered.set(); release.wait(3); emit('done'); return {}
    manager = ChatManager(tmp_path, provider=provider)
    try:
        sid = manager.create()['id']
        manager.send(sid, 'Wait', 'one')
        assert entered.wait(2)
        with pytest.raises(ChatBusy):
            manager.archive(sid, True)
        assert not manager.read(sid).get('archived')
    finally:
        release.set(); manager.close()


def test_export_is_literal_transcript_with_real_status_and_no_private_controls(tmp_path):
    def partial(mode, messages, stop, emit):
        emit('partial\n```\n# forged heading\n<script>bad()</script>')
        raise ValueError('provider secret')
    manager = ChatManager(tmp_path, provider=partial)
    try:
        sid = manager.create()['id']
        manager.send(sid, 'A question', 'one')
        wait_done(manager, sid)
        raw = manager.export_markdown(sid).decode('utf-8')
        assert '回复未完成' in raw
        assert 'partial' in raw and 'A question' in raw
        assert '\n````text\npartial' in raw
        assert 'provider secret' not in raw
        assert 'control/' not in raw
    finally:
        manager.close()


def test_session_actions_and_export_require_local_token(tmp_path):
    from judge_ui.server import create_server
    manager = ChatManager(tmp_path / 'chats', provider=answer)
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
        sid = manager.create()['id']
        route = '/api/chat/sessions/rename'
        payload = dict(session_id=sid, title='Renamed')
        assert request('POST', route, payload)[0] == 403
        assert request('POST', route, payload, headers)[0] == 200
        path = '/api/chat/export?session_id=' + sid
        assert request('GET', path)[0] == 403
        status, body, info = request('GET', path, headers=headers)
        assert status == 200 and b'Renamed' in body
        assert 'attachment' in info['Content-Disposition']
        assert request('POST', '/api/chat/sessions/archive', dict(session_id=sid, archived=True), headers)[0] == 200
        records = json.loads(request('GET', '/api/chat/sessions?q=Renamed&archived=1', headers=headers)[1])
        assert records['sessions'][0]['id'] == sid
        assert request('GET', '/api/chat/sessions?archived=maybe', headers=headers)[0] == 400
    finally:
        manager.close(); server.shutdown(); server.server_close(); thread.join(3)


def test_file_task_phase_approval_and_stop_are_truthful(tmp_path):
    import time
    from judge_ui.chat_files import FileToolHost
    from test_semantic_compact import CompactClient
    phases=[]
    def provider(mode,messages,stop,emit,*,tools=None):
        assert manager.read(sid)['turns'][-1]['phase'] == 'model'
        return {'tool_calls':[dict(id='write-one',type='function',function=dict(name='write_file',
            arguments=json.dumps({'path':'outputs/report.txt','content':'demo'})))]}
    def factory(*args,**kwargs):
        real_report=kwargs['report']
        def report(item):
            if 'phase' in item: phases.append(item['phase'])
            real_report(item)
        return FileToolHost(*args,**{**kwargs,'report':report},reviewer=CompactClient())
    manager=ChatManager(tmp_path,provider=provider,file_host_factory=factory)
    try:
        sid=manager.create()['id']
        manager.send(sid,'Write a report.','one',files=True)
        deadline=time.monotonic()+6
        while time.monotonic()<deadline and manager.read(sid)['state'] not in ('awaiting_approval','failed'):
            time.sleep(.02)
        row=manager.read(sid)
        assert row['state']=='awaiting_approval'
        assert row['turns'][-1]['phase']=='awaiting_approval'
        assert 'tool_review' in phases
        manager.stop(sid)
        row=wait_done(manager,sid)
        assert row['state']=='cancelled' and row['turns'][-1]['phase']=='cancelled'
        assert manager.list_files(sid)==[]
    finally:
        manager.close()
