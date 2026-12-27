"""Offline, disposable history. No credentials or providers."""
from io import BytesIO
import http.client
import json
import os
from pathlib import Path
import threading

import pytest

from judge_ui.chat import ChatBusy, ChatManager


def test_delete_is_scoped_and_survives_restart(tmp_path):
    chats = tmp_path / 'c'
    state = tmp_path / 's'
    manager = ChatManager(chats, project_state_root=state)
    outside = tmp_path / 'project.txt'
    outside.write_bytes(b'project original')
    try:
        sid = manager.create()['id']
        other = manager.create()['id']
        manager.upload_file(sid, 'project.txt', outside.read_bytes())
        manager.upload_file(other, 'project.txt', b'other conversation')
        work = chats / 'workspaces' / sid
        (work / 'files' / 'outputs' / 'report.txt').write_bytes(b'chat output')
        store = manager._artifact_store()
        original = store.ingest(manager._intake_context(sid), BytesIO(b'office bytes'),
            name='original.pdf', mime='application/pdf', intake=True)
        kept = store.ingest(manager._intake_context(other), BytesIO(b'other bytes'),
            name='other.pdf', mime='application/pdf', intake=True)
        ctx = manager._intake_context(sid)
        from agentguard.agent.storage import PrivateStore
        office = PrivateStore(state / 'agent' / 'office-intake')
        office_key = original.id.replace('artifact-', 'office-') + '.json'
        with office.locked():
            office.write(office_key, dict(id=original.id, owner_id=ctx.owner_id,
                session_id=sid, state='ready'))
        chunk_store = PrivateStore(state / 'agent' / 'office-chunks')
        chunk_key = 'document-' + original.id.removeprefix('artifact-') + '-' + 'a' * 16 + '.json'
        with chunk_store.locked():
            chunk_store.write(chunk_key, dict(owner_id=ctx.owner_id, session_id=sid,
                artifact_id=original.id, chunks=['private extracted text']))
        from agentguard.agent.contracts import TaskContext, TaskSpec
        tasks = manager._task_store()
        task = tasks.create_general(TaskSpec(sid, 'first', 'Private task input'), manager._host_context(sid))
        task_id = task['id']
        task_context = TaskContext(ctx.owner_id, sid, task_id, task_id, task['scope_digest'])
        manager._engine().event_store.append(task_context, 'phase', {'text': 'Private task progress'})
        tasks.complete(task_id)
        with pytest.raises(ValueError):
            manager.delete_session(sid, manager.read(sid)['sequence'])
        archived = manager.archive(sid, True)
        with pytest.raises(ValueError):
            manager.delete_session(sid, archived['sequence'] - 1)
        assert work.is_dir() and (chats / (sid + '.json')).exists()
        assert manager.delete_session(sid, archived['sequence']) == {'deleted': True, 'id': sid}
        assert not work.exists()
        assert not (store.directory / (original.id + '.blob')).exists()
        assert not store.storage.path(original.id + '.json').exists()
        assert not office.path(office_key).exists()
        assert not chunk_store.path(chunk_key).exists()
        assert not (tasks.directory / (task_id + '.json')).exists()
        assert not (state / 'agent' / 'events' / task_id).exists()
        assert store.metadata(manager._intake_context(other), kept.id)['name'] == 'other.pdf'
        assert manager.download_file(other, 'inputs/project.txt') == b'other conversation'
        assert outside.read_bytes() == b'project original'
        with pytest.raises(FileNotFoundError):
            manager.read(sid)
    finally:
        manager.close()
    reopened = ChatManager(chats, project_state_root=state)
    try:
        assert reopened.list_sessions(archived=True) == []
        with pytest.raises(FileNotFoundError):
            reopened.read(sid)
        assert reopened.read(other)['id'] == other
    finally:
        reopened.close()


def test_delete_route_requires_token_and_exact_confirmation_version(tmp_path):
    from judge_ui.server import create_server
    manager = ChatManager(tmp_path / 'c')
    root = Path(__import__('judge_ui').__file__).resolve().parents[1]
    server = create_server({'modes': {}}, root=root, output=tmp_path, port=0, chat=manager)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    def request(method, path, payload=None, headers=None):
        connection = http.client.HTTPConnection('127.0.0.1', server.server_port, timeout=4)
        try:
            connection.request(method, path, None if payload is None else json.dumps(payload), headers or {})
            result = connection.getresponse()
            return result.status, json.loads(result.read())
        finally:
            connection.close()

    try:
        token = request('GET', '/api/chat/bootstrap')[1]['token']
        headers = {'X-Judge-Token': token, 'Content-Type': 'application/json',
                   'Origin': f'http://127.0.0.1:{server.server_port}'}
        sid = manager.create()['id']
        row = manager.archive(sid, True)
        route = '/api/chat/sessions/delete'
        payload = dict(session_id=sid, expected_sequence=row['sequence'])
        assert request('POST', route, payload)[0] == 403
        assert request('POST', route, {'session_id': sid}, headers)[0] == 400
        assert request('POST', route, payload, headers) == (200, {'deleted': True, 'id': sid})
        assert request('GET', '/api/chat/sessions/' + sid, headers=headers)[0] == 404
    finally:
        server.shutdown()
        server.server_close()
        manager.close()
        thread.join(4)


def test_delete_refuses_linked_entries_before_touching_files(tmp_path):
    chats = tmp_path / 'c'
    manager = ChatManager(chats)
    outside = tmp_path / 'outside.txt'
    outside.write_bytes(b'outside')
    try:
        sid = manager.create()['id']
        manager.upload_file(sid, 'first.txt', b'original')
        inputs = chats / 'workspaces' / sid / 'files' / 'inputs'
        os.link(outside, inputs / 'linked.txt')
        row = manager.archive(sid, True)
        with pytest.raises(ValueError):
            manager.delete_session(sid, row['sequence'])
        assert manager.read(sid)['archived'] is True
        assert (inputs / 'first.txt').read_bytes() == b'original'
        assert outside.read_bytes() == b'outside'
    finally:
        manager.close()


def test_partial_delete_remains_archived_and_is_retryable_after_restart(tmp_path, monkeypatch):
    from judge_ui import chat_deletion

    chats = tmp_path / 'c'
    manager = ChatManager(chats)
    try:
        sid = manager.create()['id']
        manager.upload_file(sid, 'first.txt', b'original')
        row = manager.archive(sid, True)

        remove = chat_deletion.remove_file

        def blocked_removal(path):
            if path == chats / (sid + '.json'):
                raise PermissionError('simulated locked transcript')
            return remove(path)

        with monkeypatch.context() as patch:
            patch.setattr(chat_deletion, 'remove_file', blocked_removal)
            with pytest.raises(ChatBusy, match='删除未完成'):
                manager.delete_session(sid, row['sequence'])
        assert not (chats / 'workspaces' / sid).exists()
    finally:
        manager.close()
    reopened = ChatManager(chats)
    try:
        assert reopened.read(sid)['deletion_pending'] is True
        with pytest.raises(ChatBusy):
            reopened.archive(sid, False)
        assert reopened.delete_session(sid, row['sequence'])['deleted'] is True
        assert reopened.list_sessions(archived=True) == []
    finally:
        reopened.close()
