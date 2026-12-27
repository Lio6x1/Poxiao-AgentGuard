"""Queues ordinary turns without sharing provider or approval state."""
import json
import threading

import pytest

from judge_ui.chat import ChatBusy, ChatManager


def wait_state(manager, sid, *states):
    with manager.condition:
        assert manager.condition.wait_for(lambda: manager.read(sid)['state'] in states, 10)
    return manager.read(sid)


@pytest.fixture
def queue_manager(tmp_path):
    entered, release = threading.Event(), threading.Event()
    calls = []

    def provider(mode, messages, stop, emit):
        message = messages[-1]['content']
        calls.append(message)
        if message == 'first':
            entered.set()
            assert release.wait(10)
        emit('received: ' + message)
        return {'finish_reason': 'stop'}

    manager = ChatManager(tmp_path / 'chats', provider=provider)
    try:
        first = manager.create()['id']
        manager.send(first, 'first', 'req-a')
        assert entered.wait(5)
        yield manager, first, release, calls
    finally:
        release.set()
        manager.close()


def test_queue_serializes_distinct_sessions_and_started_budget(queue_manager):
    manager, first, release, calls = queue_manager
    second, third = manager.create()['id'], manager.create()['id']
    second_state = manager.send(second, 'second', 'req-b', budget={'deadline_seconds': 60}, attachments=[])
    assert second_state['state'] == second_state['turns'][-1]['status'] == 'queued'
    assert not second_state['turns'][-1].get('task_id')
    assert manager.list_tasks(second) == []
    assert manager.send(third, 'third', 'req-c')['state'] == 'queued'
    assert manager.send(second, 'second', 'req-b', budget={'deadline_seconds': 60},
                        attachments=[]) == second_state
    with pytest.raises(ValueError, match='预算'):
        manager.send(second, 'second', 'req-b', budget={'deadline_seconds': 61}, attachments=[])
    with pytest.raises(ChatBusy):
        manager.send(second, 'extra', 'req-extra')
    with pytest.raises(ChatBusy):
        manager.send(first, 'extra', 'req-extra')
    assert calls == ['first']
    release.set()
    assert wait_state(manager, third, 'completed')['turns'][-1]['assistant'] == 'received: third'
    final = manager.read(second)
    assert len(final['turns']) == 1 and final['turns'][0]['assistant'] == 'received: second'
    task = manager._task_store().get(final['turns'][0]['task_id'])
    assert task['deadline'] - task['created'] == 60
    assert calls == ['first', 'second', 'third']


def test_cancel_queued_turn_does_not_stop_running_session(queue_manager):
    manager, first, release, calls = queue_manager
    cancelled, next_sid = manager.create()['id'], manager.create()['id']
    manager.send(cancelled, 'discard', 'req-b')
    manager.send(next_sid, 'next', 'req-c')
    assert manager.stop(cancelled)['state'] == 'cancelled'
    assert manager.read(first)['state'] == 'running'
    assert manager.list_tasks(cancelled) == []
    release.set()
    wait_state(manager, next_sid, 'completed')
    assert calls == ['first', 'next']


@pytest.mark.parametrize('options', [{'files': True}, {'office': True}, {'browser': True},
                                     {'memory': 'user'}])
def test_only_plain_text_can_wait(queue_manager, options):
    manager, _, _, calls = queue_manager
    sid = manager.create()['id']
    with pytest.raises(ChatBusy):
        manager.send(sid, 'not plain text', 'req-other', **options)
    assert sid not in manager.queued
    assert manager.read(sid)['turns'] == []
    assert manager.list_tasks(sid) == [] and calls == ['first']


def test_waiting_turn_cannot_be_archived_or_switch_provider(queue_manager):
    manager, _, release, calls = queue_manager
    sid = manager.create()['id']
    manager.send(sid, 'waiting', 'req-waiting')
    with pytest.raises(ChatBusy):
        manager.archive(sid, True)
    manager.provider = lambda *args: pytest.fail('changed provider was invoked')
    release.set()
    wait_state(manager, sid, 'failed')
    assert manager.list_tasks(sid) == [] and calls == ['first']


def test_queue_discards_expired_origin_and_rechecks_session_scope(queue_manager, monkeypatch):
    import judge_ui.auth

    manager, _, release, calls = queue_manager
    expired, drifted, survivor = (manager.create()['id'] for _ in range(3))
    original_stop = threading.Event()
    with monkeypatch.context() as scoped:
        scoped.setattr(judge_ui.auth, 'current_request_stop', lambda: original_stop)
        manager.send(expired, 'expired', 'req-expired')
    original_stop.set()

    manager.send(drifted, 'drifted', 'req-drifted')
    # Simulate a changed session binding without bypassing validation in send().
    with manager.condition:
        manager.records[drifted]['mode'] = 'unsupported'
    manager.send(survivor, 'survives', 'req-survivor')
    release.set()
    wait_state(manager, survivor, 'completed')
    assert manager.read(expired)['state'] == 'cancelled'
    assert manager.read(drifted)['state'] == 'failed'
    assert manager.list_tasks(expired) == manager.list_tasks(drifted) == []
    assert calls == ['first', 'survives']


def test_persisted_queue_after_restart_was_never_dispatched(queue_manager, tmp_path):
    manager, _, _, calls = queue_manager
    sid = manager.create()['id']
    manager.send(sid, 'pending', 'req-pending')
    copied = tmp_path / 'restored'
    copied.mkdir()
    saved = copied / (sid + '.json')
    saved.write_bytes((manager.directory / saved.name).read_bytes())
    restored = ChatManager(copied, provider=lambda *args: pytest.fail('unexpected replay'))
    try:
        row = restored.read(sid)
        assert row['state'] == 'cancelled' and not row['turns'][-1].get('task_id')
        assert '尚未开始' in row['turns'][-1]['error']
        assert json.loads(saved.read_text(encoding='utf-8')) == row
        assert calls == ['first']
    finally:
        restored.close()


def test_full_queue_and_long_poll_see_new_execution_state(queue_manager, monkeypatch):
    import judge_ui.chat

    manager, _, release, calls = queue_manager
    monkeypatch.setattr(judge_ui.chat, 'MAX_QUEUED', 1)
    waiting, another = (manager.create()['id'] for _ in range(2))
    row = manager.send(waiting, 'waiting', 'req-wait')
    with pytest.raises(ChatBusy, match='队列已满'):
        manager.send(another, 'over limit', 'req-over')
    assert manager.read(another)['turns'] == []
    observed = []
    listening = threading.Event()

    def poll():
        listening.set()
        observed.append(manager.progress(waiting, after=row['sequence'], timeout=5))

    reader = threading.Thread(target=poll)
    reader.start()
    assert listening.wait(5)
    release.set()
    reader.join(5)
    assert not reader.is_alive()
    assert len(observed) == 1 and observed[0]['state'] in {'running', 'completed'}
    assert observed[0]['turn']['id'] == 'req-wait'
    wait_state(manager, waiting, 'completed')
    assert calls == ['first', 'waiting']


def test_queue_cancellation_never_launches_after_receipt_write_failure(queue_manager, monkeypatch):
    manager, _, release, calls = queue_manager
    waiting, another = (manager.create()['id'] for _ in range(2))
    manager.send(waiting, 'pending', 'req-pending')
    manager.send(another, 'next', 'req-next')
    save = manager._save

    def fail_one(row):
        if row['id'] == waiting and row['state'] == 'cancelled':
            raise OSError('synthetic unavailable storage')
        return save(row)

    with monkeypatch.context() as scoped:
        scoped.setattr(manager, '_save', fail_one)
        row = manager.stop(waiting)
    assert row['state'] == 'cancelled'
    assert '未能保存' in row['turns'][-1]['error']
    release.set()
    wait_state(manager, another, 'completed')
    assert calls == ['first', 'next']


def test_unreadable_durable_mcp_fence_sets_waiting_tasks_to_not_started(queue_manager):
    from judge_ui.chat_extensions import extension_service

    manager, _, release, calls = queue_manager
    first_waiting, second_waiting = (manager.create()['id'] for _ in range(2))
    manager.send(first_waiting, 'pending A', 'req-a')
    manager.send(second_waiting, 'pending B', 'req-b')
    service = extension_service(manager)
    fence_name = 'active-mcp-group.json'
    service.storage.write(fence_name, {'state': 'idle'})
    damaged = service.storage.path(fence_name)
    damaged.write_bytes(b'{"incomplete":')
    release.set()
    try:
        for sid in (first_waiting, second_waiting):
            row = wait_state(manager, sid, 'interrupted')
            assert '尚未启动' in row['turns'][-1]['error']
            assert manager.list_tasks(sid) == []
        assert calls == ['first']
    finally:
        # Close the synthetic service after this test's intentionally damaged fixture.
        service.storage.write(fence_name, {'state': 'idle'})
