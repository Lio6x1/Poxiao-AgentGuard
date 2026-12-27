"""DeepSeek thinking is an explicit, persisted per-task choice; all wire is fake."""
import json
from pathlib import Path
import threading

import pytest

from agentguard.core.chat_stream import ChatStreamError, TextStreamClient
from judge_ui.chat import ChatManager
from tests.test_judge_chat import Connection, Response, event


ROOT = Path(__file__).resolve().parents[1]


def response(*, reasoning=None, content='answer', calls=None):
    delta = dict(content=content)
    if reasoning is not None:
        delta['reasoning_content'] = reasoning
    if calls:
        delta['tool_calls'] = calls
    wire = event(dict(choices=[dict(index=0, delta=delta, finish_reason=None)]))
    wire += event(dict(choices=[dict(index=0, delta={}, finish_reason='tool_calls' if calls else 'stop')]))
    return Response([wire + b'data: [DONE]\r\n\r\n'])


def settled(manager, sid):
    with manager.condition:
        assert manager.condition.wait_for(lambda: manager.active is None, timeout=60)
    return manager.read(sid)


@pytest.mark.parametrize(('mode', 'thinking', 'expected'), [
    ('deepseek', False, dict(type='disabled')),
    ('deepseek', True, dict(type='enabled')),
])
def test_wire_thinking_uses_only_explicit_deepseek_setting(mode, thinking, expected):
    conn = Connection(response(reasoning='internal reasoning', content='visible answer'))
    client = TextStreamClient(ROOT, connection_factory=lambda *a, **k: conn, api_key='synthetic-key')
    output = []
    result = client(mode, [dict(role='user', content='question')], threading.Event(), output.append, thinking=thinking)
    assert conn.requests[0].get('thinking') == expected
    assert output == ['visible answer']
    if thinking:
        assert result['reasoning_content'] == 'internal reasoning'


@pytest.mark.parametrize('thinking', [None, 1, 'true', {}])
def test_non_boolean_thinking_is_rejected_before_acceptance(tmp_path, thinking):
    manager = ChatManager(tmp_path, provider=lambda *a: pytest.fail('Invalid choice cannot dispatch.'))
    try:
        sid = manager.create()['id']
        with pytest.raises(ValueError):
            manager.send(sid, 'question', 'invalid', thinking=thinking)
        assert manager.read(sid)['turns'] == []
    finally:
        manager.close()


@pytest.mark.parametrize('thinking', [False, True])
def test_retired_route_never_opens_a_connection(thinking):
    client = TextStreamClient(ROOT, api_key='synthetic-key',
                              connection_factory=lambda *a, **k: pytest.fail('Unexpected dispatch'))
    with pytest.raises(ChatStreamError) as caught:
        client('unsupported', [dict(role='user', content='question')], threading.Event(),
               lambda text: None, thinking=thinking)
    assert caught.value.code == 'configuration'


def test_accepted_thinking_is_durable_and_bound_to_request_identity(tmp_path):
    requests = []

    class Observe(Connection):
        def request(self, method, path, body, headers):
            disk = json.loads((manager.directory / (sid + '.json')).read_text(encoding='utf-8'))
            assert disk['turns'][-1]['thinking'] is True
            super().request(method, path, body, headers)
            requests.extend(self.requests)

    client = TextStreamClient(ROOT, connection_factory=lambda *a, **k: Observe(response(reasoning='private', content='visible')), api_key='synthetic-key')
    manager = ChatManager(tmp_path / 'chats', provider=client)
    try:
        sid = manager.create()['id']
        manager.send(sid, 'question', 'choice', thinking=True)
        row = settled(manager, sid)
        assert row['state'] == 'completed'
        assert row['turns'][-1]['thinking'] is True
        assert row['turns'][-1]['assistant'] == 'visible'
        assert requests[0]['thinking'] == dict(type='enabled')
        manager.send(sid, 'question', 'choice', thinking=True)
        with pytest.raises(ValueError):
            manager.send(sid, 'question', 'choice', thinking=False)
        assert len(requests) == 1
    finally:
        manager.close()
    restored = ChatManager(tmp_path / 'chats', provider=lambda *a: pytest.fail('Read cannot replay.'))
    try:
        assert restored.read(sid)['turns'][-1]['thinking'] is True
    finally:
        restored.close()


def test_synthetic_provider_signature_stays_compatible_and_default_is_off(tmp_path):
    calls = []
    def provider(mode, messages, stop, emit):
        calls.append(mode)
        emit('answer')
        return dict(finish_reason='stop')
    manager = ChatManager(tmp_path, provider=provider)
    try:
        sid = manager.create()['id']
        manager.send(sid, 'default', 'default')
        assert settled(manager, sid)['turns'][-1]['thinking'] is False
        manager.send(sid, 'enabled', 'enabled', thinking=True)
        assert settled(manager, sid)['state'] == 'completed'
        assert calls == ['deepseek', 'deepseek']
    finally:
        manager.close()


def test_thinking_tool_followup_retains_reasoning_in_checkpoint_and_wire(tmp_path):
    connections, effects = [], []
    replies = iter([
        response(reasoning='step one', content='', calls=[dict(index=0, id='list-1', type='function', function=dict(name='list_files', arguments='{}'))]),
        response(reasoning='step two', content='final answer'),
        response(content='another answer'),
    ])
    def factory(*args, **kwargs):
        conn = Connection(next(replies)); connections.append(conn); return conn
    class Host:
        def __init__(self, workspace, **options):
            pass
        def call(self, name, arguments):
            effects.append(name)
            return dict(ok=True, files=[])
        def close(self):
            pass
    manager = ChatManager(tmp_path, provider=TextStreamClient(ROOT, connection_factory=factory, api_key='synthetic-key'), file_host_factory=Host)
    try:
        sid = manager.create()['id']
        manager.send(sid, 'Use one tool', 'tool', files=True, thinking=True)
        row = settled(manager, sid)
        assert row['state'] == 'completed'
        assert effects == ['list_files']
        assistant = next(m for m in connections[1].requests[0]['messages'] if m.get('tool_calls'))
        assert assistant['reasoning_content'] == 'step one'
        task = manager._task_store().get(row['turns'][-1]['task_id'])
        assert [m['reasoning_content'] for m in task['checkpoint']['messages'] if m['role'] == 'assistant'] == ['step one', 'step two']
        assert all(c.requests[0]['thinking'] == dict(type='enabled') for c in connections)
        manager.send(sid, 'Disable now', 'off')
        assert settled(manager, sid)['state'] == 'completed'
        assert connections[2].requests[0]['thinking'] == dict(type='disabled')
        assert all('reasoning_content' not in m for m in connections[2].requests[0]['messages'])
    finally:
        manager.close()


def test_resume_retains_accepted_thinking_and_does_not_replay_tool(tmp_path):
    effects, connections = [], []
    first_reply = response(reasoning='reason before tool', content='', calls=[dict(index=0, id='list-1', type='function', function=dict(name='list_files', arguments='{}'))])
    def factory(*args, **kwargs):
        conn = Connection(first_reply if not connections else response(reasoning='reason after tool', content='finished'))
        connections.append(conn); return conn
    class Host:
        def __init__(self, workspace, **options):
            pass
        def call(self, name, arguments):
            effects.append(name)
            manager.stop(sid)
            return dict(ok=True, files=[])
        def close(self):
            pass
    client = TextStreamClient(ROOT, connection_factory=factory, api_key='synthetic-key')
    manager = ChatManager(tmp_path / 'chats', provider=client, file_host_factory=Host)
    try:
        sid = manager.create()['id']
        manager.send(sid, 'Use one tool', 'tool', files=True, thinking=True)
        row = settled(manager, sid)
        assert row['state'] == 'cancelled'
        task_id = row['turns'][-1]['task_id']
    finally:
        manager.close()
    restored = ChatManager(tmp_path / 'chats', provider=client, file_host_factory=Host)
    try:
        restored.resume_task(sid, task_id)
        row = settled(restored, sid)
        assert row['state'] == 'completed'
        assert row['turns'][-1]['thinking'] is True
        assert connections[1].requests[0]['thinking'] == dict(type='enabled')
        assert any(m.get('reasoning_content') == 'reason before tool' for m in connections[1].requests[0]['messages'])
        assert effects == ['list_files']
    finally:
        restored.close()
