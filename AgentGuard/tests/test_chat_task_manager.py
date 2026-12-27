"""ChatManager task ownership and recovery, using synthetic project hosts."""
import json
from pathlib import Path

import pytest


GOAL = 'Update the sample, inspect its result, and keep this accepted goal.'


def settled(manager, sid):
    with manager.condition:
        assert manager.condition.wait_for(lambda: manager.active is None, timeout=12), manager.read(sid)
    return manager.read(sid)


class SyntheticHost:
    def __init__(self, project, operation, **options):
        self.project = project
        self.operation = operation
        self.options = options

    def call(self, name, arguments):
        return self.operation(self, name, arguments)

    def close(self):
        pass


def manager_for(tmp_path, provider, operation=lambda host, name, args: dict(ok=True)):
    from judge_ui.chat import ChatManager
    return ChatManager(tmp_path / 'chats', provider=provider,
        project_test_runner_factory=lambda project: object(),
        project_host_factory=lambda project, **options: SyntheticHost(project, operation, **options))


def bind(manager, tmp_path):
    project_root = tmp_path / 'sample project'
    project_root.mkdir(exist_ok=True)
    (project_root / 'sample.py').write_text('value = 1\n', encoding='utf-8')
    sid = manager.create()['id']
    project = manager.register_project(str(project_root), allow_write=True)
    manager.select_project(sid, project['id'])
    return sid, project, project_root


def tool(identifier, name, arguments):
    return dict(id=identifier, type='function', function=dict(name=name, arguments=json.dumps(arguments)))


def test_manager_persists_accepted_turn_and_pending_model_before_paid_dispatch(tmp_path):
    seen = []

    def provider(mode, messages, stop, emit, *, tools=None):
        row = manager.read(sid)
        turn = row['turns'][-1]
        disk = json.loads((manager.directory / (sid + '.json')).read_text(encoding='utf-8'))
        assert disk['turns'][-1]['task_id'] == turn['task_id']
        task = manager._task_store().get(turn['task_id'])
        assert task['goal'] == GOAL and task['sid'] == sid and task['project_id'] == project['id']
        assert task['pending']['kind'] == 'model' and task['used']['model_requests'] == 1
        assert task['checkpoint']['messages'] == messages
        seen.append(task['id'])
        emit('Accepted goal completed from observed records.')
        return dict(finish_reason='stop')

    manager = manager_for(tmp_path, provider)
    try:
        sid, project, _ = bind(manager, tmp_path)
        manager.send(sid, GOAL, 'first')
        row = settled(manager, sid)
        assert row['state'] == 'completed' and row['turns'][-1]['task_id'] == seen[0]
        summary = manager.list_tasks(sid)
        assert len(summary) == 1 and summary[0]['state'] == 'complete'
        assert 'checkpoint' not in summary[0] and 'scope_digest' not in summary[0]
    finally:
        manager.close()


def test_manager_restart_explicit_resume_uses_same_goal_and_skips_completed_write(tmp_path):
    effects = []

    def provider(mode, messages, stop, emit, *, tools=None):
        return dict(tool_calls=[tool('change-1', 'propose_project_changes', dict(edits=[
            dict(path='sample.py', expected_sha256=None, new_content='value = 2\n')])),
            tool('read-2', 'read_project_file', dict(path='sample.py', start_line=1, max_lines=200))])

    def first_operation(host, name, arguments):
        assert host.options['goal'] == GOAL
        effects.append(name)
        (host.project.root / 'sample.py').write_text('value = 2\n', encoding='utf-8')
        manager.stop(sid)
        return dict(ok=True, state='applied', change_id='change-synthetic')

    manager = manager_for(tmp_path, provider, first_operation)
    sid, project, project_root = bind(manager, tmp_path)
    try:
        manager.send(sid, GOAL, 'start')
        row = settled(manager, sid)
        assert row['state'] == 'cancelled'
        task_id = row['turns'][-1]['task_id']
        task = manager._task_store().get(task_id)
        assert task['state'] == 'interrupted' and not task['requires_reconciliation']
        assert task['checkpoint']['next_tool'] == 1
    finally:
        manager.close()

    def resumed_provider(mode, messages, stop, emit, *, tools=None):
        assert json.loads(messages[1]['content'])['accepted_original_goal'] == GOAL
        assert any(message['role'] == 'tool' and 'value = 2' in message['content'] for message in messages)
        emit('The recorded change and its fresh read are verified.')
        return dict(finish_reason='stop')

    def second_operation(host, name, arguments):
        assert host.options['goal'] == GOAL
        effects.append(name)
        return dict(ok=True, content=(host.project.root / 'sample.py').read_text(encoding='utf-8'))

    restored = manager_for(tmp_path, resumed_provider, second_operation)
    try:
        restored.resume_task(sid, task_id)
        row = settled(restored, sid)
        assert row['state'] == 'completed' and len(row['turns']) == 2
        assert row['turns'][-1]['task_id'] == task_id and row['turns'][-1]['user'] == GOAL
        assert effects == ['propose_project_changes', 'read_project_file']
        assert (project_root / 'sample.py').read_text(encoding='utf-8') == 'value = 2\n'
        assert restored._task_store().get(task_id)['used'] == dict(model_requests=2, tool_calls=2)
    finally:
        restored.close()


@pytest.mark.parametrize('change', ['permissions', 'selected_project', 'other_session'])
def test_manager_resume_rejects_changed_scope_project_or_session_before_dispatch(tmp_path, change):
    def provider(*args, **kwargs):
        pytest.fail('A changed project/session must not dispatch a paid request.')

    manager = manager_for(tmp_path, provider)
    try:
        sid, project, project_root = bind(manager, tmp_path)
        task = manager._task_store().create(sid, GOAL, project['id'], manager._task_scope(sid),
                    dict(model_requests=3, tool_calls=4, deadline_seconds=900))
        manager._task_store().pause(task['id'], 'human stop')
        if change == 'permissions':
            manager.register_project(str(project_root), allow_write=False)
        elif change == 'selected_project':
            other = tmp_path / 'other project'
            other.mkdir()
            registered = manager.register_project(str(other), allow_write=True)
            manager.select_project(sid, registered['id'])
        else:
            sid = manager.create()['id']
            manager.select_project(sid, project['id'])
        with pytest.raises((ValueError, PermissionError)):
            manager.resume_task(sid, task['id'])
        assert manager.active is None and manager._task_store().get(task['id'])['used']['model_requests'] == 0
        assert manager.read(sid)['turns'] == []
    finally:
        manager.close()


def test_manager_completed_checkpoint_restores_answer_without_another_paid_model(tmp_path):
    from judge_ui.chat_projects import PROJECT_SYSTEM

    def provider(*args, **kwargs):
        pytest.fail('A durable complete checkpoint must not call the model again.')

    manager = manager_for(tmp_path, provider)
    try:
        sid, project, _ = bind(manager, tmp_path)
        store = manager._task_store()
        task = store.create(sid, GOAL, project['id'], manager._task_scope(sid),
                dict(model_requests=3, tool_calls=4, deadline_seconds=900))
        token = store.begin_model(task['id'])
        answer = 'The paid response was durably observed before the process stopped.'
        checkpoint = dict(schema='chat-task-loop-v1', phase='complete', next_tool=0,
            messages=[dict(role='system', content=PROJECT_SYSTEM), dict(role='user', content=GOAL),
                      dict(role='assistant', content=answer)], response_text=answer,
            model_metadata=dict(finish_reason='stop'))
        store.finish_model(token, checkpoint)
        store.interrupt(task['id'], 'restart after receipt before chat final save')
        manager.resume_task(sid, task['id'])
        row = settled(manager, sid)
        assert row['state'] == 'completed' and row['turns'][-1]['assistant'] == answer
        assert store.get(task['id'])['state'] == 'complete'
        assert store.get(task['id'])['used']['model_requests'] == 1
    finally:
        manager.close()


def test_manager_defers_project_history_bound_to_context_compaction(tmp_path):
    calls = []

    def provider(mode, messages, stop, emit, *, tools=None):
        calls.append(messages)
        assert len(json.dumps(messages, ensure_ascii=False).encode('utf-8')) <= 80 * 1024
        emit('Observed answer ' + 'x' * (44 * 1024))
        return dict(finish_reason='stop')

    manager = manager_for(tmp_path, provider)
    try:
        sid, project, _ = bind(manager, tmp_path)
        for index in range(3):
            manager.send(sid, 'Continue task number ' + str(index), 'request-' + str(index))
            assert settled(manager, sid)['state'] == 'completed'
        assert len(calls) == 3 and len(manager.read(sid)['turns']) == 3
    finally:
        manager.close()
