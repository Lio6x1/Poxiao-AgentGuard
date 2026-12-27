"""Old journals remain byte-identical when viewed by the new task surface."""
import pytest


def test_old_task_read_does_not_rewrite_bytes(tmp_path):
    from agentguard.agent.contracts import HostContext
    from agentguard.workspaces.tasks import TaskStore
    store = TaskStore(tmp_path/'state')
    row=store.create('chat-test','old goal','project-'+'a'*24,'b'*64,
                     dict(model_requests=3,tool_calls=4,deadline_seconds=900))
    path=store.directory/(row['id']+'.json')
    raw=path.read_bytes()
    reopened=TaskStore(store.directory)
    viewed=reopened.get_general(row['id'],HostContext('owner-test','chat-test','local:test'))
    assert viewed['legacy'] is True and viewed['read_only'] is True
    assert path.read_bytes()==raw


def test_bad_migration_keeps_original(tmp_path):
    from agentguard.agent.contracts import HostContext
    from agentguard.workspaces.tasks import TaskStore
    store=TaskStore(tmp_path/'state'); tid='task-'+'a'*24
    path=store.directory/(tid+'.json'); raw=b'{"schema":"broken"}'
    path.write_bytes(raw)
    with pytest.raises(ValueError):
        store.get_general(tid,HostContext('owner-test','chat-test','local:test'))
    assert path.read_bytes()==raw
