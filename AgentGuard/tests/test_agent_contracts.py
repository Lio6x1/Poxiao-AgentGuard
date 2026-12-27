"""Host-built task contracts never deserialize client authority."""
import pytest


def test_conversation_task_needs_no_project(tmp_path):
    from agentguard.agent.contracts import HostContext, TaskSpec
    from agentguard.workspaces.tasks import TaskStore
    host = HostContext('owner-test', 'chat-test', 'local:test')
    spec = TaskSpec.from_dict(dict(session_id='chat-test', request_id='first', goal='说明材料'))
    store = TaskStore(tmp_path / 'state')
    row = store.create_general(spec, host)
    assert row['schema'] == 'agent-task-v2'
    assert row['project_id'] is None and row['goal'] == '说明材料'
    assert row['spec']['target']['kind'] == 'conversation'
    assert store.get_general(row['id'], host)['id'] == row['id']


@pytest.mark.parametrize('field', ['owner_id', 'scope_digest', 'root', 'credential', 'host_context'])
def test_client_cannot_set_owner_or_scope(field):
    from agentguard.agent.contracts import TaskSpec
    with pytest.raises(ValueError):
        TaskSpec.from_dict(dict(session_id='chat-test', request_id='first', goal='task', **{field: 'forged'}))


def test_remote_target_requires_host_binding(tmp_path):
    from agentguard.agent.contracts import HostContext, TaskSpec
    from agentguard.workspaces.tasks import TaskStore
    spec = TaskSpec.from_dict(dict(session_id='chat-test', request_id='first', goal='task',
        target=dict(kind='remote_project', project_id='project-'+'a'*24, device_id='device-test')))
    with pytest.raises(PermissionError):
        TaskStore(tmp_path / 'state').create_general(spec, HostContext('owner-test', 'chat-test', 'local:test'))


@pytest.mark.parametrize('budget', [dict(api_requests=True),dict(api_requests=129),
    dict(tool_calls=513),dict(deadline_seconds=0),dict(other=32)])
def test_budget_values_are_exact_and_bounded(budget):
    from agentguard.agent.contracts import TaskSpec
    with pytest.raises(ValueError):
        TaskSpec.from_dict(dict(session_id='chat-test', request_id='first', goal='task', budget=budget))


def test_owner_session_and_idempotency_are_enforced(tmp_path):
    from agentguard.agent.contracts import HostContext, TaskSpec
    from agentguard.workspaces.tasks import TaskStore
    host = HostContext('owner-test', 'chat-test', 'local:test')
    spec = TaskSpec.from_dict(dict(session_id='chat-test', request_id='one', goal='task'))
    store = TaskStore(tmp_path / 'state')
    row = store.create_general(spec, host)
    assert store.create_general(spec, host)['id'] == row['id']
    changed = TaskSpec.from_dict(dict(session_id='chat-test', request_id='one', goal='different'))
    with pytest.raises(ValueError): store.create_general(changed, host)
    with pytest.raises(PermissionError): store.get_general(row['id'], HostContext('other-owner', 'chat-test', 'local:test'))
    with pytest.raises(PermissionError): store.get_general(row['id'], HostContext('owner-test', 'chat-other', 'local:test'))


def test_state_root_cannot_be_business_project(tmp_path):
    from agentguard.agent.contracts import HostContext, TaskSpec
    from agentguard.workspaces.tasks import TaskStore
    project = tmp_path / 'business'
    project.mkdir()
    spec = TaskSpec.from_dict(dict(session_id='chat-test', request_id='one', goal='task',
        target=dict(kind='local_project', project_id='project-'+'a'*24)))
    store = TaskStore(project/'state', target_resolver=lambda target,host: dict(
        identity=['synthetic',1], business_root=str(project)))
    with pytest.raises(PermissionError):
        store.create_general(spec, HostContext('owner-test','chat-test','local:test'))
def test_same_accepted_request_still_reads_at_task_directory_quota(tmp_path,monkeypatch):
    from agentguard.agent.contracts import TaskSpec,HostContext
    from agentguard.workspaces.tasks import TaskStore
    import agentguard.workspaces.tasks as module
    host=HostContext('owner','chat-'+'a'*24,'identity')
    spec=TaskSpec(host.session_id,'same','task')
    store=TaskStore(tmp_path/'tasks');first=store.create_general(spec,host)
    monkeypatch.setattr(module,'MAX_TASKS',1)
    assert store.create_general(spec,host)['id']==first['id']

