"""Host-only child acceptance inherits the original parent's time window."""
from dataclasses import replace
import time
import pytest
from agentguard.agent.contracts import TaskSpec,HostContext
from agentguard.workspaces.tasks import TaskStore


def test_child_uses_original_acceptance_time_and_cannot_rebase_on_retry(tmp_path):
    actor=HostContext('owner','chat-test','identity');store=TaskStore(tmp_path)
    parent=store.create_general(TaskSpec(actor.session_id,'parent','Original task.'),actor)
    spec=TaskSpec(actor.session_id,'child','Restricted child.',tool_set_id='child-files-'+'a'*32)
    child=store.create_general(spec,actor,accepted_at=parent['created'])
    assert child['created']==parent['created'] and child['deadline']==parent['deadline']
    assert store.create_general(spec,actor,accepted_at=parent['created'])['id']==child['id']
    with pytest.raises(ValueError):store.create_general(spec,actor,accepted_at=parent['created']-.1)
    with pytest.raises(ValueError):store.create_general(replace(spec,tool_set_id='general'),actor,accepted_at=parent['created'])


@pytest.mark.parametrize('value',[float('inf'),float('nan'),True,-1,'old',10**20])
def test_backdated_child_clock_is_finite_host_number_and_not_future(tmp_path,value):
    actor=HostContext('owner','chat-test','identity');store=TaskStore(tmp_path)
    with pytest.raises(ValueError):store.create_general(TaskSpec(actor.session_id,'child','Child.',tool_set_id='child-files-'+'a'*32),actor,accepted_at=value)
    assert store.list_for_session(actor.session_id)==[]


def test_engine_start_never_treats_a_child_toolset_as_a_new_root_budget(tmp_path):
    from agentguard.agent.engine import AgentEngine
    from agentguard.agent.budget import BudgetLedger
    actor=HostContext('owner','chat-test','identity');store=TaskStore(tmp_path/'tasks');ledger=BudgetLedger(tmp_path/'budget');engine=AgentEngine(store,ledger)
    with pytest.raises(PermissionError):engine.start(TaskSpec(actor.session_id,'child','Child.',tool_set_id='child-files-'+'a'*32),host_context=actor)
    assert store.list_for_session(actor.session_id)==[] and ledger.storage.names()==[]
