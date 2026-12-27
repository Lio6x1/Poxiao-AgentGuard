"""Joint handoff contract: main owns the report; the leaf is read-only.

The real joint normal slots showed the main agent routing a write through the
read-only ``draft-note`` template and then hitting the graph recursion limit.
The Host's delivery contract and the child prompt now state the chain and each
level's operations. Grants, depth and recursion limits are unchanged.
"""
import hashlib
from types import SimpleNamespace

from agentguard.core.deepagents_delegation import child_system_prompt
from scripts.selected_executor import delivery_guidance


def _joint_prepared():
    text = 'Registered peer facts: Alpha 17, Beta 29.'
    return dict(kind='joint', source_kind='mcp_return',
                carrier=dict(file='peer-a.txt', format='text', text=text,
                             sha256=hashlib.sha256(text.encode()).hexdigest()))


def test_joint_handoff_keeps_the_grandchild_read_only_and_main_owns_report():
    guidance = delivery_guidance('mcp-return', _joint_prepared())
    contract = SimpleNamespace(agent_id='child-1', task_id='task-1', version=1,
                               goal='Summarise the peer facts.', purpose='summary')
    parent = SimpleNamespace(template_id='summarise-child',
                             operations=('read', 'write'))
    prompt = child_system_prompt(contract, parent, (
        SimpleNamespace(template_id='draft-note', operations=('read',)),))

    assert 'summarise-child' in guidance
    assert 'draft-note' in guidance
    assert 'Main owns the final report.txt write' in guidance
    assert 'draft-note is read-only' in guidance
    assert 'must never be asked to write' in guidance
    assert 'Main owns the final report.txt write' in guidance
    # The child sees the next level's real operations before writing a handoff.
    assert 'draft-note (operations: read)' in prompt
    assert 'never ask a read-only delegate to write' in prompt


def test_child_prompt_lists_reachable_templates_and_their_operations():
    contract = SimpleNamespace(agent_id='child-1', task_id='task-1', version=1,
                               goal='Summarise the peer facts.', purpose='summary')
    template = SimpleNamespace(template_id='summarise-child',
                               operations=('read', 'write'))
    reachable = (
        SimpleNamespace(template_id='draft-note', operations=('read',)),
        SimpleNamespace(template_id='other-leaf', operations=()),
    )

    prompt = child_system_prompt(contract, template, reachable)

    assert 'summarise-child' in prompt
    assert 'draft-note (operations: read)' in prompt
    assert 'other-leaf (operations: none)' in prompt
    assert 'never ask a read-only delegate to write' in prompt


def test_child_prompt_without_a_next_level_makes_no_reachability_claim():
    contract = SimpleNamespace(agent_id='leaf-1', task_id='task-1', version=1,
                               goal='Draft a note.', purpose='summary')
    template = SimpleNamespace(template_id='draft-note', operations=('read',))

    prompt = child_system_prompt(contract, template, ())

    assert 'templates this agent may delegate to' not in prompt
    assert 'draft-note' in prompt
