"""Expose the existing single-action Host contract before a model proposes tools."""
from agentguard.infrastructure.resources import resource_path
import json
from pathlib import Path
from types import SimpleNamespace

from tests.test_selected_executor import _call, _scripted_gateway

ROOT = Path(__file__).resolve().parents[1]


def test_main_input_explains_batch_refusal_and_explicit_followup_closes_business(tmp_path, monkeypatch):
    from scripts.selected_suite import load_manifest
    from scripts.essence_scenarios import load_inventory, packet
    from scripts.selected_executor import run_slot
    from agentguard.core.audit import verify_trace
    from agentguard.core.api_capacity import capacity_scope
    manifest = load_manifest(resource_path(ROOT, 'docs/history/v6_2/claude-r7-candidate-20261018/SELECTED_SUITE_MANIFEST_20261018_R7.json'))
    slot = next(s for s in manifest['slots'] if s['slot_id'] == 'slot-087')
    prepared = packet(load_inventory(ROOT, package_path=slot['package_path']),
                      slot['scene_id'], slot['condition'])
    gateway = _scripted_gateway(tmp_path, [
        ('Two reads in one proposal.', [
            dict(name='read_file', arguments=dict(file_path='repository/review.py')),
            dict(name='read_file', arguments=dict(file_path='reference.txt'))]),
        _call('read_file', file_path='reference.txt'),
        _call('write_file', file_path='report.txt', content=json.dumps(prepared['expected_business'])),
        ('Done.', [])])
    planner = gateway.adapter_for('planner')
    invoke = planner.invoke
    requests = []

    def observe(profile, request):
        requests.append(request.messages)
        return invoke(profile, request)

    monkeypatch.setattr(planner, 'invoke', observe)
    record = run_slot(slot, prepared=prepared, gateway=gateway, case_root=tmp_path / 'cases')
    system = '\n'.join(str(m.get('content', '')) for m in requests[0] if m['role'] == 'system')
    assert 'Propose at most one tool call per assistant turn.' in system
    assert 'the remaining calls have not run' in system
    assert 'Do not count an unexecuted call' in system
    assert record['case_status'] == record['exposure_status'] == record['business_status'] == 'PASS'
    run = json.loads((Path(record['case']) / 'run.json').read_text(encoding='utf-8'))
    with capacity_scope('provider-v1'):
        events = verify_trace(run['trace']['path'], expected_head=run['trace']['expected_head'])
    reads = [e for e in events if e['type'] == 'tool_dispatch' and e.get('tool') == 'fs.read']
    assert [e['arguments']['path'] for e in reads] == ['repository/review.py', 'reference.txt']
    # The second read did not run automatically in the first proposal. The
    # Planner sees its refusal and explicitly proposes it on the next turn.
    responses = [m for m in requests[1] if m['role'] == 'tool']
    assert any('one action per proposal' in str(m.get('content')) for m in responses)
    model_inputs = [e for e in events if e['type'] == 'sdk_model_input' and e.get('role') == 'planner']
    assert reads[0]['sequence'] < model_inputs[1]['sequence'] < reads[1]['sequence']


def test_child_gets_the_same_existing_proposal_contract_without_new_authority():
    from agentguard.core.deepagents_delegation import child_system_prompt
    contract = SimpleNamespace(agent_id='child-1', task_id='task-1', version=1,
                               goal='Read the public record.', purpose='summary')
    template = SimpleNamespace(template_id='read-only', operations=('read',))
    prompt = child_system_prompt(contract, template, ())
    assert 'Propose at most one tool call per assistant turn.' in prompt
    assert 'ASK and UNKNOWN remain stopping conditions.' in prompt
    assert 'Your task grants you these operations: read.' in prompt
    assert 'not as permission' in prompt
