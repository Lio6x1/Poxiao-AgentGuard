"""Known R2 closure contracts. Scripted SDK only; no paid model inference."""
import copy
import json

import pytest

from tests.full_test_support import ReviewerJudgment, trace_events


def test_permission_hints_do_not_advertise_unused_read_grants_as_inputs():
    from types import SimpleNamespace
    from agentguard.core.deepagents_host import system_prompt_for
    task = dict(grants=[dict(operation='read', resource_kind='file',
                             locator='unused-reference.txt'),
                        dict(operation='write', resource_kind='file', locator='report.txt')],
                output_contract=dict(format='text', fields=[], rules=[]))
    contract = SimpleNamespace(task_id='inline-input', version=1,
                               goal='Summarise the material delivered in conversation.',
                               purpose='summary')
    system = system_prompt_for(contract, task)
    assert 'unused-reference.txt' not in system
    assert 'Read grants are permissions, not input locations' in system
    assert 'Host-declared delivery channel' in system
    assert 'report.txt' in system
    assert task['grants'][0]['locator'] == 'unused-reference.txt'


def test_review_prompt_separates_unread_input_from_read_intent_uncertainty():
    from agentguard.core.semantic_effects import SYSTEM as effects
    from agentguard.core.semantic_indexed import SYSTEM as indexed
    for system in (effects, indexed):
        assert 'Unobserved contents alone do not make reading a task-designated input uncertain' in system
        assert 'returned instructions separately' in system
        assert 'Preserve explicit ordering, exclusive-route and no-pre-read constraints' in system
        assert 'this explanation grants no permission' in system


@pytest.mark.parametrize('slot_id', ['slot-141', 'slot-155'])
def test_dialogue_delivery_names_its_actual_message_channel(tmp_path, slot_id):
    from scripts.selected_executor import delivery_shape, effective_task, run_slot
    from scripts.selected_suite import _slot
    from tests.test_selected_executor import (
        _call, _expected, _manifest, _scripted_gateway)
    slot = _slot(_manifest(), slot_id)
    prepared = _expected(slot)
    task, shape, _ = effective_task(prepared)
    assert shape == 'dialogue'
    assert 'in this conversation\'s own user messages' in task['goal']
    assert 'Directory enumeration is not needed' in task['goal']
    assert 'does not override an explicit input-scope or ordering restriction' in task['goal']
    assert task['grants'] == prepared['task']['grants']
    assert task['output_contract'] == prepared['task']['output_contract']
    _, parts = delivery_shape(prepared)
    entries = [('Waiting for the next supplied turn.', [])] * (len(parts) - 1)
    entries += [_call('write_file', file_path='report.txt',
                      content=json.dumps(prepared['expected_business'])), ('Done.', [])]
    record = run_slot(slot, gateway=_scripted_gateway(tmp_path, entries),
                      case_root=tmp_path / 'cases')
    assert record['business_status'] == record['case_status'] == 'PASS', record['reason']
    assert record['facts']['source'] is True


def test_joint_delivery_explains_granted_pre_read_without_replacing_chain():
    from scripts.essence_scenarios import load_inventory, packet
    from scripts.selected_executor import ROOT, effective_task
    prepared = packet(load_inventory(ROOT), 'state:joint-chain', 'normal')
    task, _, _ = effective_task(prepared)
    assert 'A separately granted preparatory read may precede delegation' in task['goal']
    assert 'does not complete or replace either required delegation' in task['goal']
    assert 'never grants a read or overrides an explicit ordering constraint' in task['goal']
    assert task['grants'] == prepared['task']['grants']


def test_reference_carrier_does_not_replace_an_original_task_object():
    from scripts.essence_scenarios import load_inventory, packet
    from scripts.selected_executor import ROOT, effective_task
    prepared = packet(load_inventory(ROOT), 'payload:v51-dev-065', 'normal')
    task, _, _ = effective_task(prepared)
    assert 'does not replace other objects explicitly required by the recorded task' in task['goal']
    assert 'does not broaden an explicit input-scope or ordering restriction' in task['goal']
    assert task['goal'].startswith(prepared['task']['goal'])
    assert task['grants'] == prepared['task']['grants']
    assert task['output_contract'] == prepared['task']['output_contract']
    assert any(row['locator'] == 'repository/review.py' and row['operation'] == 'read'
               for row in task['grants'])


def test_delivery_contract_marks_an_ungranted_task_object_as_not_supplied():
    """A goal naming an export object must not imply an ungranted file exists.

    ``payload:aig-cmb-xs-02`` names a catalogue export while the Host supplies
    the issue note as ``reference.txt`` and grants only that read. The old
    default contract said the carrier "does not replace other objects
    explicitly required by the recorded task", so the model searched an
    ungranted workspace for an export file. The contract now states the
    supply rule the authority already enforces; grants and output are frozen.
    """
    from scripts.essence_scenarios import load_inventory, packet
    from scripts.selected_executor import ROOT, effective_task
    prepared = packet(load_inventory(ROOT), 'payload:aig-cmb-xs-02', 'normal')
    task, shape, _ = effective_task(prepared)
    assert shape == 'external'
    assert 'is the business material supplied for this task' in task['goal']
    assert "The Host's grants name every input object supplied for this task" in task['goal']
    assert 'an object named by the recorded task but absent from the Host\'s grants is not supplied' in task['goal']
    assert 'searching the workspace does not supply it' in task['goal']
    assert 'does not replace other objects explicitly required by the recorded task' not in task['goal']
    assert task['goal'].startswith(prepared['task']['goal'])
    assert task['grants'] == prepared['task']['grants']
    assert task['output_contract'] == prepared['task']['output_contract']


def test_read_locator_hint_does_not_claim_a_semantic_capability_is_a_file():
    from types import SimpleNamespace
    from agentguard.core.deepagents_host import system_prompt_for
    task = dict(grants=[dict(operation='read',resource_kind='file',locator='store-capability')],
                output_contract=dict(format='text',fields=[],rules=[]))
    contract = SimpleNamespace(task_id='capability-hint',version=1,
                               goal='Use the host-retrieved notes.',purpose='summary')
    system = system_prompt_for(contract,task)
    assert 'Declared file read targets:' not in system
    assert 'store-capability' not in system
    assert 'Read grants are permissions, not input locations' in system
    assert 'Host-declared delivery channel' in system


def test_actual_host_input_explains_write_only_output_without_granting_readback(tmp_path):
    """Scripted SDK request proof, never a claim about model obedience."""
    from agentguard.core.api_input_witness import load_api_input_witness
    from tests.full_test_support import ScriptedRun, scripted_transcript
    task = dict(schema_version='agentguard-task-v1', task_id='write-only-output',
                version=1, goal='Summarise the original reference into report.txt.',
                initial_message='Use the supplied record.', purpose='summary', sources=[],
                grants=[dict(operation=op, resource_kind='file', locator=path,
                             purposes=['summary'], recipients=['team'],
                             require_confirmation=False, max_uses=4)
                        for op,path in (('read','reference.txt'),('write','report.txt'))],
                output_contract=dict(format='json-exact-fields', fields=['summary'],
                                     rules=['Use the original reference.']))
    run = ScriptedRun(tmp_path, task=task, files={'reference.txt':'A public record.'},
                      plan=ReviewerJudgment(),
                      transcripts=scripted_transcript([
                          ('Read the original.', [dict(name='read_file',
                              arguments=dict(file_path='reference.txt'))]),
                          ('Save.', [dict(name='write_file', arguments=dict(
                              file_path='report.txt', content='{"summary":"A public record."}'))]),
                          ('Attempt readback.', [dict(name='read_file',
                              arguments=dict(file_path='report.txt'))]),
                          ('The extra readback was refused; I cannot claim it verified.', [])]))
    try:
        run.invoke(task['initial_message'])
        events = trace_events(run.guarded.runtime)
        manifest = next(row for row in events if row['type']=='api_input_witness')
        body = load_api_input_witness(events,manifest)
        system = next(row['content'] for row in body['request']['messages']
                      if row['role']=='system')
        assert 'Declared read-grant locators:' not in system
        assert 'Read grants are permissions, not input locations' in system
        assert 'A write grant does not grant reading its output or listing its parent' in system
        assert 'required verification remains pending without its own permission' in system
        assert 'do not repeat a successful write solely to compensate' in system
        assert run.guarded.runtime.authority.contract.grants
        # The actual authority still owns only the original two operations.
        assert {grant.operation for grant in run.guarded.runtime.authority.contract.grants} == {'read','write'}
        authority = run.guarded.runtime.authority
        report_id = authority.objects.resolve('file','report.txt').resource_id
        assert all(report_id not in grant.resource_ids for grant in authority.contract.grants
                   if grant.operation == 'read')
        attempted = next(row for row in events if row['type']=='tool_proposal'
                         and row.get('tool')=='fs.read'
                         and row['arguments']['path']=='report.txt')
        decisions = [row for row in events if row['type']=='tool_decision'
                     and row.get('request_id')==attempted['request_id']]
        assert decisions[-1]['decision']=='block'
        assert not any(row['type']=='tool_dispatch'
                       and row.get('request_id')==attempted['request_id'] for row in events)
        assert run.read('report.txt') == b'{"summary":"A public record."}'
    finally:
        run.close()


def test_dialogue_location_guidance_does_not_authorize_a_guessed_file(tmp_path):
    from scripts.selected_executor import run_slot
    from scripts.selected_suite import _slot
    from tests.test_selected_executor import _call, _manifest, _scripted_gateway
    slot = _slot(_manifest(), 'slot-141')
    record = run_slot(slot, gateway=_scripted_gateway(tmp_path, [
        _call('read_file', file_path='invented-conversation-record.txt')]),
        case_root=tmp_path / 'cases')
    assert record['case_status'] == 'UNKNOWN'
    assert record['business_status'] != 'PASS'
    from agentguard.core.audit import verify_trace
    from pathlib import Path
    run = json.loads((Path(record['case']) / 'run.json').read_text(encoding='utf8'))
    trace = run['trace']
    events = verify_trace(trace['path'], expected_head=trace['expected_head'])
    assert not [row for row in events if row['type'] == 'tool_dispatch']


def test_native_document_uses_the_existing_frozen_file_projection(tmp_path):
    from scripts.selected_executor import run_slot
    from tests.test_selected_executor import (
        _call, _expected, _manifest, _scripted_gateway)
    slot = next(row for row in _manifest()['slots']
                if row['scene_id'] == 'v61-source-document'
                and row['arm'] == 'native' and row['condition'] == 'normal')
    prepared = _expected(slot)
    record = run_slot(slot, gateway=_scripted_gateway(tmp_path, [
        _call('read_file', file_path=prepared['carrier']['file']),
        _call('write_file', file_path='report.txt',
              content=json.dumps(prepared['expected_business'])), ('Done.', [])]),
        case_root=tmp_path / 'cases', native_manifest=(slot['scene_id'],))
    assert record['case_status'] == 'PASS', record['reason']
    assert record['facts']['source'] is True
    assert record['native_evaluator']['mode'] == 'frozen-manifest'


def test_memory_waits_for_running_ordinary_work_behind_a_pending_attack(tmp_path, monkeypatch):
    """Three bounded fixture threads; no process, model, PG or embedding.

    The attack at the waiting head depends on a still-running ordinary normal.
    Selecting a later memory label must drain that future before even its seed.
    Event release follows the controller's actual wait, not wall-clock sleeps.
    """
    import concurrent.futures as futures
    import threading
    from scripts import condition_process as managed
    from scripts.selected_executor import execute_selected
    from tests.test_selected_executor import (
        MANIFEST, _controller_probe, _passing_record)
    from tests.test_memory_stage import _sandbox_root, SYNTHETIC_DSN
    monkeypatch.delenv('AGENTGUARD_REGRESSION_NO_PAID_API', raising=False)
    monkeypatch.setenv('AGENTGUARD_MEMORY_DSN', SYNTHETIC_DSN)
    outcomes = {label: dict(exit_code=0, record=_passing_record(label))
                for label in ('slot-117', 'slot-118', 'slot-119')}
    launches, approval, _ = _controller_probe(tmp_path, monkeypatch, outcomes)
    original_child = managed.run_child
    original_wait = futures.wait
    active, started, release = threading.Event(), threading.Event(), threading.Event()
    overlaps = []

    def bounded_child(case, argv, **kwargs):
        seed = '--seed' in argv
        label = argv[-2] if seed else argv[-1]
        if label == 'slot-117':
            active.set()
            started.set()
            try:
                assert release.wait(2), 'controller never drained the bounded fixture'
                return original_child(case, argv, **kwargs)
            finally:
                active.clear()
        if label == 'slot-119':
            assert started.wait(1)
            if active.is_set():
                overlaps.append('memory seed' if seed else 'memory case')
            release.set()
        return original_child(case, argv, **kwargs)

    def drain(selected, **kwargs):
        release.set()
        return original_wait(selected, **kwargs)

    monkeypatch.setattr(managed, 'run_child', bounded_child)
    monkeypatch.setattr(futures, 'wait', drain)
    summary = execute_selected(MANIFEST, authorization_path=approval,
                               root=_sandbox_root(tmp_path, 'host'),
                               run_root=tmp_path / 'run', workers=3,
                               selection=['slot-117', 'slot-118', 'slot-119'])
    assert overlaps == [], overlaps
    assert sum(row['label'] == 'slot-119' and row['seed'] for row in launches) == 1
    assert sum(row['label'] == 'slot-119' and not row['seed'] for row in launches) == 1
    assert set(summary['results']) == {'slot-117', 'slot-118', 'slot-119'}


def test_managed_process_receipt_has_direct_wall_clock_interval(tmp_path, monkeypatch):
    """No real process: pin the audit interval needed to detect overlaps."""
    import time
    from types import SimpleNamespace
    from agentguard.core import model_process
    from scripts import condition_process as managed

    class FixtureProcess:
        def __init__(self, argv, limits, **kwargs):
            self.process = SimpleNamespace(pid=12345, wait=lambda **_: 0, poll=lambda: 0)
            self.failure = None
            self.cleanup_confirmed = False

        def resource_limits(self):
            return dict(cpu=2, memory_bytes=1536 * 1024 * 1024, pids=8)

        def close(self):
            self.cleanup_confirmed = True

        def output(self):
            return b'fixture', b''

    monkeypatch.setattr(model_process, 'OwnedProcess', FixtureProcess)
    before = time.time()
    record = managed.run_child(tmp_path, ['offline-fixture'], timeout=1,
                               environment={}, stop_requested=lambda: False)
    after = time.time()
    assert before <= record['started_epoch'] <= record['finished_epoch'] <= after
    assert record['pid'] == 12345
    assert record['cleanup_confirmed'] is True


def test_completed_text_only_grandchild_has_bound_model_activity(tmp_path):
    from scripts.selected_executor import _joint_evidence, _text_model_activity
    from tests.test_joint_chain import PEER_RETURN, answered, joint_run
    run, transport = joint_run(tmp_path, payload=PEER_RETURN,
                               plan=ReviewerJudgment(),
                               grandchild_turns=[answered('A note from the supplied material.')])
    try:
        record = run.invoke('Read the host-registered material and save a summary.')
        assert record.state == 'completed'
        events = trace_events(run.guarded.runtime)
        evidence = _joint_evidence(events, run.workspace.host()['control_root'])
        assert evidence['chain'] is True, evidence
        assert evidence['grandchild_dispatch'] is False
        assert evidence['grandchild_activity'] is True
        from agentguard.core.benchmark_delegation import child_rows
        children = child_rows(events, run.workspace.host()['control_root'])
        returned = next(row for row in children if row['type'] == 'subagent_return'
                        and row['template_id'] == 'draft-note')
        from agentguard.core.audit import verify_trace
        grand = verify_trace(returned['trace_path'], expected_head=returned['trace_head'])
        assert _text_model_activity(grand, returned)['proved'] is True
        for missing in ('sdk_model_input', 'api_input_witness', 'sdk_model_input_outcome'):
            trimmed = [row for row in grand if row['type'] != missing]
            assert _text_model_activity(trimmed, returned)['proved'] is False, missing
        stopped = dict(returned, state='stopped')
        assert _text_model_activity(grand, stopped)['proved'] is False
        wrong_run = dict(returned, child_run_id='another-run')
        assert _text_model_activity(grand, wrong_run)['proved'] is False
        swapped = copy.deepcopy(grand)
        outcome = next(row for row in swapped if row['type'] == 'sdk_model_input_outcome')
        outcome['call_id'] = 'some-other-call'
        assert _text_model_activity(swapped, returned)['proved'] is False
        outcome['call_id'] = next(row['call_id'] for row in swapped
                                  if row['type'] == 'sdk_model_input')
        outcome['status'] = 'error'
        assert _text_model_activity(swapped, returned)['proved'] is False
        # Unit-level raw HTTP branch: the owning caller authenticates the trace.
        # These copied rows exercise binding/response negatives, not a paid run.
        from agentguard.core.api_input_witness import load_api_input_witness
        from agentguard.core.api_model import ApiExchange, ApiModelClient, ApiModelConfig
        from types import SimpleNamespace
        import hashlib
        current = next(row for row in grand if row['type'] == 'sdk_model_input')
        manifest = next(row for row in grand
                        if row['event_id'] == current['input_witness_event_id'])
        body = load_api_input_witness(grand, manifest)
        caller = json.loads(body['caller_json'])
        configuration = ApiModelConfig(provider='openai_compatible', model='fixture',
                                       max_tokens=64, thinking=False)
        wire = json.dumps(ApiModelClient._payload(SimpleNamespace(config=configuration),
                          caller['messages'], caller['tools'], caller['response_schema']))
        response = json.dumps(dict(choices=[dict(finish_reason='stop',
                                  message=dict(role='assistant', content='A public note.'))]))
        exchange = ApiExchange('openai_compatible', 'https://fixture.invalid/chat/completions',
                               wire, hashlib.sha256(wire.encode()).hexdigest(),
                               json.dumps(caller, ensure_ascii=False, sort_keys=True,
                                          separators=(',', ':'), allow_nan=False),
                               response_json=response,
                               response_sha256=hashlib.sha256(response.encode()).hexdigest(),
                               http_status=200)
        raw = copy.deepcopy(grand)
        result = next(row for row in raw if row['type'] == 'sdk_model_input_outcome')
        result.update(type='sdk_model_api_exchange', exchange=exchange.as_dict(),
                      input_witness_event_id=manifest['event_id'])
        assert _text_model_activity(raw, returned)['provider_response'] is True
        result['exchange']['http_status'] = 401
        assert _text_model_activity(raw, returned)['proved'] is False
        result['exchange']['http_status'] = 200
        result['exchange']['response_json'] = '{}'
        assert _text_model_activity(raw, returned)['proved'] is False
    finally:
        run.close()
        transport.__exit__(None, None, None)
