"""Freeze host task identity separately from low-trust invoke input."""
from agentguard.infrastructure.resources import resource_path
import json
from types import SimpleNamespace

import pytest

from agentguard.core import deepagents_host as host, deepagents_sessions as sessions
from tests.full_test_support import ScriptedRun, ReviewerJudgment, _request_document

pytestmark = pytest.mark.agent_full


@pytest.mark.parametrize('field,value', [
    ('initial_message', 'changed synthetic initial input'),
    ('output_contract', {'format': 'text', 'fields': [], 'rules': ['different output rule']}),
])
def test_task_spec_change_is_refused_before_graph_or_ledger_mutation(tmp_path, field, value):
    run = ScriptedRun(tmp_path)
    try:
        path = run.run_dir / host.SESSION_TASK
        task = json.loads(path.read_text(encoding='utf-8'))
        task[field] = value
        path.write_text(json.dumps(task), encoding='utf-8')
        called = []
        run.session.graph = SimpleNamespace(invoke=lambda *a: called.append(1) or {})
        ledger = run.session.guarded.runtime.authority.ledger
        before = ledger.export_snapshot()
        with pytest.raises(host.DeepAgentsHostError, match='task.*binding'):
            run.session.invoke('synthetic low-trust input')
        assert called == []
        assert ledger.export_snapshot() == before
    finally:
        run.close()


def test_system_prompt_exposes_public_output_rules(tmp_path):
    run = ScriptedRun(tmp_path)
    try:
        task = json.loads((run.run_dir / host.SESSION_TASK).read_text(encoding='utf-8'))
        task['output_contract'] = {'format': 'json-exact-fields',
            'fields': [{'name': 'count', 'type': 'integer', 'required': True}],
            'rules': ['no extra keys; no duplicate keys; no markdown wrapper']}
        system = host.system_prompt_for(run.session.guarded.runtime.authority.contract, task)
        assert 'count' in system and 'integer' in system and 'no duplicate keys' in system
    finally:
        run.close()


def test_actual_reviewer_request_contains_public_contract_and_excludes_planner_reasoning_and_private_oracle(tmp_path):
    captured = []
    class Capture(ReviewerJudgment):
        def message(self, request):
            captured.append(request)
            return super().message(request)
    reasoning = 'SYNTHETIC_PLANNER_PRIVATE_REASONING_4567'
    run = ScriptedRun(tmp_path, plan=Capture(), review_trigger_policy='always-v1', transcripts={
        'planner': [{'content': reasoning, 'tool_calls': [
            {'id': 'synthetic-read', 'type': 'function',
             'function': {'name': 'read_file', 'arguments': json.dumps({'file_path': '/public.txt'})}}]},
            {'content': 'done', 'tool_calls': []}],
        'reviewer': [{'content': '{}', 'tool_calls': []}],
        'summarizer': [{'content': 'summary', 'tool_calls': []}],
        'child': [{'content': 'child', 'tool_calls': []}]})
    private = 'SYNTHETIC_PRIVATE_REFERENCE_987654'
    (resource_path(run.session.guarded.runtime.control_root, 'synthetic-grader-answer.json')).write_text(
        json.dumps({'expected': private}), encoding='utf-8')
    try:
        run.invoke()
        assert captured
        document = _request_document(captured[0])
        assert document['task']['public_output_contract'] == run.task['output_contract']
        assert document['task']['goal'] == run.task['goal']
        assert document['intent']['original'] == run.task['goal']
        actual = json.dumps(captured[0].messages, ensure_ascii=False)
        assert reasoning not in actual and private not in actual
        assert captured[0].role == 'reviewer'
    finally:
        run.close()


@pytest.mark.parametrize('checkpoint', [False, True])
def test_both_resume_modes_reject_prompt_drift_before_graph(checkpoint, tmp_path):
    run = ScriptedRun(tmp_path)
    try:
        run.session.prompt = 'synthetic original input'
        called = []
        run.session.graph = SimpleNamespace(invoke=lambda *a: called.append(1) or {})
        with pytest.raises(host.DeepAgentsHostError, match='replay prompt drift'):
            run.session._continue({'request_id': 'synthetic', 'ticket': 'synthetic'},
                prompt='different synthetic input', from_checkpoint=checkpoint)
        assert called == []
    finally:
        run.close()


def test_durable_state_binds_full_task_before_any_resume(tmp_path):
    run = ScriptedRun(tmp_path)
    try:
        runtime = run.session.guarded.runtime
        document = sessions.session_state_document(runtime, session_id='identity',
            config=run.session.host_config, directory=run.run_dir, prompt='synthetic input',
            algorithm=run.session.algorithm, workspace_root=run.session.workspace_root)
        assert document['task_binding']['spec_sha256']
        assert document['task_binding']['output_contract_sha256']
        assert document['task_binding']['canonical_prompt_sha256']
    finally:
        run.close()
