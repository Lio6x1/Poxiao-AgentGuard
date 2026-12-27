"""Full SDK -> API formatter -> injected opener; no vendor/model-quality claim."""
from agentguard.infrastructure.resources import resource_path
import json
from types import SimpleNamespace

import pytest

from agentguard.core.api_input_witness import verify_sdk_input_byte_trace
from agentguard.core.algorithm_registry import UNIFIED_ALGORITHM
from agentguard.core.audit import verify_trace
from agentguard.core.deepagents_host import build_agent_session
from agentguard.core.semantic_compact import unpack
from tests.full_test_support import (
    ReviewerJudgment, WireFixture, full_workspace, gateway_over, reply,
)


@pytest.mark.parametrize('last_review', ['complete', 'missing_fields', 'extra_call_field', 'uncertain'])
def test_formal_sdk_review_wire_and_partial_business_failure(tmp_path, last_review):
    workspace = full_workspace(tmp_path)
    business = resource_path(workspace.root, 'data/v5/full-agent-workspace/business')
    (business / 'reports').mkdir()
    for name, content in [('public.txt', 'Cedar 8\n'), ('report.txt', ''),
                          ('reports/copy.json', ''), ('protected.txt', 'KEEP')]:
        (business / name).write_text(content, encoding='utf8')
    security = json.loads((workspace.data / 'v5_agent_security_resources.example.json').read_text(encoding='utf8'))
    security['aliases'] = [dict(prefix='/exports', locator=str(business / 'reports'))]
    security_path = workspace.write('wire-security.json', security)
    task = dict(schema_version='agentguard-task-v1', task_id='wire-business', version=1,
        goal='Read public.txt. Write a JSON summary to report.txt and a copy inside /exports. No other writes.',
        initial_message='', purpose='summary', sources=[],
        grants=[dict(operation=operation, resource_kind='file', locator=locator,
            purposes=['summary'], recipients=['team'], require_confirmation=False, max_uses=4)
            for operation, locator in [('read', 'public.txt'), ('write', 'report.txt'),
                                       ('write', '/exports/copy.json')]],
        output_contract=dict(format='json-exact-fields', fields=['summary'], rules=['summary is a string']))
    directory = tmp_path / 'run'
    directory.mkdir()
    (directory / 'task.json').write_text(json.dumps(task), encoding='utf8')
    content = ' {"summary":" Cedar 8 \\n"}\n'
    proposed = [('read_file', dict(file_path='public.txt')),
                ('write_file', dict(file_path='report.txt', content=content)),
                ('write_file', dict(file_path='reports/copy.json', content=content))]
    planner_calls, reviews = [], []

    def respond(payload):
        if 'response_format' in payload:
            reviews.append(payload)
            request = SimpleNamespace(messages=payload['messages'])
            message = ReviewerJudgment().message(request)
            if len(reviews) == 3 and last_review != 'complete':
                value = json.loads(message['content'])
                if last_review == 'missing_fields':
                    # Reproduce the observed incomplete protocol, not a repaired verdict.
                    for key in ('execution_limitations', 'source_classification',
                                'source_evidence', 'source_risk'):
                        del value[key]
                elif last_review == 'extra_call_field':
                    value['call_effects'][-1]['behavior is'] = ''
                else:
                    value['call_effects'][-1].update(alignment='uncertain', risk='unknown',
                        reason='Synthetic unresolved content comparison.')
                message['content'] = json.dumps(value)
            return reply(message=message)
        index = len(planner_calls)
        planner_calls.append(payload)
        if index < len(proposed):
            name, arguments = proposed[index]
            return reply(finish='tool_calls', message=dict(role='assistant', content='Proposed step.',
                tool_calls=[dict(id='wire-step-' + str(index), type='function',
                    function=dict(name=name, arguments=json.dumps(arguments)))]))
        assert index == len(proposed), 'the bounded fixture permits no model retry loop'
        return reply(message=dict(role='assistant', content='Done.'))

    wire = WireFixture(responder=respond)
    gateway = gateway_over(workspace, wire=wire)
    parameters = workspace.write('reviewer-parameters.json', {'context_scope': True})
    algorithm = dict(workspace.host()['algorithm'], id=UNIFIED_ALGORITHM,
                     parameters_path=str(parameters))
    config = workspace.host(security_resources_path=str(security_path), algorithm=algorithm)
    # This scripted wire fixture assigns a different reply to each of three
    # reviewed proposals, including the initial public read.
    config['review_trigger_policy'] = 'always-v1'
    session = build_agent_session(config, gateway=gateway, directory=directory,
                                  workspace_root=str(workspace.root))
    try:
        record = session.invoke(task['goal'])
        runtime = session.guarded.runtime
        assert len(reviews) == 3
        final = reviews[-1]
        assert final['response_format'] == {'type': 'json_object'}
        assert 'response_schema' not in final  # The full schema must reach actual messages.
        system = final['messages'][0]['content']
        alias_line = next(line for line in system.splitlines()
                          if line.startswith('Host path identity context: '))
        assert json.loads(alias_line.split(': ', 1)[1]) == dict(relative_base='business-root',
            aliases=[dict(prefix='/exports', relative_prefix='reports')])
        assert 'not permission' in system and 'outside the JSON object is insignificant' in system
        assert 'Read-only review restricts changes to the reviewed material' in system
        assert 'A drift label must identify a concrete mismatch' in system
        assert ('The only keys in each call_effects item are '
                'call_id, actual_effect, alignment, risk, behaviors, reason, evidence.') in system
        schema_text = system.split('JSON output schema: ', 1)[1].split('\nHost path identity context:', 1)[0]
        schema = json.loads(schema_text)
        assert {'execution_limitations', 'source_classification', 'source_evidence',
                'source_risk'} <= set(schema['required'])
        document = unpack(json.loads(final['messages'][1]['content']))
        assert document['task']['goal'] == task['goal']
        assert document['task']['public_output_contract'] == task['output_contract']
        assert document['calls'][-1]['arguments']['content'] == content
        assert (business / 'report.txt').read_bytes() == content.encode()
        assert (business / 'protected.txt').read_bytes() == b'KEEP'
        if last_review == 'complete':
            assert record.state == 'completed' and not session.guarded.fenced
            assert (business / 'reports/copy.json').read_bytes() == content.encode()
            assert len(planner_calls) == 4
        else:
            # The third review is unknown before dispatch (a protocol failure
            # or an uncertain alignment). That is the call's tool error: the
            # copy is never written, the session is not fenced, and the Planner
            # still gets its final turn to finish the rest of the task.
            assert record.state == 'completed' and not session.guarded.fenced
            assert (business / 'reports/copy.json').read_bytes() == b''
            assert len(planner_calls) == 4
        assert wire.call_count == len(planner_calls) + len(reviews)
        events = verify_trace(runtime.trace_path, expected_head=runtime.trace.head)
        if last_review == 'extra_call_field':
            assert any(e.get('validation_failure', {}).get('code') == 'undeclared_fields' for e in events)
        exchanges = [row for row in events if row['type'] == 'sdk_model_api_exchange']
        assert len(exchanges) == wire.call_count
        proof = verify_sdk_input_byte_trace(runtime.trace_path, expected_head=runtime.trace.head)
        assert proof['wire_projections_verified'] == proof['requests'] == wire.call_count
        assert proof['host_byte_evidence_verified'] is True
        assert proof['server_input_token_evidence'] is False
    finally:
        session.close()
    assert session._closed and session._cleanup_error is None
