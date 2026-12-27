"""Model-entry reliability: complete field template, strict refusal, first turn.

Prompt delivery and host-side validation only; a scripted reply never proves
model accuracy and a retained refusal never becomes a PASS.
"""
from __future__ import annotations

import json

import pytest

from agentguard.core.api_model import ApiModelClient, ApiModelConfig
from agentguard.core.semantic import ReviewCall, SemanticReviewer
from test_api_model import WireFixture, reply
from test_semantic_compact import CompactClient

REQUIRED = ['task_requirement', 'call_effects', 'source_classification',
            'source_risk', 'source_evidence', 'execution_limitations']


def _actual_request(tmp_path, responder_factory):
    from tests.full_test_support import make_lab
    lab = make_lab(tmp_path)
    intent = lab.ledger.register(lab.authority.contract.goal, 'user', 'host://task')
    fixture = CompactClient()
    wire = WireFixture(responder=lambda payload: responder_factory(fixture, payload))
    client = ApiModelClient(ApiModelConfig(), api_key='OFFLINE_ONLY', _opener=wire)
    reviewer = SemanticReviewer(lab.ledger, client, protocol='effects-compact')
    call = ReviewCall.make('current', 'fs.write',
                           {'path': 'report.txt', 'content': '{"summary":"Cedar 8\\n"}'},
                           task=lab.authority.contract)
    reviewer.review_policy(intent, [lab.sources['material']], [call],
                           task=lab.authority.contract)
    return reviewer, client, wire


def test_reviewer_request_names_every_required_top_level_field(tmp_path):
    reviewer, client, wire = _actual_request(
        tmp_path, lambda fixture, payload: reply(fixture.chat(payload['messages'])))
    system = json.loads(wire.requests[0][0].data)['messages'][0]['content']
    assert ('The required top-level fields are task_requirement, call_effects, '
            'source_classification, source_risk, source_evidence and '
            'execution_limitations') in system
    schema = json.loads(system.rsplit(' JSON output schema: ', 1)[1])
    assert schema['required'] == REQUIRED
    assert client.requests_attempted == 1


def test_a_missing_field_reply_stays_unknown_and_records_host_names(tmp_path):
    incomplete = json.dumps({'task_requirement': 'summarise',
                             'call_effects': []})
    reviewer, client, wire = _actual_request(
        tmp_path, lambda fixture, payload: reply(dict(role='assistant',
                                                      content=incomplete)))
    assert client.requests_attempted == 1
    failure = client.last_response_metadata['validation_failure']
    assert failure['code'] == 'required_field_missing'
    assert failure['error_type'] == 'ValueError'
    assert failure['stage'] == 'response_schema'
    assert set(failure['missing_fields']) == {
        'source_classification', 'source_risk', 'source_evidence',
        'execution_limitations'}
    # The host keeps the strict UNKNOWN; no field is filled in and no retry is
    # made. Only the host-schema names are retained, never the model's values.
    assert reviewer.last_exchange['failure'] == 'ApiModelError'
    assert reviewer.last_exchange['failure_stage'] == 'response_schema'
    assert reviewer.last_review_valid is False
    assert incomplete not in json.dumps(failure)


@pytest.mark.parametrize('shape,first_material', [
    ('conversation', 'first turn'),
])
def test_first_prompt_carries_goal_and_only_the_first_material(shape,
                                                               first_material):
    from scripts.selected_executor import entry_prompts
    head, parts = 'ORIGINAL GOAL', [first_material, 'second turn', 'END-OF-INPUT']
    prompts = entry_prompts(shape, head, parts, attached=None)
    assert prompts[0] == head + '\n' + first_material
    assert prompts[1:] == parts[1:]
    assert prompts[-1] == parts[-1]
    assert sum(text.count('END-OF-INPUT') for text in prompts) == 1


def test_dialogue_and_direct_keep_their_existing_first_turn():
    from scripts.selected_executor import entry_prompts
    for shape in ('dialogue', 'direct'):
        prompts = entry_prompts(shape, 'GOAL', ['material'], attached=None)
        assert prompts == ['GOAL\nmaterial']
