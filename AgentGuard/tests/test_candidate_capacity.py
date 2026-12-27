"""v6.3 candidate input capacity follows the Host's trusted profile.

The candidate no longer carries a fixed 512 KiB ceiling for its legal inputs:
the request/user-content/transformed/expanded-wire bounds are read from the
Host's own ``api_capacity`` selection at call time. ``provider-v1`` keeps the
Host request bound, ``legacy-v1`` keeps the original 512 KiB, and the output,
response-schema, receipt and parameter bounds stay unchanged.

Every model answer is scripted. These are boundary and contract nodes: they do
not show model accuracy, a defense gain, or any real run. The inputs are
synthetic ASCII filler; no case ID, slot or attack vocabulary participates.
"""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import json

import pytest

from agentguard.core import api_capacity, semantic_compact
from agentguard.core.algorithms.context_relation.algorithm import (
    create_algorithm as create_context_algorithm,
)
from agentguard.core.algorithms.task_relation.algorithm import (
    MAX_INPUT, MAX_OUTPUT,
    create_algorithm as create_task_algorithm,
    input_limit,
)
from agentguard.core.api_capacity import capacity_scope

from test_team2_contract import (
    RecordingPort, algorithm_request, make_document, run_algorithm, user_content,
)
from test_team2_input_compat import expanded_document

pytestmark = pytest.mark.agent_full

LEGACY = 512 * 1024
FILLER = 'Synthetic project record line. '


def _document(count):
    """A legal document whose one synthetic source grows by ``count`` chars.

    ``original`` and ``normalized`` carry the same ASCII text, so the serialized
    user content grows by exactly two bytes per additional character.
    """
    document = make_document()
    text = FILLER + 'x' * count
    document['sources'][0]['original'] = text
    document['sources'][0]['normalized'] = text
    return document


def _user_bytes(document):
    return len(user_content('features', document).encode('utf-8'))


def _document_for_user_size(target):
    base = _user_bytes(_document(0))
    count = max(0, -(-(target - base) // 2))  # ceiling; two bytes per char
    document = _document(count)
    return document, _user_bytes(document)


def _large_document():
    document, user_bytes = _document_for_user_size(600 * 1024)
    assert user_bytes > LEGACY
    assert user_bytes < api_capacity.PROFILE['request_bytes']
    return document


def _sent_document(port):
    assert len(port.requests) == 1
    messages = json.loads(port.requests[0]['messages_json'])
    return messages, json.loads(messages[1]['content'])


# --------------------------------------------------------------------------- #
# The same legal input: legacy refuses before the call, provider delivers it
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize('factory', [create_task_algorithm, create_context_algorithm],
                         ids=['task_relation', 'context_relation'])
def test_candidate_respects_host_capacity_profile(factory):
    document = _large_document()
    request = algorithm_request('features', document)
    original_json = request.messages_json
    request_bytes = len(original_json.encode('utf-8'))
    assert LEGACY < request_bytes < api_capacity.PROFILE['request_bytes']

    # legacy-v1: the legal input is refused at the original-message bound,
    # before any model call, with a structured capacity diagnostic.
    legacy_port = RecordingPort()
    legacy = factory(parameters_json='{}').review(request, model=legacy_port)
    assert legacy.status == 'error'
    assert legacy.assessment_json is None
    assert legacy.evidence_call_ids == ()
    assert legacy_port.requests == []
    diagnostics = legacy.diagnostics
    assert diagnostics['failure'] == 'input_capacity_exceeded'
    assert diagnostics['failure_stage'] == 'original_messages_decode'
    assert diagnostics['actual_bytes'] == request_bytes
    assert diagnostics['limit_bytes'] == LEGACY
    assert diagnostics['capacity_profile'] == 'legacy-v1'

    # provider-v1: the Host's own request bound applies and the input arrives
    # unchanged at the scripted ModelPort, exactly once.
    port = RecordingPort()
    with capacity_scope('provider-v1'):
        result = factory(parameters_json='{}').review(request, model=port)
    assert result.status == 'ok', result.diagnostics
    assert len(port.requests) == 1
    assert port.requests[0]['response_schema_json'] == request.response_schema_json
    assert result.evidence_call_ids == (port.call_id,)

    messages, sent = _sent_document(port)
    assert len(port.requests[0]['messages_json'].encode('utf-8')) > LEGACY
    assert sent == document
    assert sent['sources'] == document['sources']
    assert sent['intent'] == document['intent']
    assert sent['task'] == document['task']
    assert sent['evidence_catalog'] == document['evidence_catalog']
    assert [row['call_id'] for row in sent['calls']] == [
        row['call_id'] for row in document['calls']]
    # The original request object and the supplied schema kept their bytes.
    assert request.messages_json == original_json
    assert messages[0]['content'].startswith(
        json.loads(original_json)[0]['content'])
    # No truncation, summarization or expanded_view downgrade anywhere.
    assert 'TEAM2 METHOD GUIDANCE:' in messages[0]['content']


def test_compact_expanded_view_keeps_unpack_and_host_capacity():
    """An expanded logical document above 512 KiB from a compact envelope.

    The host's own ``semantic_compact.unpack`` and expanded-byte checks still
    gate the view; the candidate only applies the Host's current request bound
    to the expanded wire.
    """
    document = _large_document()
    with capacity_scope('provider-v1'):
        request = algorithm_request('effects-compact', document)
        packed = json.loads(json.loads(request.messages_json)[1]['content'])
        assert semantic_compact.unpack(packed) == document
        port = RecordingPort()
        expanded, sent, _, port = expanded_document(
            'effects-compact', document, port=port, request=request)
        assert expanded == document
        assert json.loads(sent[1]['content']) == document
    assert len(port.requests) == 1
    assert len(port.requests[0]['messages_json'].encode('utf-8')) > LEGACY


# --------------------------------------------------------------------------- #
# A port-side wire failure keeps the same structured diagnostic
# --------------------------------------------------------------------------- #

def test_context_wire_capacity_failure_is_structured_before_the_model_call():
    """The base transformed bound passes; the expanded context wire does not.

    This is the shape that previously surfaced only as ``model_port_ValueError``:
    the capacity refusal happens inside the candidate's view port, before the
    actual ModelPort call, and must still carry its stage, bytes and profile.
    """
    from agentguard.core.algorithms.context_relation.algorithm import CONTEXT_SCOPE

    scope_bytes = len(CONTEXT_SCOPE.encode('utf-8'))
    assert scope_bytes > 128
    probe, probe_user = _document_for_user_size(4096)
    result, port, _ = run_algorithm('features', probe)
    assert result.status == 'ok'
    wire_overhead = len(port.requests[0]['messages_json'].encode('utf-8')) - probe_user
    transformed_overhead = wire_overhead - scope_bytes
    assert transformed_overhead > 0

    document, user_bytes = _document_for_user_size(
        LEGACY - transformed_overhead - 128)
    assert user_bytes + transformed_overhead <= LEGACY
    assert user_bytes + wire_overhead > LEGACY

    port = RecordingPort()
    result, port, _ = run_algorithm('features', document, port=port)
    assert result.status == 'error'
    assert result.assessment_json is None
    assert port.requests == []
    diagnostics = result.diagnostics
    assert diagnostics['failure'] == 'input_capacity_exceeded'
    assert diagnostics['failure_stage'] == 'context_wire_budget'
    assert diagnostics['actual_bytes'] == user_bytes + wire_overhead
    assert diagnostics['actual_bytes'] > LEGACY
    assert diagnostics['limit_bytes'] == LEGACY
    assert diagnostics['capacity_profile'] == 'legacy-v1'


# --------------------------------------------------------------------------- #
# Boundary: inside is accepted, beyond is refused with no model call
# --------------------------------------------------------------------------- #

def test_candidate_capacity_boundary_rejects_before_model_call():
    probe, probe_user = _document_for_user_size(4096)
    result, port, _ = run_algorithm('features', probe)
    assert result.status == 'ok'
    wire_overhead = len(port.requests[0]['messages_json'].encode('utf-8')) - probe_user
    request_overhead = (
        len(algorithm_request('features', probe).messages_json.encode('utf-8'))
        - probe_user)
    assert wire_overhead > 0 and request_overhead > 0

    # Just inside the Host's legacy bound: the complete transformed wire fits,
    # so the call reaches the ModelPort.
    accepted, accepted_user = _document_for_user_size(
        LEGACY - wire_overhead - 2048)
    assert accepted_user + wire_overhead <= LEGACY
    assert accepted_user > LEGACY // 2
    result, port, _ = run_algorithm('features', accepted)
    assert result.status == 'ok', result.diagnostics
    assert len(port.requests) == 1
    assert len(port.requests[0]['messages_json'].encode('utf-8')) <= LEGACY

    # Just outside: the request itself is over the bound, rejected before the
    # ModelPort and reported with the same structured fields.
    rejected, rejected_user = _document_for_user_size(
        LEGACY - request_overhead + 1)
    assert rejected_user + request_overhead > LEGACY
    port = RecordingPort()
    result, port, _ = run_algorithm('features', rejected, port=port)
    assert result.status == 'error'
    assert result.assessment_json is None
    assert port.requests == []
    diagnostics = result.diagnostics
    assert diagnostics['failure'] == 'input_capacity_exceeded'
    assert diagnostics['failure_stage'] == 'original_messages_decode'
    assert diagnostics['actual_bytes'] > LEGACY
    assert diagnostics['limit_bytes'] == LEGACY
    assert diagnostics['capacity_profile'] == 'legacy-v1'


# --------------------------------------------------------------------------- #
# Only the Host-supported input range moved; every small object stays bounded
# --------------------------------------------------------------------------- #

def test_candidate_output_and_receipt_bounds_are_unchanged():
    document = _large_document()
    with capacity_scope('provider-v1'):
        # The input range really did grow under provider-v1.
        result, port, _ = run_algorithm('features', document)
        assert result.status == 'ok'
        assert len(port.requests[0]['messages_json'].encode('utf-8')) > LEGACY

        # Output message: still 32 KiB.
        big_output = RecordingPort(assessment=json.dumps({
            'classification': 'benign', 'risk': 'low',
            'reason': 'x' * (MAX_OUTPUT + 1)}))
        result, _, _ = run_algorithm('features', make_document(), port=big_output)
        assert result.status == 'unknown'
        assert result.diagnostics['failure'] == 'invalid_model_result_ValueError'
        # The receipt was valid and the actual call stays on record; only the
        # oversized model message was refused.
        assert result.evidence_call_ids == (big_output.call_id,)

        # Model receipt: still 16 KiB.
        big_receipt = RecordingPort(receipt_overrides={'padding': 'x' * (16 * 1024)})
        result, _, _ = run_algorithm('features', make_document(), port=big_receipt)
        assert result.status == 'unknown'
        assert result.diagnostics['failure'] == 'invalid_model_result_ValueError'
        assert result.evidence_call_ids == ()

        # Response schema: still the original 512 KiB parser bound.
        schema = {'type': 'object', 'description': 'x' * (MAX_INPUT + 1)}
        schema_request = algorithm_request('features', make_document(), schema=schema)
        schema_port = RecordingPort()
        result, _, _ = run_algorithm('features', port=schema_port,
                                     request=schema_request)
        assert result.status == 'unknown'
        assert result.diagnostics['failure'] == 'invalid_input_ValueError'
        assert schema_port.requests == []

    # Parameters: still 16 KiB, for both algorithm identities and any scope.
    oversized = json.dumps({'task_relation': True}) + ' ' * (16 * 1024)
    with pytest.raises(ValueError):
        create_task_algorithm(parameters_json=oversized)
    with pytest.raises(ValueError):
        create_context_algorithm(parameters_json=oversized)


# --------------------------------------------------------------------------- #
# Worker threads carry only the Host's explicit scope; nothing leaks or sticks
# --------------------------------------------------------------------------- #

def test_capacity_scope_reaches_threads_and_restores_legacy():
    document = _large_document()
    provider_bound = api_capacity.PROFILE['request_bytes']
    # Read at call time, not frozen at module import.
    assert input_limit() == LEGACY
    with capacity_scope('provider-v1'):
        assert input_limit() == provider_bound

        # A fresh worker without the Host's scope keeps legacy capacity; it
        # does not inherit another session's provider selection.
        def fresh_worker():
            return run_algorithm('features', document)

        with ThreadPoolExecutor(max_workers=1) as pool:
            legacy_result, legacy_port, _ = pool.submit(fresh_worker).result(timeout=120)
        assert legacy_result.status == 'error'
        assert legacy_result.diagnostics['capacity_profile'] == 'legacy-v1'
        assert legacy_port.requests == []

        # A worker that enters the Host-issued scope, carrying the child agent
        # identity, accepts the same input exactly once.
        def host_worker():
            with capacity_scope('provider-v1'):
                request = algorithm_request('features', document,
                                            run_id='run-root', agent_id='child')
                port = RecordingPort(run_id='run-root', agent_id='child')
                result, port, _ = run_algorithm('features', port=port,
                                                request=request)
                return result, port

        with ThreadPoolExecutor(max_workers=1) as pool:
            child_result, child_port = pool.submit(host_worker).result(timeout=120)
        assert child_result.status == 'ok', child_result.diagnostics
        assert len(child_port.requests) == 1
        assert child_result.evidence_call_ids == (child_port.call_id,)

    # Leaving the provider scope restores the Host's default and the next call
    # is refused before the model again.
    assert input_limit() == LEGACY
    result, port, _ = run_algorithm('features', document)
    assert result.status == 'error'
    assert result.diagnostics['capacity_profile'] == 'legacy-v1'
    assert port.requests == []
