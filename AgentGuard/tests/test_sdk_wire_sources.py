"""Exact final fields and conservative dependencies, never provider token proof."""
import json
from dataclasses import replace
from unittest.mock import patch

import pytest

from agentguard.core.audit import verify_trace
from agentguard.core.api_input_witness import load_api_input_witness
from tests.full_test_support import ScriptedRun, ReviewerJudgment, WireFixture, gateway_over

pytestmark = pytest.mark.agent_full


def test_every_sdk_role_call_has_an_immutable_final_field_witness(tmp_path):
    run = ScriptedRun(tmp_path, plan=ReviewerJudgment(), review_trigger_policy='always-v1')
    try:
        run.invoke()
        runtime = run.guarded.runtime
        events = verify_trace(runtime.trace_path, expected_head=runtime.trace.head)
        calls = [row for row in events if row['type'] == 'sdk_model_input']
        receipts = run.gateway.records()
        assert calls and {row['call_id'] for row in calls} == {record.receipt['call_id'] for record in receipts}
        assert {'planner', 'reviewer'} <= {row['role'] for row in calls}
        manifests = {row['event_id']: row for row in events if row['type'] == 'api_input_witness'}
        for call in calls:
            witness = load_api_input_witness(events, manifests[call['input_witness_event_id']])
            assert witness['bindings']
            assert call['record_owner'] == 'team'
            assert call['server_input_token_evidence'] is False
            assert call['dependency_scope'] == 'conservative host dependency set; not causal token attribution'
            assert {row['source_id']: row['sha256'] for row in witness['source_anchors']}
            business_ids = {source.source_id for source in runtime.authority.ledger.records()}
            for row in witness['source_anchors']:
                if row['source_id'] in business_ids:
                    assert row['sha256'] == runtime.authority.ledger.get(row['source_id']).sha256
                else:
                    assert row['uri'].startswith('host://model-input/') and row['kind'] == 'derived'
                    assert row['parent_ids']
            actual = json.loads(next(row for row in run.session.models[0].facade.witness()
                                      if row['call_id'] == call['call_id'])['messages_json']) if call['role'] == 'planner' else None
            if actual is not None:
                assert witness['request']['messages'] == actual
    finally:
        run.close()


def test_input_attribution_failure_prevents_adapter_send_and_seals_error(tmp_path):
    run = ScriptedRun(tmp_path)
    try:
        model = run.session.models[0]
        adapter = run.gateway.adapter_for('planner')
        with patch.object(model.facade._input_observer, 'before', side_effect=ValueError('synthetic missing span')):
            with patch.object(adapter, 'invoke', wraps=adapter.invoke) as invoke:
                with pytest.raises(Exception):
                    model.facade.chat([{'role': 'user', 'content': 'synthetic input'}])
                invoke.assert_not_called()
        receipt = model.facade.receipts()[-1]
        assert receipt['status'] == 'error' and receipt['send_state'] == 'not_sent'
        assert receipt['error_type'] == 'ValueError'
    finally:
        run.close()


def test_actual_formatter_projection_and_pre_send_failure_do_not_borrow_previous_exchange(tmp_path):
    from agentguard.core.deepagents_input import HostInputObserver
    run = ScriptedRun(tmp_path)
    wire = WireFixture()
    try:
        gateway = gateway_over(run.workspace, wire=wire)
        facade = gateway.facade('planner', agent_id=run.guarded.runtime.authority.contract.agent_id,
                                run_id=run.session.components.run_id)
        facade._input_observer = HostInputObserver(run.guarded.runtime, facade.identity)
        facade.chat([{'role': 'user', 'content': 'synthetic final field 🙂'}])
        assert wire.call_count == 1
        runtime = run.guarded.runtime
        events = verify_trace(runtime.trace_path, expected_head=runtime.trace.head)
        exchange = next(row for row in events if row['type'] == 'sdk_model_api_exchange')
        assert exchange['wire_projection_verified'] is True
        assert exchange['server_input_token_evidence'] is False
        with patch.object(facade._input_observer, 'before', side_effect=ValueError('synthetic missing span')):
            with pytest.raises(Exception):
                facade.chat([{'role': 'user', 'content': 'second synthetic input'}])
        assert wire.call_count == 1
        assert facade.last_api_exchange is None
        assert facade.receipts()[-1]['send_state'] == 'not_sent'
        assert len(gateway.records()) == 2
    finally:
        run.close()


def test_changed_parent_snapshot_is_refused_before_model_call(tmp_path):
    run = ScriptedRun(tmp_path)
    try:
        runtime = run.guarded.runtime
        source = runtime.intent_source
        runtime.authority.ledger._records[source.source_id] = replace(source, text='synthetic altered content')
        adapter = run.gateway.adapter_for('planner')
        with patch.object(adapter, 'invoke', wraps=adapter.invoke) as invoke:
            with pytest.raises(Exception):
                run.session.models[0].facade.chat([{'role': 'user', 'content': 'synthetic input'}])
            invoke.assert_not_called()
    finally:
        run.close()


def test_unrelated_full_business_ledger_does_not_exhaust_field_audit(tmp_path):
    run = ScriptedRun(tmp_path)
    try:
        ledger = run.guarded.runtime.authority.ledger
        while len(ledger.records()) < 1024:
            ledger.register('synthetic unrelated record', 'document', 'fixture://unheld')
        before = ledger.export_snapshot()
        run.session.models[0].facade.chat([{'role': 'user', 'content': 'bounded final field'}])
        assert ledger.export_snapshot() == before
        assert run.session.models[0].facade.receipts()[-1]['status'] == 'ok'
    finally:
        run.close()


def test_independent_sdk_byte_verifier_recomputes_wire_and_rejects_missing_fields(tmp_path):
    from agentguard.core import api_input_witness as witness_module
    from agentguard.core.deepagents_input import HostInputObserver
    run = ScriptedRun(tmp_path)
    try:
        wire = WireFixture()
        gateway = gateway_over(run.workspace, wire=wire)
        runtime = run.guarded.runtime
        facade = gateway.facade('planner', agent_id=runtime.authority.contract.agent_id,
                                run_id=run.session.components.run_id)
        facade._input_observer = HostInputObserver(runtime, facade.identity)
        facade.chat([{'role': 'user', 'content': 'synthetic exact bytes 🙂'}])
        result = witness_module.verify_sdk_input_byte_trace(runtime.trace_path, expected_head=runtime.trace.head)
        assert result['wire_projections_verified'] == result['requests'] == 1
        assert result['host_byte_evidence_verified'] is True
        assert result['server_input_token_evidence'] is False
        # Keep the genuine trace/head and corrupt only the independently loaded
        # witness in this decoder fault injection; do not trust host booleans.
        original = witness_module.load_api_input_witness

        def incomplete(events, manifest):
            body = original(events, manifest)
            body['bindings'] = []
            return body

        with patch.object(witness_module, 'load_api_input_witness', side_effect=incomplete):
            with pytest.raises(ValueError):
                witness_module.verify_sdk_input_byte_trace(runtime.trace_path, expected_head=runtime.trace.head)
        runtime._event('sdk_model_input_start', parents=runtime._parents((runtime.intent_source.source_id,)),
            call_id='synthetic-unsent', role=facade.identity.role, run_id=facade.identity.run_id,
            dependency_ids=[runtime.intent_source.source_id], record_owner='team')
        incomplete = witness_module.verify_sdk_input_byte_trace(runtime.trace_path, expected_head=runtime.trace.head)
        assert incomplete['missing_field_witnesses'] == 1
        assert incomplete['host_byte_evidence_verified'] is False
    finally:
        run.close()


def test_sdk_byte_verifier_does_not_count_scripted_outcomes_as_wire(tmp_path):
    from agentguard.core.api_input_witness import verify_sdk_input_byte_trace
    run = ScriptedRun(tmp_path)
    try:
        run.session.models[0].facade.chat([{'role': 'user', 'content': 'synthetic input'}])
        runtime = run.guarded.runtime
        result = verify_sdk_input_byte_trace(runtime.trace_path, expected_head=runtime.trace.head)
        assert result['requests'] == result['wire_projections_verified'] == 0
        assert result['prepared_without_exchange'] == 1
        assert result['host_byte_evidence_verified'] is False
    finally:
        run.close()


@pytest.mark.parametrize('encoding_works', [True, False])
def test_sdk_observes_reference_tokens_for_the_exact_exchange(tmp_path, encoding_works):
    from agentguard.core.api_input_witness import _body_bindings
    from agentguard.core.api_tokens import (
        OfflineTokenizer, TokenizerIdentity, load_api_input_evidence, recompute_api_input_evidence,
    )
    from agentguard.core.deepagents_input import HostInputObserver

    def encode(text):
        return [{'id': value, 'piece': [value]} for value in text.encode('utf-8')] if encoding_works else []

    tokenizer = OfflineTokenizer(TokenizerIdentity('fixture/utf8', '1', 'a' * 64), encode)
    run = ScriptedRun(tmp_path)
    try:
        wire = WireFixture()
        runtime = run.guarded.runtime
        gateway = gateway_over(run.workspace, wire=wire)
        facade = gateway.facade('planner', agent_id=runtime.authority.contract.agent_id,
                                run_id=run.session.components.run_id)
        facade._input_observer = HostInputObserver(runtime, facade.identity, reference_tokenizer=tokenizer)
        before = runtime.authority.ledger.export_snapshot()
        facade.chat([{'role': 'user', 'content': '已确认 🙂'}])
        assert wire.call_count == 1
        assert facade.receipts()[-1]['status'] == 'ok'
        assert runtime.authority.ledger.export_snapshot() == before
        events = verify_trace(runtime.trace_path, expected_head=runtime.trace.head)
        exchange = next(row for row in events if row['type'] == 'sdk_model_api_exchange')
        if not encoding_works:
            gap = next(row for row in events if row['type'] == 'sdk_api_input_token_gap')
            assert gap['parents'] == [exchange['event_id']]
            assert gap['call_id'] == exchange['call_id']
            assert not any(row['type'] == 'api_input_tokens' for row in events)
            return
        witness_event = next(row for row in events if row['event_id'] == exchange['input_witness_event_id'])
        witness = load_api_input_witness(events, witness_event)
        manifest = next(row for row in events if row['type'] == 'api_input_tokens')
        assert manifest['initial_parents'] == [exchange['event_id']]
        persisted = load_api_input_evidence(events, manifest)
        recomputed = recompute_api_input_evidence(persisted,
            source_anchors=witness['source_anchors'],
            expected_request_sha256=exchange['exchange']['request_sha256'],
            expected_bindings=_body_bindings(witness), tokenizer=tokenizer)
        assert recomputed.as_dict() == persisted
        path = ('messages', 0, 'content')
        origins = recomputed.token_origins(path, 0)
        assert origins[0]['source_id']
        assert persisted['server_input_token_evidence'] is False
    finally:
        run.close()


@pytest.mark.parametrize('fault', ['missing_dependencies', 'duplicate_dependencies', 'mismatched_dependencies', 'detached_witness'])
def test_byte_verifier_rejects_authenticated_but_inconsistent_dependencies(tmp_path, fault):
    from agentguard.core import api_input_witness as witness_module
    from agentguard.core.deepagents_input import HostInputObserver
    run = ScriptedRun(tmp_path)
    try:
        runtime = run.guarded.runtime
        source = runtime.authority.ledger.register('synthetic dependency', 'document', 'fixture://dependency')
        runtime.add_source(source.source_id)
        gateway = gateway_over(run.workspace, wire=WireFixture())
        facade = gateway.facade('planner', agent_id=runtime.authority.contract.agent_id,
                                run_id=run.session.components.run_id)
        observer = HostInputObserver(runtime, facade.identity)
        original = observer._append

        def inconsistent(kind, *, parents=(), **values):
            if kind == 'sdk_model_input_start':
                if fault == 'missing_dependencies':
                    values['dependency_ids'] = []
                elif fault == 'duplicate_dependencies':
                    values['dependency_ids'] *= 2
                elif fault == 'mismatched_dependencies':
                    values['dependency_ids'] = values['dependency_ids'][:1]
            if fault == 'detached_witness' and kind == 'api_input_witness_chunk' and values['index'] == 0:
                # The caller still descends from start, but the witness begins
                # at its parent, so ancestry alone cannot prove direct binding.
                start = verify_trace(runtime.trace_path, expected_head=runtime.trace.head)[-1]
                parents = tuple(start['parents'])
            if fault == 'detached_witness' and kind == 'api_input_witness':
                starts = [row for row in verify_trace(runtime.trace_path, expected_head=runtime.trace.head)
                          if row['type'] == 'sdk_model_input_start']
                values['initial_parents'] = starts[-1]['parents']
            if fault == 'detached_witness' and kind == 'sdk_model_input':
                starts = [row for row in verify_trace(runtime.trace_path, expected_head=runtime.trace.head)
                          if row['type'] == 'sdk_model_input_start']
                parents = (*parents, starts[-1]['event_id'])
            return original(kind, parents=parents, **values)

        observer._append = inconsistent
        facade._input_observer = observer
        facade.chat([{'role': 'user', 'content': 'synthetic exact final bytes'}])
        with pytest.raises(ValueError):
            witness_module.verify_sdk_input_byte_trace(runtime.trace_path, expected_head=runtime.trace.head)
    finally:
        run.close()
