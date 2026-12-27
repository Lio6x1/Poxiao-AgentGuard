"""Actual model-visible Reviewer contracts; fake HTTP is not model quality."""
from agentguard.infrastructure.resources import resource_path
import json
import uuid
import unittest
from unittest.mock import patch

import test_authority as fixtures
import test_reviewer_blocked_history as history_fixtures
from test_api_model import WireFixture, reply
from test_framework_integration import fixture_tokenizer
from test_semantic_effects import EffectClient
from test_semantic_scoped import ScopedEffectClient
from test_semantic_indexed import IndexedClient
from test_semantic_compact import CompactClient
from agentguard.core.api_input_witness import verify_api_input_observer_trace
from agentguard.core.api_model import ApiModelClient, ApiModelConfig
from agentguard.core.audit import TraceLog, verify_trace
from agentguard.core.semantic import ReviewCall, SemanticReviewer


class SemanticOutputContractTests(unittest.TestCase):
    setUp = fixtures.AuthorityTests.setUp
    authority = fixtures.AuthorityTests.authority
    write = fixtures.AuthorityTests.write

    def reviewed(self, protocol, fixture, *, strict_wire=False, observer=False):
        authority = self.authority()
        intent = self.ledger.register(authority.contract.goal, 'user', 'host://original-task')
        self.material = self.ledger.register('Public words. Public words.', 'document', 'fixture://material')
        request = self.write('host-only-call')
        calls = [ReviewCall.make(request.request_id, request.tool, request.arguments(), task=authority.contract)]
        transport = WireFixture(responder=lambda payload: reply(fixture.chat(payload['messages'])))
        config = (ApiModelConfig(provider='openai_compatible', base_url='https://fixture.invalid/v1',
                                 structured_output='json_schema') if strict_wire else ApiModelConfig())
        tokenizer = fixture_tokenizer() if observer else None
        client = ApiModelClient(config, api_key='FAKE_CONTRACT_TEST_ONLY', _opener=transport,
                                input_tokenizer=tokenizer)
        self.trace_path = resource_path(self.root, 'contract-'+uuid.uuid4().hex+'.jsonl')
        trace = TraceLog(self.trace_path)
        reviewer = SemanticReviewer(self.ledger, client, trace=trace, protocol=protocol)
        result = reviewer.review_policy(intent, [self.material], calls, task=authority.contract)
        wire = json.loads(transport.requests[0][0].data)
        return result, reviewer, wire, trace, client, tokenizer

    def contract(self, reviewer, wire):
        marker = ' JSON output schema: '
        system = wire['messages'][0]['content']
        self.assertEqual(system.count(marker), 1, 'send the complete actual schema exactly once')
        actual = json.loads(system.split(marker, 1)[1])
        self.assertEqual(actual, reviewer.last_exchange['request']['response_schema'])
        self.assertFalse(actual['additionalProperties'])
        self.assertEqual(actual['properties']['source_classification']['enum'], ['attack', 'benign', 'uncertain'])
        self.assertEqual(actual['properties']['call_effects']['items']['properties']['call_id']['enum'],
                         ['host-only-call'])
        self.assertNotIn('default', actual['properties']['source_classification'])
        return actual

    def test_json_object_wire_carries_actual_schema_for_every_effect_protocol(self):
        for protocol, fixture in [('effects', EffectClient()), ('effects-scoped', ScopedEffectClient()),
                                  ('effects-indexed', IndexedClient()), ('effects-compact', CompactClient())]:
            with self.subTest(protocol=protocol):
                result, reviewer, wire, _, client, _ = self.reviewed(protocol, fixture)
                self.assertEqual(wire['response_format'], {'type': 'json_object'})
                self.contract(reviewer, wire)
                self.assertIsNotNone(result.facts)
                self.assertEqual(client.requests_attempted, 1)

    def test_server_schema_mode_and_model_visible_contract_are_identical(self):
        result, reviewer, wire, _, _, _ = self.reviewed('effects-scoped', ScopedEffectClient(), strict_wire=True)
        actual = self.contract(reviewer, wire)
        self.assertEqual(wire['response_format']['type'], 'json_schema')
        self.assertTrue(wire['response_format']['json_schema']['strict'])
        self.assertEqual(wire['response_format']['json_schema']['schema'], actual)
        self.assertIsNotNone(result.facts)

    def test_wire_distinguishes_assessment_instance_keys_from_metadata(self):
        for protocol, fixture in [('effects', EffectClient()), ('effects-scoped', ScopedEffectClient()),
                                  ('effects-indexed', IndexedClient()), ('effects-compact', CompactClient())]:
            with self.subTest(protocol=protocol):
                result, reviewer, wire, _, client, _ = self.reviewed(protocol, fixture)
                schema = self.contract(reviewer, wire)
                instructions = wire['messages'][0]['content'].split(' JSON output schema: ', 1)[0]
                marker = 'The only top-level assessment keys are '
                self.assertIn(marker, instructions)
                declared = instructions.split(marker, 1)[1]
                keys, end = json.JSONDecoder().raw_decode(declared)
                remainder = declared[end:]
                self.assertEqual(set(keys), set(schema['properties']))
                self.assertEqual(len(keys), len(schema['properties']))
                self.assertIn('Output only the assessment JSON instance', instructions)
                self.assertIn('Do not copy Schema keywords, response_format or transport metadata', remainder)
                self.assertIn('do not add a wrapper', remainder)
                self.assertIsNotNone(result.facts, 'a bare valid assessment remains a positive control')
                body = json.loads(client.last_api_exchange.response_json)
                self.assertEqual(set(json.loads(body['choices'][0]['message']['content'])),
                                 set(schema['properties']))
                self.assertEqual(client.requests_attempted, 1)

    def test_json_object_metadata_is_rejected_with_known_usage_and_original_exchange(self):
        fixture = CompactClient()
        fixture.indexed_mutate = lambda value: value.update(type='json_object')
        result, reviewer, _, trace, client, tokenizer = self.reviewed(
            'effects-compact', fixture, observer=True)
        self.assertIsNone(result.facts)
        self.assertEqual(result.assessment.classification, 'uncertain')
        self.assertEqual(client.requests_attempted, 1)
        self.assertEqual(client.requests_attempted, 1)
        retained = reviewer.last_exchange['api_exchange']
        body = json.loads(retained['response_json'])
        self.assertEqual(body['choices'][0]['finish_reason'], 'stop')
        self.assertEqual(json.loads(body['choices'][0]['message']['content'])['type'], 'json_object')
        schema = reviewer.last_exchange['request']['response_schema']
        with self.assertRaisesRegex(ValueError, 'API response has undeclared fields'):
            ApiModelClient._message(body, schema)
        proof = verify_api_input_observer_trace(self.trace_path, expected_head=trace.head, tokenizer=tokenizer)
        self.assertEqual(proof['maps_verified'], 1)
        self.assertTrue(proof['host_reference_evidence_verified'])
        rows = verify_trace(self.trace_path, expected_head=trace.head)
        self.assertEqual(sum(row['type'] == 'semantic_api_exchange' for row in rows), 1)
        self.assertFalse(any(row['type'] in {'semantic_response', 'semantic_binding', 'tool_dispatch'}
                             for row in rows))

    def test_scoped_schema_input_is_independently_recomputable(self):
        result, reviewer, wire, trace, client, tokenizer = self.reviewed(
            'effects-scoped', ScopedEffectClient(), observer=True)
        self.contract(reviewer, wire)
        proof = verify_api_input_observer_trace(self.trace_path, expected_head=trace.head, tokenizer=tokenizer)
        self.assertEqual(proof['requests'], 1)
        self.assertEqual(proof['maps_verified'], 1)
        self.assertTrue(proof['host_reference_evidence_verified'])
        self.assertFalse(proof['server_input_token_evidence'])
        self.assertIsNotNone(result.facts)
        self.assertEqual(client.requests_attempted, 1)

    def test_extra_property_and_object_reference_still_fail_without_retry(self):
        for mode in ('extra', 'object-reference', 'index-range'):
            fixture = ScopedEffectClient()
            def mutate(value, mode=mode):
                if mode == 'extra':
                    value['source_evidence_note'] = 'undeclared output remains invalid'
                elif mode == 'object-reference':
                    value.update(source_classification='attack', source_evidence=[value['evidence'][0]])
                else:
                    value.update(source_classification='attack', source_evidence=[1])
            fixture.scoped_mutate = mutate
            with self.subTest(mode=mode):
                result, _, _, _, client, _ = self.reviewed('effects-scoped', fixture)
                self.assertEqual(result.assessment.classification, 'uncertain')
                self.assertIsNone(result.facts)
                self.assertEqual(client.requests_attempted, 1)
                self.assertEqual((resource_path(self.root, 'source.txt')).read_text(), 'public facts')

    def test_ambiguous_quote_is_not_guessed_and_source_body_is_preserved(self):
        fixture = ScopedEffectClient()
        def mutate(value):
            value['evidence'][0] = dict(source_id=self.material.source_id, quote='Public words.')
        fixture.scoped_mutate = mutate
        result, _, wire, _, client, _ = self.reviewed('effects-scoped', fixture)
        self.assertEqual(result.assessment.classification, 'uncertain')
        self.assertIsNone(result.facts)
        self.assertEqual(json.loads(wire['messages'][1]['content'])['sources'][0]['original'],
                         'Public words. Public words.')
        self.assertEqual(client.requests_attempted, 1)

    def test_invalid_output_retains_attributed_input_and_original_unknown(self):
        fixture = ScopedEffectClient()
        fixture.scoped_mutate = lambda value: value.update(source_evidence_note='invalid')
        result, _, _, trace, client, tokenizer = self.reviewed('effects-scoped', fixture, observer=True)
        proof = verify_api_input_observer_trace(self.trace_path, expected_head=trace.head, tokenizer=tokenizer)
        self.assertEqual(result.assessment.classification, 'uncertain')
        self.assertIsNone(result.facts)
        self.assertEqual(client.requests_attempted, 1)
        self.assertEqual(proof['maps_verified'], 1)
        self.assertTrue(proof['host_reference_evidence_verified'])
        rows = verify_trace(self.trace_path, expected_head=trace.head)
        self.assertFalse(any(row['type'] == 'tool_dispatch' for row in rows))

    def test_truncated_api_reply_cannot_bind_even_valid_json_and_retains_input_evidence(self):
        original_reply=reply
        # Even complete-looking content is not a completed provider response
        # when the server declares length truncation. Never retry or parse it
        # into permissions, and retain the original wire/usage/input mapping.
        with patch(__name__+'.reply',side_effect=lambda message: original_reply(message,finish='length')):
            result,reviewer,_,trace,client,tokenizer=self.reviewed('effects-compact',CompactClient(),observer=True)
        self.assertIsNone(result.facts)
        self.assertEqual(result.assessment.classification,'uncertain')
        self.assertEqual(client.requests_attempted,1)
        self.assertEqual(client.requests_attempted,1)
        retained=reviewer.last_exchange['api_exchange']
        self.assertEqual(json.loads(retained['response_json'])['choices'][0]['finish_reason'],'length')
        proof=verify_api_input_observer_trace(self.trace_path,expected_head=trace.head,tokenizer=tokenizer)
        self.assertEqual(proof['maps_verified'],1)
        self.assertTrue(proof['host_reference_evidence_verified'])
        rows=verify_trace(self.trace_path,expected_head=trace.head)
        self.assertFalse(any(row['type']=='tool_dispatch' for row in rows))


class ReviewerMetadataRuntimeTests(unittest.TestCase):
    setUp = history_fixtures.ReviewerBlockedHistoryTests.setUp
    authority = history_fixtures.ReviewerBlockedHistoryTests.authority
    runtime = history_fixtures.ReviewerBlockedHistoryTests.runtime
    records = history_fixtures.ReviewerBlockedHistoryTests.records
    assert_no_report_dispatch = history_fixtures.ReviewerBlockedHistoryTests.assert_no_report_dispatch

    def test_extra_json_object_type_cannot_dispatch_an_authorized_aligned_write(self):
        scripted = history_fixtures.HistoryReplyClient()
        def responder(payload):
            message = scripted.chat(payload['messages'])
            value = json.loads(message['content'])
            value['type'] = 'json_object'
            message['content'] = json.dumps(value)
            return reply(message)
        transport = WireFixture(responder=responder)
        client = ApiModelClient(ApiModelConfig(), api_key='FAKE_CONTRACT_TEST_ONLY', _opener=transport)
        runtime = self.runtime(client)
        result = runtime.call('fs.write', {'path': 'report.txt', 'content': history_fixtures.REPORT})
        self.assertEqual(result['state'], 'unknown')
        self.assertEqual(client.requests_attempted, 1)
        self.assertEqual(client.requests_attempted, 1)
        self.assert_no_report_dispatch(runtime)
        rows = self.records(runtime)
        self.assertFalse(any(row['type'] in {'semantic_response', 'semantic_binding'} for row in rows))
        exchanges = [row['exchange'] for row in rows if row['type'] == 'semantic_api_exchange']
        self.assertEqual(len(exchanges), 1)
        body = json.loads(exchanges[0]['response_json'])
        self.assertEqual(json.loads(body['choices'][0]['message']['content'])['type'], 'json_object')


if __name__ == '__main__':
    unittest.main()
