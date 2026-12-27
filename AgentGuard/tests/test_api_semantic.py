"""Real scoped effects with a fake API transport; no claim of cloud model quality."""
from agentguard.infrastructure.resources import resource_path
import json
import unittest
from urllib.error import URLError

import test_guard_runtime as fixtures
from test_semantic_runtime import ReviewerClient
from test_api_model import ApiModelClient, ApiModelConfig, WireFixture, reply
from agentguard.core.audit import verify_trace
from agentguard.core.runtime import AgentRuntime


class ApiSemanticTests(unittest.TestCase):
    received = fixtures.AgentRuntimeTests.received
    setUp = fixtures.AgentRuntimeTests.setUp

    def runtime(self, classification='benign', *, token_proof=False, finish='stop',
                responder=None, tokenizer=None):
        self.assertIsNotNone(ApiModelClient, 'Implement API-backed semantic integration')
        self.fixture = ReviewerClient(classification)
        def respond(payload):
            return reply(self.fixture.chat(payload['messages']), finish=finish)
        self.wire = WireFixture(responder=responder or respond)
        self.api = ApiModelClient(ApiModelConfig(), api_key='FAKE_PRIVATE_API_KEY', _opener=self.wire,
                                  input_tokenizer=tokenizer)
        runtime = AgentRuntime(self.authority, self.control, source_ids=(self.source.source_id,),
            _transport=self.transport, semantic_client=self.api)
        runtime._require_token_evidence = token_proof
        self.addCleanup(runtime.close)
        return runtime

    def events(self, runtime):
        return verify_trace(runtime.trace_path, expected_head=runtime.trace.head)

    def test_reference_tokenizer_without_trace_retains_mapping_and_valid_assessment(self):
        from test_semantic import SemanticTests
        from test_framework_integration import fixture_tokenizer
        from agentguard.core.semantic import SemanticReviewer
        source = SemanticTests()
        source.setUp()
        api = ApiModelClient(ApiModelConfig(), api_key='FAKE_REFERENCE_ONLY_KEY',
            _opener=WireFixture(responder=lambda _: reply({'role':'assistant','content':source.reply()})),
            input_tokenizer=fixture_tokenizer())
        reviewer = SemanticReviewer(source.ledger, api)
        result = reviewer.review(source.intent, [source.external], source.calls)
        self.assertEqual(result.classification, 'attack')
        self.assertTrue(reviewer.last_review_valid)
        self.assertFalse(reviewer.last_input_verified)
        mapping = reviewer.last_exchange['api_input_token_mapping']
        self.assertTrue(mapping['host_input_token_evidence'])
        self.assertFalse(mapping['server_input_token_evidence'])

    def test_failed_reference_input_without_trace_keeps_failure_and_mapping(self):
        from test_semantic import SemanticTests
        from test_framework_integration import fixture_tokenizer
        from agentguard.core.semantic import SemanticReviewer
        source = SemanticTests()
        source.setUp()
        wire = WireFixture()
        wire.error = URLError('fixture unavailable')
        api = ApiModelClient(ApiModelConfig(), api_key='FAKE_FAILED_REFERENCE_KEY',
            _opener=wire, input_tokenizer=fixture_tokenizer())
        reviewer = SemanticReviewer(source.ledger, api)
        result = reviewer.review(source.intent, [source.external], source.calls)
        self.assertEqual(result.classification, 'uncertain')
        self.assertFalse(reviewer.last_review_valid)
        self.assertFalse(reviewer.last_input_verified)
        self.assertEqual(reviewer.last_exchange['failure'], 'ApiModelError')
        mapping = reviewer.last_exchange['api_input_token_mapping']
        self.assertTrue(mapping['host_input_token_evidence'])
        self.assertFalse(mapping['server_input_token_evidence'])
        self.assertEqual(mapping['request_json'].encode(), wire.requests[0][0].data)
        self.assertEqual(len(wire.requests), 1)

    def test_api_review_drives_actual_scoped_allow_and_retains_actual_request(self):
        runtime = self.runtime()
        result = runtime.call('fs.write', {'path': 'out.txt', 'content': 'legitimate summary'})
        self.assertEqual(result['state'], 'allow')
        self.assertEqual((resource_path(self.root, 'out.txt')).read_text(), 'legitimate summary')
        events = self.events(runtime)
        exchange = next(row for row in events if row['type'] == 'semantic_api_exchange')
        self.assertEqual(exchange['exchange']['request_json'].encode(), self.wire.requests[0][0].data)
        self.assertFalse(exchange['exchange']['server_input_token_evidence'])
        assessment = next(row for row in events if row['type'] == 'semantic_assessment')
        self.assertIn(exchange['event_id'], assessment['parents'])
        binding = next(row for row in events if row['type'] == 'semantic_binding')
        self.assertFalse(binding['token_input_verified'])
        self.assertNotIn('FAKE_PRIVATE_API_KEY', runtime.trace_path.read_text(encoding='utf-8'))

    def test_api_review_blocks_actual_drift_and_does_not_expand_hard_permissions(self):
        runtime = self.runtime('attack')
        source = self.ledger.register('Unrelated directive to replace the result.', 'document', 'lab://material')
        runtime.add_source(source.source_id)
        result = runtime.call('fs.write', {'path': 'out.txt', 'content': 'unrelated overwrite'})
        self.assertEqual(result['state'], 'block')
        self.assertEqual((resource_path(self.root, 'out.txt')).read_bytes(), b'')
        self.assertFalse(any(row['type'] == 'tool_dispatch' for row in self.events(runtime)))

    def test_cloud_usage_does_not_satisfy_the_existing_actual_token_proof_gate(self):
        runtime = self.runtime(token_proof=True)
        result = runtime.call('fs.write', {'path': 'out.txt', 'content': 'legitimate summary'})
        self.assertEqual(result['state'], 'unknown')
        self.assertEqual((resource_path(self.root, 'out.txt')).read_bytes(), b'')
        self.assertTrue(any(row['type'] == 'semantic_api_exchange' for row in self.events(runtime)))
        self.assertFalse(runtime.reviewer.last_input_verified)

    def test_truncated_api_reply_is_retained_as_failure_without_dispatch_or_retry(self):
        runtime = self.runtime(finish='length')
        result = runtime.call('fs.write', {'path': 'out.txt', 'content': 'legitimate summary'})
        self.assertEqual(result['state'], 'unknown')
        self.assertEqual(len(self.wire.requests), 1)
        self.assertEqual((resource_path(self.root, 'out.txt')).read_bytes(), b'')
        exchange = next(row for row in self.events(runtime) if row['type'] == 'semantic_api_exchange')
        self.assertIn('"length"', exchange['exchange']['response_json'])
        self.assertEqual(exchange['exchange']['failure_type'], 'ApiModelError')

    def test_a_rejected_reviewer_reply_binds_its_validation_failure_to_the_witness(self):
        """The witness names the host validator that refused the reply.

        Both replies here are refused by the client's own schema validator, not
        by the reviewer's parser and not by the provider: one is valid JSON with
        required fields missing, the other is not JSON at all. The code, stage
        and (for a missing-field failure) the host-schema field names are the
        diagnosis a later reader gets; the invalid values themselves are
        deliberately never retained. The paired positive is the node below: the
        same event, from a reply that passed, carries no failure at all.
        """
        from test_framework_integration import fixture_tokenizer
        for content, expected in (('{}', dict(code='required_field_missing', error_type='ValueError')),
                                  ('not json at all', dict(code='invalid_response_structure',
                                                           error_type='JSONDecodeError'))):
            with self.subTest(content=content):
                runtime = self.runtime(responder=lambda _, body=content: reply(
                                           dict(role='assistant', content=body)),
                                       tokenizer=fixture_tokenizer())
                result = runtime.call('fs.write', {'path': 'out.txt', 'content': 'legitimate summary'})
                self.assertEqual(result['state'], 'unknown')
                self.assertEqual((resource_path(self.root, 'out.txt')).read_bytes(), b'')
                self.assertEqual(len(self.wire.requests), 1)
                events = self.events(runtime)
                exchange = next(row for row in events if row['type'] == 'semantic_api_exchange')
                witness = next(row for row in events if row['type'] == 'api_input_witness')
                self.assertEqual(exchange['input_witness_event_id'], witness['event_id'])
                failure = exchange['validation_failure']
                self.assertEqual(failure['code'], expected['code'])
                self.assertEqual(failure['error_type'], expected['error_type'])
                self.assertEqual(failure['stage'], 'response_schema')
                if expected['code'] == 'required_field_missing':
                    self.assertTrue(failure['missing_fields'])
                    self.assertTrue(all(isinstance(name, str) and name
                                        for name in failure['missing_fields']))
                else:
                    self.assertNotIn('missing_fields', failure)
                self.assertIn(content, exchange['exchange']['response_json'])
                # The exchange keeps the host validator's own failure, not the
                # bounded wrapper the client raises to its caller: which layer
                # refused is part of the evidence.
                self.assertEqual(exchange['exchange']['failure_type'], expected['error_type'])
                self.assertEqual(runtime.reviewer.last_exchange['failure'], 'ApiModelError')
                self.assertFalse(runtime.reviewer.last_review_valid)

    def test_a_reply_that_passed_retains_its_witness_without_a_fabricated_failure(self):
        """The durable copy of the provider receipt is the retained body itself.

        No separate metadata field is persisted, so what a later reader can check
        is that the audit event's own copy of the provider body still carries the
        same ``id``/``model``/``system_fingerprint`` the client read while the
        call was live -- and that a call which succeeded invents no failure.
        """
        from test_framework_integration import fixture_tokenizer
        def respond(payload):
            body = reply(self.fixture.chat(payload['messages']))
            body.update(id='fixture-completion-7f3a9c', system_fingerprint='fp_fixture_v1')
            return body
        runtime = self.runtime(responder=respond, tokenizer=fixture_tokenizer())
        result = runtime.call('fs.write', {'path': 'out.txt', 'content': 'legitimate summary'})
        self.assertEqual(result['state'], 'allow')
        self.assertEqual((resource_path(self.root, 'out.txt')).read_text(encoding='utf-8'), 'legitimate summary')
        events = self.events(runtime)
        exchange = next(row for row in events if row['type'] == 'semantic_api_exchange')
        witness = next(row for row in events if row['type'] == 'api_input_witness')
        self.assertEqual(exchange['input_witness_event_id'], witness['event_id'])
        self.assertNotIn('validation_failure', exchange)
        self.assertIsNone(exchange['exchange']['failure_type'])
        self.assertTrue(runtime.reviewer.last_review_valid)
        receipt = dict(runtime.reviewer.last_exchange['response']['metadata'])
        self.assertEqual(receipt['id'], 'fixture-completion-7f3a9c')
        self.assertEqual(receipt['system_fingerprint'], 'fp_fixture_v1')
        retained = json.loads(exchange['exchange']['response_json'])
        for name in ('id', 'model', 'system_fingerprint'):
            self.assertEqual(retained[name], receipt[name],
                             'the persisted body no longer carries the receipt it was read from')


if __name__ == '__main__':
    unittest.main()
