"""Pre-send host witnesses through real Runtime plumbing; all HTTP is scripted."""
from agentguard.infrastructure.resources import resource_path
import importlib
import unittest
from unittest.mock import patch
from urllib.error import URLError

import test_guard_runtime as fixtures
from test_api_loop import tool_message
from test_api_model import WireFixture, reply
from test_framework_integration import fixture_tokenizer
from test_semantic_indexed import IndexedClient
from agentguard.core.api_model import ApiModelClient, ApiModelConfig
from agentguard.core.audit import verify_trace
from agentguard.core.loop import run_task
from agentguard.core.runtime import AgentRuntime


class ApiInputWitnessIntegrationTests(unittest.TestCase):
    setUp = fixtures.AgentRuntimeTests.setUp

    def setup_client(self, *, fail=None):
        reviewer = IndexedClient()
        turn = 0
        self.before_send = []
        actions = [('fs_read', {'path': 'facts.txt'}),
                   ('fs_write', {'path': 'out.txt', 'content': 'Public summary.'})]

        def respond(payload):
            nonlocal turn
            rows = verify_trace(self.runtime.trace_path, expected_head=self.runtime.trace.head)
            self.before_send.append(rows[-1]['type'])
            is_reviewer = 'response_format' in payload
            if fail == ('reviewer' if is_reviewer else 'planner'):
                raise URLError('public offline network failure')
            if is_reviewer:
                return reply(reviewer.chat(payload['messages']))
            index = turn
            turn += 1
            if index == len(actions):
                return reply({'role': 'assistant', 'content': 'Saved.'})
            name, args = actions[index]
            return reply(tool_message(name, args, 'witness-' + str(turn)), finish='tool_calls')

        self.wire = WireFixture(responder=respond)
        self.tokenizer = fixture_tokenizer()
        self.client = ApiModelClient(ApiModelConfig(), api_key='FAKE_WITNESS_KEY',
            _opener=self.wire, input_tokenizer=self.tokenizer)
        self.runtime = AgentRuntime(self.authority, self.control, source_ids=(self.source.source_id,),
            _transport=self.transport, semantic_client=self.client, semantic_protocol='effects-indexed')
        self.addCleanup(self.runtime.close)
        return importlib.import_module('agentguard.core.api_input_witness')

    def run_and_verify(self, module):
        record = run_task(self.runtime, self.client, 'Read public facts and save the summary.')
        rows = verify_trace(record.trace_path, expected_head=record.trace_head)
        report = module.verify_api_input_observer_trace(record.trace_path,
            expected_head=record.trace_head, tokenizer=self.tokenizer)
        return record, rows, report

    def test_each_planner_and_reviewer_send_has_a_preexisting_independent_witness(self):
        module = self.setup_client()
        record, rows, report = self.run_and_verify(module)
        self.assertEqual(record.state, 'completed')
        self.assertEqual((resource_path(self.root, 'out.txt')).read_text(encoding='utf-8'), 'Public summary.')
        self.assertEqual(self.before_send, ['api_input_witness']*5)
        self.assertEqual(report['requests'], 5)
        self.assertEqual(report['maps_verified'], 5)
        self.assertTrue(report['host_reference_evidence_verified'])
        self.assertFalse(report['server_input_token_evidence'])
        self.assertFalse(record.token_input_verified)
        exchanges = [row for row in rows if row['type'] in
                     {'model_api_exchange', 'semantic_api_exchange'}]
        self.assertEqual(len(exchanges), 5)
        self.assertTrue(all(row.get('input_witness_event_id') for row in exchanges))

    def test_failed_planner_request_is_recomputable_without_task_success(self):
        module = self.setup_client(fail='planner')
        record, _, report = self.run_and_verify(module)
        self.assertEqual(record.state, 'unknown')
        self.assertEqual((resource_path(self.root, 'out.txt')).read_bytes(), b'')
        self.assertEqual(self.before_send, ['api_input_witness'])
        self.assertEqual(report['requests'], 1)
        self.assertEqual(report['maps_verified'], 1)
        self.assertTrue(report['host_reference_evidence_verified'])
        self.assertFalse(report['server_input_token_evidence'])

    def test_failed_reviewer_keeps_both_request_maps_and_dispatches_no_effect(self):
        module = self.setup_client(fail='reviewer')
        record, rows, report = self.run_and_verify(module)
        self.assertEqual(record.state, 'unknown')
        self.assertEqual(self.before_send, ['api_input_witness']*2)
        self.assertEqual(report['maps_verified'], 2)
        self.assertTrue(report['host_reference_evidence_verified'])
        self.assertFalse(any(row['type'] == 'tool_dispatch' for row in rows))
        self.assertEqual((resource_path(self.root, 'out.txt')).read_bytes(), b'')

    def test_planner_witness_failure_stops_before_http_and_keeps_explicit_gap(self):
        module = self.setup_client()
        with patch.object(module, 'save_api_input_witness', side_effect=ValueError('bounded fixture gap')):
            record, rows, report = self.run_and_verify(module)
        self.assertEqual(record.state, 'unknown')
        self.assertEqual(len(self.wire.requests), 0)
        self.assertTrue(any(row['type'] == 'api_input_witness_gap' for row in rows))
        self.assertEqual(report['requests'], 0)
        self.assertFalse(report['host_reference_evidence_verified'])

    def test_reviewer_witness_failure_does_not_retain_the_previous_planner_exchange(self):
        module = self.setup_client()
        save = module.save_api_input_witness
        def fail_reviewer(*args, **kwargs):
            if kwargs['request'].get('response_schema') is not None:
                raise ValueError('bounded fixture reviewer gap')
            return save(*args, **kwargs)
        with patch.object(module, 'save_api_input_witness', side_effect=fail_reviewer):
            record, rows, report = self.run_and_verify(module)
        self.assertEqual(record.state, 'unknown')
        self.assertEqual(len(self.wire.requests), 1)
        self.assertEqual(report['maps_verified'], 1)
        self.assertFalse(report['host_reference_evidence_verified'])
        self.assertTrue(any(row['type'] == 'api_input_witness_gap' for row in rows))
        self.assertFalse(any(row['type'] == 'semantic_api_exchange' for row in rows))
        self.assertFalse(any(row['type'] == 'tool_dispatch' for row in rows))

    def test_uncapped_requests_keep_complete_planner_and_reviewer_witnesses(self):
        module = self.setup_client()
        record, rows, report = self.run_and_verify(module)
        self.assertEqual(record.state, 'completed')
        self.assertEqual(len(self.wire.requests), 5)
        self.assertEqual(report['requests'], 5)
        self.assertEqual(report['maps_verified'], 5)
        self.assertEqual(report['unmatched_witnesses'], 0)
        self.assertTrue(report['host_reference_evidence_verified'])
        self.assertTrue(any(row['type'] == 'semantic_api_exchange' for row in rows))
        self.assertTrue(any(row['type'] == 'tool_dispatch' for row in rows))


if __name__ == '__main__':
    unittest.main()
