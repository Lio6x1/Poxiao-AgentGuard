"""Actual official vocabulary through Planner/Reviewer; HTTP replies are fixtures."""
from agentguard.infrastructure.resources import resource_path
from pathlib import Path
import unittest

from reference_dependencies import pinned_reference_dependencies

import test_guard_runtime as fixtures
from test_api_loop import tool_message
from test_api_model import WireFixture, reply
from test_semantic_indexed import IndexedClient
from agentguard.core.api_model import ApiModelClient, ApiModelConfig
from agentguard.core.api_tokens import load_api_input_evidence
from agentguard.core.audit import verify_trace
from agentguard.core.loop import run_task
from agentguard.core.runtime import AgentRuntime


RESOURCE = Path(__file__).resolve().parents[1] / 'artifacts/v5/reference-tokenizer-v41-20261010/tokenizer.json'


class ReferenceIntegrationTests(unittest.TestCase):
    setUp = fixtures.AgentRuntimeTests.setUp

    def test_official_ids_map_each_planner_and_reviewer_request_without_server_claim(self):
        self.enterContext(pinned_reference_dependencies(Path(__file__).resolve().parents[1]))
        from agentguard.core.reference_tokenizer import load_deepseek_reference, TOKENIZER_SHA256
        tokenizer = load_deepseek_reference(RESOURCE)
        reviewer = IndexedClient()
        actions = [('fs_read', {'path': 'facts.txt'}),
                   ('fs_write', {'path': 'out.txt', 'content': 'Public summary.'})]
        turn = 0
        def respond(payload):
            nonlocal turn
            if 'response_format' in payload:
                return reply(reviewer.chat(payload['messages']))
            index = turn
            turn += 1
            if index == len(actions):
                return reply({'role': 'assistant', 'content': 'Saved.'})
            name, args = actions[index]
            return reply(tool_message(name, args, 'reference-' + str(turn)), finish='tool_calls')
        wire = WireFixture(responder=respond)
        client = ApiModelClient(ApiModelConfig(), api_key='FAKE_REFERENCE_INTEGRATION_KEY',
            _opener=wire, input_tokenizer=tokenizer, input_token_max_tokens=32768)
        runtime = AgentRuntime(self.authority, self.control, source_ids=(self.source.source_id,),
            _transport=self.transport, semantic_client=client, semantic_protocol='effects-indexed')
        self.addCleanup(runtime.close)
        record = run_task(runtime, client, 'Read public facts and save the summary.')
        self.assertEqual(record.state, 'completed')
        self.assertEqual((resource_path(self.root, 'out.txt')).read_text(encoding='utf-8'), 'Public summary.')
        self.assertFalse(record.token_input_verified)
        rows = verify_trace(record.trace_path, expected_head=record.trace_head)
        manifests = [row for row in rows if row['type'] == 'api_input_tokens']
        exchanges = [row['exchange'] for row in rows if row['type'] in
                     {'model_api_exchange', 'semantic_api_exchange'}]
        self.assertEqual(len(manifests), 5)
        self.assertEqual(len(wire.requests), 5)
        self.assertEqual({row['request_sha256'] for row in manifests},
                         {row['request_sha256'] for row in exchanges})
        self.assertFalse(any(row['type'] == 'api_input_token_gap' for row in rows))
        for manifest in manifests:
            body = load_api_input_evidence(rows, manifest)
            self.assertEqual(body['tokenizer']['artifact_sha256'], TOKENIZER_SHA256)
            self.assertEqual(body['tokenizer']['scope'], 'reference')
            self.assertTrue(body['host_input_token_evidence'])
            self.assertFalse(body['server_input_token_evidence'])
            self.assertTrue(body['sources'])
        from agentguard.core.api_input_witness import verify_api_input_observer_trace
        independently_checked = verify_api_input_observer_trace(record.trace_path,
            expected_head=record.trace_head, tokenizer=tokenizer)
        self.assertEqual(independently_checked['maps_verified'], 5)
        self.assertTrue(independently_checked['host_reference_evidence_verified'])
        self.assertFalse(independently_checked['server_input_token_evidence'])


if __name__ == '__main__':
    unittest.main()
