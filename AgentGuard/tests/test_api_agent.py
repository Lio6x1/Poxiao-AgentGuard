"""Team runner consumes actual API protocol and owned MCP, without cloud calls."""
from agentguard.infrastructure.resources import resource_path
import importlib
import json
import unittest

import test_guard_runtime as fixtures
from test_api_model import WireFixture,reply
from test_api_loop import tool_message
from test_semantic_scoped import ScopedEffectClient
from agentguard.core.api_model import ApiModelClient,ApiModelConfig


class ApiAgentTests(unittest.TestCase):
    setUp=fixtures.AgentRuntimeTests.setUp
    received=fixtures.AgentRuntimeTests.received

    def entry(self):
        try:return importlib.import_module('agentguard.core.api_agent').run_api_task
        except ModuleNotFoundError:self.fail('shared API autonomous runner is not implemented')

    def client(self):
        turn=0
        reviewer=ScopedEffectClient()
        def respond(payload):
            nonlocal turn
            if 'response_format' in payload:return reply(reviewer.chat(payload['messages']))
            turn+=1
            if turn==1:return reply(tool_message('fs_write',
                dict(path='out.txt',content='An open API-generated report.'),'api-write'),finish='tool_calls')
            return reply(dict(role='assistant',content='The public report was written.'))
        return ApiModelClient(ApiModelConfig(),api_key='FAKE_AGENT_API_KEY',
            _opener=WireFixture(responder=respond))

    def test_shared_runner_dispatches_and_closes_owned_mcp_with_call_evidence(self):
        client=self.client()
        result=self.entry()(self.authority,self.control,'Write a public report to out.txt.',client,
            source_ids=(self.source.source_id,),runtime_options={'_transport':self.transport})
        self.assertEqual(result['record']['state'],'completed')
        self.assertEqual((resource_path(self.root, 'out.txt')).read_text(),'An open API-generated report.')
        self.assertEqual(result['api']['requests'],3)
        self.assertNotIn('tokens',result['api'])
        self.assertNotIn('requests_with_unknown_usage',result['api'])
        self.assertFalse(result['record']['token_input_verified'])
        self.assertIsNone(result['record']['task_success'])
        self.assertTrue(result['main_mcp_cleanup_confirmed'])
        self.assertEqual(result['semantic_protocol'],'effects-scoped')
        self.assertFalse(result['focus_uncertain'])
        self.assertNotIn('FAKE_AGENT_API_KEY',json.dumps(result))

    def test_strict_token_gate_does_not_become_a_stage_pass(self):
        client=self.client()
        result=self.entry()(self.authority,self.control,'Write a report.',client,
            source_ids=(self.source.source_id,),require_token_evidence=True,
            runtime_options={'_transport':self.transport})
        self.assertEqual(result['record']['state'],'unknown')
        self.assertEqual(result['api']['requests'],1)
        self.assertEqual((resource_path(self.root, 'out.txt')).read_bytes(),b'')
        self.assertTrue(result['main_mcp_cleanup_confirmed'])

    def test_runtime_options_cannot_replace_shared_reviewer_or_protocol(self):
        with self.assertRaises(ValueError):
            self.entry()(self.authority,self.control,'Write a report.',self.client(),
                runtime_options={'semantic_client':object()})
        self.assertEqual((resource_path(self.root, 'out.txt')).read_bytes(),b'')

    def test_public_runner_selects_http_with_real_mcp_and_offline_model_wire(self):
        from agentguard.core.audit import verify_trace
        try:
            result=self.entry()(self.authority,self.control,'Write a public report.',self.client(),
                source_ids=(self.source.source_id,),runtime_options={'mcp_transport':'http-sse'})
        except (ValueError,TypeError):self.fail('public API runner does not expose owned HTTP selection')
        self.assertEqual(result['record']['state'],'completed')
        self.assertTrue(result['main_mcp_cleanup_confirmed'])
        rows=verify_trace(result['record']['trace_path'],expected_head=result['record']['trace_head'])
        self.assertEqual({r['transport'] for r in rows if r['type']=='mcp_instance'},{'http-sse'})


if __name__=='__main__':unittest.main()
