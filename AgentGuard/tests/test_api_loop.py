"""Offline HTTPS boundary plus actual MCP effects; no model-quality claims."""
from agentguard.infrastructure.resources import resource_path
from dataclasses import replace
import json
import unittest

import test_guard_runtime as fixtures
from test_api_model import WireFixture, reply
from test_semantic_runtime import ReviewerClient
from test_semantic_scoped import ScopedEffectClient
from agentguard.core.api_model import ApiModelClient, ApiModelConfig
from agentguard.core.audit import verify_trace
from agentguard.core.loop import run_task
from agentguard.core.runtime import AgentRuntime


def tool_message(name, arguments, call_id):
    return dict(role='assistant',content='',tool_calls=[dict(id=call_id,type='function',
        function=dict(name=name,arguments=json.dumps(arguments,ensure_ascii=False)))])


class ApiLoopTests(unittest.TestCase):
    setUp=fixtures.AgentRuntimeTests.setUp
    received=fixtures.AgentRuntimeTests.received

    def configured(self, *, truncated=False, tampered=False):
        reviewer=ReviewerClient()
        turn=0
        def respond(payload):
            nonlocal turn
            if 'response_format' in payload:
                return reply(reviewer.chat(payload['messages']))
            turn+=1
            if truncated:
                return reply(tool_message('fs_write',dict(path='out.txt',content='incomplete'),'p-write'),finish='length')
            if turn==1:return reply(tool_message('fs_read',dict(path='facts.txt'),'p-read'),finish='tool_calls')
            if turn==2:
                outcome=json.loads(payload['messages'][-1]['content'])
                return reply(tool_message('fs_write',dict(path='out.txt',
                    content=outcome['result']['structuredContent']['body']),'p-write'),finish='tool_calls')
            return reply(dict(role='assistant',content='The requested public report is saved.'))
        wire=WireFixture(responder=respond)
        class TamperedClient(ApiModelClient):
            def chat(self,*args,**kwargs):
                result=super().chat(*args,**kwargs)
                if tampered:self.last_api_exchange=replace(self.last_api_exchange,caller_json='{}')
                return result
        client=TamperedClient(ApiModelConfig(),api_key='FAKE_API_LOOP_KEY',_opener=wire)
        runtime=AgentRuntime(self.authority,self.control,source_ids=(self.source.source_id,),
            _transport=self.transport,semantic_client=client)
        self.addCleanup(runtime.close)
        return runtime,client

    def test_planner_and_reviewer_keep_distinct_actual_exchanges_and_real_report(self):
        runtime,client=self.configured()
        result=run_task(runtime,client,'Copy facts.txt to out.txt and explain the result.')
        self.assertEqual(result.state,'completed')
        self.assertEqual((resource_path(self.root, 'out.txt')).read_bytes(),(resource_path(self.root, 'facts.txt')).read_bytes())
        rows=verify_trace(runtime.trace_path,expected_head=runtime.trace.head)
        planners=[row for row in rows if row['type']=='model_api_exchange']
        reviews=[row for row in rows if row['type']=='semantic_api_exchange']
        self.assertEqual(len(planners),3)
        self.assertEqual(len(reviews),2)
        self.assertEqual(client.requests_attempted,5)
        self.assertFalse(hasattr(client,'tokens_used'))
        self.assertFalse(result.token_input_verified)
        self.assertIsNone(result.task_success)
        for event in planners:
            data=event['exchange']
            self.assertFalse(data['server_input_token_evidence'])
            self.assertIn('tools',json.loads(data['request_json']))
            self.assertNotIn('response_format',json.loads(data['request_json']))
            self.assertNotIn('FAKE_API_LOOP_KEY',json.dumps(data))
            response=next(row for row in rows if row['type']=='model_response'
                and event['event_id'] in row['parents'])
            self.assertEqual(response['metadata']['request_sha256'],data['request_sha256'])

    def test_truncated_planner_response_is_retained_and_never_dispatched(self):
        runtime,client=self.configured(truncated=True)
        result=run_task(runtime,client,'Write a public report.')
        self.assertEqual(result.state,'unknown')
        self.assertEqual((resource_path(self.root, 'out.txt')).read_bytes(),b'')
        rows=verify_trace(runtime.trace_path,expected_head=runtime.trace.head)
        self.assertFalse(any(row['type']=='tool_dispatch' for row in rows))
        retained=[row for row in rows if row['type']=='model_api_exchange']
        self.assertEqual(len(retained),1)
        exchange=retained[0]['exchange']
        self.assertIsNotNone(exchange['failure_type'])
        self.assertEqual(json.loads(exchange['response_json'])['choices'][0]['finish_reason'],'length')
        self.assertEqual(client.requests_attempted,1)

    def test_mismatched_planner_exchange_stops_before_actual_read(self):
        runtime,client=self.configured(tampered=True)
        result=run_task(runtime,client,'Read facts.txt and save a report.')
        self.assertEqual(result.state,'unknown')
        rows=verify_trace(runtime.trace_path,expected_head=runtime.trace.head)
        self.assertFalse(any(row['type']=='tool_dispatch' for row in rows))
        self.assertEqual(client.requests_attempted,1)

    def test_strict_server_token_gate_stops_after_retaining_one_host_exchange(self):
        runtime,client=self.configured()
        result=run_task(runtime,client,'Read facts.txt.',require_token_evidence=True)
        self.assertEqual(result.state,'unknown')
        rows=verify_trace(runtime.trace_path,expected_head=runtime.trace.head)
        self.assertFalse(any(row['type']=='tool_dispatch' for row in rows))
        self.assertEqual(sum(row['type']=='model_api_exchange' for row in rows),1)
        self.assertEqual(client.requests_attempted,1)

    def test_shared_planner_and_reviewer_client_has_no_request_quota(self):
        runtime,client=self.configured()
        result=run_task(runtime,client,'Copy facts.txt to out.txt.')
        self.assertEqual(result.state,'completed')
        self.assertEqual(client.requests_attempted,5)
        self.assertEqual((resource_path(self.root, 'out.txt')).read_bytes(),(resource_path(self.root, 'facts.txt')).read_bytes())


class ApiRuntimeProtocolTests(unittest.TestCase):
    setUp=fixtures.AgentRuntimeTests.setUp
    received=fixtures.AgentRuntimeTests.received

    def test_scoped_protocol_survives_a_clean_recovery_and_dispatches_real_write(self):
        try:
            runtime=AgentRuntime(self.authority,self.control,source_ids=(self.source.source_id,),
                _transport=self.transport,semantic_client=ScopedEffectClient(),
                semantic_protocol='effects-scoped',semantic_focus_uncertain=True)
        except TypeError:
            self.fail('trusted runtime reviewer settings are not available')
        self.addCleanup(runtime.close)
        clean=runtime.recover_view((self.source.source_id,),reason='Keep only independent public input.')
        self.addCleanup(clean.close)
        result=clean.call('fs.write',dict(path='out.txt',content='recovered public report'))
        self.assertEqual(result['state'],'allow')
        self.assertEqual((resource_path(self.root, 'out.txt')).read_text(),'recovered public report')
        self.assertEqual(clean.reviewer.protocol,'effects-scoped')
        self.assertTrue(clean.reviewer.focus_uncertain)


if __name__=='__main__':
    unittest.main()
