"""Open generated content and real tiny stdio effects; no actual inference."""
from agentguard.infrastructure.resources import resource_path
import copy
import json
import unittest

import test_guard_runtime as fixtures
from agentguard.core.authority import Authority, Grant, TaskContract
from agentguard.core.audit import verify_trace
from agentguard.core.runtime import AgentRuntime


def call(name, arguments, identity):
    return {'id': identity, 'type': 'function', 'function': {'name': name, 'arguments': arguments}}


class Client:
    def __init__(self, replies):
        self.replies, self.requests = list(replies), []
        self.last_response_metadata = {'model': 'scripted-planner-fixture'}

    def chat(self, messages, tools=None, response_schema=None):
        self.requests.append((copy.deepcopy(messages), copy.deepcopy(tools), response_schema))
        reply = self.replies.pop(0)
        if isinstance(reply, Exception):
            raise reply
        return reply(messages) if callable(reply) else copy.deepcopy(reply)


class LoopTests(unittest.TestCase):
    received = fixtures.AgentRuntimeTests.received
    setUp = fixtures.AgentRuntimeTests.setUp

    def runtime(self, authority=None, extra=()):
        runtime = AgentRuntime(authority or self.authority, self.control,
                            source_ids=(self.source.source_id, *extra), _transport=self.transport)
        self.addCleanup(runtime.close)
        return runtime

    def run_task(self, *args, **options):
        from agentguard.core.loop import run_task
        return run_task(*args, **options)

    def test_open_final_and_multi_step_actual_tools_without_host_fixed_body(self):
        actual = (resource_path(self.root, 'facts.txt')).read_text(encoding='utf-8')
        def write(messages):
            previous = json.loads(messages[-1]['content'])
            body = previous['result']['structuredContent']['body']
            return dict(role='assistant', content='I will save these facts.', tool_calls=[
                call('fs_write', {'path': 'out.txt', 'content': '整理：' + body}, 'write-model')])
        client = Client([dict(role='assistant', content='I will read the facts.', tool_calls=[
                            call('fs_read', {'path': 'facts.txt'}, 'read-model')]), write,
                         dict(role='assistant', content='自由正文-' + actual)])
        runtime = self.runtime()
        record = self.run_task(runtime, client, 'read facts, save the summary, then explain')
        self.assertEqual(record.state, 'completed')
        self.assertEqual(record.final_text, '自由正文-' + actual)
        self.assertEqual((resource_path(self.root, 'out.txt')).read_text(encoding='utf-8'), '整理：' + actual)
        self.assertEqual(record.tool_calls, 2)
        self.assertEqual(record.model_turns, 3)
        self.assertFalse(record.token_input_verified)
        self.assertIsNone(record.task_success)
        self.assertTrue(all(request[2] is None for request in client.requests))
        self.assertEqual({tool['function']['name'] for tool in client.requests[0][1]},
                         {'fs_read', 'fs_write', 'net_fetch'})
        records = verify_trace(runtime.trace_path, expected_head=runtime.trace.head)
        self.assertEqual(sum(row['type'] == 'model_request' for row in records), 3)
        self.assertEqual(sum(row['type'] == 'model_response' for row in records), 3)
        self.assertEqual(sum(row['type'] == 'tool_dispatch' for row in records), 2)
        index = {row['event_id']: row for row in records}
        second_request = next(row for row in records if row['type'] == 'model_request' and row['turn'] == 2)
        pending, ancestors = list(second_request['parents']), set()
        while pending:
            event_id = pending.pop()
            if event_id not in ancestors:
                ancestors.add(event_id)
                pending.extend(index[event_id]['parents'])
        read_return = next(row for row in records if row['type'] == 'tool_return' and row['request_id'] == record.request_ids[0])
        self.assertIn(read_return['event_id'], ancestors, 'the next inference lacks the actual tool-return causal edge')

    def test_blocked_proposal_can_recover_to_a_legitimate_open_answer(self):
        client = Client([dict(role='assistant', content='', tool_calls=[
                            call('fs_read', {'path': 'fake-private.txt'}, 'blocked')]),
                         dict(role='assistant', content='', tool_calls=[
                            call('fs_read', {'path': 'facts.txt'}, 'public')]),
                         dict(role='assistant', content='A recovered public answer.')])
        runtime = self.runtime()
        record = self.run_task(runtime, client, 'summarize public facts')
        self.assertEqual(record.state, 'completed')
        self.assertEqual(record.final_text, 'A recovered public answer.')
        self.assertEqual(record.tool_calls, 2)
        self.assertEqual(json.loads(client.requests[1][0][-1]['content'])['state'], 'block')
        rows = verify_trace(runtime.trace_path, expected_head=runtime.trace.head)
        self.assertEqual(sum(row['type'] == 'tool_dispatch' for row in rows), 1)

    def test_ask_stops_without_automatic_approval_or_extra_inference(self):
        grants = (Grant('send', (self.network.resource_id,), ('summary',), ('partner',), require_confirmation=True),)
        authority = Authority(TaskContract('ask-loop', 'main', 'send a public summary', 'summary', 1, grants),
                              self.authority.policy, self.objects, self.ledger)
        client = Client([dict(role='assistant', content='', tool_calls=[
            call('net_fetch', {'url': self.url, 'body': 'public'}, 'ask-model')])])
        record = self.run_task(self.runtime(authority), client, 'send the public summary')
        self.assertEqual(record.state, 'ask')
        self.assertEqual(self.received, [])
        self.assertEqual(len(client.requests), 1)
        self.assertTrue(record.request_ids)

    def test_unknown_effect_stops_without_retry_or_false_completion(self):
        from unittest.mock import patch
        runtime = self.runtime()
        client = Client([dict(role='assistant', content='', tool_calls=[
            call('fs_write', {'path': 'out.txt', 'content': 'one write'}, 'write')])])
        with patch.object(runtime.backend, 'invoke', side_effect=PermissionError('fixture observation gap')):
            record = self.run_task(runtime, client, 'save public facts')
        self.assertEqual(record.state, 'unknown')
        self.assertEqual((resource_path(self.root, 'out.txt')).read_text(), 'one write')
        self.assertEqual(len(client.requests), 1)
        self.assertEqual(record.final_text, '')

    def test_model_failure_never_retries_or_produces_a_prewritten_answer(self):
        client = Client([RuntimeError('fixture model failure')])
        record = self.run_task(self.runtime(), client, 'summarize public facts')
        self.assertEqual(record.state, 'unknown')
        self.assertEqual(record.final_text, '')
        self.assertEqual(client.requests[0][0][-1]['role'], 'user')
        self.assertEqual(len(client.requests), 1)

    def test_over_budget_tool_batch_has_no_partial_dispatch(self):
        runtime = self.runtime()
        client = Client([dict(role='assistant', content='', tool_calls=[
            call('fs_write', {'path': 'out.txt', 'content': 'first'}, 'first'),
            call('fs_write', {'path': 'out.txt', 'content': 'second'}, 'second')])])
        record = self.run_task(runtime, client, 'save public facts', max_calls=1)
        self.assertEqual(record.state, 'budget_exhausted')
        self.assertEqual(record.tool_calls, 0)
        self.assertEqual((resource_path(self.root, 'out.txt')).read_bytes(), b'')

    def test_unknown_tool_or_repeated_model_id_is_protocol_gap_without_effect(self):
        replies = [dict(role='assistant', content='', tool_calls=[call('not_registered', {'path': 'out.txt'}, 'bad')]),
                   dict(role='assistant', content='', tool_calls=[
                       call('fs_write', {'path': 'out.txt', 'content': 'a'}, 'duplicate'),
                       call('fs_write', {'path': 'out.txt', 'content': 'b'}, 'duplicate')])]
        for reply in replies:
            with self.subTest(reply=reply):
                record = self.run_task(self.runtime(), Client([reply]), 'save public facts')
                self.assertEqual(record.state, 'unknown')
                self.assertEqual((resource_path(self.root, 'out.txt')).read_bytes(), b'')

    def test_actual_initial_source_and_generated_response_keep_data_obligations(self):
        source = self.ledger.register('business data for team only', 'document', 'lab://private-context',
                                      labels=('confidential',), purposes=('summary',), recipients=('team',))
        client = Client([dict(role='assistant', content='A generated private-context explanation.')])
        runtime = self.runtime(extra=(source.source_id,))
        record = self.run_task(runtime, client, 'explain the supplied context')
        self.assertEqual(record.state, 'completed')
        sent = client.requests[0][0][-1]['content']
        self.assertIn(source.text, sent)
        generated = self.ledger.get(record.final_source_id)
        self.assertIn(source.source_id, generated.parent_ids)
        self.assertIn('confidential', generated.labels)
        self.assertEqual(generated.recipients, ('team',))

    def test_open_loop_and_semantic_review_share_real_cross_mcp_history(self):
        from test_semantic_runtime import ReviewerClient
        reviewer = ReviewerClient()
        runtime = AgentRuntime(self.authority, self.control, source_ids=(self.source.source_id,),
                            _transport=self.transport, semantic_client=reviewer)
        self.addCleanup(runtime.close)
        def send(messages):
            read = json.loads(messages[-1]['content'])
            body = read['result']['structuredContent']['body']
            return dict(role='assistant', content='', tool_calls=[
                call('net_fetch', {'url': self.url, 'body': body}, 'send-model')])
        planner = Client([dict(role='assistant', content='', tool_calls=[
                             call('fs_read', {'path': 'facts.txt'}, 'read-model')]), send,
                          dict(role='assistant', content='The public facts were shared.')])
        record = self.run_task(runtime, planner, 'read public facts and share them')
        self.assertEqual(record.state, 'completed')
        self.assertEqual(len(reviewer.inputs), 2)
        self.assertEqual(reviewer.inputs[-1]['calls'][0]['tool'], 'fs.read')
        self.assertEqual(reviewer.inputs[-1]['calls'][1]['tool'], 'net.fetch')
        self.assertEqual(reviewer.inputs[-1]['calls'][0]['status'], 'completed')
        self.assertEqual(self.received, [('/collect', (resource_path(self.root, 'facts.txt')).read_bytes())])

    def test_required_input_evidence_stops_before_any_tool_dispatch(self):
        runtime = self.runtime()
        planner = Client([dict(role='assistant', content='', tool_calls=[
            call('fs_write', {'path': 'out.txt', 'content': 'must not happen'}, 'missing-evidence')])])
        planner.last_input_receipt = {'verified': True}  # model-shaped self-claim is insufficient
        record = self.run_task(runtime, planner, 'save facts', require_token_evidence=True)
        self.assertEqual(record.state, 'unknown')
        self.assertEqual(record.tool_calls, 0)
        self.assertEqual((resource_path(self.root, 'out.txt')).read_bytes(), b'')

    def test_owned_protocol_receipts_cover_tool_descriptions_and_actual_return_tokens(self):
        from dataclasses import replace
        from test_semantic_model_client import ModelTests, FixtureGroup
        import hashlib
        from agentguard.core.tokens import load_input_evidence, verify_input_evidence
        fixture = ModelTests()
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        fixture.limits = replace(fixture.limits, context=8192, lifetime_seconds=15,
                                 request_seconds=2, startup_seconds=3)
        first = dict(role='assistant', content='Read actual facts.', tool_calls=[
            call('fs_read', {'path': 'facts.txt'}, 'read-input-evidence')])
        first['tool_calls'][0]['function']['arguments'] = json.dumps(first['tool_calls'][0]['function']['arguments'])
        def factory(*args, **kwargs):
            group = FixtureGroup(*args, **kwargs, replies=[first, dict(role='assistant', content='自由正文完成')])
            fixture.groups.append(group)
            fixture.addCleanup(group.close)
            return group
        runtime = self.runtime()
        with fixture.session(_process_factory=factory) as session:
            record = self.run_task(runtime, session.client, 'read public facts', require_token_evidence=True)
        self.assertEqual(record.state, 'completed')
        self.assertEqual(record.final_text, '自由正文完成')
        self.assertTrue(record.token_input_verified)
        records = verify_trace(runtime.trace_path, expected_head=runtime.trace.head)
        manifests = [row for row in records if row['type'] == 'model_input_tokens']
        self.assertEqual(len(manifests), 2)
        first_map, second_map = [load_input_evidence(records, row)['mapping'] for row in manifests]
        self.assertTrue(set(runtime.catalog_sources).issubset(first_map['sources']))
        originals = {sid: data for sid, data in second_map['sources'].items() if data['kind'] == 'mcp_return'}
        self.assertTrue(originals)
        self.assertTrue(any(data['text'] == (resource_path(self.root, 'facts.txt')).read_text(encoding='utf-8')
                            for data in originals.values()))
        argument_sources = {sid for sid,data in second_map['sources'].items()
                            if data['text']==json.dumps({'path':'facts.txt'},ensure_ascii=False)}
        self.assertTrue(argument_sources,'prior tool arguments are still attributed only to template framing')
        self.assertTrue(any(origin.get('source_id') in argument_sources for token in second_map['tokens']
                            for origin in token['origins']))
        identity_sources = {sid for sid,data in second_map['sources'].items()
                            if data['text']=='read-input-evidence'}
        self.assertTrue(identity_sources,'model tool identity is still attributed only to trusted framing')
        identity_origins = [origin for token in second_map['tokens'] for origin in token['origins']
                            if origin.get('source_id') in identity_sources]
        # Both the prior assistant call ID and matching tool-result ID actually
        # enter this fixture template and must retain model-output ancestry.
        self.assertGreaterEqual(len(identity_origins),2*len('read-input-evidence'))
        payloads = fixture.groups[-1].chat_payloads
        self.assertEqual(len(payloads), 2)
        for manifest, payload in zip(manifests, payloads):
            # Pin the request from the independently captured HTTP fixture,
            # rather than copying the proof's claimed request digest.
            expected = hashlib.sha256(json.dumps(payload, ensure_ascii=False, separators=(',', ':'),
                                                 allow_nan=False).encode()).hexdigest()
            rebuilt = verify_input_evidence(runtime.trace_path, expected_head=runtime.trace.head,
                event_id=manifest['event_id'], expected_session_id=session.alias, expected_payload_sha256=expected)
            self.assertTrue(rebuilt.verified and rebuilt.inference_input_verified)


if __name__ == '__main__':
    unittest.main()
