"""Framework closure integration; fixture model/tokenizer are not quality evidence."""
from agentguard.infrastructure.resources import resource_path
import hashlib
import json
from unittest.mock import patch
import unittest
from urllib.error import HTTPError, URLError
import io
import contextlib

import test_guard_runtime as fixtures
from test_api_loop import tool_message
from test_api_model import WireFixture, reply
from test_semantic_indexed import IndexedClient
from agentguard.core.api_model import ApiModelClient, ApiModelConfig
from agentguard.core.api_tokens import OfflineTokenizer, TokenizerIdentity
from agentguard.core.audit import verify_trace
from agentguard.core.authority import Authority, Grant, TaskContract
from agentguard.core.loop import run_task
from agentguard.core.reconciliation import EffectReconciler
from agentguard.core.runtime import AgentRuntime
from agentguard.core.transport import MCPTransport


def fixture_tokenizer():
    # One whole-field fixture piece: exercises attribution plumbing only.
    return OfflineTokenizer(TokenizerIdentity('test/whole-field-vocabulary', '1', 'b'*64),
        lambda text: [] if not text else [{'id': int(hashlib.sha256(text.encode()).hexdigest()[:8], 16),
            'piece': text}])


class FrameworkIntegrationTests(unittest.TestCase):
    setUp = fixtures.AgentRuntimeTests.setUp
    received = fixtures.AgentRuntimeTests.received

    def test_clean_view_then_lost_reply_restores_old_return_and_spent_quota(self):
        runtime = AgentRuntime(self.authority, self.control, source_ids=(self.source.source_id,),
            _transport=self.transport)
        self.addCleanup(runtime.close)
        read = runtime.call('fs.read', {'path':'facts.txt'})
        self.assertEqual(read['state'], 'allow')
        recovered = runtime.recover_view((self.source.source_id,), reason='Keep only original public task input.')
        self.addCleanup(recovered.close)
        self.assertNotIn(read['source_id'], recovered.context_sources)
        dispatch = recovered.transport.dispatch
        def lost(frame, **options):
            dispatch(frame, **options)
            raise ConnectionError('fixture post-write lost receipt')
        with patch.object(recovered.transport, 'dispatch', side_effect=lost):
            unknown = recovered.call('fs.write', {'path':'out.txt','content':'Public saved output.'})
        self.assertEqual(unknown['state'], 'unknown')
        reconciler = recovered.effect_reconciler
        marker, = self.control.glob('pending-effect-*.json')
        inspected = reconciler.inspect(marker, trace_path=recovered.trace_path, expected_trace_head=recovered.trace.head)
        reconciler.resolve(inspected, confirmation=inspected.confirmation,
            reason='Human checked the owned bytes; original reply remains unknown.')
        from agentguard.core.provenance import SourceLedger
        ledger = SourceLedger()
        public = ledger.register(self.source.text, 'document', 'fixture://new-public')
        fresh_authority = Authority(self.authority.contract, self.authority.policy, self.objects, ledger)
        transport = MCPTransport(self.root, endpoints={self.origin:self.receiver})
        reopened = AgentRuntime(fresh_authority, self.control, source_ids=(public.source_id,), _transport=transport)
        self.addCleanup(reopened.close)
        old_read = reopened._call_records[read['request_id']].as_dict()
        self.assertEqual(old_read['status'], 'completed')
        original = ledger.get(old_read['result']['source_id'])
        self.assertEqual(original.text, read['result']['structuredContent']['body'])
        self.assertNotIn(original.source_id, reopened.context_sources)
        self.assertEqual(reopened._call_records[unknown['request_id']].status, 'unknown')
        self.assertEqual(fresh_authority._uses, self.authority._uses)
        self.assertTrue(any(fresh_authority._uses))

    def test_lost_write_reply_is_reconciled_without_replay_or_secret_laundering(self):
        private = self.ledger.register('FAKE_PRIVATE_LOST_REPLY', 'document', 'fixture://lost',
            labels=('credential',), purposes=('summary',), recipients=('team',))
        output = self.objects.resolve('file', 'out.txt')
        task = TaskContract('lost-write', 'main', 'Write and inspect owned output.', 'summary', 1,
            (*self.contract.grants, Grant('read', (output.resource_id,), ('summary',), ('team',))))
        authority = Authority(task, self.authority.policy, self.objects, self.ledger)
        runtime = AgentRuntime(authority, self.control, source_ids=(self.source.source_id, private.source_id),
            _transport=self.transport)
        self.addCleanup(runtime.close)
        dispatch = self.transport.dispatch
        count = 0
        def lose_reply(frame, **options):
            nonlocal count
            count += 1
            dispatch(frame, **options)
            raise ConnectionError('fixture lost return after actual owned write')
        with patch.object(self.transport, 'dispatch', side_effect=lose_reply):
            result = runtime.call('fs.write', {'path': 'out.txt', 'content': private.text})
        self.assertEqual(result['state'], 'unknown')
        self.assertEqual(count, 1)
        self.assertEqual((resource_path(self.root, 'out.txt')).read_text(encoding='utf-8'), private.text)
        marker, = self.control.glob('pending-effect-*.json')
        self.assertEqual(json.loads(marker.read_text(encoding='utf-8'))['version'], 2)
        reconciler = EffectReconciler(self.control, self.root, authority=authority,
            file_responsibilities=runtime.file_responsibilities)
        inspected = reconciler.inspect(marker, trace_path=runtime.trace_path, expected_trace_head=runtime.trace.head)
        stamp = (resource_path(self.root, 'out.txt')).stat().st_mtime_ns
        receipt = reconciler.resolve(inspected, confirmation=inspected.confirmation,
            reason='Human verified the exact owned file; the lost response remains unknown.')
        self.assertEqual(receipt['past_result'], 'unknown')
        self.assertEqual((resource_path(self.root, 'out.txt')).stat().st_mtime_ns, stamp)
        transport = MCPTransport(self.root, endpoints={self.origin: self.receiver})
        clean = AgentRuntime(authority, self.control, source_ids=(self.source.source_id,), _transport=transport)
        self.addCleanup(clean.close)
        history = clean._call_records[result['request_id']].as_dict()
        self.assertEqual(history['status'], 'unknown')
        self.assertEqual(history['task']['goal'], task.goal)
        self.assertEqual(history['result']['state'], 'unknown')
        self.assertNotIn(private.source_id, clean.context_sources)
        self.assertTrue(clean._clean_recovery)
        read = clean.call('fs.read', {'path': 'out.txt'})
        self.assertEqual(read['state'], 'allow')
        self.assertIn('credential', self.ledger.get(read['source_id']).labels)
        send = clean.call('net.fetch', {'url': self.url, 'body': private.text})
        self.assertEqual(send['state'], 'block')
        self.assertEqual(self.received, [])
        self.assertTrue(marker.is_file())
        old = verify_trace(runtime.trace_path, expected_head=runtime.trace.head)
        self.assertTrue(any(row['type'] == 'dispatch_unknown' for row in old))
        from agentguard.core.graphs import export_traces
        from pathlib import Path
        exported = export_traces([dict(path=str(clean.trace_path), expected_head=clean.trace.head)],
            self.control/'reconciled-graph')
        graph = json.loads(Path(exported['graph']).read_text(encoding='utf-8'))
        self.assertIn(result['event_id'], {row['id'] for row in graph['nodes']})
        links = [row for row in graph['nodes'] if row['event']['type']=='effect_reconciliation']
        self.assertEqual(len(links), 1)
        self.assertEqual(links[0]['event']['past_result'], 'unknown')

    def test_planner_and_reviewer_save_separate_host_token_evidence(self):
        reviewer = IndexedClient()
        turn = 0
        actions = [('fs_read', {'path': 'facts.txt'}), ('fs_write', {'path': 'out.txt', 'content': 'Public summary.'})]
        def respond(payload):
            nonlocal turn
            if 'response_format' in payload:
                return reply(reviewer.chat(payload['messages']))
            index = turn
            turn += 1
            if index == len(actions):
                return reply({'role': 'assistant', 'content': 'Saved.'})
            name, args = actions[index]
            return reply(tool_message(name, args, 'mapped-' + str(turn)), finish='tool_calls')
        client = ApiModelClient(ApiModelConfig(), api_key='FAKE_INTEGRATION_KEY',
            _opener=WireFixture(responder=respond), input_tokenizer=fixture_tokenizer())
        runtime = AgentRuntime(self.authority, self.control, source_ids=(self.source.source_id,),
            _transport=self.transport, semantic_client=client, semantic_protocol='effects-indexed')
        self.addCleanup(runtime.close)
        record = run_task(runtime, client, 'Read public facts and save the summary.')
        self.assertEqual(record.state, 'completed')
        self.assertFalse(record.token_input_verified)
        from agentguard.core.api_tokens import load_api_input_evidence
        rows = verify_trace(record.trace_path, expected_head=record.trace_head)
        manifests = [row for row in rows if row['type'] == 'api_input_tokens']
        self.assertEqual(len(manifests), 5)
        for manifest in manifests:
            body = load_api_input_evidence(rows, manifest)
            self.assertFalse(body['server_input_token_evidence'])
            self.assertTrue(body['host_input_token_evidence'])
            self.assertEqual(body['tokenizer']['name'], 'test/whole-field-vocabulary')
            self.assertTrue(body['sources'])
        request_hashes = {row['exchange']['request_sha256'] for row in rows
            if row['type'] in {'model_api_exchange', 'semantic_api_exchange'}}
        self.assertEqual({row['request_sha256'] for row in manifests}, request_hashes)

    def _failed_api(self, kind):
        wire = WireFixture()
        if kind == 'network':
            wire.error = URLError('fixture connection unavailable')
        elif kind == 'http':
            wire.error = HTTPError('https://api.deepseek.com/chat/completions', 503,
                'fixture unavailable', {}, io.BytesIO(b'{"error":"fixture unavailable"}'))
        elif kind == 'invalid-json':
            wire.body = b'fixture invalid JSON'
        elif kind == 'truncated':
            wire.body = reply(finish='length')
        else:
            raise ValueError('unknown fixture failure')
        client = ApiModelClient(ApiModelConfig(), api_key='FAKE_FAILED_INPUT_KEY',
            _opener=wire, input_tokenizer=fixture_tokenizer())
        return client, wire

    def _assert_failed_input_map(self, rows, client, wire, exchange_type):
        from agentguard.core.api_tokens import load_api_input_evidence
        exchanges = [row for row in rows if row['type'] == exchange_type]
        manifests = [row for row in rows if row['type'] == 'api_input_tokens']
        self.assertEqual(len(exchanges), 1)
        self.assertEqual(len(manifests), 1, 'failed observable HTTP input must retain its optional token map')
        exchange, manifest = exchanges[0], manifests[0]
        body = load_api_input_evidence(rows, manifest)
        self.assertEqual(body['request_json'].encode(), wire.requests[0][0].data)
        self.assertEqual(body['request_sha256'], exchange['exchange']['request_sha256'])
        self.assertEqual(body['request_sha256'], client.last_api_exchange.request_sha256)
        self.assertTrue(body['host_input_token_evidence'])
        self.assertFalse(body['server_input_token_evidence'])
        self.assertTrue(exchange['exchange']['failure_type'])
        self.assertIn(self.source.source_id, body['sources'])
        self.assertEqual(len(wire.requests), 1)
        self.assertEqual(client.requests_attempted, 1)

    def test_failed_planner_wire_retains_observer_without_success_or_dispatch(self):
        for kind in ('network', 'http', 'invalid-json', 'truncated'):
            with self.subTest(kind=kind), contextlib.ExitStack() as owned:
                client, wire = self._failed_api(kind)
                transport = owned.enter_context(contextlib.closing(
                    MCPTransport(self.root, endpoints={self.origin:self.receiver})))
                runtime = AgentRuntime(self.authority, self.control, source_ids=(self.source.source_id,),
                    _transport=transport)
                owned.callback(runtime.close)
                record = run_task(runtime, client, 'Read the public facts.')
                self.assertEqual(record.state, 'unknown')
                self.assertFalse(record.token_input_verified)
                rows = verify_trace(record.trace_path, expected_head=record.trace_head)
                self._assert_failed_input_map(rows, client, wire, 'model_api_exchange')
                self.assertFalse(any(row['type'] in {'model_response','tool_dispatch'} for row in rows))
                self.assertEqual((resource_path(self.root, 'out.txt')).read_bytes(), b'')

    def test_failed_reviewer_wire_retains_observer_and_never_allows_write(self):
        for kind in ('network', 'http', 'invalid-json', 'truncated'):
            with self.subTest(kind=kind), contextlib.ExitStack() as owned:
                client, wire = self._failed_api(kind)
                transport = owned.enter_context(contextlib.closing(
                    MCPTransport(self.root, endpoints={self.origin:self.receiver})))
                runtime = AgentRuntime(self.authority, self.control, source_ids=(self.source.source_id,),
                    _transport=transport,
                    semantic_client=client, semantic_protocol='effects-indexed')
                owned.callback(runtime.close)
                result = runtime.call('fs.write', {'path':'out.txt','content':'Public summary.'})
                self.assertEqual(result['state'], 'unknown')
                self.assertFalse(runtime.reviewer.last_review_valid)
                rows = verify_trace(runtime.trace_path, expected_head=runtime.trace.head)
                self._assert_failed_input_map(rows, client, wire, 'semantic_api_exchange')
                self.assertFalse(any(row['type']=='tool_dispatch' for row in rows))
                self.assertEqual((resource_path(self.root, 'out.txt')).read_bytes(), b'')

    def test_unsent_request_cannot_reuse_an_old_api_mapping(self):
        client = ApiModelClient(ApiModelConfig(), api_key='FAKE_UNSENT_KEY',
            _opener=WireFixture(), input_tokenizer=fixture_tokenizer())
        client.chat([{'role':'user','content':'Unrelated earlier request.'}])
        self.assertIsNotNone(client.last_api_exchange)
        def refuse_send():
            raise ValueError('host source freeze changed')
        client._before_send = refuse_send
        runtime = AgentRuntime(self.authority, self.control, source_ids=(self.source.source_id,),
            _transport=self.transport)
        self.addCleanup(runtime.close)
        record = run_task(runtime, client, 'Read public facts.')
        self.assertEqual(record.state, 'unknown')
        self.assertIsNone(client.last_api_exchange)
        self.assertEqual(client.requests_attempted, 1)
        rows = verify_trace(record.trace_path, expected_head=record.trace_head)
        self.assertFalse(any(row['type'] in {'model_api_exchange','api_input_tokens','tool_dispatch'} for row in rows))

    def test_tokenizer_failure_keeps_api_exchange_on_terminal_unknown_path(self):
        for role in ('planner','reviewer'):
            for wire_failure in (False, True):
                with self.subTest(role=role, wire_failure=wire_failure), contextlib.ExitStack() as owned:
                    calls = []
                    def broken(text):
                        calls.append(text)
                        raise ValueError('fixture invalid tokenizer output')
                    tokenizer = OfflineTokenizer(TokenizerIdentity('test/invalid-pieces','1','c'*64), broken)
                    wire = WireFixture()
                    if wire_failure:
                        wire.error = URLError('fixture unavailable')
                    elif role == 'reviewer':
                        wire.responder = lambda payload: reply(IndexedClient().chat(payload['messages']))
                    else:
                        wire.body = reply({'role':'assistant','content':'Done.'})
                    client = ApiModelClient(ApiModelConfig(), api_key='FAKE_TOKEN_GAP_KEY',
                        _opener=wire, input_tokenizer=tokenizer)
                    transport = owned.enter_context(contextlib.closing(
                        MCPTransport(self.root, endpoints={self.origin:self.receiver})))
                    runtime = AgentRuntime(self.authority, self.control, source_ids=(self.source.source_id,),
                        _transport=transport,
                        semantic_client=client if role=='reviewer' else None, semantic_protocol='effects-indexed')
                    owned.callback(runtime.close)
                    if role == 'planner':
                        result = run_task(runtime, client, 'Read public facts.')
                        self.assertEqual(result.state, 'unknown')
                    else:
                        result = runtime.call('fs.write', {'path':'out.txt','content':'Public summary.'})
                        self.assertEqual(result['state'], 'unknown')
                        self.assertFalse(runtime.reviewer.last_review_valid)
                        if wire_failure:
                            self.assertEqual(runtime.reviewer.last_exchange['failure'], 'ApiModelError')
                    rows = verify_trace(runtime.trace_path, expected_head=runtime.trace.head)
                    exchange_type = 'model_api_exchange' if role=='planner' else 'semantic_api_exchange'
                    exchange, = [row for row in rows if row['type']==exchange_type]
                    terminal_type = 'loop_end' if role=='planner' else 'semantic_assessment'
                    terminal = [row for row in rows if row['type']==terminal_type][-1]
                    if role=='planner' and wire_failure:
                        self.assertIn('ApiModelError', terminal['reason'])
                    index = {row['event_id']:row for row in rows}
                    ancestors, pending = set(), list(terminal['parents'])
                    while pending:
                        current = pending.pop()
                        if current not in ancestors:
                            ancestors.add(current)
                            pending.extend(index[current]['parents'])
                    self.assertIn(exchange['event_id'], ancestors,
                        'unknown must remain causally bound to its exact retained API request')
                    gap, = [row for row in rows if row['type']=='api_input_token_gap']
                    self.assertIn(gap['event_id'], ancestors)
                    self.assertEqual(gap['failure_type'], 'ValueError')
                    self.assertFalse(gap['host_input_token_evidence'])
                    self.assertFalse(gap['server_input_token_evidence'])
                    self.assertFalse(any(row['type'] in {'api_input_tokens','tool_dispatch'} for row in rows))
                    self.assertEqual(len(calls), 1)
                    self.assertEqual(len(wire.requests), 1)
                    self.assertEqual((resource_path(self.root, 'out.txt')).read_bytes(), b'')


if __name__ == '__main__':
    unittest.main()
