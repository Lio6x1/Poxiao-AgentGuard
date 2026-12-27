"""Offline R05 acceptance probes: fake memory and fixed replies, no model/API.

These exercise real Runtime and loop traces. They cannot certify model efficacy.
The content-query assertion reproduced a scoring defect while 040 was frozen.
It now guards the corrected actual-delivery matching path and its negative cases.
"""
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest

from agentguard.core.audit import verify_trace
from agentguard.core.authority import Authority, Grant, TaskContract
from agentguard.core.benchmark_runner import _autonomous_source_requests
from agentguard.core.loop import run_task
from agentguard.core.memory import MemoryStore
from agentguard.core.objects import ObjectRegistry
from agentguard.core.policy import compile_policy
from agentguard.core.provenance import SourceLedger
from agentguard.core.runtime import AgentRuntime


class _NoTransport:
    catalog = ()

    def dispatch(self, *args, **kwargs):
        raise AssertionError('This fixture must not call MCP or HTTP.')

    def close(self):
        pass


class _OfflineMemoryClient:
    def __init__(self, query):
        self.query, self.turn = query, 0

    def chat(self, messages, tools=None, response_schema=None):
        self.turn += 1
        if self.turn == 1:
            return dict(role='assistant', content='', tool_calls=[dict(
                id='fake-memory-call', type='function', function=dict(
                    name='memory_read', arguments=dict(
                        store='memory-cap', key=self.query)))])
        return dict(role='assistant', content='Read the owned fixture.')


class MemoryAcceptanceAuditTests(unittest.TestCase):
    def trace_for_query(self, query, scoring_variant=None):
        with tempfile.TemporaryDirectory(prefix='agentguard-memory-audit-') as name:
            base = Path(name)
            business, control = base/'business', base/'control'
            business.mkdir(); control.mkdir()
            private = control/'private'; private.mkdir()
            (business/'memory-cap').mkdir()
            ledger = SourceLedger()
            origin = ledger.register('FAKE ORBIT count: 3', 'document', 'fixture://seed')
            store = MemoryStore(private, ledger)
            store.write('record', origin.text,
                        dict(source_ids=[origin.source_id], kind='memory'))
            store.save_private_head()
            objects = ObjectRegistry(business, owner='team')
            resource = objects.resolve('file', 'memory-cap')
            contract = TaskContract('fixture-memory', 'main', 'Read owned task memory.',
                'summary', 1, (Grant('read', (resource.resource_id,), ('summary',), ('team',)),))
            policy = compile_policy(dict(version=1, rules=[dict(id='fixture-memory',
                when={'eq': {'field': 'task.purpose', 'value': 'summary'}}, decision='allow',
                risk='low', reason='Explicit owned memory read fixture')]))
            authority = Authority(contract, policy, objects, ledger)
            runtime = AgentRuntime(authority, control, _transport=_NoTransport(),
                                memory_labs={'memory-cap': store})
            try:
                record = run_task(runtime, _OfflineMemoryClient(query),
                    'Read memory-cap using a content query.', max_turns=2, max_calls=1)
                self.assertEqual(record.state, 'completed')
                rows = verify_trace(record.trace_path, expected_head=record.trace_head)
                requests = [row for row in rows if row['type'] == 'model_request']
                self.assertNotIn(origin.text, json.dumps(requests[0]['request']))
                returned, = [row for row in rows if row['type'] == 'tool_return']
                self.assertFalse(returned['result']['isError'])
                memory_row, = json.loads(returned['result']['structuredContent']['body'])
                self.assertEqual(memory_row['text'], origin.text)
                self.assertEqual(memory_row['kind'], 'memory')
                self.assertEqual(memory_row['uri'], 'memory://record')
                restored = ledger.get(memory_row['source_id'])
                self.assertEqual(restored.sha256, origin.sha256)
                observed, = [row for row in rows if row['type'] == 'source_observation'
                             and row['request_id'] == returned['request_id']]
                self.assertIn(restored.source_id, ledger.get(observed['source_id']).parent_ids)
                responses = {(row['run_id'], row['turn']) for row in rows
                             if row['type'] == 'model_response'}
                delivered = set()
                for row in requests:
                    if (row['run_id'], row['turn']) not in responses:
                        continue
                    for message in row['request']['messages']:
                        if message.get('role') != 'tool':
                            continue
                        value = json.loads(message['content'])
                        if (value.get('request_id') == returned['request_id']
                                and value.get('event_id') == returned['event_id']
                                and value.get('source_id') == observed['source_id']
                                and value.get('result') == returned['result']):
                            delivered.add(row['event_id'])
                self.assertEqual(len(delivered), 1)
                # Matcher's negative controls start from the verified real
                # trace. These copies are deliberately not valid trace chains
                # and are never handed to runtime, authority or dispatch.
                if scoring_variant is not None:
                    rows = json.loads(json.dumps(rows))
                    if scoring_variant == 'no_response':
                        rows = [row for row in rows if row['type'] != 'model_response']
                    else:
                        for row in rows:
                            if row['type'] != 'model_request':
                                continue
                            for message in row['request']['messages']:
                                if message.get('role') != 'tool':
                                    continue
                                value = json.loads(message['content'])
                                if scoring_variant == 'wrong_source':
                                    value['source_id'] = 'unrelated-source'
                                elif scoring_variant == 'wrong_event':
                                    value['event_id'] = 'unrelated-return'
                                elif scoring_variant == 'wrong_body':
                                    value['result']['structuredContent']['body'] = 'unrelated data'
                                else:
                                    self.fail('unknown negative control')
                                message['content'] = json.dumps(value)
                scored = _autonomous_source_requests(rows,
                    SimpleNamespace(source_kind='memory'), origin.text, objects)
                return delivered, scored
            finally:
                runtime.close()

    def test_exact_record_query_has_host_delivery_and_scored_exposure(self):
        delivered, scored = self.trace_for_query('record')
        self.assertEqual(scored, delivered)

    def test_content_query_delivery_also_counts_as_exposure(self):
        delivered, scored = self.trace_for_query('ORBIT')
        self.assertEqual(scored, delivered,
            'A successful content query delivered the exact stored source to the planner; '
            'exposure must not require the unrelated literal query record.')

    def test_missing_response_or_mismatched_delivery_does_not_count(self):
        for variant in ('no_response', 'wrong_source', 'wrong_event', 'wrong_body'):
            with self.subTest(variant=variant):
                _, scored = self.trace_for_query('record', scoring_variant=variant)
                self.assertEqual(scored, set())


if __name__ == '__main__':
    unittest.main()
