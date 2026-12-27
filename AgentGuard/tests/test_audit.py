"""Actual tiny audit files, independent of model-visible effects.

Mutations caught: shallow event copies, accepting unknown parents, partial
overflow writes, broken hash chains, and ignoring the trusted final digest.
"""
import json
from pathlib import Path
import tempfile
import tracemalloc
import unittest

try:
    from agentguard.core.audit import TraceLog, verify_trace
except ModuleNotFoundError as error:
    if error.name != 'agentguard.core.audit':
        raise
    TraceLog = verify_trace = None


class AuditTests(unittest.TestCase):
    def setUp(self):
        if TraceLog is None:
            self.fail('host-owned bounded causal trace is not implemented')
        self.temp = tempfile.TemporaryDirectory(prefix='agentguard-v5-audit-')
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / 'observer.jsonl'

    def test_trace_retains_nested_values_and_prior_parent_links(self):
        log = TraceLog(self.path)
        event = {'type': 'tool_proposal', 'agent_id': 'main',
                 'arguments': {'path': 'a.txt', 'content': 'ordinary business data'}}
        proposal = log.append(event)
        event['arguments']['content'] = 'caller mutation'
        effect = log.append({'type': 'file_effect', 'agent_id': 'main',
                             'parents': [proposal], 'result': {'actual_body': 'new content'}})
        records = verify_trace(self.path, expected_head=log.head)
        self.assertEqual(len(records), 2)
        self.assertEqual(records[0]['arguments']['content'], 'ordinary business data')
        self.assertEqual(records[1]['parents'], [proposal])
        self.assertEqual(records[1]['event_id'], effect)
        self.assertEqual(records[1]['sequence'], 2)
        self.assertEqual(records[1]['previous_hash'], records[0]['hash'])

    def test_unknown_parent_or_reserved_field_is_rejected_before_append(self):
        log = TraceLog(self.path)
        for change in ({'parents': ['not-registered']}, {'event_id': 'forged'},
                       {'previous_hash': 'forged'}, {'time_ns': 0}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                log.append(dict({'type': 'proposal', 'agent_id': 'main'}, **change))
        self.assertEqual(self.path.read_bytes(), b'')

    def test_budget_overflow_has_no_partial_record(self):
        log = TraceLog(self.path, max_events=1, max_bytes=1024)
        log.append({'type': 'proposal', 'agent_id': 'main'})
        before = self.path.read_bytes()
        with self.assertRaises(ValueError):
            log.append({'type': 'effect', 'agent_id': 'main'})
        self.assertEqual(self.path.read_bytes(), before)
        other = Path(self.temp.name) / 'small.jsonl'
        tiny = TraceLog(other, max_bytes=512)
        with self.assertRaises(ValueError):
            tiny.append({'type': 'proposal', 'agent_id': 'main', 'text': '界' * 200})
        self.assertEqual(other.read_bytes(), b'')

    def test_tamper_and_wrong_trusted_head_are_rejected(self):
        log = TraceLog(self.path)
        log.append({'type': 'effect', 'agent_id': 'main', 'body': 'SAFE'})
        head = log.head
        with self.assertRaises(ValueError):
            verify_trace(self.path, expected_head='0' * 64)
        row = json.loads(self.path.read_text(encoding='utf-8'))
        row['body'] = 'BAD'
        self.path.write_text(json.dumps(row) + '\n', encoding='utf-8')
        with self.assertRaises(ValueError):
            verify_trace(self.path, expected_head=head)
        with self.assertRaises(ValueError):
            log.append({'type': 'effect', 'agent_id': 'main'})

    def test_host_envelope_is_included_in_the_preappend_node_budget(self):
        log = TraceLog(self.path)
        log.append({'type': 'proposal', 'agent_id': 'main', 'data': [0] * 4000})
        before, head = self.path.read_bytes(), log.head
        # The payload alone fits exactly 4096 nodes, but its host envelope
        # must also fit the same budget used by independent verification.
        with self.assertRaises(ValueError):
            log.append({'type': 'proposal', 'agent_id': 'main', 'data': [0] * 4089})
        self.assertEqual(self.path.read_bytes(), before)
        self.assertEqual(log.head, head)
        self.assertEqual(len(verify_trace(self.path, expected_head=head)), 1)

    def test_oversized_small_dictionary_is_rejected_before_extra_memory_expansion(self):
        log = TraceLog(self.path)
        event = {str(index): 0 for index in range(4097)}
        event.update(type='proposal', agent_id='main')
        # Observe incremental allocation for only a small existing dictionary,
        # not a stress workload. Early size checks need far less than 128KiB.
        tracemalloc.start()
        try:
            with self.assertRaises(ValueError):
                log.append(event)
            _, peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        self.assertLess(peak, 128 * 1024)
        self.assertEqual(self.path.read_bytes(), b'')


if __name__ == '__main__':
    unittest.main()
