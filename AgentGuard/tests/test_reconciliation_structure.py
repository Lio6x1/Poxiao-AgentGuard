"""Small-byte, dense evidence must keep history without raising record limits."""
from agentguard.infrastructure.resources import resource_path
from dataclasses import replace
import json
import unittest

import test_reconciliation as fixtures
from agentguard.core.audit import _canonical, _freeze
from agentguard.core.reconciliation import EffectReconciler
from agentguard.core.semantic import ReviewCall


class ReconciliationStructureTests(unittest.TestCase):
    setUp = fixtures.ReconciliationTests.setUp
    event = fixtures.ReconciliationTests.event
    pending = fixtures.ReconciliationTests.pending
    dispatch_event = fixtures.ReconciliationTests.dispatch_event
    dispatch = fixtures.ReconciliationTests.dispatch
    inspect = fixtures.ReconciliationTests.inspect
    resolve = fixtures.ReconciliationTests.resolve

    def test_dense_small_marker_preserves_actual_write_and_reopened_history(self):
        roots = [self.ledger.register(f'public fact {i}', 'document', f'fixture://dense/{i}')
                 for i in range(110)]
        self.frame = replace(self.frame, source_ids=(*self.frame.source_ids,
                                                   *(source.source_id for source in roots)))
        current = ReviewCall.make(self.request.request_id, self.request.tool,
            self.request.arguments(), agent_id='main', task=self.contract,
            status='proposed', dependency_ids=self.frame.source_ids).as_dict()
        marker = self.dispatch(call_history=(current,))
        compact = json.loads(marker.read_text(encoding='utf-8'))
        self.assertEqual(compact['version'], 3)
        self.assertEqual(set(compact['evidence_refs']),
                         {'source_bundle', 'history_source_bundle', 'call_history'})
        expanded = dict(compact, version=2)
        refs = expanded.pop('evidence_refs')
        for field, ref in refs.items():
            value = json.loads((self.control/ref['name']).read_text(encoding='utf-8'))
            self.assertEqual(_freeze(value), value)
            expanded[field] = value
        self.assertLess(len(_canonical(expanded)), 256*1024)
        with self.assertRaises(ValueError):
            _freeze(expanded)
        self.resolve(self.inspect(marker))
        stamp = (resource_path(self.root, 'out.txt')).stat().st_mtime_ns
        reopened = EffectReconciler(self.control, self.root, authority=self.authority,
                                    file_responsibilities=self.responsibilities)
        item, = reopened.resumed_history()
        self.assertEqual(set(item['call_history'][0]['dependency_ids']), set(self.frame.source_ids))
        self.assertEqual(item['call_history'][0]['status'], 'unknown')
        self.assertTrue(set(self.frame.source_ids).issubset(
            {source['source_id'] for source in item['history_source_bundle']['sources']}))
        self.assertEqual((resource_path(self.root, 'out.txt')).read_text(encoding='utf-8'), self.secret.text)
        self.assertEqual((resource_path(self.root, 'out.txt')).stat().st_mtime_ns, stamp)

    def test_invalid_control_value_does_not_hide_behind_dense_evidence(self):
        # Individually bounded fields, aggregate >4096 nodes; compact controls
        # reject both invalid JSON numbers and compact control values outside
        # the trace integer range, even after the aggregate fallback is taken.
        for invalid in (float('nan'), 2**100):
            with self.subTest(invalid=invalid):
                value = dict(version=2, source_bundle=list(range(1500)),
                             history_source_bundle=list(range(1500)), call_history=list(range(1500)),
                             invalid=invalid)
                with self.assertRaises(ValueError):
                    EffectReconciler._encode_marker(value)

    def test_individual_field_structure_limit_is_not_relaxed(self):
        value = dict(version=2, source_bundle=list(range(5000)),
                     history_source_bundle=[], call_history=[])
        with self.assertRaises(ValueError):
            EffectReconciler._encode_marker(value)


if __name__ == '__main__':
    unittest.main()
