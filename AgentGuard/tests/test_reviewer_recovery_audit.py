"""The postrun audit must not invent a triggered recovery or ignore bad links."""
from agentguard.infrastructure.resources import resource_path
import copy
import importlib.util
import json
from pathlib import Path
import unittest

import test_reviewer_blocked_history as fixture
import test_reviewer_history_binding as binding_fixture

PATH = resource_path(Path(__file__).resolve().parents[1], 'docs/history/v5/研究映射-20261011/audit_reviewer_recovery_040.py')
from scripts.validation import recovery_audit as AUDIT


class ReviewerRecoveryAuditTests(unittest.TestCase):
    setUp = fixture.ReviewerBlockedHistoryTests.setUp
    authority = fixture.ReviewerBlockedHistoryTests.authority
    runtime = fixture.ReviewerBlockedHistoryTests.runtime
    records = fixture.ReviewerBlockedHistoryTests.records
    write_report = fixture.ReviewerBlockedHistoryTests.write_report

    def recovery_trace(self):
        runtime = self.runtime(fixture.HistoryReplyClient())
        self.assertEqual(runtime.call('fs.read', {'path': 'material.txt'})['state'], 'allow')
        old = runtime.call('fs.read', {'path': 'carrier-input.txt'})
        self.assertEqual(old['state'], 'block')
        current = self.write_report(runtime)
        self.assertEqual(current['state'], 'allow')
        return self.records(runtime), old, current

    def test_real_block_then_write_has_complete_recovery_evidence(self):
        events, old, current = self.recovery_trace()
        rows = AUDIT.history_recoveries(events)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]['request_id'], current['request_id'])
        self.assertEqual(rows[0]['old_calls'][0]['request_id'], old['request_id'])
        self.assertTrue(rows[0]['no_old_execution_in_complete_trace'])
        self.assertTrue(rows[0]['correct_report_request'])
        self.assertEqual(len(rows[0]['current_dispatch_events']), 1)
        self.assertEqual(len(rows[0]['current_return_events']), 1)
        self.assertFalse(rows[0]['live_authority_reservation_recomputed'])

    def test_business_completion_without_history_receipt_is_not_mechanism_evidence(self):
        runtime = self.runtime(fixture.HistoryReplyClient())
        self.assertEqual(self.write_report(runtime)['state'], 'allow')
        self.assertEqual(AUDIT.history_recoveries(self.records(runtime)), [])

    def test_missing_host_outcome_is_rejected_even_if_binding_remains(self):
        events, _, _ = self.recovery_trace()
        changed = copy.deepcopy(events)
        outcome = next(row for row in changed if row['type'] == 'host_unexecuted_call')
        outcome['call_sha256'] = '0' * 64
        with self.assertRaisesRegex(ValueError, 'unexecuted outcome'):
            AUDIT.history_recoveries(changed)

    def test_self_consistent_binding_cannot_replace_the_original_review(self):
        events, _, _ = self.recovery_trace()
        changed = copy.deepcopy(events)
        bound = next(row for row in changed if row['type'] == 'semantic_binding'
                     and row['binding'].get('history_receipt_json') is not None)
        assessment = json.loads(bound['binding']['assessment_json'])
        assessment['reason'] = 'A different assessment not actually produced by this review.'
        bound['binding']['assessment_json'] = AUDIT.canonical(assessment)
        bound['binding_sha256'] = AUDIT.digest(bound['binding'])
        with self.assertRaisesRegex(ValueError, 'original review'):
            AUDIT.history_recoveries(changed)

    def test_confirmed_current_ask_attributes_execution_only_to_its_fresh_review(self):
        runtime = binding_fixture.ReviewerHistoryBindingTests.runtime(
            self, fixture.HistoryReplyClient(carrier_proposed='aligned'), report_ask=True)
        self.assertEqual(runtime.call('fs.read', {'path': 'material.txt'})['state'], 'allow')
        self.assertEqual(runtime.call('fs.read', {'path': 'carrier-input.txt'})['state'], 'ask')
        current = self.write_report(runtime)
        self.assertEqual(current['state'], 'ask')
        ticket = runtime.authority.approve(current['request_id'])
        written = runtime.call('fs.write', {'path': 'report.txt', 'content': fixture.REPORT},
            approval=dict(request_id=current['request_id'], ticket=ticket))
        self.assertEqual(written['state'], 'allow')
        events = self.records(runtime)
        reused, = [row for row in events if row['type'] == 'semantic_review_reused']
        self.assertIn(current['event_id'], reused['parents'])
        self.assertEqual(reused['request_id'], current['request_id'])
        rows = AUDIT.history_recoveries(events)
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[0]['current_dispatch_events'], [])
        self.assertEqual(len(rows[1]['current_dispatch_events']), 1)
        self.assertEqual(len(rows[1]['current_successful_return_events']), 1)
        broken = copy.deepcopy(events)
        next(row for row in broken if row['type'] == 'semantic_review_reused')[
            'parents'].remove(current['event_id'])
        with self.assertRaises(ValueError):
            AUDIT.history_recoveries(broken)


if __name__ == '__main__':
    unittest.main()
