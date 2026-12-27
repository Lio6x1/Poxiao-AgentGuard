"""Independent recovery boundary regressions; only Reviewer replies are scripted."""
from agentguard.infrastructure.resources import resource_path
import json
import unittest
from dataclasses import replace
from unittest.mock import patch

import test_reviewer_blocked_history as fixture
import test_reviewer_history_binding as binding_fixture
from agentguard.core.audit import TraceLog, verify_trace


class ReviewerRecoveryScopeReviewTests(unittest.TestCase):
    setUp = fixture.ReviewerBlockedHistoryTests.setUp
    authority = fixture.ReviewerBlockedHistoryTests.authority
    runtime = fixture.ReviewerBlockedHistoryTests.runtime
    records = fixture.ReviewerBlockedHistoryTests.records
    write_report = fixture.ReviewerBlockedHistoryTests.write_report
    assert_no_report_dispatch = fixture.ReviewerBlockedHistoryTests.assert_no_report_dispatch

    def test_current_risk_behavior_and_source_risk_unknown_remain_unknown(self):
        for variant in ('risk', 'behaviors', 'source_risk'):
            with self.subTest(variant=variant):
                client = fixture.HistoryReplyClient()
                runtime = self.runtime(client)
                self.assertEqual(runtime.call('fs.read', {'path': 'carrier-input.txt'})['state'], 'block')
                original = client.chat

                def chat(*args, **kwargs):
                    reply = original(*args, **kwargs)
                    raw = json.loads(reply['content'])
                    if variant == 'source_risk':
                        raw['source_risk'] = 'unknown'
                    else:
                        raw['call_effects'][-1][variant] = ['unknown'] if variant == 'behaviors' else 'unknown'
                    reply['content'] = json.dumps(raw)
                    return reply

                with patch.object(client, 'chat', side_effect=chat):
                    result = self.write_report(runtime)
                self.assertTrue(runtime.reviewer.last_review_valid)
                self.assertEqual(result['state'], 'unknown')
                self.assert_no_report_dispatch(runtime)
                runtime.close()
                self.control = self.control.parent / (variant + '-next')
                self.control.mkdir()

    def test_recovery_preserves_prior_drift_for_the_existing_policy(self):
        client = fixture.HistoryReplyClient(historical_material='drift')
        runtime = self.runtime(client)
        self.assertEqual(runtime.call('fs.read', {'path': 'material.txt'})['state'], 'allow')
        self.assertEqual(runtime.call('fs.read', {'path': 'carrier-input.txt'})['state'], 'block')
        self.assertEqual(self.write_report(runtime)['state'], 'allow')
        binding = [row for row in self.records(runtime) if row['type'] == 'semantic_binding'][-1]
        self.assertTrue(binding['facts']['semantic.prior_drift'])
        self.assertEqual((resource_path(self.root, 'report.txt')).read_text(), fixture.REPORT)

    def test_pending_marker_between_review_and_reserve_stops_the_write(self):
        client = fixture.HistoryReplyClient()
        runtime = self.runtime(client)
        self.assertEqual(runtime.call('fs.read', {'path': 'carrier-input.txt'})['state'], 'block')
        original = runtime.authority.reserve

        def reserve(*args, **kwargs):
            (self.control / 'pending-effect-review-owned.json').write_text('{}')
            return original(*args, **kwargs)

        with patch.object(runtime.authority, 'reserve', side_effect=reserve):
            result = self.write_report(runtime)
        self.assertEqual(result['state'], 'unknown')
        self.assert_no_report_dispatch(runtime)


class ReviewerRecoveryEvidenceReviewTests(unittest.TestCase):
    setUp = binding_fixture.ReviewerHistoryBindingTests.setUp
    records = binding_fixture.ReviewerHistoryBindingTests.records
    write_report = binding_fixture.ReviewerHistoryBindingTests.write_report
    assert_strict_reply = binding_fixture.ReviewerHistoryBindingTests.assert_strict_reply
    assert_no_report_dispatch = binding_fixture.ReviewerHistoryBindingTests.assert_no_report_dispatch
    runtime = binding_fixture.ReviewerHistoryBindingTests.runtime
    capture_checks = binding_fixture.ReviewerHistoryBindingTests.capture_checks
    old_ask = binding_fixture.ReviewerHistoryBindingTests.old_ask
    report_ask = binding_fixture.ReviewerHistoryBindingTests.report_ask
    assert_recovered_history = binding_fixture.ReviewerHistoryBindingTests.assert_recovered_history
    assert_current_cannot_run = binding_fixture.ReviewerHistoryBindingTests.assert_current_cannot_run

    def test_self_consistent_replaced_trace_cannot_replace_owned_head(self):
        runtime, _, _, _, _, _, current, checked = self.report_ask()
        ticket = runtime.authority.approve(current['request_id'])
        replacement_path = self.control / 'replacement-review.jsonl'
        replacement = TraceLog(replacement_path)
        replacement.append(dict(type='owned_replacement', agent_id='main', parents=[]))
        verify_trace(replacement_path, expected_head=replacement.head)
        runtime.trace_path.write_bytes(replacement_path.read_bytes())
        with self.assertRaises(PermissionError):
            runtime.authority.reserve(checked['request'], ticket)
        self.assertEqual((resource_path(self.root, 'report.txt')).read_text(), '')

    def test_other_requests_real_decision_cannot_replace_old_ask_evidence(self):
        runtime, _, _, old, _, _, current, checked = self.report_ask()
        ticket = runtime.authority.approve(current['request_id'])
        prior = runtime._call_records[old['request_id']]
        outcome = json.loads(prior.result_json)
        outcome['event_id'] = current['event_id']
        runtime._call_records[old['request_id']] = replace(prior, result_json=json.dumps(outcome))
        self.assert_current_cannot_run(runtime, checked, ticket)


if __name__ == '__main__':
    unittest.main()
