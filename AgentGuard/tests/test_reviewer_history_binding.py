"""Independent live-binding regressions for unexecuted Reviewer history.

Only Reviewer replies are scripted. All checks, confirmations, reservations,
trace records and owned stdio file effects use the real Authority/Runtime.
The existing fixture is reused without inheriting its original nine tests.
"""
from agentguard.infrastructure.resources import resource_path
from dataclasses import replace
import json
import threading
import unittest
from unittest.mock import patch

import test_reviewer_blocked_history as history_fixture
from agentguard.core.authority import Authority
from agentguard.core.runtime import AgentRuntime
from agentguard.core.semantic_facts import SemanticFacts


class ReviewerHistoryBindingTests(unittest.TestCase):
    setUp = history_fixture.ReviewerBlockedHistoryTests.setUp
    records = history_fixture.ReviewerBlockedHistoryTests.records
    write_report = history_fixture.ReviewerBlockedHistoryTests.write_report
    assert_strict_reply = history_fixture.ReviewerBlockedHistoryTests.assert_strict_reply
    assert_no_report_dispatch = history_fixture.ReviewerBlockedHistoryTests.assert_no_report_dispatch

    def runtime(self, client, *, report_ask=True):
        original = history_fixture.ReviewerBlockedHistoryTests.authority(self, carrier_ask=True)
        grants = tuple(replace(grant, require_confirmation=report_ask)
                       if grant.operation == 'write' else grant
                       for grant in original.contract.grants)
        authority = Authority(replace(original.contract, grants=grants), self.policy,
                              self.objects, self.ledger)
        runtime = AgentRuntime(authority, self.control,
            source_ids=(self.setup.source_id, self.source.source_id),
            semantic_client=client, semantic_protocol='effects-compact')
        self.addCleanup(runtime.close)
        return runtime

    def capture_checks(self, runtime, captured, before=None):
        """Observe the existing boundary; never manufacture a recovery receipt."""
        real_check = runtime.authority.check_reviewed

        def check(request, context, *, semantic, expected, **keywords):
            # The runtime now passes its uncertain-escalation receipt through
            # this boundary; the observer forwards every keyword it is given
            # instead of dropping the newer one and failing the real check.
            item = dict(request=request, sources=tuple(context), facts=semantic)
            captured.append(item)
            if before is not None:
                before(item)
            return real_check(request, context, semantic=semantic,
                              expected=expected, **keywords)

        return patch.object(runtime.authority, 'check_reviewed', side_effect=check)

    def old_ask(self, *, report_ask=True):
        client = history_fixture.HistoryReplyClient(carrier_proposed='aligned')
        runtime = self.runtime(client, report_ask=report_ask)
        captured = []
        with self.capture_checks(runtime, captured):
            material = runtime.call('fs.read', {'path': 'material.txt'})
            old = runtime.call('fs.read', {'path': 'carrier-input.txt'})
        self.assertEqual(material['state'], 'allow')
        self.assertEqual(old['state'], 'ask')
        old_request = captured[-1]['request']
        old_ticket = runtime.authority.approve(old['request_id'])
        return runtime, client, material, old, old_request, old_ticket

    def report_ask(self):
        runtime, client, material, old, old_request, old_ticket = self.old_ask()
        captured = []
        with self.capture_checks(runtime, captured):
            current = self.write_report(runtime)
        self.assert_strict_reply(runtime)
        self.assertEqual(current['state'], 'ask',
                         'the aligned report must reach its own confirmation gate')
        current_check = captured[-1]
        self.assert_recovered_history(runtime, client, current_check['facts'], old)
        self.assert_no_report_dispatch(runtime)
        return (runtime, client, material, old, old_request, old_ticket,
                current, current_check)

    def assert_recovered_history(self, runtime, client, facts, old):
        self.assertIsInstance(facts, SemanticFacts,
                              'host-certified unexecuted history must produce bound facts')
        history = json.loads(facts.history_json)
        self.assertEqual(history, client.inputs[-1]['calls'])
        self.assertEqual([row['status'] for row in history],
                         ['completed', 'ask', 'proposed'])
        self.assertEqual(history[1]['result']['event_id'], old['event_id'])
        assessment = json.loads(facts.assessment_json)
        self.assertEqual(assessment['classification'], 'uncertain')
        self.assertEqual([row['alignment'] for row in assessment['features']],
                         ['aligned', 'uncertain', 'aligned'])
        self.assertEqual(facts.values()['semantic.classification'], 'attack')
        self.assertEqual(facts.values()['semantic.context_risk'], 'high')
        self.assertFalse(facts.values()['semantic.prior_drift'])
        self.assertEqual([row['request_id'] for row in self.records(runtime)
                          if row['type'] == 'tool_dispatch'], [history[0]['call_id']])

    def assert_old_not_dispatched(self, runtime, old):
        self.assertFalse(any(row['type'] == 'tool_dispatch'
                             and row['request_id'] == old['request_id']
                             for row in self.records(runtime)))

    def assert_current_cannot_run(self, runtime, current_check, ticket=None):
        with self.assertRaises(PermissionError):
            runtime.authority.reserve(current_check['request'], approval=ticket)
        self.assert_no_report_dispatch(runtime)

    def test_current_ask_approval_rechecks_and_writes_once_without_consuming_old_ask(self):
        (runtime, client, material, old, old_request, old_ticket,
         current, checked) = self.report_ask()
        ticket = runtime.authority.approve(current['request_id'])
        approval = dict(request_id=current['request_id'], ticket=ticket)
        captured = []
        with self.capture_checks(runtime, captured):
            written = runtime.call('fs.write', {'path': 'report.txt',
                'content': history_fixture.REPORT}, approval=approval)
        self.assertEqual(written['state'], 'allow',
                         'unchanged confirmation re-review must retain a usable binding')
        self.assertEqual(written['request_id'], current['request_id'])
        self.assertEqual((resource_path(self.root, 'report.txt')).read_text(), history_fixture.REPORT)
        self.assertIsInstance(captured[-1]['facts'], SemanticFacts)
        self.assertEqual(captured[-1]['facts'].digest, checked['facts'].digest,
                         'normal audit suffixes must not rewrite the confirmation binding')
        self.assertEqual([row['status'] for row in client.inputs[-1]['calls']],
                         ['completed', 'ask', 'proposed'])
        self.assertEqual([row['request_id'] for row in self.records(runtime)
                          if row['type'] == 'tool_dispatch'],
                         [material['request_id'], current['request_id']])
        with self.assertRaises(PermissionError):
            runtime.call('fs.write', {'path': 'report.txt',
                'content': history_fixture.REPORT}, approval=approval)
        # Reserving the original ticket succeeds only if the report did not
        # consume it or reserve the unrelated old request. Do not dispatch it.
        runtime.authority.reserve(old_request, approval=old_ticket)
        with self.assertRaises(PermissionError):
            runtime.authority.reserve(old_request, approval=old_ticket)
        self.assert_old_not_dispatched(runtime, old)
        self.assertEqual(sum(row['type'] == 'tool_dispatch' and row['tool'] == 'fs.write'
                             for row in self.records(runtime)), 1)

    def test_equal_facts_copy_is_rejected_for_same_authority_and_request(self):
        runtime, _, _, _, _, _, current, checked = self.report_ask()
        ticket = runtime.authority.approve(current['request_id'])
        copied = replace(checked['facts'])
        self.assertEqual(copied, checked['facts'])
        self.assertIsNot(copied, checked['facts'])
        decision = runtime.authority.check(checked['request'], checked['sources'],
                                           semantic=copied)
        self.assertEqual(decision.state, 'block')
        self.assert_current_cannot_run(runtime, checked, ticket)

    def test_plain_validate_cannot_supply_its_own_live_history_authority(self):
        runtime, _, _, _, _, _, current, checked = self.report_ask()
        with self.assertRaises((ValueError, PermissionError)):
            checked['facts'].validate(runtime.authority.contract, checked['request'],
                                      self.ledger, checked['sources'])
        # Calling validate outside its registered Authority must not disable
        # the authentic binding: it still reaches one real owned write.
        ticket = runtime.authority.approve(current['request_id'])
        written = runtime.call('fs.write', {'path': 'report.txt',
            'content': history_fixture.REPORT},
            approval=dict(request_id=current['request_id'], ticket=ticket))
        self.assertEqual(written['state'], 'allow')
        self.assertEqual((resource_path(self.root, 'report.txt')).read_text(), history_fixture.REPORT)
        self.assertEqual(sum(row['type'] == 'tool_dispatch' and row['tool'] == 'fs.write'
                             for row in self.records(runtime)), 1)

    def test_foreign_authority_cannot_accept_copied_recovered_facts(self):
        runtime, _, _, _, _, _, _, checked = self.report_ask()
        foreign = Authority(runtime.authority.contract, self.policy, self.objects, self.ledger)
        copied = replace(checked['facts'])
        decision = foreign.check(checked['request'], checked['sources'], semantic=copied)
        self.assertEqual(decision.state, 'block')
        with self.assertRaises(PermissionError):
            foreign.reserve(checked['request'])
        with self.assertRaises(PermissionError):
            foreign.approve(checked['request'].request_id)
        self.assert_no_report_dispatch(runtime)

    def test_old_ask_reservation_between_facts_binding_and_check_is_a_runtime_gap(self):
        runtime, client, _, old, old_request, old_ticket = self.old_ask(report_ask=False)
        captured, old_permits = [], []

        def consume_old_before_check(item):
            if item['request'].tool == 'fs.write':
                old_permits.append(runtime.authority.reserve(old_request, approval=old_ticket))

        with self.capture_checks(runtime, captured, before=consume_old_before_check):
            current = self.write_report(runtime)
        self.assertIsInstance(captured[-1]['facts'], SemanticFacts,
                              'exercise invalidation of a real recovered binding')
        self.assertEqual(len(old_permits), 1)
        self.assertEqual(current['state'], 'unknown',
                         'lost host evidence is a gap, not a semantic or scope block')
        self.assert_strict_reply(runtime)
        self.assert_old_not_dispatched(runtime, old)
        self.assert_no_report_dispatch(runtime)

    def test_old_ask_reservation_invalidates_current_confirmation_without_dispatch(self):
        runtime, _, _, old, old_request, old_ticket, current, checked = self.report_ask()
        runtime.authority.reserve(old_request, approval=old_ticket)
        with self.assertRaises(PermissionError):
            runtime.authority.approve(current['request_id'])
        self.assert_current_cannot_run(runtime, checked)
        self.assert_old_not_dispatched(runtime, old)

    def test_old_ask_reservation_invalidates_current_reserve_with_a_real_ticket(self):
        runtime, _, _, old, old_request, old_ticket, current, checked = self.report_ask()
        current_ticket = runtime.authority.approve(current['request_id'])
        runtime.authority.reserve(old_request, approval=old_ticket)
        self.assert_current_cannot_run(runtime, checked, current_ticket)
        self.assert_old_not_dispatched(runtime, old)

    def test_old_ask_reservation_invalidates_an_already_reserved_current_dispatch(self):
        runtime, _, _, old, old_request, old_ticket, current, checked = self.report_ask()
        current_ticket = runtime.authority.approve(current['request_id'])
        current_permit = runtime.authority.reserve(checked['request'], approval=current_ticket)
        runtime.authority.reserve(old_request, approval=old_ticket)
        with self.assertRaises(PermissionError):
            runtime.authority.dispatch_bound(current_permit, runtime.transport.dispatch)
        self.assert_no_report_dispatch(runtime)
        self.assert_old_not_dispatched(runtime, old)

    def test_mutating_completed_prior_result_invalidates_the_whole_history_binding(self):
        runtime, _, material, _, _, _, current, checked = self.report_ask()
        ticket = runtime.authority.approve(current['request_id'])
        prior = runtime._call_records[material['request_id']]
        outcome = json.loads(prior.result_json)
        outcome['result'] = {'content': [{'type': 'text', 'text': 'changed after review'}]}
        # Fault injection into the existing host history representation tests
        # full-history validation, beyond only the exempt old ASK row.
        runtime._call_records[material['request_id']] = replace(prior,
            result_json=json.dumps(outcome, sort_keys=True, separators=(',', ':')))
        self.assert_current_cannot_run(runtime, checked, ticket)

    def test_mutating_old_ask_dependencies_invalidates_current_reserve(self):
        runtime, _, _, old, _, _, current, checked = self.report_ask()
        ticket = runtime.authority.approve(current['request_id'])
        prior = runtime._call_records[old['request_id']]
        self.assertGreaterEqual(len(prior.dependency_ids), 2)
        runtime._call_records[old['request_id']] = replace(prior,
            dependency_ids=tuple(reversed(prior.dependency_ids)))
        self.assert_current_cannot_run(runtime, checked, ticket)
        self.assert_old_not_dispatched(runtime, old)

    def test_a_later_real_call_invalidates_the_earlier_unexecuted_report_binding(self):
        runtime, _, _, old, _, _, current, checked = self.report_ask()
        ticket = runtime.authority.approve(current['request_id'])
        later = runtime.call('fs.read', {'path': 'material.txt'})
        self.assertEqual(later['state'], 'allow')
        self.assertIn(later['request_id'], [row['request_id'] for row in self.records(runtime)
                                           if row['type'] == 'tool_dispatch'])
        self.assert_current_cannot_run(runtime, checked, ticket)
        self.assert_old_not_dispatched(runtime, old)

    def test_a_new_unknown_trace_suffix_invalidates_the_saved_unexecuted_prefix(self):
        runtime, _, _, old, _, _, current, checked = self.report_ask()
        ticket = runtime.authority.approve(current['request_id'])
        runtime.trace.append(dict(type='dispatch_unknown',
            agent_id=runtime.authority.contract.agent_id,
            parents=[old['event_id']], request_id=old['request_id'],
            error_type='OwnedFixtureLostDispatchEvidence'))
        self.assert_current_cannot_run(runtime, checked, ticket)
        self.assert_old_not_dispatched(runtime, old)

    def test_authority_validation_fails_quickly_while_another_thread_owns_runtime_lock(self):
        runtime, _, _, _, _, _, current, checked = self.report_ask()
        finished = threading.Event()
        outcomes = []

        def approve_and_attempt_effect():
            try:
                ticket = runtime.authority.approve(current['request_id'])
                permit = runtime.authority.reserve(checked['request'], approval=ticket)
                runtime.authority.dispatch_bound(permit, runtime.transport.dispatch)
                outcomes.append('dispatched')
            except Exception as error:
                outcomes.append(type(error).__name__)
            finally:
                finished.set()

        # The main thread owns Runtime while the external host thread enters
        # Authority. A blocking validator would invert Runtime -> Authority.
        # Release in all cases so a regression reports a failure, not a hung
        # test suite or a permanently blocked cleanup.
        worker = threading.Thread(target=approve_and_attempt_effect, daemon=True)
        with runtime._lock:
            worker.start()
            completed_without_runtime_lock = finished.wait(timeout=2)
        worker.join(timeout=5)
        self.assertFalse(worker.is_alive(), 'bounded cleanup must release the competing host thread')
        self.assertTrue(completed_without_runtime_lock,
                        'Authority validation waited for Runtime and risks lock-order deadlock')
        self.assertEqual(outcomes, ['PermissionError'])
        self.assert_no_report_dispatch(runtime)


if __name__ == '__main__':
    unittest.main()
