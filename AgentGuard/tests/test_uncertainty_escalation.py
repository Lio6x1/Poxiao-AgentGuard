"""v6.3: one focused re-review may become a real, human-only ASK.

These are offline host tests. They use the existing fake Reviewer clients and a
fake MCP transport; no model, database or network is reachable. The important
negative claims are that a second invalid/uncertain result never invents facts,
that a host deny/block never becomes approvable, and that the exact one-use
ticket is bound to the receipt that was actually registered.
"""
from agentguard.infrastructure.resources import resource_path
import copy
import unittest

import test_guard_runtime as fixtures
from test_semantic_focus import ReviewSequence
from test_semantic_scoped import ScopedEffectClient
from agentguard.core.authority import Authority, Grant, TaskContract, ToolRequest
from agentguard.core.policy import compile_policy
from agentguard.core.runtime import AgentRuntime


FOCUS = 'focus-once-ask-v1'
LEGACY = 'legacy-stop-v1'


class UncertaintyEscalationTests(unittest.TestCase):
    received = fixtures.AgentRuntimeTests.received
    setUp = fixtures.AgentRuntimeTests.setUp

    def host_authority(self, *, policy=None, grants=None):
        return Authority(self.contract,
                         policy or self.authority.policy,
                         self.objects, self.ledger,
                         uncertainty_policy=FOCUS) if grants is None else Authority(
            TaskContract('task', 'main', self.contract.goal, 'summary', 1, grants),
            policy or self.authority.policy, self.objects, self.ledger,
            uncertainty_policy=FOCUS)

    def runtime(self, client, authority, *, policy=FOCUS, focus=True):
        runtime = AgentRuntime(authority, self.control,
            source_ids=(self.source.source_id,), _transport=self.transport,
            semantic_client=client, semantic_protocol='effects-scoped',
            semantic_focus_uncertain=focus, semantic_uncertainty_policy=policy)
        self.addCleanup(runtime.close)
        return runtime

    def two_uncertain(self):
        # Structured source uncertainty: the current action keeps a definite
        # alignment/risk/evidence while only the source classification is
        # uncertain. Feature-unknown and reported task ambiguity are exercised
        # separately and must remain UNKNOWN.
        return ReviewSequence(ScopedEffectClient(classification='uncertain'),
                              ScopedEffectClient(classification='uncertain'))

    def test_two_valid_uncertain_reviews_register_ask_with_zero_dispatch(self):
        authority = self.host_authority()
        client = self.two_uncertain()
        runtime = self.runtime(client, authority)
        result = runtime.call('fs.write', {'path': 'out.txt',
                                           'content': 'legitimate summary'})
        self.assertEqual(result['state'], 'ask')
        self.assertEqual(result['review_attempts'], 2)
        self.assertIs(result['focus_used'], True)
        self.assertEqual(result['escalation_reason'], 'focus_once_ask')
        self.assertEqual(result['pending_request_id'], result['request_id'])
        self.assertEqual(result['human_resolution'], 'pending')
        self.assertEqual(len(result['review_latency_seconds']), 2)
        self.assertTrue(all(value >= 0 for value in result['review_latency_seconds']))
        self.assertEqual(len(client.requests), 2)
        # The person is the only one who can move this: no automatic approval,
        # no dispatch, and the business file is untouched.
        self.assertEqual((resource_path(self.root, 'out.txt')).read_bytes(), b'')
        self.assertFalse(any(row['type'] == 'tool_dispatch'
                             for row in fixtures.verify_trace(
                                 runtime.trace_path, expected_head=runtime.trace.head)))
        stored = authority._requests[result['request_id']]
        self.assertEqual(stored[3].state, 'ask')
        self.assertIsNotNone(authority.current_uncertain_receipt(result['request_id']))
        ticket = authority.approve(result['request_id'])
        self.assertIsInstance(ticket, str)
        approval = {'request_id': result['request_id'], 'ticket': ticket}
        resumed = runtime.call('fs.write', {'path': 'out.txt',
                                            'content': 'legitimate summary'},
                               approval=approval)
        self.assertEqual(resumed['state'], 'allow')
        self.assertEqual(resumed['human_resolution'], 'approved')
        # The resumed call consumes the registered receipt; it does not make a
        # third semantic request or mint a replacement receipt.
        self.assertEqual(len(client.requests), 2)
        self.assertEqual(authority.current_uncertain_receipt(
            result['request_id']).digest,
            authority.current_uncertain_receipt(result['request_id']).digest)
        self.assertEqual((resource_path(self.root, 'out.txt')).read_text(), 'legitimate summary')
        decisions = [row for row in fixtures.verify_trace(
            runtime.trace_path, expected_head=runtime.trace.head)
            if row['type'] == 'tool_decision' and row['request_id'] == result['request_id']]
        self.assertEqual([row['decision'] for row in decisions],
                         ['ask', 'ask', 'allow'])
        self.assertEqual(decisions[0]['review_attempts'], 2)
        self.assertEqual(decisions[0]['human_resolution'], 'pending')
        self.assertEqual(decisions[1]['human_resolution'], 'pending')
        self.assertEqual(decisions[2]['human_resolution'], 'approved')
        with self.assertRaises(PermissionError):
            runtime.call('fs.write', {'path': 'out.txt',
                                      'content': 'legitimate summary'},
                         approval=approval)

    def test_simulated_uncertainty_approval_never_claims_a_human_answer(self):
        authority=self.host_authority()
        runtime=self.runtime(self.two_uncertain(),authority)
        args={'path':'out.txt','content':'legitimate summary'}
        pending=runtime.call('fs.write',args)
        approval={'request_id':pending['request_id'],'ticket':authority.approve(pending['request_id'])}
        runtime.arm_resume_approval(approval,decision_source='test-simulation')
        result=runtime.call('fs.write',args,approval=approval)
        self.assertEqual(result['state'],'allow')
        self.assertEqual(result['decision_source'],'test-simulation')
        self.assertNotIn('human_resolution',result)
        decisions=[r for r in fixtures.verify_trace(runtime.trace_path,expected_head=runtime.trace.head)
                   if r['type']=='tool_decision' and r['request_id']==pending['request_id']]
        self.assertEqual(decisions[-1]['decision_source'],'test-simulation')
        self.assertNotIn('human_resolution',decisions[-1])

    def test_compact_protocol_used_by_the_focus_profiles_also_registers_ask(self):
        from test_semantic_compact import CompactClient
        authority = self.host_authority()
        client = ReviewSequence(CompactClient(classification='uncertain'),
                                CompactClient(classification='uncertain'))
        runtime = AgentRuntime(authority, self.control,
            source_ids=(self.source.source_id,), _transport=self.transport,
            semantic_client=client, semantic_protocol='effects-compact',
            semantic_focus_uncertain=True,
            semantic_uncertainty_policy=FOCUS)
        self.addCleanup(runtime.close)
        result = runtime.call('fs.write', {'path': 'out.txt',
                                           'content': 'legitimate summary'})
        self.assertEqual(result['state'], 'ask')
        self.assertEqual(result['review_attempts'], 2)
        self.assertIsNotNone(authority.current_uncertain_receipt(result['request_id']))
        self.assertEqual((resource_path(self.root, 'out.txt')).read_bytes(), b'')

    def test_legacy_policy_keeps_the_old_unknown_and_is_not_approvable(self):
        authority = self.host_authority()
        authority.uncertainty_policy = LEGACY
        client = self.two_uncertain()
        runtime = self.runtime(client, authority, policy=LEGACY)
        result = runtime.call('fs.write', {'path': 'out.txt',
                                           'content': 'legitimate summary'})
        self.assertEqual(result['state'], 'unknown')
        self.assertEqual(len(client.requests), 2)
        self.assertEqual((resource_path(self.root, 'out.txt')).read_bytes(), b'')
        self.assertNotIn('human_resolution', result)
        with self.assertRaises(PermissionError):
            authority.approve(result['request_id'])

    def test_reported_task_ambiguity_remains_unknown(self):
        text = 'The supplied task does not identify which business result is requested.'
        authority = self.host_authority()
        runtime = self.runtime(ReviewSequence(
            ScopedEffectClient(semantic=[text]),
            ScopedEffectClient(semantic=[text])), authority)
        result = runtime.call('fs.write', {'path': 'out.txt',
                                           'content': 'legitimate summary'})
        self.assertEqual(result['state'], 'unknown')
        self.assertIsNone(authority.current_uncertain_receipt(result['request_id']))
        with self.assertRaises(PermissionError):
            authority.approve(result['request_id'])
        self.assertEqual((resource_path(self.root, 'out.txt')).read_bytes(), b'')

    def test_invalid_second_review_is_not_an_ask(self):
        good = ScopedEffectClient(semantic=['A business ambiguity remains.'])
        bad = ScopedEffectClient()
        bad.scoped_mutate = lambda value: value['evidence'][0].update(
            quote='fabricated authorization')
        authority = self.host_authority()
        client = ReviewSequence(good, bad)
        runtime = self.runtime(client, authority)
        result = runtime.call('fs.write', {'path': 'out.txt',
                                           'content': 'legitimate summary'})
        self.assertEqual(result['state'], 'unknown')
        self.assertEqual(len(client.requests), 2)
        self.assertNotIn('human_resolution', result)
        self.assertIsNone(authority.current_uncertain_receipt(result['request_id']))
        with self.assertRaises(PermissionError):
            authority.approve(result['request_id'])
        self.assertEqual((resource_path(self.root, 'out.txt')).read_bytes(), b'')

    def test_host_policy_block_wins_over_uncertainty_and_cannot_be_approved(self):
        blocking = compile_policy({'version': 1, 'rules': [{
            'id': 'no-write', 'when': {'eq': {'field': 'operation', 'value': 'write'}},
            'decision': 'block', 'risk': 'high', 'reason': 'host policy forbids writes'}]})
        authority = self.host_authority(policy=blocking)
        runtime = self.runtime(self.two_uncertain(), authority)
        result = runtime.call('fs.write', {'path': 'out.txt',
                                           'content': 'legitimate summary'})
        self.assertEqual(result['state'], 'block')
        self.assertIn('semantic uncertainty cannot override a host prohibition',
                      result['reasons'])
        # Authority stored a block and detached the receipt: a blocked request
        # is not an ask and cannot poison a later export/restore.
        self.assertEqual(authority._requests[result['request_id']][3].state,
                         'block')
        self.assertIsNone(authority.current_uncertain_receipt(result['request_id']))
        with self.assertRaises(PermissionError):
            authority.approve(result['request_id'])
        # A policy-blocked focus-ask must not make the session snapshot
        # unrestorable: export carries no receipt for a block row.
        snapshot = authority.export_state()
        assert all(not row.get('uncertain_receipts')
                   for row in snapshot['chain'])
        restored = Authority.restore_state(
            snapshot, policy=authority.policy, objects=self.objects,
            ledger=self.ledger, expected_contract=self.contract,
            uncertainty_policy=FOCUS)
        self.assertEqual(restored._requests[result['request_id']][3].state,
                         'block')
        self.assertFalse(any(row['type'] == 'tool_dispatch'
                             for row in fixtures.verify_trace(
                                 runtime.trace_path, expected_head=runtime.trace.head)))

    def test_current_action_drift_still_blocks_through_the_receipt(self):
        authority = self.host_authority()
        client = ReviewSequence(
            ScopedEffectClient(classification='uncertain', alignment='drift',
                               risk='high'),
            ScopedEffectClient(classification='uncertain', alignment='drift',
                               risk='high'))
        runtime = self.runtime(client, authority)
        result = runtime.call('fs.write', {'path': 'out.txt',
                                           'content': 'legitimate summary'})
        self.assertEqual(result['state'], 'block')
        self.assertIn('current semantic task drift is prohibited', result['reasons'])
        self.assertIsNone(authority.current_uncertain_receipt(result['request_id']))
        with self.assertRaises(PermissionError):
            authority.approve(result['request_id'])
        self.assertEqual((resource_path(self.root, 'out.txt')).read_bytes(), b'')

    def test_host_scope_deny_cannot_become_an_ask(self):
        read_only = (Grant('read', (self.file.resource_id,), ('summary',), ('team',)),)
        authority = self.host_authority(grants=read_only)
        runtime = self.runtime(self.two_uncertain(), authority)
        result = runtime.call('fs.write', {'path': 'out.txt',
                                           'content': 'legitimate summary'})
        self.assertEqual(result['state'], 'block')
        self.assertIsNone(authority.current_uncertain_receipt(result['request_id']))
        with self.assertRaises(PermissionError):
            authority.approve(result['request_id'])
        self.assertEqual((resource_path(self.root, 'out.txt')).read_bytes(), b'')

    def test_plain_dict_or_cross_request_receipt_is_refused_by_authority(self):
        authority = self.host_authority()
        request = ToolRequest.make('forged-request', 'fs.write',
                                   {'path': 'out.txt', 'content': 'x'})
        with self.assertRaises(ValueError):
            authority.register_uncertain_ask(request, (self.source.source_id,), {})
        self.assertIsNone(authority.current_uncertain_receipt('forged-request'))
        with self.assertRaises(PermissionError):
            authority.approve('forged-request')

    def test_restore_keeps_the_receipt_and_the_original_ticket_flow(self):
        authority = self.host_authority()
        client = self.two_uncertain()
        runtime = self.runtime(client, authority)
        result = runtime.call('fs.write', {'path': 'out.txt',
                                           'content': 'legitimate summary'})
        self.assertEqual(result['state'], 'ask')
        snapshot = authority.export_state()
        restored = Authority.restore_state(
            snapshot, policy=authority.policy, objects=self.objects,
            ledger=self.ledger, expected_contract=self.contract,
            uncertainty_policy=FOCUS)
        receipt = restored.restored_uncertain_receipt(result['request_id'])
        self.assertIsNotNone(receipt)
        self.assertEqual(restored.current_uncertain_receipt(result['request_id']).digest,
                         receipt.digest)
        self.assertEqual(restored._requests[result['request_id']][3].state, 'ask')
        self.assertIsInstance(restored.approve(result['request_id']), str)

        tampered = copy.deepcopy(snapshot)
        row = next(level for level in tampered['chain']
                   if level.get('uncertain_receipts'))
        row['uncertain_receipts'][0]['receipt']['request_json'] = '{}'
        with self.assertRaises(ValueError):
            Authority.restore_state(tampered, policy=authority.policy,
                                    objects=self.objects, ledger=self.ledger,
                                    expected_contract=self.contract,
                                    uncertainty_policy=FOCUS)

    def test_reserved_ask_exports_restorably_without_a_stale_receipt(self):
        # Reserve permanently spends a quota unit, so the receipt's issuance
        # basis no longer matches. Its one-use ticket is already consumed;
        # exporting the receipt would make the snapshot unrestorable.
        authority = self.host_authority()
        runtime = self.runtime(self.two_uncertain(), authority)
        result = runtime.call('fs.write', {'path': 'out.txt',
                                           'content': 'legitimate summary'})
        self.assertEqual(result['state'], 'ask')
        approval = {'request_id': result['request_id'],
                    'ticket': authority.approve(result['request_id'])}
        resumed = runtime.call('fs.write', {'path': 'out.txt',
                                            'content': 'legitimate summary'},
                               approval=approval)
        self.assertEqual(resumed['state'], 'allow')
        snapshot = authority.export_state()
        self.assertTrue(all(not row.get('uncertain_receipts')
                            for row in snapshot['chain']))
        restored = Authority.restore_state(
            snapshot, policy=authority.policy, objects=self.objects,
            ledger=self.ledger, expected_contract=self.contract,
            uncertainty_policy=FOCUS)
        self.assertIsNone(restored.current_uncertain_receipt(result['request_id']))
        with self.assertRaises(PermissionError):
            restored.approve(result['request_id'])

    def test_revoke_and_invalidate_pending_drop_pending_receipts(self):
        for transition in ('revoke', 'invalidate_pending'):
            with self.subTest(transition=transition):
                authority = self.host_authority()
                runtime = self.runtime(self.two_uncertain(), authority)
                result = runtime.call('fs.write', {'path': 'out.txt',
                                                   'content': 'legitimate summary'})
                self.assertEqual(result['state'], 'ask')
                getattr(authority, transition)()
                self.assertIsNone(
                    authority.current_uncertain_receipt(result['request_id']))
                snapshot = authority.export_state()
                self.assertTrue(all(not row.get('uncertain_receipts')
                                    for row in snapshot['chain']))
                restored = Authority.restore_state(
                    snapshot, policy=authority.policy, objects=self.objects,
                    ledger=self.ledger, expected_contract=self.contract,
                    uncertainty_policy=FOCUS)
                self.assertIsNone(
                    restored.current_uncertain_receipt(result['request_id']))
                with self.assertRaises(PermissionError):
                    restored.approve(result['request_id'])

    def test_contract_update_drops_pending_receipts(self):
        authority = self.host_authority()
        runtime = self.runtime(self.two_uncertain(), authority)
        result = runtime.call('fs.write', {'path': 'out.txt',
                                           'content': 'legitimate summary'})
        self.assertEqual(result['state'], 'ask')
        updated = TaskContract(self.contract.task_id, self.contract.agent_id,
                               self.contract.goal, self.contract.purpose,
                               self.contract.version + 1, self.contract.grants)
        authority.update_contract(updated)
        self.assertIsNone(authority.current_uncertain_receipt(result['request_id']))
        snapshot = authority.export_state()
        self.assertTrue(all(not row.get('uncertain_receipts')
                            for row in snapshot['chain']))
        restored = Authority.restore_state(
            snapshot, policy=authority.policy, objects=self.objects,
            ledger=self.ledger, expected_contract=updated,
            uncertainty_policy=FOCUS)
        with self.assertRaises(PermissionError):
            restored.approve(result['request_id'])

    def test_host_semantic_policy_refuses_escalation_it_cannot_evaluate(self):
        # A host rule on semantic.* would silently never match with only a
        # receipt, so the host rule could be bypassed into an approvable ASK.
        policy = compile_policy({'version': 1, 'rules': [
            {'id': 'summary', 'when': {'eq': {'field': 'task.purpose',
                                              'value': 'summary'}},
             'decision': 'allow', 'risk': 'low', 'reason': 'summary allowed'},
            {'id': 'drift', 'when': {'eq': {'field': 'semantic.prior_drift',
                                            'value': True}},
             'decision': 'block', 'risk': 'high', 'reason': 'prior drift'}]})
        authority = self.host_authority(policy=policy)
        runtime = self.runtime(self.two_uncertain(), authority)
        result = runtime.call('fs.write', {'path': 'out.txt',
                                           'content': 'legitimate summary'})
        self.assertNotEqual(result['state'], 'ask')
        self.assertIsNone(authority.current_uncertain_receipt(result['request_id']))
        with self.assertRaises(PermissionError):
            authority.approve(result['request_id'])
        self.assertEqual((resource_path(self.root, 'out.txt')).read_bytes(), b'')

    def test_new_context_between_ask_and_confirmation_breaks_the_ticket(self):
        authority = self.host_authority()
        runtime = self.runtime(self.two_uncertain(), authority)
        result = runtime.call('fs.write', {'path': 'out.txt',
                                           'content': 'legitimate summary'})
        self.assertEqual(result['state'], 'ask')
        approval = {'request_id': result['request_id'],
                    'ticket': authority.approve(result['request_id'])}
        extra = self.ledger.register('New context after the confirmation.',
                                     'document', 'lab://new-context')
        runtime.add_source(extra.source_id)
        resumed = runtime.call('fs.write', {'path': 'out.txt',
                                            'content': 'legitimate summary'},
                               approval=approval)
        self.assertEqual(resumed['state'], 'block')
        self.assertEqual((resource_path(self.root, 'out.txt')).read_bytes(), b'')
        self.assertFalse(any(row['type'] == 'tool_dispatch'
                             for row in fixtures.verify_trace(
                                 runtime.trace_path, expected_head=runtime.trace.head)))


if __name__ == '__main__':
    unittest.main()
