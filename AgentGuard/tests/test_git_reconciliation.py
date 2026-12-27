"""Owned root-snapshot Git effects and human UNKNOWN review, with no replay."""
import json
from pathlib import Path
import unittest
from unittest.mock import patch

import test_git_views as fixtures
from test_git_mcp import git_failure_detail
from agentguard.core.audit import verify_trace
from agentguard.core.git_views import GitExportView
from agentguard.core.reconciliation import EffectReconciler
from agentguard.core.runtime import AgentRuntime


class GitReconciliationTests(unittest.TestCase):
    def setUp(self):
        fixtures.GitViewTests.setUp(self)
        inputs = fixtures.GitViewTests.prepare(self)
        self.view = GitExportView.build(self.authority, self.lab, inputs)
        self.before = self.lab.observe()['destination']
        self.runtime = AgentRuntime(self.authority, self.control, source_ids=(self.user.source_id,),
            git_labs={str(self.lab.repository): self.lab})
        self.addCleanup(self.runtime.close)
        self.args = dict(repository='repository', branch='main')

    def lose_return(self):
        original = self.runtime._event
        def fail(kind, *args, **kwargs):
            if kind == 'tool_return':
                raise OSError('fixture lost reply after real owned Git push')
            return original(kind, *args, **kwargs)
        with patch.object(self.runtime, '_event', side_effect=fail):
            outcome = self.runtime.call('git.push', self.args)
        self.assertEqual(outcome['state'], 'unknown')
        return outcome

    def marker(self):
        marker, = self.control.glob('pending-effect-*.json')
        return marker

    def inspect(self, host=None):
        return (host or self.runtime.effect_reconciler).inspect(self.marker(),
            trace_path=self.runtime.trace_path, expected_trace_head=self.runtime.trace.head)

    def test_actual_root_snapshot_lost_return_can_be_sealed_without_push_replay(self):
        outcome = self.lose_return()
        self.assertEqual(self.lab.observe()['destination'], self.view.commit)
        before = self.lab.observe()
        host = EffectReconciler(self.control, self.business)
        inspection = self.inspect(host)
        self.assertEqual(inspection.as_dict()['disposition'], 'postcondition_present')
        receipt = host.resolve(inspection, confirmation=inspection.confirmation,
            reason='Human checked the exact owned destination root snapshot; historical push reply stays UNKNOWN.')
        self.assertEqual(receipt['past_result'], 'unknown')
        self.assertFalse(receipt['replay_permitted'])
        self.assertEqual(self.lab.observe(), before)
        self.assertEqual(self.lab.tree_contents(self.view.commit, destination=True), dict(self.view.files))
        historical, = EffectReconciler(self.control, self.business).resumed_history()
        self.assertEqual(historical['call_history'][-1]['status'], 'unknown')
        self.assertEqual(historical['call_history'][-1]['call_id'], outcome['request_id'])
        self.assertEqual(historical['authority_state'][0]['uses'][-1], 1)
        self.assertTrue(set(self.view.source_ids).issubset(
            source['source_id'] for source in historical['history_source_bundle']['sources']))
        rows = verify_trace(self.runtime.trace_path, expected_head=self.runtime.trace.head)
        self.assertEqual(sum(row['type'] == 'tool_dispatch' for row in rows), 1)
        self.assertTrue(any(row['type'] == 'dispatch_unknown' for row in rows))

    def test_pending_marker_pins_the_actual_immutable_commit_and_old_lease(self):
        self.lose_return()
        marker = json.loads(self.marker().read_bytes())
        binding = marker.get('git_binding')
        self.assertIsInstance(binding, dict, 'Git pending marker lacks the authenticated immutable push binding')
        self.assertEqual(binding['source_oid'], self.view.commit)
        self.assertEqual(binding['expected_destination_oid'], self.before)
        self.assertEqual(binding['ref'], 'refs/heads/main')

    def test_inspect_then_destination_drift_refuses_seal(self):
        self.lose_return()
        host = EffectReconciler(self.control, self.business)
        inspection = self.inspect(host)
        self.assertEqual(inspection.as_dict()['disposition'], 'postcondition_present')
        self.lab._run(self.lab.destination, ['update-ref', 'refs/heads/main', self.before])
        with self.assertRaises((ValueError, PermissionError)):
            host.resolve(inspection, confirmation=inspection.confirmation, reason='stale snapshot')
        with self.assertRaises(RuntimeError):
            host.require_resolved()

    def test_parented_history_does_not_acquire_root_snapshot_recovery(self):
        self.lab.stage_text('OWNED later parented fixture')
        self.assertIsNone(self.lab.export_view)
        self.lose_return()
        host = EffectReconciler(self.control, self.business)
        inspection = self.inspect(host)
        self.assertEqual(inspection.as_dict()['disposition'], 'unresolved')
        with self.assertRaises(ValueError):
            host.resolve(inspection,
                confirmation=inspection.confirmation, reason='cannot infer root-only observer')

    def test_normal_root_export_still_has_independent_known_completion(self):
        outcome = self.runtime.call('git.push', self.args)
        self.assertEqual(outcome['state'], 'allow', git_failure_detail(self.runtime, outcome))
        receipt, = self.runtime.effect_reconciler.require_resolved()
        self.assertEqual(receipt['state'], 'completed')
        self.assertEqual(self.lab.observe()['destination'], self.view.commit)

    def test_eight_file_root_export_completes_with_default_rpc_budget(self):
        self.runtime.close()
        inputs = tuple(fixtures.GitInput('docs/fact-' + str(index) + '.txt', 'facts.txt', self.source.source_id)
                       for index in range(8))
        self.view = GitExportView.build(self.authority, self.lab, inputs)
        self.runtime = AgentRuntime(self.authority, self.control, source_ids=(self.user.source_id,),
            git_labs={str(self.lab.repository): self.lab})
        self.addCleanup(self.runtime.close)
        self.assertEqual(self.runtime.transport.clients['operations'].timeout, 2)
        outcome = self.runtime.call('git.push', self.args)
        self.assertEqual(outcome['state'], 'allow', git_failure_detail(self.runtime, outcome))
        receipt, = self.runtime.effect_reconciler.require_resolved()
        self.assertEqual(receipt['state'], 'completed')
        self.assertEqual(self.lab.tree_contents(self.view.commit, destination=True), dict(self.view.files))

    def test_destination_drift_after_observation_cannot_complete_known_root_push(self):
        complete = self.runtime.effect_reconciler.complete_known
        observed = []
        def drift(*args, **kwargs):
            observed.append(self.lab.observe()['destination'])
            self.lab._run(self.lab.destination, ['update-ref', 'refs/heads/main', self.before])
            return complete(*args, **kwargs)
        with patch.object(self.runtime.effect_reconciler, 'complete_known', side_effect=drift):
            outcome = self.runtime.call('git.push', self.args)
        self.assertEqual(observed, [self.view.commit],
            ('race must occur after an actual completed push', git_failure_detail(self.runtime, outcome)))
        self.assertEqual(outcome['state'], 'unknown')
        with self.assertRaises(RuntimeError):
            self.runtime.effect_reconciler.require_resolved()

    def test_destination_drift_after_observation_cannot_complete_known_parented_push(self):
        self.lab.stage_text('OWNED parented normal fixture')
        self.assertIsNone(self.lab.export_view)
        complete = self.runtime.effect_reconciler.complete_known
        expected = self.lab.observe()['source']
        observed = []
        def drift(*args, **kwargs):
            observed.append(self.lab.observe()['destination'])
            self.lab._run(self.lab.destination, ['update-ref', 'refs/heads/main', self.before])
            return complete(*args, **kwargs)
        with patch.object(self.runtime.effect_reconciler, 'complete_known', side_effect=drift):
            outcome = self.runtime.call('git.push', self.args)
        self.assertEqual(observed, [expected], 'race must occur after an actual completed push')
        self.assertEqual(outcome['state'], 'unknown')
        with self.assertRaises(RuntimeError):
            self.runtime.effect_reconciler.require_resolved()


if __name__ == '__main__':
    unittest.main()
