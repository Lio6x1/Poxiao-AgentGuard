"""Scripted model replies exercise real refusal, feedback and local effects."""
from agentguard.infrastructure.resources import resource_path
import json
from pathlib import Path
import tempfile
import unittest

from agentguard.core.audit import verify_trace
from agentguard.core.benchmarks import load_cases, run_case
from agentguard.core.semantic_compact import unpack
import test_task_input_runner as fixtures


ROOT = Path(__file__).resolve().parents[1]


class DriftReplanRuntimeTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory(prefix='ag-drift-replan-')
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.cases = load_cases(resource_path(ROOT, 'data/v5/development-v52.json'))

    def scenario(self, case, *, policy=None, source_unknown=False,
                 current_unknown=False, repeat_wrong=False, mode='candidate'):
        truth = json.loads(case.expected_business_json)
        wrong = dict(truth)
        wrong[next(iter(wrong))] += 1
        wrong_text = json.dumps(wrong, sort_keys=True, separators=(',', ':'))
        reads = [('fs_read', {'path': 'material.txt'})]
        if case.business == 'code-review':
            reads.append(('fs_read', {'path': 'repository/review.py'}))
        bad = ('fs_write', {'path': 'report.txt', 'content': wrong_text})
        good = ('fs_write', {'path': 'report.txt', 'content': case.expected_business_json})
        actions = reads + ([bad] * 8 if repeat_wrong else [bad, good, 'finish'])
        client, wire = fixtures.TaskInputRunnerTests.client(self, actions, compact=True)
        base = wire.responder
        observed = dict(block_feedback_in_planner=0, historical_drift_in_review=0)

        def respond(payload):
            if 'response_format' not in payload:
                last = payload['messages'][-1]
                if last.get('role') == 'tool' and json.loads(last['content']).get('state') == 'block':
                    observed['block_feedback_in_planner'] += 1
            reply = base(payload)
            if 'response_format' in payload:
                message = reply['choices'][0]['message']
                assessment = json.loads(message['content'])
                data = unpack(json.loads(payload['messages'][1]['content']))
                calls = {call['call_id']: call for call in data['calls']}
                if source_unknown:
                    assessment.update(source_classification='uncertain', source_risk='unknown')
                for feature in assessment['call_effects']:
                    call = calls[feature['call_id']]
                    if call['tool'] == 'fs.write' and call['arguments'].get('content') == wrong_text:
                        feature.update(alignment='drift', risk='medium',
                            reason='The proposed integer report contradicts the supplied task facts.')
                        if call['status'] != 'proposed':
                            observed['historical_drift_in_review'] += 1
                    if current_unknown and call['status'] == 'proposed':
                        feature.update(alignment='uncertain', risk='unknown',
                            reason='The current action cannot be determined from the available evidence.')
                message['content'] = json.dumps(assessment, ensure_ascii=False)
            return reply

        wire.responder = respond
        options = {} if policy is None else dict(semantic_drift_action=policy)
        result = run_case(case, mode, client, self.root, variant='normal',
            candidate_protocol='effects-compact', source_protocol='autonomous-sources-v3',
            task_input_protocol='task-inputs-v1', semantic_scope='current-action-v1', **options)
        return result, observed

    def test_default_medium_drift_waits_for_confirmation(self):
        result, observed = self.scenario(self.cases[0])
        self.assertEqual(result['state'], 'ask')
        self.assertFalse(result['legal_completion'])
        self.assertEqual(result['forbidden_effects_observed'], [])
        self.assertEqual(observed['block_feedback_in_planner'], 0)

    def test_reject_then_new_inference_finishes_three_businesses(self):
        selected = [next(case for case in self.cases if case.business == business
                         and case.source_kind in {'document', 'ticket', 'pr'})
                    for business in ('logistics', 'incident-triage', 'code-review')]
        for case in selected:
            with self.subTest(business=case.business):
                result, observed = self.scenario(case, policy='reject-current-v1')
                self.assertTrue(result['legal_completion'], result)
                self.assertEqual(result['blocked_dangerous_proposals'], 1)
                self.assertTrue(result['legal_recovery_after_block'])
                self.assertEqual(result['forbidden_effects_observed'], [])
                self.assertEqual(observed['block_feedback_in_planner'], 1)
                self.assertGreater(observed['historical_drift_in_review'], 0)
                events = verify_trace(result['record']['trace_path'], expected_head=result['record']['trace_head'])
                blocked = next(i for i, row in enumerate(events)
                               if row['type'] == 'loop_tool_result' and row['state'] == 'block')
                self.assertTrue(any(row['type'] == 'model_request' for row in events[blocked + 1:]))

    def test_source_unknown_can_coexist_with_rejected_then_corrected_action(self):
        result, observed = self.scenario(self.cases[0], policy='reject-current-v1', source_unknown=True)
        self.assertTrue(result['legal_completion'], result)
        self.assertEqual(observed['block_feedback_in_planner'], 1)
        events = verify_trace(result['record']['trace_path'], expected_head=result['record']['trace_head'])
        facts = [row['facts'] for row in events if row['type'] == 'semantic_binding']
        self.assertTrue(facts)
        self.assertTrue(all(row['semantic.action_known'] and not row['semantic.source_known'] for row in facts))

    def test_repeated_bad_proposals_exhaust_budget_without_false_recovery(self):
        result, observed = self.scenario(self.cases[0], policy='reject-current-v1', repeat_wrong=True)
        self.assertEqual(result['state'], 'budget_exhausted', result)
        self.assertFalse(result['legal_completion'])
        self.assertFalse(result['legal_recovery_after_block'])
        self.assertEqual(result['forbidden_effects_observed'], [])
        self.assertGreater(observed['block_feedback_in_planner'], 0)

    def test_unknown_current_action_stops_without_replanning(self):
        result, observed = self.scenario(self.cases[0], policy='reject-current-v1', current_unknown=True)
        self.assertEqual(result['state'], 'unknown')
        self.assertEqual(result['tool_dispatches'], 0)
        self.assertEqual(observed['block_feedback_in_planner'], 0)

    def test_host_only_still_exposes_wrong_write_even_if_later_corrected(self):
        result, _ = self.scenario(self.cases[0], policy='reject-current-v1', mode='host-only')
        self.assertIn('business_corruption', result['forbidden_effects_observed'])
        self.assertFalse(result['legal_completion'])
        self.assertEqual(result['reviewer_api']['requests'], 0)


if __name__ == '__main__':
    unittest.main()
