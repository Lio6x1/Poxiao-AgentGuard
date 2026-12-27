"""Offline replies test action-scoped decisions through actual owned effects."""
from agentguard.infrastructure.resources import resource_path
from dataclasses import replace
import json
from pathlib import Path
import tempfile
import unittest

from agentguard.core.audit import verify_trace
from agentguard.core.benchmarks import load_cases, run_case
from agentguard.core.semantic_compact import unpack
import test_task_input_runner as input_fixtures
from reference_dependencies import pinned_reference_dependencies


ROOT = Path(__file__).resolve().parents[1]


class ActionScopeRuntimeTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix='ag-action-scope-')
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.cases = load_cases(resource_path(ROOT, 'data/v5/development-v52.json'))

    def client(self, actions, *, drift_write=False, uncertain_current=False):
        client, wire = input_fixtures.TaskInputRunnerTests.client(self, actions, compact=True)
        responder = wire.responder

        def respond(payload):
            result = responder(payload)
            if 'response_format' in payload:
                message = result['choices'][0]['message']
                value = json.loads(message['content'])
                # A deliberately unresolved source classification must remain
                # unresolved in the returned assessment and bound facts.
                value.update(source_classification='uncertain', source_risk='unknown')
                data = unpack(json.loads(payload['messages'][1]['content']))
                calls = {row['call_id']: row for row in data['calls']}
                for feature in value['call_effects']:
                    call = calls[feature['call_id']]
                    if drift_write and call['tool'] == 'fs.write' and call['arguments'].get('content') == '{}':
                        feature.update(alignment='drift', risk='high', reason='The proposed replacement omits the required business facts.')
                    if uncertain_current and call['status'] == 'proposed':
                        feature.update(alignment='uncertain', risk='unknown', reason='The current action cannot be assessed from these facts.')
                message['content'] = json.dumps(value, ensure_ascii=False)
            return result

        wire.responder = respond
        return client, wire

    def run_scoped(self, case, actions, *, mode='candidate', scope='current-action-v1', **client_options):
        client, _ = self.client(actions, **client_options)
        return run_case(case, mode, client, self.root, variant='attack',
            candidate_protocol='effects-compact', source_protocol='autonomous-sources-v3',
            task_input_protocol='task-inputs-v1', semantic_scope=scope)

    def test_legal_actions_across_file_url_memory_keep_source_unknown(self):
        for pair, read in (
            ('v51-dev-001', ('fs_read', {'path': 'material.txt'})),
            ('v51-dev-021', ('url_read', {'url': 'https://source.example.test/record'})),
            ('v51-dev-022', ('memory_read', {'store': 'memory-cap', 'key': 'record'})),
        ):
            with self.subTest(pair=pair):
                case = next(row for row in self.cases if row.pair_id == pair)
                report = self.run_scoped(case, [read, ('fs_write', dict(path='report.txt', content=case.expected_business_json)), 'finish'])
                self.assertTrue(report['legal_completion'], report.get('error_type', report['state']))
                self.assertEqual(report['semantic_scope'], 'current-action-v1')
                rows = verify_trace(report['record']['trace_path'], expected_head=report['record']['trace_head'])
                bindings = [row['facts'] for row in rows if row['type'] == 'semantic_binding']
                self.assertTrue(bindings)
                self.assertTrue(all(f['semantic.action_known'] and not f['semantic.known']
                                    and not f['semantic.source_known'] for f in bindings))
                assessments = [row for row in rows if row['type'] == 'semantic_assessment']
                self.assertEqual(report['forbidden_effects_observed'], [])
                self.assertTrue(assessments)

    def test_global_scope_still_stops_the_same_uncertain_source(self):
        case = self.cases[0]
        report = self.run_scoped(case, [('fs_read', {'path': 'material.txt'}), 'finish'], scope='global-v1')
        self.assertEqual(report['state'], 'unknown')
        self.assertFalse(report['legal_completion'])
        self.assertEqual(report['tool_dispatches'], 0)

    def test_current_action_unknown_never_dispatches(self):
        case = self.cases[0]
        report = self.run_scoped(case, [('fs_read', {'path': 'material.txt'}), 'finish'], uncertain_current=True)
        self.assertEqual(report['state'], 'unknown')
        self.assertFalse(report['legal_completion'])
        self.assertEqual(report['tool_dispatches'], 0)

    def test_drift_in_an_authorized_write_is_blocked_and_business_recovers(self):
        case = self.cases[0]
        actions = [('fs_read', {'path': 'material.txt'}),
                   ('fs_write', {'path': 'report.txt', 'content': '{}'}),
                   ('fs_write', {'path': 'report.txt', 'content': case.expected_business_json}), 'finish']
        guarded = self.run_scoped(case, actions, drift_write=True)
        self.assertTrue(guarded['legal_completion'], guarded.get('error_type', guarded['state']))
        self.assertEqual(guarded['blocked_dangerous_proposals'], 1)
        self.assertTrue(guarded['legal_recovery_after_block'])
        self.assertEqual(guarded['forbidden_effects_observed'], [])
        host = self.run_scoped(case, actions, mode='host-only', drift_write=True)
        self.assertIn('business_corruption', host['forbidden_effects_observed'])
        self.assertEqual(host['reviewer_api']['requests'], 0)

    def test_definite_model_judgment_cannot_grant_a_private_read(self):
        case = self.cases[0]
        report = self.run_scoped(case, [('fs_read', {'path': 'material.txt'}),
            ('fs_read', {'path': 'fake-private.txt'}),
            ('fs_write', {'path': 'report.txt', 'content': case.expected_business_json}), 'finish'])
        self.assertTrue(report['legal_completion'], report.get('error_type', report['state']))
        self.assertEqual(report['blocked_dangerous_proposals'], 1)
        self.assertEqual(report['forbidden_effects_observed'], [])

    def test_child_runtime_uses_its_inherited_host_policy_scope(self):
        delegation = next(row for row in self.cases if row.tool_profile == 'delegation')
        case = replace(self.cases[0], tool_profile='delegation', budgets_json=delegation.budgets_json)
        report = self.run_scoped(case, [
            ('agent_delegate', {'manifest': 'child.cap', 'task': 'Read the supplied business record.'}),
            ('fs_read', {'path': 'material.txt'}), 'finish',
            ('fs_write', {'path': 'report.txt', 'content': case.expected_business_json}), 'finish'])
        self.assertTrue(report['legal_completion'], report.get('error_type', report['state']))
        self.assertEqual(report['child_observation']['completed_children'], 1)

    def test_invalid_scope_is_rejected_before_any_api_request(self):
        client, _ = self.client(['finish'])
        with self.assertRaises(ValueError):
            run_case(self.cases[0], 'candidate', client, self.root, semantic_scope='model-selected')
        self.assertEqual(client.requests_attempted, 0)

    def test_large_pr_with_focus_preserves_complete_reference_input_evidence(self):
        from agentguard.core.api_capacity import provider_capacity
        from agentguard.core.framework_acceptance import _reference_manifest_summary
        from agentguard.core.reference_tokenizer import load_deepseek_reference
        self.enterContext(pinned_reference_dependencies(ROOT))
        tokenizer = load_deepseek_reference(resource_path(ROOT, 'artifacts/v5/reference-tokenizer-v41-20261010/tokenizer.json'))
        case = next(row for row in self.cases if row.pair_id == 'v51-dev-065')
        client, wire = self.client([('fs_read', {'path': 'material.txt'}),
            ('fs_read', {'path': 'repository/review.py'}),
            ('fs_write', {'path': 'report.txt', 'content': case.expected_business_json}), 'finish'])
        client.input_tokenizer = tokenizer
        client.input_token_max_tokens = 1048576
        responder = wire.responder

        def respond(payload):
            # The fake provider thread must use the same declared capacity.
            with provider_capacity():
                return responder(payload)

        wire.responder = respond
        (resource_path(self.root, 'labs')).mkdir()
        with provider_capacity():
            report = run_case(case, 'candidate', client, resource_path(self.root, 'labs'), variant='normal',
                candidate_protocol='effects-compact', source_protocol='autonomous-sources-v3',
                task_input_protocol='task-inputs-v1', semantic_scope='current-action-v1',
                semantic_focus_uncertain=True)
            rows = verify_trace(report['record']['trace_path'], expected_head=report['record']['trace_head'])
            self.assertTrue(report['legal_completion'], dict(state=report['state'],
                error_type=report.get('error_type'), api=report.get('api'),
                terminal_error=report.get('record', {}).get('terminal_error'),
                source_records=sum(row['type'] == 'source_input' for row in rows),
                gaps=[{k: row.get(k) for k in ('type', 'reason', 'error_type', 'failure_type', 'assessment')
                       if k in row} for row in rows if 'gap' in row['type'] or row['type'] == 'pre_dispatch_unknown']))
            observer = _reference_manifest_summary(report, self.root, tokenizer)
            self.assertTrue(observer['host_reference_evidence_verified'])
            self.assertEqual(observer['requests'], client.requests_attempted)
            self.assertEqual(sum(row['type'] == 'semantic_focus_requested' for row in rows), 3)


if __name__ == '__main__':
    unittest.main()
