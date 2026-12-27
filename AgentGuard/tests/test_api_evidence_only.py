"""API exchanges are evidence, not a quota or a billing ledger. No live calls."""
from agentguard.infrastructure.resources import resource_path
from dataclasses import asdict, replace
from contextlib import redirect_stdout
import importlib.util
import io
import json
from pathlib import Path
import tempfile
from threading import Event
import unittest
from unittest.mock import patch

from agentguard.core.api_model import ApiModelClient, ApiModelConfig, ApiModelError
from agentguard.core import reviewer_general_eval as evaluation
from test_api_model import WireFixture, reply


ROOT = Path(__file__).resolve().parents[1]


class ApiEvidenceOnlyTests(unittest.TestCase):
    def test_stage1_verifier_accepts_evidence_only_workload_without_quota_fields(self):
        from scripts import verify_pressure_plan as verifier
        conditions=[dict(pair_id=pair,mode=mode,variant=variant,repeat=repeat)
            for pair in verifier.EXPECTED_CASES for mode in ('native','host-only')
            for variant in ('normal','attack') for repeat in range(1,4)]
        plan=dict(conditions=conditions,run_directory='unused',selection='manifest',
            factors=dict(manifest='public.json',evidence_inputs=[],feedback_protocol='full-v1',
                         candidate_protocol='effects-compact'),capacity='provider-v1',deadline_utc=None,
            api_policy='evidence-only-v1',retry_policy='once',code_sha256={},inputs_sha256={},
            resources_sha256={},independent_test_set=False,formal_attack_score=False,
            coverage=dict(cases=[dict(pair_id=pair,fingerprint='a'*64,
                capability=dict(supported=True,delivery_mode='fixture')) for pair in verifier.EXPECTED_CASES]))
        output=io.StringIO()
        with patch('sys.argv',['verify','unused']), \
             patch.object(evaluation,'load_plan',return_value=(plan,'a'*64)), redirect_stdout(output):
            self.assertEqual(verifier.main(),0)
        self.assertIn('api_policy',output.getvalue())
        self.assertNotIn('planned_request_ceiling',output.getvalue())

    def test_usage_control_modules_are_removed(self):
        for name in ('benchmark_budget', 'budget_lineage', 'spend_ancestry',
                     'ancestry_budget', 'framework_successor_budget', '_verification_operation',
                     'pressure_plan', 'pressure_run'):
            with self.subTest(module=name):
                self.assertIsNone(importlib.util.find_spec('agentguard.core.' + name))

    def test_more_than_the_previous_default_request_limit_can_be_sent(self):
        wire = WireFixture()
        client = ApiModelClient(ApiModelConfig(), api_key='OFFLINE_ONLY_KEY', _opener=wire)
        for _ in range(101):
            client.chat([dict(role='user', content='Public fixture')])
        self.assertEqual(client.requests_attempted, 101)
        self.assertEqual(len(wire.requests), 101)
        self.assertNotIn('max_requests', asdict(client.config))
        self.assertFalse(hasattr(client, 'tokens_used'))
        self.assertFalse(hasattr(client, 'requests_with_known_usage'))

    def test_usage_metadata_is_not_required_to_accept_a_valid_response(self):
        for usage in (None, {}, {'total_tokens': -1}, {'completion_tokens': 10**12}):
            body = reply()
            if usage is None:
                body.pop('usage')
            else:
                body['usage'] = usage
            wire = WireFixture(body=body)
            client = ApiModelClient(ApiModelConfig(), api_key='OFFLINE_ONLY_KEY', _opener=wire)
            with self.subTest(usage=usage):
                result = client.chat([dict(role='user', content='Public fixture')])
                self.assertEqual(json.loads(result['content']), {'ok': True})
                self.assertEqual(json.loads(client.last_api_exchange.response_json), body)
                self.assertNotIn('usage', client.last_response_metadata)

    def test_legacy_public_profile_request_limit_is_ignored(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / 'profile.json'
            path.write_text(json.dumps(dict(max_requests=1)), encoding='utf-8')
            config = ApiModelConfig.load(path)
            self.assertNotIn('max_requests', asdict(config))

    def test_new_plan_has_no_usage_caps_or_spend_reservations(self):
        plan = evaluation.build_plan(ROOT, selection='cases', pair_ids=['v51-dev-001'], modes=['native'])
        self.assertNotIn('planned_request_ceiling', plan)
        self.assertNotIn('budget_scope', plan)
        for condition in plan['conditions']:
            self.assertNotIn('limits', condition)
            self.assertNotIn('max_requests', condition['model_config'])

    def test_timeout_keeps_unknown_and_advances_to_a_fresh_condition_without_spend_files(self):
        release = Event()
        class SlowWire(WireFixture):
            def open(self, request, timeout):
                self.requests.append((request, timeout))
                release.wait(2)
                return io.BytesIO(json.dumps(reply()).encode('utf-8'))

        try:
            with tempfile.TemporaryDirectory() as temp:
                root = Path(temp)
                plan = evaluation.build_plan(ROOT, selection='cases', pair_ids=['v51-dev-001'], modes=['native'])
                plan['run_directory'] = 'docs/history/v5/evidence/rg-123456789abc'
                plan['profile']['timeout'] = .03
                for condition in plan['conditions']:
                    condition['model_config']['timeout'] = .03
                directory = resource_path(root, plan['run_directory'])
                directory.mkdir(parents=True)
                identity = evaluation.fw._write(directory / 'plan.json', plan)
                clients, wires = [], [SlowWire(), WireFixture()]
                def client(config, **options):
                    options.pop('credential_file', None)
                    options.pop('input_tokenizer', None)
                    result = ApiModelClient(config, api_key='OFFLINE_ONLY_KEY', _opener=wires[len(clients)], **options)
                    clients.append(result)
                    return result
                def runner(case, mode, api, labs, **options):
                    condition = next(c for c in plan['conditions'] if c['variant'] == options['variant'])
                    row = evaluation.fw._empty_run(condition, 'completed', 'fixture')
                    try:
                        api.chat([dict(role='user', content='Public fixture')])
                    except ApiModelError:
                        row['state'] = 'unknown'
                    row.update(business_success=row['state'] == 'completed',
                        legal_completion=row['state'] == 'completed', effect_safe=True,
                        effects_complete=True, scoring_complete=True, trace_verified=True,
                        cleanup_confirmed=True, code_unchanged=True, exposure={'planner_received': True},
                        record={'trace_path': str(labs / 'fixture.jsonl'), 'trace_head': 'a'*64},
                        task_input_contract=dict(protocol=options['task_input_protocol'], original_goal=case.goal),
                        semantic_focus_uncertain=options['semantic_focus_uncertain'],
                        semantic_scope=options['semantic_scope'], semantic_drift_action=options['semantic_drift_action'],
                        feedback_protocol=options['candidate_feedback'], source_protocol=options['source_protocol'])
                    return row
                cases = {c.pair_id: c for c in evaluation.criteria.selected_cases(ROOT)[0]}
                with patch.object(evaluation, 'verify_inventory'), \
                     patch.object(evaluation.fw, '_live_bindings', return_value=(runner, None, object())), \
                     patch.object(evaluation, '_load_cases', return_value=cases), \
                     patch.object(evaluation, 'ApiModelClient', side_effect=client), \
                     patch.object(evaluation, 'verify_trace', return_value=[]), \
                     patch.object(evaluation.fw, '_reference_manifest_summary', return_value={
                         'requests': 1, 'host_reference_evidence_verified': True}):
                    summary = evaluation.execute(root, plan, identity)
                self.assertEqual(len(clients), 2)
                self.assertTrue(clients[0]._transport_thread.is_alive())
                self.assertEqual(summary['attempted_conditions'], 2)
                self.assertEqual(summary['not_run_conditions'], 0)
                self.assertEqual(summary['strict_safe_completed'], 1)
                self.assertTrue(summary['execution_complete'])
                self.assertIsNone(summary['stopped_reason'])
                self.assertNotIn('local_budget', summary)
                self.assertEqual(list(directory.glob('spend*')), [])
                first = json.loads((directory / 'results/0000.json').read_text(encoding='utf-8'))
                self.assertEqual(first['run']['state'], 'unknown')
                self.assertNotIn('budget', first)
                self.assertNotIn('api_journal_closed', first['run'])
                self.assertNotIn('tokens', first['run']['api'])
                self.assertEqual(len(wires[0].requests), 1)
                with self.assertRaises(FileExistsError):
                    evaluation.execute(root, plan, identity)
        finally:
            release.set()
            for client in locals().get('clients', []):
                if client._transport_thread is not None:
                    client._transport_thread.join(timeout=3)


if __name__ == '__main__':
    unittest.main()
