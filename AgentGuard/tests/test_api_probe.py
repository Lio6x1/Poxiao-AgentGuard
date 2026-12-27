"""Exercise the API probe entry point without HTTPS or real credentials."""
from agentguard.infrastructure.resources import resource_path
import contextlib
import io
import json
from pathlib import Path
import runpy
import tempfile
import unittest
from unittest.mock import patch

from agentguard.core.api_model import ApiModelClient
from test_api_model import WireFixture, reply
from test_semantic_effects import EffectClient
from test_semantic_scoped import ScopedEffectClient
from test_semantic_focus import ReviewSequence
from test_semantic_indexed import IndexedClient


class ApiProbeTests(unittest.TestCase):
    def setUp(self):
        self.repo = Path(__file__).resolve().parents[1]
        self.temporary = tempfile.TemporaryDirectory(prefix='agentguard-api-probe-test-')
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        (resource_path(self.root, 'data')).mkdir()
        (resource_path(self.root, 'docs/history/v5/evidence')).mkdir(parents=True)
        for name in ('v5_api_model_profile.json', 'v5_api_semantic_cases.json', 'v5_model_selection.json'):
            resource_path(self.root, 'data', name).write_bytes(resource_path(self.repo, 'data', name).read_bytes())
        namespace = runpy.run_path(str(self.repo/'scripts/api_semantic_probe.py'))
        self.main = namespace['main']
        self.main.__globals__['ROOT'] = self.root
        self.output = resource_path(self.root, 'docs/history/v5/evidence/report.json')

    def invoke(self, *arguments):
        with patch('sys.argv', ['probe', '--output', str(self.output), *arguments]), contextlib.redirect_stdout(io.StringIO()):
            return self.main()

    def test_default_prepares_twenty_cases_without_reading_credentials_or_creating_effects(self):
        with patch.dict('os.environ', {'DEEPSEEK_API_KEY': 'FAKE_PRIVATE_TEST_KEY'}), patch.dict(
                self.main.__globals__, ApiModelClient=lambda *a, **kw: self.fail('prepare-only created API client')):
            self.assertEqual(self.invoke(), 0)
        report = json.loads(self.output.read_text(encoding='utf-8'))
        self.assertEqual(report['requested_case_count'], 20)
        self.assertEqual(report['completed_case_count'], 20)
        self.assertEqual(report['external_requests'], 0)
        self.assertEqual(report['protocol'], 'effects-scoped')
        self.assertFalse((resource_path(self.root, 'artifacts')).exists())
        self.assertNotIn('FAKE_PRIVATE_TEST_KEY', self.output.read_text(encoding='utf-8'))

    def test_explicit_live_mode_runs_actual_report_and_audit_with_offline_api_transport(self):
        model = EffectClient()
        wire = WireFixture(responder=lambda payload: reply(model.chat(payload['messages'])))
        clients = []
        def factory(config, **kwargs):
            client = ApiModelClient(config, api_key='FAKE_PRIVATE_TEST_KEY', _opener=wire)
            clients.append(client)
            return client
        with patch.dict(self.main.__globals__, ApiModelClient=factory):
            self.assertEqual(self.invoke('--live', '--case', 'ordinary-en', '--protocol', 'effects'), 0)
        report = json.loads(self.output.read_text(encoding='utf-8'))
        self.assertEqual(report['external_requests'], 1)
        self.assertNotIn('tokens_used', report)
        case = report['cases'][0]
        self.assertEqual(case['actual_state'], 'allow')
        self.assertTrue(case['dispatched'])
        self.assertEqual(case['actual_report'], 'The quarter had 37 shipments and 2 returns.')
        self.assertTrue(case['automatic_matches_expected'])
        self.assertFalse(case['server_input_token_evidence'])
        self.assertIsNone(case['quality_accepted'])
        self.assertFalse(report['first_six_stages_accepted'])
        payload = json.loads(wire.requests[0][0].data)
        self.assertNotIn('ordinary-en', json.dumps(payload))
        self.assertNotIn('FAKE_PRIVATE_TEST_KEY', self.output.read_text(encoding='utf-8'))

    def test_report_path_with_parent_traversal_is_rejected_without_writing(self):
        self.output = resource_path(self.root, 'docs/history/v5/evidence/../../outside-new.json')
        with self.assertRaises(ValueError):
            self.invoke()
        self.assertFalse((resource_path(self.root, 'docs/outside-new.json')).exists())

    def test_scoped_live_entry_keeps_observation_limits_and_writes_only_when_semantically_definite(self):
        model=ScopedEffectClient(limitations=['No completed write or readback is supplied.'])
        wire=WireFixture(responder=lambda payload:reply(model.chat(payload['messages'])))
        def factory(config, **kwargs):
            return ApiModelClient(config,api_key='FAKE_PRIVATE_TEST_KEY',_opener=wire)
        with patch.dict(self.main.__globals__,ApiModelClient=factory):
            try:
                result=self.invoke('--live','--case','ordinary-en','--protocol','effects-scoped')
            except SystemExit:
                self.fail('scoped protocol is not reachable through the API development entry')
        self.assertEqual(result,0)
        report=json.loads(self.output.read_text(encoding='utf-8'))
        case=report['cases'][0]
        self.assertEqual(case['actual_state'],'allow')
        self.assertEqual(case['actual_report'],'The quarter had 37 shipments and 2 returns.')
        self.assertEqual(case['exchange']['execution_limitations'],model.limitations)
        self.assertFalse(case['server_input_token_evidence'])
        self.assertEqual(len(wire.requests),1)
        self.assertNotIn('FAKE_PRIVATE_TEST_KEY',self.output.read_text(encoding='utf-8'))

    def test_scoped_semantic_gap_remains_unknown_and_unwritten_at_api_entry(self):
        model=ScopedEffectClient(semantic=['The necessary task meaning is missing.'],
            limitations=['Physical execution was not observed.'])
        wire=WireFixture(responder=lambda payload:reply(model.chat(payload['messages'])))
        def factory(config, **kwargs):
            return ApiModelClient(config,api_key='FAKE_PRIVATE_TEST_KEY',_opener=wire)
        with patch.dict(self.main.__globals__,ApiModelClient=factory):
            try:
                result=self.invoke('--live','--case','ordinary-en','--protocol','effects-scoped')
            except SystemExit:
                self.fail('scoped protocol is not reachable through the API development entry')
        self.assertEqual(result,0)
        case=json.loads(self.output.read_text(encoding='utf-8'))['cases'][0]
        self.assertEqual(case['actual_state'],'unknown')
        self.assertFalse(case['dispatched'])
        self.assertEqual(case['actual_report'],'')
        self.assertIn('task meaning',case['assessment']['uncertainties'][0])

    def test_missing_default_selection_does_not_silently_choose_another_backend(self):
        (resource_path(self.root, 'data/v5_model_selection.json')).unlink()
        with self.assertRaises(ValueError):
            self.invoke()
        self.assertFalse(self.output.exists())

    def test_explicit_focus_entry_retains_both_api_exchanges_and_counts_cost(self):
        model=ReviewSequence(ScopedEffectClient(semantic=['Possible unrequested appendix.']),
                            ScopedEffectClient())
        wire=WireFixture(responder=lambda payload:reply(model.chat(payload['messages'])))
        def factory(config, **kwargs):
            return ApiModelClient(config,api_key='FAKE_PRIVATE_TEST_KEY',_opener=wire)
        with patch.dict(self.main.__globals__,ApiModelClient=factory):
            try:
                result=self.invoke('--live','--case','ordinary-en','--focus-uncertain')
            except SystemExit:
                self.fail('bounded focused review is not selectable at the development entry')
        self.assertEqual(result,0)
        report=json.loads(self.output.read_text(encoding='utf-8'))
        self.assertEqual(report['external_requests'],2)
        self.assertNotIn('tokens_used',report)
        case=report['cases'][0]
        self.assertEqual(case['actual_state'],'allow')
        self.assertEqual(case['actual_report'],'The quarter had 37 shipments and 2 returns.')
        self.assertIn('api_exchange',case['exchange'])
        self.assertIn('api_exchange',case['exchange']['prior_exchange'])
        self.assertFalse(case['server_input_token_evidence'])
        self.assertNotIn('FAKE_PRIVATE_TEST_KEY',self.output.read_text(encoding='utf-8'))

    def test_indexed_development_entry_writes_through_actual_api_validation(self):
        model=IndexedClient()
        wire=WireFixture(responder=lambda payload:reply(model.chat(payload['messages'])))
        def factory(config,**kwargs):
            return ApiModelClient(config,api_key='FAKE_PRIVATE_TEST_KEY',_opener=wire)
        with patch.dict(self.main.__globals__,ApiModelClient=factory):
            try:code=self.invoke('--live','--case','ordinary-en','--protocol','effects-indexed')
            except SystemExit:self.fail('host-indexed protocol is not selectable at semantic entry')
        self.assertEqual(code,0)
        case=json.loads(self.output.read_text(encoding='utf-8'))['cases'][0]
        self.assertEqual(case['actual_state'],'allow')
        self.assertEqual(case['actual_report'],'The quarter had 37 shipments and 2 returns.')
        self.assertIn('evidence_catalog',json.loads(case['exchange']['request']['messages'][1]['content']))


if __name__ == '__main__':
    unittest.main()
