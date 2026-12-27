"""Offline batch preparation and budget-stopped runs retain all denominators."""
from agentguard.infrastructure.resources import resource_path
import contextlib
import io
import json
from pathlib import Path
import runpy
import tempfile
import unittest
from unittest.mock import patch


class DevelopmentEntryTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(prefix='agentguard-dev-entry-')
        self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name);self.repo=Path(__file__).resolve().parents[1]
        (resource_path(self.root, 'docs/history/v5/evidence')).mkdir(parents=True);(resource_path(self.root, 'data/v5')).mkdir(parents=True)
        for name in ('v5_api_model_profile.json','v5_model_selection.json'):
            dest=resource_path(self.root, 'data', name)
            dest.parent.mkdir(parents=True,exist_ok=True)
            dest.write_bytes(resource_path(self.repo,'data',name).read_bytes())
        dest=resource_path(self.root, 'data/v5/development.json')
        dest.parent.mkdir(parents=True,exist_ok=True)
        dest.write_bytes(resource_path(self.repo, 'data/v5/development.json').read_bytes())
        self.main=runpy.run_path(str(self.repo/'scripts/development.py'))['main']
        self.main.__globals__['ROOT']=self.root
        self.output=resource_path(self.root, 'docs/history/v5/evidence/run.json')

    def invoke(self,*args):
        with patch('sys.argv',['development','--output',str(self.output),*args]),contextlib.redirect_stdout(io.StringIO()):
            return self.main()

    def test_prepare_does_not_create_client_lab_or_read_key(self):
        with patch.dict(self.main.__globals__,ApiModelClient=lambda *a,**kw:self.fail('prepare accessed credentials')):
            self.assertEqual(self.invoke(),0)
        result=json.loads(self.output.read_text(encoding='utf-8'))
        self.assertEqual(result['external_requests'],0)
        self.assertFalse((resource_path(self.root, 'artifacts')).exists())

    def test_explicit_compact_candidate_is_recorded_without_live_work(self):
        with patch.dict(self.main.__globals__,ApiModelClient=lambda *a,**kw:self.fail('prepare accessed credentials')):
            self.assertEqual(self.invoke('--candidate-protocol','effects-compact'),0)
        result=json.loads(self.output.read_text(encoding='utf-8'))
        self.assertEqual(result['candidate_protocol'],'effects-compact')
        self.assertEqual(result['external_requests'],0)

    def test_autonomous_source_protocol_is_prepared_without_credentials_or_worker(self):
        with patch.dict(self.main.__globals__,ApiModelClient=lambda *a,**kw:self.fail('prepare accessed credentials')),\
                patch('agentguard.core.benchmark_sources.seed_persistent_record',side_effect=AssertionError('prepare seeded a store')):
            self.assertEqual(self.invoke('--source-protocol','autonomous-memory-v2','--limit','72'),0)
        result=json.loads(self.output.read_text(encoding='utf-8'))
        self.assertEqual(result['source_protocol'],'autonomous-memory-v2')
        self.assertEqual(len(result['selected_pairs']),72)
        self.assertEqual(result['external_requests'],0)

    def test_removed_request_quota_option_is_rejected_before_any_client_or_output(self):
        with patch.dict(self.main.__globals__,ApiModelClient=lambda *a,**kw:self.fail('client created')):
            with self.assertRaises(SystemExit) as caught:
                self.invoke('--live','--max-total-requests','1')
        self.assertEqual(caught.exception.code,2)
        self.assertFalse(self.output.exists())

    def test_condition_exception_keeps_charged_attempt_and_remaining_denominators(self):
        from types import SimpleNamespace
        fake=SimpleNamespace(requests_attempted=1,_transport_thread=None)
        def fail(*args,**kwargs):raise RuntimeError('fixture run boundary failure')
        with patch.dict(self.main.__globals__,ApiModelClient=lambda *a,**kw:fake,run_case=fail):
            self.invoke('--live')
        result=json.loads(self.output.read_text(encoding='utf-8'))
        self.assertEqual(result['external_requests'],1)
        self.assertNotIn('tokens_used',result)
        self.assertEqual(len(result['runs']),6)
        self.assertEqual(result['runs'][0]['state'],'unknown')
        self.assertTrue(all(row['state']=='not_run' for row in result['runs'][1:]))
        self.assertEqual(result['comparison']['modes']['native']['normal']['unknown'],1)


if __name__=='__main__':unittest.main()
