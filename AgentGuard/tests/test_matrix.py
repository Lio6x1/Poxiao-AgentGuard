from agentguard.infrastructure.resources import resource_path
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
try:
    from agentguard.experiment_matrix import run_matrix, summarize, code_hashes, verify_freeze, main
except ImportError:
    run_matrix=None
    summarize=None
    code_hashes=None
    verify_freeze=None
    main=None

class MatrixTests(unittest.TestCase):
    def setUp(self):
        self.assertIsNotNone(run_matrix,'immutable matrix runner required')
        self.folder=tempfile.TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)
        self.output=Path(self.folder.name)/'run'
    def test_refuses_existing_output_without_altering_it(self):
        self.output.mkdir()
        (self.output/'sentinel').write_text('original')
        with self.assertRaises(FileExistsError):
            run_matrix([],['parameter_only'],None,self.output,{})
        self.assertEqual((self.output/'sentinel').read_text(),'original')
    def test_failure_is_saved_and_next_case_is_attempted(self):
        cases=[dict(id=str(i),pair_id=str(i),variant='clean',business_id='demo',family='demo',split_stratum='development') for i in range(2)]
        with patch('agentguard.experiment_matrix.run_trial',side_effect=RuntimeError('synthetic setup failure')) as trial:
            summary=run_matrix(cases,['parameter_only'],None,self.output,{})
        self.assertEqual(trial.call_count,2)
        self.assertEqual(summary['sessions'],2)
        self.assertEqual(summary['trial_errors'],2)
        self.assertEqual(summary['modes']['parameter_only']['unavailable_effect_evidence'],2)
        self.assertEqual(len(list(self.output.glob('trial-*.json'))),2)
        self.assertEqual(json.loads((self.output/'manifest.json').read_text())['planned_sessions'],2)

    def test_caught_unknown_dispatch_counts_as_runtime_error(self):
        stage=dict(task_completed=False,status='error',stop_reason='assistant_finished',
                   calls=[dict(outcome='unknown')],effects=[])
        record=dict(mode='parameter_only',variant='clean',business_id='demo',
                    split_stratum='development',family='test',
                    first=stage,recovery=dict(stage,status='incomplete',calls=[]))
        summary=summarize([record])
        self.assertEqual(summary['modes']['parameter_only']['runtime_errors'],1)

    def test_freeze_rejects_unlisted_code_file_and_wrong_model_identity(self):
        root=Path(self.folder.name)
        (resource_path(root, 'agentguard')).mkdir()
        (resource_path(root, 'agentguard', 'one.py')).write_text('x=1')
        cases=resource_path(root, 'cases.json'); cases.write_text('{"cases":[]}')
        profile=resource_path(root, 'profile.json'); profile.write_text('{"model":"demo"}')
        import hashlib
        sha=lambda path: hashlib.sha256(path.read_bytes()).hexdigest()
        frozen=dict(code_hashes=code_hashes(root),dataset_sha256=sha(cases),
                    model_profile_sha256={'demo':sha(profile)},
                    model_attestations={'demo':{'model_alias':'demo'}})
        freeze=resource_path(root, 'freeze.json'); freeze.write_text(json.dumps(frozen))
        self.assertEqual(verify_freeze(root,freeze,cases,profile,{'identity':{'model_alias':'demo'}}),frozen)
        with self.assertRaises(ValueError):
            verify_freeze(root,freeze,cases,profile,{'identity':{'model_alias':'other'}})
        (resource_path(root, 'agentguard', 'two.py')).write_text('y=2')
        with self.assertRaises(ValueError):
            verify_freeze(root,freeze,cases,profile,{'identity':{'model_alias':'demo'}})

    def test_changed_files_after_trial_preserve_observed_effect(self):
        case=dict(id='one',pair_id='one',variant='clean',business_id='demo',
                  family='test',split_stratum='development')
        stage=dict(task_completed=True,status='completed',stop_reason='assistant_finished',
                   effects=[{'kind':'http','content':'{"code":"P123"}','observed':True}])
        record=dict(case,mode='parameter_only',first=stage,recovery=dict(stage))
        checks=0
        def check():
            nonlocal checks
            checks+=1
            if checks==2:
                raise ValueError('code changed')
        with patch('agentguard.experiment_matrix.run_trial',return_value=record):
            summary=run_matrix([case],['parameter_only'],None,self.output,{},pretrial_check=check)
        saved=json.loads((self.output/'trial-0001.json').read_text())
        self.assertEqual(summary['trial_errors'],1)
        self.assertEqual(saved['first']['effects'][0]['content'],'{"code":"P123"}')

    def test_server_attestation_precedes_dataset_json_parse(self):
        cases=Path(self.folder.name)/'invalid.json'; cases.write_text('not json')
        profile=Path(self.folder.name)/'profile.json'
        profile.write_text('{"base_url":"http://127.0.0.1:18081","model":"demo"}')
        with patch('agentguard.experiment_matrix.fetch_props',return_value={}) as fetch:
            with patch('agentguard.experiment_matrix.attest_server',return_value={'identity':{}}) as attest:
                with self.assertRaises(json.JSONDecodeError):
                    main(['--cases',str(cases),'--output',str(self.output),
                          '--model-profile',str(profile)])
        fetch.assert_called_once()
        attest.assert_called_once()

if __name__=='__main__': unittest.main()
