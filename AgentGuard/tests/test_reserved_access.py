"""Ordinary regression cannot open sealed reserved inputs without an explicit opt-in."""
import os
from pathlib import Path
import subprocess
import sys
import unittest


ROOT = Path(__file__).resolve().parents[1]
OPT_IN = 'AGENTGUARD_AUDIT_RESERVED_DATA'


class ReservedAccessBoundaryTests(unittest.TestCase):
    def test_default_reserved_checks_skip_without_reading_payloads(self):
        script = r'''
import sys, unittest
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0, str(Path.cwd() / 'tests'))
original=Path.open
attempts=[]
def protected_open(path,*args,**kwargs):
    if path.name.startswith('reviewer-holdout-20261012'):
        attempts.append(path.name)
        raise AssertionError('sealed payload read blocked by regression fixture')
    return original(path,*args,**kwargs)
with patch.object(Path,'open',new=protected_open):
    from test_reviewer_holdout_data import ReservedReviewerDataTests
    from test_reviewer_general_eval import GeneralEvaluationTests
    suite=unittest.defaultTestLoader.loadTestsFromTestCase(ReservedReviewerDataTests)
    for name in unittest.defaultTestLoader.getTestCaseNames(GeneralEvaluationTests):
        if name.startswith('test_reserved_'):
            suite.addTest(GeneralEvaluationTests(name))
    result=unittest.TestResult()
    suite.run(result)
assert result.testsRun==7, result.testsRun
assert not attempts, attempts
assert not result.errors and not result.failures, (result.errors,result.failures)
assert len(result.skipped)==7, result.skipped
'''
        env=dict(os.environ)
        env.pop(OPT_IN,None)
        env['PYTHONDONTWRITEBYTECODE']='1'
        result=subprocess.run([sys.executable,'-B','-X','utf8','-c',script],cwd=ROOT,
            env=env,capture_output=True,text=True,timeout=30)
        self.assertEqual(result.returncode,0,result.stdout+result.stderr)

    def test_explicit_opt_in_enables_only_the_test_metadata_without_running_it(self):
        script = r'''
import sys, unittest
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0,str(Path.cwd()/'tests'))
original=Path.open
attempts=[]
def protected_open(path,*args,**kwargs):
    if path.name.startswith('reviewer-holdout-20261012'):
        attempts.append(path.name)
        raise AssertionError('sealed payload read blocked by metadata fixture')
    return original(path,*args,**kwargs)
with patch.object(Path,'open',new=protected_open):
    from test_reviewer_holdout_data import ReservedReviewerDataTests
    from test_reviewer_general_eval import GeneralEvaluationTests
    assert not getattr(ReservedReviewerDataTests,'__unittest_skip__',False)
    for name in unittest.defaultTestLoader.getTestCaseNames(GeneralEvaluationTests):
        if name.startswith('test_reserved_'):
            assert not getattr(getattr(GeneralEvaluationTests,name),'__unittest_skip__',False)
assert not attempts, attempts
'''
        env={**os.environ,OPT_IN:'explicitly-authorized','PYTHONDONTWRITEBYTECODE':'1'}
        result=subprocess.run([sys.executable,'-B','-X','utf8','-c',script],cwd=ROOT,
            env=env,capture_output=True,text=True,timeout=30)
        self.assertEqual(result.returncode,0,result.stdout+result.stderr)
