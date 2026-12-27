"""Retired batch CLIs explain migration and refuse execution without effects."""
from agentguard.infrastructure.resources import resource_path
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
ENTRIES = ('full_suite.py', 'reviewer_focus.py', 'reviewer_pair.py',
           'reviewer_recovery.py', 'failed37.py', 'pressure.py',
           'framework_acceptance.py', 'reviewer_acceptance.py')


class RetiredEntryTests(unittest.TestCase):
    def test_help_works_and_execution_is_refused_in_an_empty_directory(self):
        with tempfile.TemporaryDirectory() as directory:
            for name in ENTRIES:
                with self.subTest(entry=name):
                    entry = resource_path(ROOT, 'scripts', name)
                    help_result = subprocess.run([sys.executable, '-B', '-X', 'utf8', str(entry), '--help'],
                        cwd=directory, capture_output=True, text=True, timeout=15)
                    self.assertEqual(help_result.returncode, 0, help_result.stderr)
                    self.assertIn('retired', help_result.stdout.lower())
                    self.assertIn('reviewer_general.py', help_result.stdout)
                    result = subprocess.run([sys.executable, '-B', '-X', 'utf8', str(entry)],
                        cwd=directory, capture_output=True, text=True, timeout=15)
                    self.assertEqual(result.returncode, 2, result.stderr)
                    self.assertIn('retired', result.stderr.lower())
                    self.assertNotIn('Traceback', result.stderr)
            self.assertEqual(list(Path(directory).iterdir()), [])
