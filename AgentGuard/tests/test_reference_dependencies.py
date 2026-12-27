"""Optional tokenizer setup is explicit and cannot change later test outcomes."""
import importlib
from pathlib import Path
import sys
import tempfile
import unittest

from reference_dependencies import pinned_reference_dependencies


ROOT = Path(__file__).resolve().parents[1]


class ReferenceDependencyTests(unittest.TestCase):
    def test_real_pinned_backend_path_and_modules_are_restored_after_failure(self):
        before_path = sys.path[:]
        before_modules = {k:v for k,v in sys.modules.items()
                          if k == 'tokenizers' or k.startswith('tokenizers.')}
        with self.assertRaisesRegex(RuntimeError, 'fixture failure'):
            with pinned_reference_dependencies(ROOT) as resources:
                module = importlib.import_module('tokenizers')
                self.assertTrue(Path(module.__file__).is_relative_to(resources / 'dependencies'))
                raise RuntimeError('fixture failure')
        self.assertEqual(sys.path, before_path)
        after_modules = {k:v for k,v in sys.modules.items()
                         if k == 'tokenizers' or k.startswith('tokenizers.')}
        self.assertEqual(after_modules, before_modules)

    def test_missing_optional_resources_skip_without_changing_import_paths(self):
        before = sys.path[:]
        with tempfile.TemporaryDirectory() as root, self.assertRaises(unittest.SkipTest):
            with pinned_reference_dependencies(root):
                self.fail('missing resources must not become available implicitly')
        self.assertEqual(sys.path, before)
