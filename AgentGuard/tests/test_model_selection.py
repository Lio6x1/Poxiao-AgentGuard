"""Default selection must stay API-only, without loading credentials or local models."""
from agentguard.infrastructure.resources import resource_path
import json
from pathlib import Path
import tempfile
import unittest

try:
    from agentguard.core.model_selection import default_api_profile
except ImportError:
    default_api_profile = None


class ModelSelectionTests(unittest.TestCase):
    def test_default_selects_a_repository_api_profile(self):
        self.assertIsNotNone(default_api_profile)
        root = Path(__file__).resolve().parents[1]
        self.assertEqual(default_api_profile(root), (resource_path(root, 'data/v5_api_model_profile.json')).resolve())

    def test_local_backend_fallback_and_profile_escape_are_rejected(self):
        self.assertIsNotNone(default_api_profile)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (resource_path(root, 'data')).mkdir()
            for changes in ({'backend':'local'}, {'local_fallback':True},
                    {'api_profile':'../outside.json'}, {'api_profile':'.env.local'}):
                config = dict(backend='api', api_profile='data/v5_api_model_profile.json', local_fallback=False)
                config.update(changes)
                (resource_path(root, 'data/v5_model_selection.json')).write_text(json.dumps(config), encoding='utf-8')
                with self.subTest(changes=changes), self.assertRaises(ValueError):
                    default_api_profile(root)


if __name__ == '__main__':
    unittest.main()
