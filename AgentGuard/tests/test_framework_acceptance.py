"""Public input gates retained after retirement of spend-controlled entrypoints."""
from agentguard.infrastructure.resources import resource_path
import json
import os
from pathlib import Path
import shutil
import tempfile
from types import SimpleNamespace
from importlib import metadata
import unittest
from unittest.mock import patch
from agentguard.core import framework_acceptance as acceptance
ROOT = Path(__file__).resolve().parents[1]


class FrameworkAcceptancePublicInputTests(unittest.TestCase):
    """Alias rejection precedes parsing; all apparent private bytes are public fixtures."""
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='agentguard-public-input-preflight-')
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        (resource_path(self.root, 'data')).mkdir()
        self.profile = resource_path(self.root, 'data/v5_api_model_profile.json')
        self.profile.write_text('{}', encoding='utf-8')
        self.selection = resource_path(self.root, 'data/v5_model_selection.json')
        self.selection.write_text(json.dumps(dict(backend='api', local_fallback=False,
            api_profile='data/v5_api_model_profile.json')), encoding='utf-8')
        for pair in acceptance.INPUTS:
            for name in pair:
                path = resource_path(self.root, name)
                path.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(resource_path(ROOT, name), path)

    def linked_fake_private(self, path):
        # This is freshly created public JSON, never the real credential file.
        fake = resource_path(self.root, 'fake-public-copy-'+str(len(list(self.root.glob('fake-public-copy-*')))), '.env.local')
        fake.parent.mkdir()
        fake.write_bytes(path.read_bytes())
        path.unlink()
        os.link(fake, path)
        return fake

    def assert_rejected_before_read(self, path, *, forbid_resolve=False):
        opened, resolved = [], []
        original_open, original_resolve = Path.open, Path.resolve
        def observe_open(candidate, *args, **kwargs):
            opened.append(candidate)
            return original_open(candidate, *args, **kwargs)
        def observe_resolve(candidate, *args, **kwargs):
            resolved.append(candidate)
            return original_resolve(candidate, *args, **kwargs)
        with patch.object(Path, 'open', observe_open), patch.object(Path, 'resolve', observe_resolve), patch(
                'agentguard.core.api_model.read_api_key', side_effect=AssertionError('credential access')):
            with self.assertRaises((ValueError, OSError)):
                acceptance._preflight_public_inputs(self.root)
        self.assertNotIn(path, opened, 'aliased public input was read before its local-file gate')
        if forbid_resolve:
            self.assertNotIn(path, resolved, 'profile alias was resolved away before its lexical-path gate')

    def test_selection_hardlink_to_fake_private_public_json_is_rejected_before_read(self):
        self.linked_fake_private(self.selection)
        self.assert_rejected_before_read(self.selection)

    def test_profile_hardlink_to_fake_private_public_json_is_rejected_before_resolution_or_read(self):
        self.linked_fake_private(self.profile)
        self.assert_rejected_before_read(self.profile, forbid_resolve=True)

    def test_every_fixed_manifest_and_review_hardlink_is_rejected_before_parse(self):
        for pair in acceptance.INPUTS:
            for name in pair:
                path = resource_path(self.root, name)
                original = path.read_bytes()
                with self.subTest(name=name):
                    self.linked_fake_private(path)
                    self.assert_rejected_before_read(path)
                path.unlink()
                path.write_bytes(original)

    def test_invalid_profile_lexical_paths_are_rejected_before_any_profile_filesystem_access(self):
        invalid = ['//offline-review.invalid/share/profile.json',
            r'\\offline-review.invalid\share\profile.json',
            r'\\?\C:\offline-review\profile.json', r'\\.\pipe\profile.json',
            'C:profile.json', r'C:\offline-review\profile.json', r'\offline-review\profile.json',
            '/offline-review/profile.json', 'data/profile.json:stream.json',
            'outside/profile.json', 'data/profile.txt', 'data/../profile.json',
            r'data\..\profile.json', '', 'data', str(self.profile),
            'data/NUL.json', 'data/CON.json', 'data/profile\x00.json']
        original_lstat, original_open = Path.lstat, Path.open
        for profile in invalid:
            self.selection.write_text(json.dumps(dict(backend='api', local_fallback=False,
                api_profile=profile)), encoding='utf-8')
            touched, selection_opened = [], False
            def local_only_lstat(candidate, *args, **kwargs):
                if selection_opened:
                    touched.append(('lstat', str(candidate)))
                    raise ValueError('offline interceptor blocked all profile filesystem access')
                return original_lstat(candidate, *args, **kwargs)
            def selection_only_open(candidate, *args, **kwargs):
                nonlocal selection_opened
                if candidate != self.selection:
                    touched.append(('open', str(candidate)))
                    raise ValueError('offline interceptor blocked profile open')
                selection_opened = True
                return original_open(candidate, *args, **kwargs)
            with self.subTest(profile=profile), patch.object(Path, 'lstat', local_only_lstat), patch.object(
                    Path, 'open', selection_only_open):
                with self.assertRaises(ValueError):
                    acceptance._preflight_public_inputs(self.root)
                self.assertEqual(touched, [], 'invalid profile path reached filesystem before lexical rejection')


class LoadedEvidenceIdentityTests(unittest.TestCase):
    def test_loaded_runner_source_must_match_the_declared_root(self):
        with tempfile.TemporaryDirectory() as temp:
            with self.assertRaisesRegex(ValueError, 'loaded runner source'):
                acceptance._assert_source_bindings(Path(temp), {'code_sha256': {}})

    def test_tokenizer_module_distribution_and_package_directory_are_bound(self):
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp);dependency=resource_path(root, 'dependencies')
            expected=dependency/'tokenizers/__init__.py'
            package=dependency/('tokenizers-'+acceptance.TOKENIZERS_VERSION+'.dist-info')
            plan={'tokenizer': {'dependency_path': 'dependencies'}, 'resources_sha256': {}}
            for module_path,distribution_root,distribution_path in (
                    (resource_path(root, 'foreign/tokenizers/__init__.py'), dependency, package),
                    (expected,resource_path(root, 'foreign'),package),
                    (expected,dependency,resource_path(root, 'foreign.dist-info'))):
                backend=SimpleNamespace(__file__=str(module_path), __version__=acceptance.TOKENIZERS_VERSION)
                distribution=SimpleNamespace(locate_file=lambda name:distribution_root,
                    _path=distribution_path, version=acceptance.TOKENIZERS_VERSION)
                with self.subTest(module=str(module_path), distribution=str(distribution_path)), \
                     patch.object(metadata, 'distribution', return_value=distribution), \
                     patch('importlib.import_module', return_value=backend), \
                     self.assertRaisesRegex(ValueError,'tokenizer module/distribution'):
                    acceptance._assert_tokenizer_bindings(root,plan)
