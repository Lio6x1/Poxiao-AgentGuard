"""Snapshot uses public allowlists, exact bytes and fresh destinations."""
from agentguard.infrastructure.resources import resource_path
import importlib.util
import hashlib
import json
from pathlib import Path
import tempfile
import unittest
import zipfile


class BaselinePackageTests(unittest.TestCase):
    def test_public_environment_template_is_included_without_local_credentials(self):
        module=self.module()
        with tempfile.TemporaryDirectory(prefix='agentguard-v51-template-') as directory:
            root=Path(directory)/'source';root.mkdir();self.fixture(root)
            template=b'DEEPSEEK_API_KEY=xxxx\n'
            (resource_path(root, '.env.example')).write_bytes(template)
            archive=Path(directory)/'snapshot.zip'
            module.build_bundle(root,archive,version='v5.1-dev.template')
            with zipfile.ZipFile(archive) as bundle:
                self.assertIn('.env.example',bundle.namelist())
                self.assertEqual(bundle.read('.env.example'),template)
                self.assertNotIn('.env.local',bundle.namelist())

    def test_public_navigation_targets_are_included(self):
        module=self.module()
        with tempfile.TemporaryDirectory(prefix='agentguard-v51-navigation-') as directory:
            root=Path(directory)/'source';root.mkdir();self.fixture(root)
            names=('docs/版本管理与协作.md','docs/history/团队资料/08-赛题05原始要求.txt')
            for name in names:
                path=resource_path(root, name);path.parent.mkdir(parents=True,exist_ok=True)
                path.write_text('public navigation fixture',encoding='utf-8')
            selected={path.relative_to(root).as_posix() for path in module.public_files(root)}
            self.assertTrue(set(names).issubset(selected))

    def module(self):
        path=Path(__file__).resolve().parents[1]/'scripts/package_baseline.py'
        self.assertTrue(path.is_file(),'v5.1 public snapshot packer is missing')
        spec=importlib.util.spec_from_file_location('v51_package_fixture',path)
        module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
        return module

    def fixture(self,root):
        for name in ('README.md','requirements.txt','.gitignore','agentguard/__init__.py',
                'agentguard/core/example.py','tests/test_v5_example.py','scripts/development.py',
                'data/v5/development.json','data/v5_model_selection.json',
                'docs/history/v5/06-共享开发与候选比较.md','docs/history/v5/团队交接-2026-10-09/03-四人分工与交接.md',
                'docs/history/v5/evidence/README.md',
                'docs/superpowers/plans/2026-10-10-agentguard-v51.md',
                'docs/superpowers/specs/2026-10-10-agentguard-v51-design.md',
                'docs/superpowers/execution/agentguard-v5-progress.md',
                'local-model-archive/README.md'):
            path=resource_path(root, name);path.parent.mkdir(parents=True,exist_ok=True);path.write_text('public '+name,encoding='utf-8')
        for name in ('.env.local','local-model-archive/runtime/model.gguf','artifacts/private.txt',
                'data/private-holdout/answers.json','docs/history/v5/evidence/raw-private.json'):
            path=resource_path(root, name);path.parent.mkdir(parents=True,exist_ok=True);path.write_text('FAKE_EXCLUDED_VALUE',encoding='utf-8')

    def test_public_snapshot_manifest_matches_zip_and_excludes_local_assets(self):
        module=self.module()
        with tempfile.TemporaryDirectory(prefix='agentguard-v51-package-') as directory:
            root=Path(directory)/'source';root.mkdir();self.fixture(root)
            archive=Path(directory)/'snapshot.zip'
            result=module.build_bundle(root,archive,version='v5.1-dev.fixture')
            with zipfile.ZipFile(archive) as bundle:
                manifest=json.loads(bundle.read('MANIFEST.json'))
                self.assertFalse(manifest['first_seven_stages_accepted'])
                self.assertEqual(set(bundle.namelist()),set(manifest['files'])|{'MANIFEST.json'})
                for name,row in manifest['files'].items():
                    raw=bundle.read(name)
                    self.assertEqual(hashlib.sha256(raw).hexdigest(),row['sha256'])
                    self.assertEqual(len(raw),row['bytes'])
                    self.assertNotIn(b'FAKE_EXCLUDED_VALUE',raw)
                self.assertIn('scripts/development.py',manifest['files'])
                self.assertIn('data/v5/development.json',manifest['files'])
                self.assertIn('docs/history/v5/evidence/README.md',manifest['files'],
                    'fresh extraction needs an evidence directory for prepare entrypoints')
                self.assertIn('docs/superpowers/plans/2026-10-10-agentguard-v51.md',manifest['files'])
                self.assertIn('docs/superpowers/execution/agentguard-v5-progress.md',manifest['files'])
            self.assertEqual(result['sha256'],hashlib.sha256(archive.read_bytes()).hexdigest())
            with self.assertRaises(ValueError):module.build_bundle(root,archive,version='v5.1-dev.fixture')

    def test_missing_required_inputs_refuse_before_creating_archive(self):
        module=self.module()
        with tempfile.TemporaryDirectory(prefix='agentguard-v51-package-') as directory:
            root=Path(directory)/'source';root.mkdir();self.fixture(root)
            (resource_path(root, 'data/v5/development.json')).unlink()
            target=Path(directory)/'missing.zip'
            with self.assertRaises(ValueError):module.build_bundle(root,target,version='v5.1-dev.fixture')
            self.assertFalse(target.exists())


if __name__=='__main__':unittest.main()
