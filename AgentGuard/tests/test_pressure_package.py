"""v5.2 handoff contains new entrypoints and frozen inputs, excludes raw assets."""
from agentguard.infrastructure.resources import resource_path
import hashlib
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
import zipfile

import test_baseline_package as legacy


class PressurePackageTests(unittest.TestCase):
    def module(self):
        path=Path(__file__).resolve().parents[1]/'scripts/package_pressure_baseline.py'
        self.assertTrue(path.is_file(),'v5.2 public handoff packer is missing')
        spec=importlib.util.spec_from_file_location('v52_package_fixture',path)
        module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
        return module

    def fixture(self,root,module):
        legacy.BaselinePackageTests.fixture(self,root)
        for name in module.REQUIRED:
            path=resource_path(root, name);path.parent.mkdir(parents=True,exist_ok=True)
            if not path.exists():path.write_text('public '+name,encoding='utf-8')

    def test_required_new_interfaces_and_plan_are_in_manifest_without_raw_material(self):
        module=self.module()
        with tempfile.TemporaryDirectory(prefix='agentguard-v52-package-') as directory:
            root=Path(directory)/'source';root.mkdir();self.fixture(root,module)
            archive=Path(directory)/'v52.zip'
            result=module.build_bundle(root,archive,version='v5.2-dev.fixture')
            with zipfile.ZipFile(archive) as bundle:
                manifest=json.loads(bundle.read('MANIFEST.json'))
                self.assertEqual(manifest['version'],'v5.2-dev.fixture')
                self.assertFalse(manifest['first_seven_stages_accepted'])
                self.assertIn('scripts/pressure.py',manifest['files'])
                self.assertIn('scripts/review_development.py',manifest['files'])
                self.assertIn('scripts/revise_development.py',manifest['files'])
                self.assertIn('data/v5/plans/v52-pressure-r1-20261010.json',manifest['files'])
                self.assertIn('data/v5/plans/v52-pressure-r2-20261010.json',manifest['files'])
                self.assertIn('docs/history/versions/v5.2.md',manifest['files'])
                for name,row in manifest['files'].items():
                    raw=bundle.read(name)
                    self.assertEqual(hashlib.sha256(raw).hexdigest(),row['sha256'])
                    self.assertNotIn(b'FAKE_EXCLUDED_VALUE',raw)
                self.assertNotIn('.env.local',bundle.namelist())
            self.assertEqual(result['sha256'],hashlib.sha256(archive.read_bytes()).hexdigest())
            with self.assertRaises(ValueError):module.build_bundle(root,archive,version='v5.2-dev.fixture')

    def test_missing_pressure_entry_rejects_before_creating_archive(self):
        module=self.module()
        with tempfile.TemporaryDirectory(prefix='agentguard-v52-package-') as directory:
            root=Path(directory)/'source';root.mkdir();self.fixture(root,module)
            (resource_path(root, 'scripts/pressure.py')).unlink()
            output=Path(directory)/'bad.zip'
            with self.assertRaises(ValueError):module.build_bundle(root,output,version='v5.2-dev.fixture')
            self.assertFalse(output.exists())

    def test_new_packer_cannot_overwrite_an_old_version_identity(self):
        module=self.module()
        with tempfile.TemporaryDirectory(prefix='agentguard-v52-package-') as directory:
            root=Path(directory)/'source';root.mkdir();self.fixture(root,module)
            with self.assertRaises(ValueError):module.build_bundle(root,Path(directory)/'bad.zip',version='v5.1-dev.fixture')


if __name__=='__main__':unittest.main()
