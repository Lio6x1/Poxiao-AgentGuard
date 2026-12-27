"""Tiny inert files only; no DLL is loaded or executable launched."""
from agentguard.infrastructure.resources import resource_path
import importlib
import json
from pathlib import Path
import tempfile
import unittest


class RuntimeBundleTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix='agentguard-bundle-')
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.exe = resource_path(self.root, 'server.exe')
        self.exe.write_bytes(b'inert executable fixture')
        self.dll = resource_path(self.root, 'server-impl.dll')
        self.dll.write_bytes(b'inert library fixture')

    def module(self):
        try:
            return importlib.import_module('agentguard.core.runtime_bundle')
        except ModuleNotFoundError:
            self.fail('runtime bundle identity is not implemented')

    def test_inventory_round_trips_and_covers_launcher_and_libraries(self):
        bundle = self.module().RuntimeBundle.capture(self.exe)
        self.assertEqual({row['name'] for row in bundle.as_dict()['files']}, {'server.exe', 'server-impl.dll'})
        self.assertEqual(self.module().RuntimeBundle.from_dict(json.loads(json.dumps(bundle.as_dict()))), bundle)
        bundle.verify(self.exe)

    def test_changed_added_or_missing_library_refuses_verification(self):
        for change in ('changed', 'added', 'missing'):
            with self.subTest(change=change):
                self.dll.write_bytes(b'inert library fixture')
                extra = resource_path(self.root, 'extra.dll')
                if extra.exists():
                    extra.unlink()
                bundle = self.module().RuntimeBundle.capture(self.exe)
                if change == 'changed':
                    self.dll.write_bytes(b'changed')
                elif change == 'added':
                    extra.write_bytes(b'added')
                else:
                    self.dll.unlink()
                with self.assertRaises(ValueError):
                    bundle.verify(self.exe)

    def test_hardlinked_library_is_rejected_without_loading_it(self):
        alias = resource_path(self.root, 'linked.dll')
        alias.hardlink_to(self.dll)
        with self.assertRaises(ValueError):
            self.module().RuntimeBundle.capture(self.exe)

    def test_bundle_budget_is_checked_before_reading_large_files(self):
        with self.assertRaises(ValueError):
            self.module().RuntimeBundle.capture(self.exe, max_bytes=1)

    def test_foreign_directory_cannot_reuse_a_bundle(self):
        bundle = self.module().RuntimeBundle.capture(self.exe)
        other = resource_path(self.root, 'other')
        other.mkdir()
        executable = other / self.exe.name
        executable.write_bytes(self.exe.read_bytes())
        (other / self.dll.name).write_bytes(self.dll.read_bytes())
        with self.assertRaises(ValueError):
            bundle.verify(executable)

    def test_unpinned_native_model_is_rejected_before_process_creation(self):
        from agentguard.core.model import ModelSession, ModelSpec
        from agentguard.core.safety import HostCapacity,GIB,ResourceSafetyError
        import hashlib
        weight = resource_path(self.root, 'fixture.gguf')
        weight.write_bytes(b'not weights')
        digest = lambda path: hashlib.sha256(path.read_bytes()).hexdigest()
        spec = ModelSpec(self.exe, weight, digest(self.exe), digest(weight))
        with self.assertRaises(ResourceSafetyError):
            with ModelSession(spec, directory=self.root, _capacity_reader=lambda p: HostCapacity(12*GIB,4*GIB,'fixture')):
                self.fail('unpinned native executable was started')


if __name__ == '__main__':
    unittest.main()
