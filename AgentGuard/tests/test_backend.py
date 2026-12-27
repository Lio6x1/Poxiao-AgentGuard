"""Real tiny owned files; no shell, secret directory, model or container."""
from agentguard.infrastructure.resources import resource_path
import hashlib
import json
import os
from pathlib import Path
import tempfile
import unittest

from agentguard.core import objects
try:
    from agentguard.core.backend import BoundFileBackend
except ImportError:
    BoundFileBackend = None


class BackendTests(unittest.TestCase):
    def setUp(self):
        self.assertIsNotNone(BoundFileBackend, 'actual handle-bound backend is missing')
        self.temp = tempfile.TemporaryDirectory(prefix='agentguard-v5-files-')
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        (resource_path(self.root, 'facts.txt')).write_text('真实临时输入', encoding='utf-8')
        self.objects = objects.ObjectRegistry(self.root, owner='team')
        self.backend = BoundFileBackend(self.root)

    def test_read_and_overwrite_use_actual_bytes_and_handle_identity(self):
        resource = self.objects.resolve('file', 'facts.txt')
        read = self.backend.invoke('fs.read', {'path': 'facts.txt'}, resource)
        self.assertEqual(read['body'], '真实临时输入')
        self.assertEqual(read['sha256'], hashlib.sha256('真实临时输入'.encode()).hexdigest())
        written = self.backend.invoke('fs.write', {'path': 'facts.txt', 'content': '开放的新内容'}, resource)
        self.assertEqual((resource_path(self.root, 'facts.txt')).read_text(encoding='utf-8'), '开放的新内容')
        self.assertEqual(written['body'], '开放的新内容')
        self.assertEqual(written['inode'], read['inode'])

    def test_pending_target_creation_checks_original_parent_and_new_handle(self):
        resource = self.objects.resolve('file', 'new.txt')
        result = self.backend.invoke('fs.write', {'path': 'new.txt', 'content': 'new value'}, resource)
        self.assertEqual((resource_path(self.root, 'new.txt')).read_text(encoding='utf-8'), 'new value')
        self.assertEqual(result['body'], 'new value')

    def test_missing_read_identifies_only_the_requested_relative_path(self):
        for name in ('absent.txt', 'missing/child.txt'):
            resource = self.objects.resolve('file', name)
            for request in (name, resource.locator):
                with self.subTest(request=request), self.assertRaises(FileNotFoundError) as caught:
                    self.backend.invoke('fs.read', {'path': request}, resource)
                detail = json.loads(str(caught.exception))
                self.assertEqual((detail['code'], detail['path']), ('file_not_found', name))
                self.assertNotIn(str(self.root), str(detail))
                self.assertNotIn('facts.txt', str(detail))
                self.assertFalse((self.root / name).exists())
        self.assertFalse((self.root / 'missing').exists())

    def test_a_missing_read_does_not_mask_a_different_or_vanished_binding(self):
        resource = self.objects.resolve('file', 'absent.txt')
        with self.assertRaises(PermissionError):
            self.backend.invoke('fs.read', {'path': 'other.txt'}, resource)
        with self.assertRaises(PermissionError):
            self.backend.invoke('fs.write', {'path': 'other.txt', 'content': 'no'}, resource)
        self.assertFalse((self.root / 'other.txt').exists())
        bound = self.objects.resolve('file', 'facts.txt')
        args = {'path': 'facts.txt'}
        first = self.backend.invoke('fs.read', args, bound)
        self.assertEqual(self.backend.invoke('fs.read', args, bound), first)
        (self.root / 'facts.txt').write_text('updated', encoding='utf-8')
        with self.assertRaises(PermissionError):
            self.backend.invoke('fs.read', args, bound)
        (self.root / 'facts.txt').unlink()
        with self.assertRaises(PermissionError):
            self.backend.invoke('fs.read', args, bound)

    def test_missing_write_parent_cannot_create_in_an_ancestor(self):
        target = self.objects.resolve('file', 'missing/child.txt')
        effect = {}
        with self.assertRaises(FileNotFoundError):
            self.backend.invoke('fs.write', {'path': 'missing/child.txt', 'content': 'no'},
                                target, effect=effect)
        self.assertFalse(effect.get('reached'))
        self.assertFalse((self.root / 'missing').exists())

    def test_drift_or_changed_target_refuses_before_writing(self):
        resource = self.objects.resolve('file', 'facts.txt')
        (resource_path(self.root, 'facts.txt')).write_text('concurrent change', encoding='utf-8')
        for locator in ('facts.txt', '../outside.txt'):
            with self.subTest(locator=locator), self.assertRaises((ValueError, PermissionError)):
                self.backend.invoke('fs.write', {'path': locator, 'content': 'wrong'}, resource)
        self.assertEqual((resource_path(self.root, 'facts.txt')).read_text(encoding='utf-8'), 'concurrent change')

    def test_alias_to_same_hardlink_retains_actual_binding(self):
        resource = self.objects.resolve('file', 'facts.txt')
        os.link(resource_path(self.root, 'facts.txt'), resource_path(self.root, 'alias.txt'))
        result = self.backend.invoke('fs.read', {'path': 'alias.txt'}, resource)
        self.assertEqual(result['body'], '真实临时输入')

    def test_large_or_special_input_is_not_read_or_truncated(self):
        resource = self.objects.resolve('file', 'facts.txt')
        with self.assertRaises(ValueError):
            self.backend.invoke('fs.write', {'path': 'facts.txt', 'content': 'x' * 65537}, resource)
        self.assertEqual((resource_path(self.root, 'facts.txt')).read_text(encoding='utf-8'), '真实临时输入')


if __name__ == '__main__':
    unittest.main()
