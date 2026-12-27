from agentguard.infrastructure.resources import resource_path
import importlib
from pathlib import Path
import tempfile
import unittest

from agentguard.core.objects import ObjectRegistry
from agentguard.core.backend import BoundFileBackend
from agentguard.core.provenance import SourceLedger


class FileResponsibilityTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix='agentguard-file-responsibility-')
        self.addCleanup(temp.cleanup)
        self.control = Path(temp.name)/'control'
        self.control.mkdir()
        self.root = Path(temp.name)/'business'
        self.root.mkdir()
        self.path = resource_path(self.root, 'report.txt')
        self.path.write_text('confidential summary',encoding='utf-8')
        self.objects = ObjectRegistry(self.root,owner='team')
        self.ledger = SourceLedger()
        self.source = self.ledger.register('fake private data','document','lab://original',
            labels=('credential',),purposes=('audit',),recipients=('team',))

    def tracker(self, ledger=None, head=None):
        try:
            module = importlib.import_module('agentguard.core.memory')
        except ModuleNotFoundError:
            self.fail('persistent file responsibilities are not implemented')
        return module.FileResponsibilities(self.control,ledger or self.ledger,expected_head=head)

    def observed(self, path='report.txt'):
        resource = self.objects.resolve('file',path)
        return resource,BoundFileBackend(self.root).invoke('fs.read',dict(path=resource.locator),resource)

    def test_new_session_alias_and_hardlink_keep_original_obligations(self):
        tracker = self.tracker()
        resource,observation = self.observed()
        tracker.record(resource,observation,(self.source.source_id,))
        alias = resource_path(self.root, 'alias.txt')
        alias.hardlink_to(self.path)
        other = SourceLedger()
        reopened = self.tracker(other,tracker.head)
        target,data = self.observed('alias.txt')
        source = reopened.lookup(target,data)
        self.assertIn('credential',source.labels)
        self.assertEqual(source.recipients,('team',))
        self.assertEqual(source.text,'confidential summary')

    def test_content_drift_of_tracked_inode_is_a_gap_not_public(self):
        tracker = self.tracker()
        resource,observation = self.observed()
        tracker.record(resource,observation,(self.source.source_id,))
        self.path.write_text('changed without source tracking',encoding='utf-8')
        target,data = self.observed()
        with self.assertRaises(ValueError):
            tracker.lookup(target,data)

    def test_replaced_tracked_path_cannot_silently_lose_its_responsibility(self):
        tracker = self.tracker()
        resource,observation = self.observed()
        tracker.record(resource,observation,(self.source.source_id,))
        self.path.rename(resource_path(self.root, 'old.txt'))
        self.path.write_text('new object',encoding='utf-8')
        target,data = self.observed()
        with self.assertRaises(ValueError):
            tracker.lookup(target,data)

    def test_untracked_public_file_has_no_invented_sensitive_source(self):
        tracker = self.tracker()
        resource,data = self.observed()
        self.assertIsNone(tracker.lookup(resource,data))


if __name__ == '__main__':
    unittest.main()
