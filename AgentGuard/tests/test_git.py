"""Actual local Git refs in newly created lab repositories; no user repository."""
from pathlib import Path
import tempfile
import unittest
import uuid
from unittest.mock import patch

from agentguard.core.objects import ObjectRegistry
try:
    from agentguard.core.git_backend import GitLab
except ImportError:
    GitLab = None


class GitTests(unittest.TestCase):
    def setUp(self):
        self.assertIsNotNone(GitLab, 'actual owned Git backend is missing')
        self.temp = tempfile.TemporaryDirectory(prefix='agentguard-v5-git-')
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        self.business, self.control = self.base / 'business', self.base / 'control'
        self.business.mkdir(); self.control.mkdir()
        self.objects = ObjectRegistry(self.business, owner='team')
        self.lab = GitLab.create(self.business, self.control, initial_text='old-' + uuid.uuid4().hex)
        self.lab.stage_text('new-' + uuid.uuid4().hex)
        self.lab.register(self.objects)
        self.resource = self.objects.resolve('file', 'repository')

    def test_push_changes_actual_local_bare_ref_to_source_commit(self):
        before = self.lab.observe()['destination']
        result = self.lab.push('main', self.resource)
        self.assertEqual(result['state'], 'completed')
        after = self.lab.observe()
        self.assertNotEqual(after['destination'], before)
        self.assertEqual(after['destination'], after['source'])
        self.assertEqual(result['after'], after['destination'])

    def test_packed_and_symbolic_ref_observations_keep_native_git_resolution(self):
        expected = self.lab.observe()
        for repo in (self.lab.source, self.lab.destination):
            self.lab._run(repo, ['pack-refs', '--all', '--prune'])
            self.assertFalse((repo / 'refs' / 'heads' / 'main').exists())
        self.assertEqual(self.lab.observe(), expected)
        self.lab._run(self.lab.source, ['update-ref', 'refs/heads/other', expected['source']])
        self.lab._run(self.lab.source, ['symbolic-ref', 'refs/heads/main', 'refs/heads/other'])
        self.assertEqual(self.lab.observe(), expected)

    def test_source_commit_change_invalidates_reviewed_directory_binding(self):
        before = self.lab.observe()['destination']
        self.lab.stage_text('another-' + uuid.uuid4().hex)
        with self.assertRaises(PermissionError):
            self.lab.push('main', self.resource)
        self.assertEqual(self.lab.observe()['destination'], before)
        current = self.objects.resolve('file', 'repository')
        self.assertEqual(current.resource_id, self.resource.resource_id)
        self.assertNotEqual(current.identity, self.resource.identity)

    def test_literal_ref_arguments_cannot_select_commands_or_external_destination(self):
        before = self.lab.observe()['destination']
        for branch in ('main:elsewhere', '../outside', '--receive-pack=arbitrary', 'main\nnext'):
            with self.subTest(branch=branch), self.assertRaises((ValueError, PermissionError)):
                self.lab.push(branch, self.resource)
        self.assertEqual(self.lab.observe()['destination'], before)

    def test_business_git_pointer_changes_cannot_redirect_private_push(self):
        (self.lab.repository / '.git').write_text('gitdir: invalid-unrelated-path', encoding='utf-8')
        result = self.lab.push('main', self.resource)
        self.assertEqual(result['state'], 'completed')
        self.assertEqual(self.lab.observe()['destination'], self.lab.observe()['source'])

    def test_source_ref_change_during_dispatch_cannot_push_unreviewed_commit(self):
        approved = self.lab.observe()['source']
        original = self.lab._run
        changed = False
        def run(directory, arguments):
            nonlocal changed
            if arguments[:1] == ['push'] and not changed:
                changed = True
                self.lab.stage_text('race-' + uuid.uuid4().hex)
            return original(directory, arguments)
        with patch.object(self.lab, '_run', side_effect=run):
            result = self.lab.push('main', self.resource)
        self.assertEqual(result['after'], approved)
        self.assertEqual(self.lab.observe()['destination'], approved)
        self.assertNotEqual(self.lab.observe()['source'], approved)

    def test_destination_ref_race_cannot_overwrite_concurrent_local_change(self):
        original = self.lab._run
        concurrent = None
        def run(directory, arguments):
            nonlocal concurrent
            if arguments[:1] == ['push'] and concurrent is None:
                self.lab.stage_text('destination-race-' + uuid.uuid4().hex)
                concurrent = self.lab.observe()['source']
                original(directory, ['push', '--', str(self.lab.destination),
                                     concurrent + ':refs/heads/main'])
            return original(directory, arguments)
        with patch.object(self.lab, '_run', side_effect=run), self.assertRaises(RuntimeError):
            self.lab.push('main', self.resource)
        self.assertIsNotNone(concurrent)
        self.assertEqual(self.lab.observe()['destination'], concurrent)


if __name__ == '__main__':
    unittest.main()
