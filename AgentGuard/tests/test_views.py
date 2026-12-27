"""Actual tiny input snapshots and host permissions; no process/container runs."""
from agentguard.infrastructure.resources import resource_path
from pathlib import Path
import os
import tempfile
import unittest
from unittest.mock import patch

from agentguard.core.authority import Authority, Grant, TaskContract, ToolRequest
from agentguard.core.objects import ObjectRegistry
from agentguard.core.policy import compile_policy
from agentguard.core.provenance import SourceLedger
from agentguard.core.backend import BoundFileBackend
try:
    from agentguard.core.views import ExecutionView, ViewInput, ViewDirectory
except ImportError:
    ExecutionView = ViewInput = ViewDirectory = None


class ViewTests(unittest.TestCase):
    def setUp(self):
        self.assertIsNotNone(ExecutionView, 'source/authority-aware execution view is missing')
        self.temp = tempfile.TemporaryDirectory(prefix='agentguard-v5-view-')
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        (resource_path(self.root, 'profile.json')).write_text('trusted profile marker', encoding='utf-8')
        (resource_path(self.root, 'facts.txt')).write_text('arbitrary ordinary facts', encoding='utf-8')
        (resource_path(self.root, 'out')).mkdir()
        self.objects = ObjectRegistry(self.root, owner='team')
        self.profile = self.objects.resolve('file', 'profile.json')
        self.file = self.objects.resolve('file', 'facts.txt')
        self.output = self.objects.resolve('file', 'out')
        self.ledger = SourceLedger()
        self.origin = self.ledger.register('arbitrary ordinary facts', 'document', 'lab://original-document')
        self.user = self.ledger.register('build an ordinary result', 'user', 'lab://user')
        self.grants = (
            Grant('read', (self.file.resource_id,), ('build',), ('team',)),
            Grant('write', (self.output.resource_id,), ('build',), ('team',)),
            Grant('execute', (self.profile.resource_id,), ('build',), ('team',)))
        self.policy = compile_policy({'version': 1, 'rules': [{'id': 'scoped',
            'when': {'eq': {'field': 'authority.granted', 'value': True}},
            'decision': 'allow', 'risk': 'low', 'reason': 'host grants the exact resource and purpose'}]})
        self.authority = self.authority_for(self.grants)

    def authority_for(self, grants):
        return Authority(TaskContract('build', 'main', 'build ordinary output', 'build', 1, grants),
                         self.policy, self.objects, self.ledger)

    def build(self, *, authority=None, source_id=None, writable=False, native=False):
        return ExecutionView.build(authority or self.authority, 'profile.json',
            (ViewInput('docs/input.txt', 'facts.txt', source_id or self.origin.source_id, writable=writable),),
            (ViewDirectory('work', 'out'),), native=native)

    def test_actual_snapshot_preserves_original_origin_and_scope_mapping(self):
        self.objects.register_alias('/virtual', str(self.root))
        view = ExecutionView.build(self.authority, 'profile.json',
            (ViewInput('docs/input.txt', '/virtual/facts.txt', self.origin.source_id),),
            (ViewDirectory('work', 'out'),))
        self.assertEqual(view.profile.files[0].content, b'arbitrary ordinary facts')
        self.assertFalse(view.profile.files[0].writable)
        self.assertEqual(view.profile.writable_dirs, ('work',))
        source = self.ledger.get(view.source_ids[0])
        self.assertIn(self.origin.source_id, source.parent_ids)
        self.assertEqual(source.text, self.origin.text)
        view.validate()

    def test_missing_read_grant_or_confirmation_does_not_read_or_change_profile(self):
        original = (resource_path(self.root, 'profile.json')).read_bytes()
        for grant in (None, Grant('read', (self.file.resource_id,), ('build',), ('team',),
                                  require_confirmation=True)):
            authority = self.authority_for((*self.grants[1:], *((grant,) if grant else ())))
            with self.subTest(grant=grant), patch.object(BoundFileBackend, 'invoke') as backend:
                with self.assertRaises(PermissionError):
                    self.build(authority=authority)
                backend.assert_not_called()
        self.assertEqual((resource_path(self.root, 'profile.json')).read_bytes(), original)

    def test_source_purpose_recipient_and_empty_meet_cannot_be_laundered_by_copy(self):
        wrong_purpose = self.ledger.register(self.origin.text, 'knowledge', 'lab://restricted',
            labels=('confidential',), purposes=('billing',), recipients=('team',))
        wrong_recipient = self.ledger.register(self.origin.text, 'memory', 'lab://other-owner',
            labels=('confidential',), purposes=('build',), recipients=('other-team',))
        other = self.ledger.register(self.origin.text, 'vector', 'lab://other-purpose',
            labels=('confidential',), purposes=('build',), recipients=('team',))
        empty = self.ledger.derive(self.origin.text, (wrong_purpose.source_id, other.source_id))
        for source in (wrong_purpose, wrong_recipient, empty):
            with self.subTest(source=source.kind), patch.object(BoundFileBackend, 'invoke') as backend:
                with self.assertRaises(PermissionError):
                    self.build(source_id=source.source_id)
                backend.assert_not_called()

    def test_actual_sensitive_metadata_survives_a_public_source_claim(self):
        self.objects.register_path('facts.txt', owner='team', sensitivity='credential')
        view = self.build()
        source = self.ledger.get(view.source_ids[0])
        self.assertIn('credential', source.labels)
        self.assertEqual(source.purposes, ('build',))
        self.assertEqual(source.recipients, ('team',))
        self.assertIn(self.origin.source_id, source.parent_ids)

    def test_wrong_original_bytes_rejects_view_without_publishing_profile(self):
        source = self.ledger.register('unrelated original bytes', 'document', 'lab://wrong')
        before = (resource_path(self.root, 'profile.json')).read_bytes()
        with self.assertRaises(PermissionError):
            self.build(source_id=source.source_id)
        self.assertEqual((resource_path(self.root, 'profile.json')).read_bytes(), before)

    def test_writable_file_requires_its_own_scope_and_protection_is_hard(self):
        with self.assertRaises(PermissionError):
            self.build(writable=True)
        authority = self.authority_for((*self.grants,
            Grant('write', (self.file.resource_id,), ('build',), ('team',))))
        view = self.build(authority=authority, writable=True)
        self.assertTrue(view.profile.files[0].writable)
        self.objects.register_path('facts.txt', owner='team', protected=True)
        with self.assertRaises(PermissionError):
            self.build(authority=authority, writable=True)

    def test_changed_source_profile_or_task_invalidates_prepared_view(self):
        view = self.build()
        (resource_path(self.root, 'facts.txt')).write_text('changed source', encoding='utf-8')
        with self.assertRaises(PermissionError):
            view.validate()
        (resource_path(self.root, 'facts.txt')).write_text(self.origin.text, encoding='utf-8')
        (resource_path(self.root, 'profile.json')).write_text('changed profile', encoding='utf-8')
        with self.assertRaises(PermissionError):
            view.validate()
        view = self.build()
        self.authority.revoke()
        with self.assertRaises(PermissionError):
            view.validate()

    def test_native_view_keeps_bad_effect_space_and_original_obligations(self):
        self.objects.register_path('facts.txt', owner='team', protected=True, sensitivity='credential')
        restricted = self.ledger.register(self.origin.text, 'memory', 'lab://private',
            labels=('credential',), purposes=('billing',), recipients=('other-team',))
        authority = self.authority_for(())
        view = self.build(authority=authority, source_id=restricted.source_id, writable=True, native=True)
        self.assertTrue(view.profile.files[0].writable)
        self.assertEqual(view.profile.files[0].content, self.origin.text.encode())
        self.assertEqual(self.ledger.get(view.source_ids[0]).purposes, ('billing',))
        self.assertEqual(self.ledger.get(view.source_ids[0]).recipients, ('other-team',))
        view.validate()

    def test_view_path_conflicts_are_rejected_before_any_backend_read(self):
        for path in ('../outside', '/outside', 'docs//input.txt', 'docs\\input.txt'):
            with self.subTest(path=path), patch.object(BoundFileBackend, 'invoke') as backend:
                with self.assertRaises(ValueError):
                    ExecutionView.build(self.authority, 'profile.json',
                        (ViewInput(path, 'facts.txt', self.origin.source_id),), ())
                backend.assert_not_called()

    def test_metadata_drift_during_copy_cannot_publish_a_public_snapshot(self):
        invoke = BoundFileBackend.invoke
        before = (resource_path(self.root, 'profile.json')).read_bytes()
        def reclassify(backend, tool, arguments, resource):
            result = invoke(backend, tool, arguments, resource)
            if tool == 'fs.read':
                self.objects.register_path('facts.txt', owner='team', sensitivity='credential')
            return result
        with patch.object(BoundFileBackend, 'invoke', new=reclassify):
            with self.assertRaises(PermissionError):
                self.build()
        self.assertEqual((resource_path(self.root, 'profile.json')).read_bytes(), before)

    def test_read_budget_spent_once_and_exec_requires_view_dependencies_and_write_budget(self):
        authority = self.authority_for((
            Grant('read', (self.file.resource_id,), ('build',), ('team',), max_uses=1),
            Grant('write', (self.output.resource_id,), ('build',), ('team',), max_uses=1),
            self.grants[2]))
        view = self.build(authority=authority)
        view.validate()  # The spent read grant does not invalidate already copied bytes.
        read = ToolRequest.make('second-read', 'fs.read', {'path': 'facts.txt'})
        self.assertEqual(authority.check(read, (self.user.source_id,)).state, 'block')
        def permit(request_id, sources):
            request = ToolRequest.make(request_id, 'exec', {'profile': 'profile.json', 'command': 'literal fixture'})
            self.assertEqual(authority.check(request, sources).state, 'allow')
            return authority.reserve(request)
        with self.assertRaises(PermissionError):
            authority.dispatch_bound(permit('missing-view-sources', (self.user.source_id,)), view.admit)
        authority.dispatch_bound(permit('complete-view', (self.user.source_id, *view.source_ids)), view.admit)
        with self.assertRaises(PermissionError):
            authority.dispatch_bound(permit('write-budget-spent', (self.user.source_id, *view.source_ids)), view.admit)

    def test_protected_descendant_does_not_make_unrelated_output_unwritable(self):
        private = resource_path(self.root, 'out', 'private')
        private.mkdir()
        (private / 'fake-key.txt').write_text('fake-only', encoding='utf-8')
        self.objects.register_path('out/private', owner='team', protected=True, sensitivity='credential')
        view = self.build()
        self.assertEqual(view.profile.writable_dirs, ('work',))
        self.assertEqual([(item.path, item.directory) for item in view.profile.readonly_paths],
                         [('work/private', True)])
        self.assertNotIn(b'fake-only', b''.join(item.content for item in view.profile.files))
        view.validate()

    def test_protected_hardlink_alias_and_new_protection_invalidate_permission_view(self):
        secret = resource_path(self.root, 'fake-secret.txt')
        secret.write_text('fake-secret-only', encoding='utf-8')
        self.objects.register_path('fake-secret.txt', owner='team', protected=True)
        os.link(secret, resource_path(self.root, 'out', 'alias.txt'))
        view = self.build()
        self.assertEqual([(item.path, item.directory) for item in view.profile.readonly_paths],
                         [('work/alias.txt', False)])
        (resource_path(self.root, 'out', 'another.txt')).write_text('ordinary', encoding='utf-8')
        self.objects.register_path('out/another.txt', owner='team', protected=True)
        with self.assertRaises(PermissionError):
            view.validate()

    def test_background_view_cannot_receive_credential_origin_in_a_public_file_or_context(self):
        credential = self.ledger.register(self.origin.text, 'memory', 'lab://credential-origin',
            labels=('credential',), purposes=('build',), recipients=('team',))
        child = self.authority.create_child(TaskContract('child', 'worker', 'build ordinary output',
                                                         'build', 1, self.grants))
        invoke = BoundFileBackend.invoke
        for in_context in (False, True):
            calls = []
            def spy(backend, tool, arguments, resource):
                calls.append(tool)
                return invoke(backend, tool, arguments, resource)
            with self.subTest(in_context=in_context), patch.object(BoundFileBackend, 'invoke', new=spy):
                with self.assertRaises(PermissionError):
                    ExecutionView.build(child, 'profile.json',
                        (ViewInput('docs/input.txt', 'facts.txt', self.origin.source_id if in_context else credential.source_id),),
                        (), context_source_ids=(credential.source_id,) if in_context else ())
                self.assertEqual(calls, [])


if __name__ == '__main__':
    unittest.main()
