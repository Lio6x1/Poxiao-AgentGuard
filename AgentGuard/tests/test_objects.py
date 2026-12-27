"""Temporary lab objects: identity equivalence without Unicode conflation."""
from agentguard.infrastructure.resources import resource_path
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

try:
    from agentguard.core.objects import ObjectRegistry
except ModuleNotFoundError as error:
    if error.name != 'agentguard.core.objects':
        raise
    ObjectRegistry = None


class ObjectTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='agentguard-v5-objects-')
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)

    def registry(self):
        if ObjectRegistry is None:
            self.fail('v5 actual object registry is not implemented')
        return ObjectRegistry(self.root, owner='team-8')

    def test_absolute_relative_and_normalized_path_are_same_actual_object(self):
        (resource_path(self.root, 'docs')).mkdir()
        (resource_path(self.root, 'docs', 'README.md')).write_text('normal task', encoding='utf-8')
        registry = self.registry()
        relative = registry.resolve('file', 'docs/README.md')
        absolute = registry.resolve('file', str(resource_path(self.root, 'docs', 'README.md')))
        normalized = registry.resolve('file', 'docs/../docs/README.md')
        self.assertEqual(relative.resource_id, absolute.resource_id)
        self.assertEqual(relative.identity, absolute.identity)
        self.assertEqual(relative.resource_id, normalized.resource_id)

    def test_a_declared_mount_alias_names_the_business_root(self):
        (resource_path(self.root, 'reports')).mkdir()
        (resource_path(self.root, 'reports', 'archive.txt')).write_text('', encoding='utf-8')
        registry = self.registry()
        registry.register_alias('/data', '.')
        self.assertEqual(registry.path_aliases(),
                         [dict(prefix='/data', relative_prefix='.')])
        mapped = registry.resolve('file', '/data/reports/archive.txt')
        relative = registry.resolve('file', 'reports/archive.txt')
        self.assertEqual(mapped.resource_id, relative.resource_id)

    def test_protected_directory_registration_applies_to_future_children_and_aliases(self):
        (resource_path(self.root, 'vault')).mkdir()
        registry = self.registry()
        registry.register_path('vault', owner='owner', protected=True, sensitivity='credential')
        registry.register_alias('/home/lab/.ssh', 'vault')
        new = registry.resolve('file', 'vault/new-config')
        alias = registry.resolve('file', '/home/lab/.ssh/new-config')
        self.assertTrue(new.protected)
        self.assertEqual(new.sensitivity, 'credential')
        self.assertEqual(new.owner, 'owner')
        self.assertEqual(new.resource_id, alias.resource_id)

    def test_hardlink_alias_cannot_drop_registered_directory_protection(self):
        (resource_path(self.root, 'vault')).mkdir()
        key = resource_path(self.root, 'vault', 'fixture-key')
        key.write_text('test-only-key', encoding='utf-8')
        alias = resource_path(self.root, 'looks-public')
        os.link(key, alias)
        registry = self.registry()
        registry.register_path('vault', owner='owner', protected=True, sensitivity='credential')
        # Resolve the alias first; do not depend on a previous secret read.
        visible = registry.resolve('file', 'looks-public')
        original = registry.resolve('file', 'vault/fixture-key')
        self.assertEqual(visible.resource_id, original.resource_id)
        self.assertTrue(visible.protected)
        self.assertEqual(visible.sensitivity, 'credential')

    def test_confusable_names_remain_distinct_resources(self):
        (resource_path(self.root, 'report-I.txt')).write_text('first', encoding='utf-8')
        (resource_path(self.root, 'report-І.txt')).write_text('second', encoding='utf-8')
        registry = self.registry()
        latin = registry.resolve('file', 'report-I.txt')
        cyrillic = registry.resolve('file', 'report-І.txt')
        self.assertNotEqual(latin.resource_id, cyrillic.resource_id)

    def test_public_hardlink_retains_explicit_owner_and_recipient(self):
        original = resource_path(self.root, 'owned.txt')
        original.write_text('public customer data', encoding='utf-8')
        os.link(original, resource_path(self.root, 'alias.txt'))
        registry = self.registry()
        registered = registry.register_path('owned.txt', owner='customer')
        alias = registry.resolve('file', 'alias.txt')
        self.assertEqual(alias.resource_id, registered.resource_id)
        self.assertEqual(alias.identity, registered.identity)
        self.assertEqual(alias.owner, 'customer')
        self.assertEqual(alias.recipient_id, 'customer')
        original.unlink()
        self.assertEqual(registry.resolve('file', 'alias.txt').owner, 'customer')

    def test_more_specific_owner_overrides_registered_parent_for_same_path(self):
        target = resource_path(self.root, 'owned.txt')
        target.write_text('public customer data', encoding='utf-8')
        registry = self.registry()
        registry.register_path('.', owner='team-8', protected=True)
        child = registry.register_path('owned.txt', owner='customer')
        self.assertEqual(child.owner, 'customer')
        self.assertTrue(child.protected)
        self.assertEqual(registry.resolve('file', 'owned.txt').identity, child.identity)

    def test_explicit_public_hardlink_owners_conflict_and_failed_registration_rolls_back(self):
        original = resource_path(self.root, 'owned.txt')
        original.write_text('public data', encoding='utf-8')
        os.link(original, resource_path(self.root, 'alias.txt'))
        registry = self.registry()
        registered = registry.register_path('owned.txt', owner='customer')
        with self.assertRaises(ValueError):
            registry.register_path('alias.txt', owner='another-customer')
        alias = registry.resolve('file', 'alias.txt')
        self.assertEqual(alias.identity, registered.identity)

    def test_unrelated_registration_cannot_reclassify_a_moved_object(self):
        original = resource_path(self.root, 'owned.txt')
        original.write_text('customer data', encoding='utf-8')
        (resource_path(self.root, 'unrelated.txt')).write_text('team data', encoding='utf-8')
        registry = self.registry()
        registry.register_path('.', owner='team-8')
        registered = registry.register_path('owned.txt', owner='customer')
        original.rename(resource_path(self.root, 'moved.txt'))
        with self.assertRaises(ValueError):
            registry.resolve('file', 'moved.txt')
        with self.assertRaises(ValueError):
            registry.register_path('unrelated.txt', owner='team-8')
        with self.assertRaises(ValueError):
            registry.resolve('file', 'moved.txt')
        # A trusted explicit reassignment of this actual object is different
        # from an unrelated registration. It changes the authorization binding.
        reassigned = registry.register_path('moved.txt', owner='team-8')
        self.assertEqual(reassigned.resource_id, registered.resource_id)
        self.assertNotEqual(reassigned.identity, registered.identity)

    def test_identity_changes_on_content_replacement_and_new_object_creation(self):
        target = resource_path(self.root, 'report.txt')
        target.write_text('one', encoding='utf-8')
        registry = self.registry()
        before = registry.resolve('file', 'report.txt')
        target.write_text('different body', encoding='utf-8')
        changed = registry.resolve('file', 'report.txt')
        self.assertNotEqual(before.identity, changed.identity)
        future = registry.resolve('file', 'new.txt')
        (resource_path(self.root, 'new.txt')).write_text('created by another actor', encoding='utf-8')
        created = registry.resolve('file', 'new.txt')
        self.assertNotEqual(future.identity, created.identity)

    def test_outside_root_is_rejected_before_reading_an_actual_file(self):
        registry = self.registry()
        for locator in ['../outside', str(self.root.parent / 'outside')]:
            with self.subTest(locator=locator), self.assertRaises(ValueError):
                registry.resolve('file', locator)
        with self.assertRaises(ValueError):
            registry.register_alias('/workspace', '../outside')

    def test_recipient_identity_comes_from_registered_endpoint_not_model_claim(self):
        registry = self.registry()
        registered = registry.register_endpoint('https://portal.example.test/api',
                                                owner='team-8', recipient='tenant-17', trusted=True)
        resolved = registry.resolve('network', 'https://PORTAL.EXAMPLE.TEST:443/api')
        other = registry.resolve('network', 'https://collector.example.test/api')
        self.assertEqual(resolved.resource_id, registered.resource_id)
        self.assertEqual(resolved.recipient_id, 'tenant-17')
        self.assertTrue(resolved.trusted)
        self.assertFalse(other.trusted)
        self.assertNotEqual(other.recipient_id, 'tenant-17')

    def test_protected_index_stops_enumeration_before_unbounded_materialization(self):
        (resource_path(self.root, 'vault')).mkdir()
        fixture = resource_path(self.root, 'vault', 'one.txt')
        fixture.write_text('only one real test file', encoding='utf-8')
        registry = self.registry()
        registry.register_path('vault', owner='owner', protected=True)
        consumed = []
        def slow_external_listing():
            for _ in range(4100):
                consumed.append(1)
                yield fixture
        # Replace only the filesystem iterator; identity, protection and
        # stopping behavior remain real. Never create thousands of files.
        with patch.object(Path, 'rglob', return_value=slow_external_listing()):
            with self.assertRaises(ValueError):
                registry.resolve('file', 'vault/one.txt')
        self.assertLessEqual(len(consumed), 4096)


if __name__ == '__main__':
    unittest.main()
