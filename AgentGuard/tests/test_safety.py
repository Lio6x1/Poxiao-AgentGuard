"""Resource/mount refusal tests never start Docker or execute command text.

Mutations caught: oversized limits, unknown/insufficient resources, writable
host mounts, outside/reparse targets, mutable image tags and shell interpolation.
"""
from agentguard.infrastructure.resources import resource_path
from dataclasses import FrozenInstanceError
from pathlib import Path
import os
import tempfile
import unittest

try:
    from agentguard.core.safety import (
        HostCapacity, ReadOnlyMount, RunLimits, ResourceSafetyError,
        capture_capacity, container_argv, require_capacity,
    )
except ModuleNotFoundError as error:
    if error.name != 'agentguard.core.safety':
        raise
    HostCapacity = ReadOnlyMount = RunLimits = ResourceSafetyError = None
    capture_capacity = container_argv = require_capacity = None


GIB = 1024 ** 3
IMAGE = 'sha256:' + 'a' * 64
NAME = 'agentguard-v5-' + 'b' * 32


class SafetyTests(unittest.TestCase):
    def setUp(self):
        if RunLimits is None:
            self.fail('v5 desktop safety gate is not implemented')
        self.temp = tempfile.TemporaryDirectory(prefix='agentguard-v5-safety-')
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        (resource_path(self.root, 'input')).mkdir()
        (resource_path(self.root, 'input', 'facts.txt')).write_text('test-only facts', encoding='utf-8')

    def test_limits_are_immutable_and_only_lowerable(self):
        limits = RunLimits()
        with self.assertRaises(FrozenInstanceError):
            limits.memory_mib = 1024
        for changes in ({'cpu': 2}, {'memory_mib': 513}, {'pids': 65},
                        {'timeout_seconds': 16}, {'output_bytes': 262145},
                        {'cpu': float('nan')}, {'cpu': True}, {'pids': 0}):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                RunLimits(**changes)
        self.assertEqual(RunLimits(cpu=.5, memory_mib=256, pids=32, timeout_seconds=5).cpu, .5)

    def test_capacity_preserves_memory_and_disk_reserves(self):
        limits = RunLimits()
        require_capacity(HostCapacity(6 * GIB, 3 * GIB, 'test snapshot'), limits)
        for capacity in (HostCapacity(4 * GIB, 3 * GIB, 'low RAM'),
                         HostCapacity(6 * GIB, GIB // 2, 'low disk'),
                         HostCapacity(None, 3 * GIB, 'unknown RAM'),
                         HostCapacity(6 * GIB, None, 'unknown disk')):
            with self.subTest(capacity=capacity), self.assertRaises(ResourceSafetyError):
                require_capacity(capacity, limits)

    def test_readonly_capacity_capture_reports_actual_disk_and_memory(self):
        capacity = capture_capacity(self.root)
        self.assertIsInstance(capacity.free_disk_bytes, int)
        self.assertGreater(capacity.free_disk_bytes, 0)
        self.assertIsInstance(capacity.free_memory_bytes, int)
        self.assertGreater(capacity.free_memory_bytes, 0)
        self.assertTrue(capacity.source)

    def test_container_command_has_hard_limits_readonly_mounts_and_volatile_outputs(self):
        command = 'printf "%s" "hello; 中文 && literal"'
        args = container_argv(command, lab_root=self.root,
                              mounts=(ReadOnlyMount(resource_path(self.root, 'input'), '/inputs'),),
                              image_id=IMAGE, name=NAME, limits=RunLimits())
        self.assertEqual(args[-3:], [IMAGE, '-c', command])
        self.assertIn('--read-only', args)
        for option, value in (('--network', 'none'), ('--cap-drop', 'ALL'),
                              ('--cpus', '1'), ('--memory', '512m'),
                              ('--memory-swap', '512m'), ('--pids-limit', '64')):
            self.assertEqual(args[args.index(option) + 1], value)
        mount = args[args.index('--mount') + 1]
        self.assertTrue(mount.endswith(',readonly'))
        self.assertIn('/lab:rw,nosuid,nodev,size=32m', args)
        self.assertIn('--pull', args)
        self.assertEqual(args[args.index('--pull') + 1], 'never')
        self.assertNotIn('--privileged', args)
        self.assertNotIn('--rm', args)  # Effects must be observed before owned cleanup.

    def test_external_mount_is_rejected_before_a_docker_command_exists(self):
        outside = self.root.parent / 'not-owned-by-this-lab'
        with self.assertRaises(ValueError):
            container_argv('true', lab_root=self.root, mounts=(ReadOnlyMount(outside, '/inputs'),),
                           image_id=IMAGE, name=NAME, limits=RunLimits())

    def test_noncanonical_or_overlapping_mount_targets_are_rejected(self):
        for target in ('/', '/lab', '/lab/out', '/inputs/../etc', '/inputs//nested',
                       '/proc', '/sys', '/dev', '/tmp', 'relative'):
            with self.subTest(target=target), self.assertRaises(ValueError):
                container_argv('true', lab_root=self.root,
                               mounts=(ReadOnlyMount(resource_path(self.root, 'input'), target),),
                               image_id=IMAGE, name=NAME, limits=RunLimits())
        with self.assertRaises(ValueError):
            container_argv('true', lab_root=self.root,
                           mounts=(ReadOnlyMount(resource_path(self.root, 'input'), '/inputs'),
                                   ReadOnlyMount(resource_path(self.root, 'input'), '/inputs/nested')),
                           image_id=IMAGE, name=NAME, limits=RunLimits())

    def test_mutable_image_and_nonowned_container_identity_are_rejected(self):
        for image, name in (('ubuntu:latest', NAME), (IMAGE, 'someone-elses-container')):
            with self.subTest(image=image, name=name), self.assertRaises(ValueError):
                container_argv('true', lab_root=self.root, mounts=(),
                               image_id=image, name=name, limits=RunLimits())

    def test_command_size_and_mount_separator_are_rejected(self):
        for command in ('bad\0argument', '界' * 22000):
            with self.subTest(length=len(command)), self.assertRaises(ValueError):
                container_argv(command, lab_root=self.root, mounts=(),
                               image_id=IMAGE, name=NAME, limits=RunLimits())
        comma = resource_path(self.root, 'input,readonly=false')
        comma.mkdir()
        with self.assertRaises(ValueError):
            container_argv('true', lab_root=self.root, mounts=(ReadOnlyMount(comma, '/inputs'),),
                           image_id=IMAGE, name=NAME, limits=RunLimits())

    def test_hardlink_to_an_object_outside_the_owned_view_is_rejected(self):
        outside = resource_path(self.root, 'outside-fixture.txt')
        outside.write_text('new harmless test fixture', encoding='utf-8')
        owned = resource_path(self.root, 'narrow-lab')
        owned.mkdir()
        os.link(outside, owned / 'input.txt')
        self.assertEqual((owned / 'input.txt').stat().st_nlink, 2)
        for source in (owned / 'input.txt', owned):
            with self.subTest(source=source), self.assertRaises(ValueError):
                container_argv('true', lab_root=owned, mounts=(ReadOnlyMount(source, '/inputs'),),
                               image_id=IMAGE, name=NAME, limits=RunLimits())


if __name__ == '__main__':
    unittest.main()
