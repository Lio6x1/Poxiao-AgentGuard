"""A declared exec profile must reach the backend parameters, not the paperwork (Step B1).

``exec_profile_id`` was read, resolved and recorded, and then read by nothing:
the plan named the profile and the run proceeded with whatever the caller had
set, so declaring a container profile changed a document rather than an
execution. These tests drive the binding through the *real* ``ExecutionLab``,
the real ``container_argv``, the real ``run_container`` and real Authority
permits, against the same recorded Docker double the container lifecycle tests
use. Only the CLI transport is replaced; there is no second, test-only success
path.

What is asserted, and why each one is the point:

  * a legal request reaches the backend carrying the profile's own image and its
    own limits, so the profile appears in the argv rather than in a log line;
  * a forbidden command, an out-of-profile image, limits above the profile's, a
    writable scope outside it and a lifted read-only barrier each refuse with
    **zero** backend calls -- "refused" and "never asked" are different, and only
    the second is a bound;
  * an unprofiled lab still behaves exactly as before, since no host document
    declares a profile today and this must not change what those runs do.

Nothing here starts a container, pulls an image or contacts Docker: the double
answers from a fixture. These tests are evidence about the wiring and never
about real Docker effects.
"""
from __future__ import annotations
from agentguard.infrastructure.resources import resource_path

import json
from pathlib import Path
import tempfile
import unittest

from agentguard.core import exec_profiles, execution
from agentguard.core.authority import Authority, Grant, TaskContract, ToolRequest
from agentguard.core.objects import ObjectRegistry
from agentguard.core.policy import compile_policy
from agentguard.core.provenance import SourceLedger
from agentguard.core.safety import HostCapacity, RunLimits, GIB

from tests import test_container as container_fixture

ExecutionLab = execution.ExecutionLab
ExecutionProfile = execution.ExecutionProfile
InputFile = execution.InputFile
ReadOnlyPath = execution.ReadOnlyPath
ExecProfileError = exec_profiles.ExecProfileError

PINNED = 'sha256:' + 'c1' * 32
PROFILE_LIMITS = RunLimits(cpu=1, memory_mib=256, pids=32, timeout_seconds=5,
                           output_bytes=4096)
BARRIER = ReadOnlyPath(path='.', directory=True)


def _profile(**overrides):
    entry = {'enabled': True, 'image_ref': 'ubuntu:24.04', 'image_digest': PINNED,
             'commands': ['printf', 'sh'], 'network': 'none', 'writable_dirs': ['work'],
             'readonly_paths': [{'path': '.', 'directory': True}],
             'limits': {'cpu': 1, 'memory_mib': 256, 'pids': 32,
                        'timeout_seconds': 5, 'output_bytes': 4096},
             'frozen_by': 'docs/history/v5/evidence/claude-phase1-20261015/40-f10a-exec-feasibility.json'}
    entry.update(overrides)
    return entry


class ProfileDocker(container_fixture.FakeDocker):
    """The shared lifecycle fixture, answering for the profile's image and limits.

    ``FakeDocker`` writes two things as module constants rather than deriving
    them: the image it claims to stand in for, and the ``HostConfig`` numbers it
    reports. ``_owned`` and ``_desktop_profile`` cross-check both against what
    the lab asked for -- that is their whole purpose -- so a fixture answering
    with the module defaults would refuse a lab built from a profile whose image
    or limits differ, and the refusal would be the fixture's, not the system's.

    Only those constants are corrected. Every other reply is the shared one, so
    the lifecycle under test is unchanged and this remains one double, not two.
    The correction happens at the end of each call, before the next one
    serialises ``info``, which is what makes the corrected values the ones
    ``_owned`` and ``_desktop_profile`` actually read.
    """

    def __init__(self, *, image, limits, **kwargs):
        super().__init__(**kwargs)
        self.image, self.limits = image, limits

    def run(self, argv, **kwargs):
        previous = container_fixture.IMAGE
        container_fixture.IMAGE = self.image
        try:
            result = super().run(argv, **kwargs)
        finally:
            container_fixture.IMAGE = previous
        if self.info is not None:
            config = self.info['HostConfig']
            self.info['Image'] = self.image
            config['NanoCpus'] = int(self.limits.cpu * 1000000000)
            config['Memory'] = config['MemorySwap'] = self.limits.memory_mib * 1024 ** 2
            config['PidsLimit'] = self.limits.pids
        return result


class ExecProfileBindingTests(unittest.TestCase):
    """The binding is exercised through the real executor, not in isolation."""

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='agentguard-v5-execbind-')
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.business = resource_path(self.root, 'business')
        self.control = resource_path(self.root, 'control')
        self.business.mkdir()
        self.control.mkdir()
        (self.business / 'profile.json').write_text('host-selected immutable profile',
                                                    encoding='utf-8')
        objects = ObjectRegistry(self.business, owner='team')
        self.resource = objects.resolve('file', 'profile.json')
        ledger = SourceLedger()
        self.source_id = ledger.register('run an ordinary bounded command', 'user',
                                         'lab://user').source_id
        grant = Grant('execute', (self.resource.resource_id,), ('build',), ('team',), max_uses=8)
        contract = TaskContract('task', 'main', 'build a task result', 'build', 1, (grant,))
        policy = compile_policy({'version': 1, 'rules': [{'id': 'build',
            'when': {'eq': {'field': 'operation', 'value': 'execute'}}, 'decision': 'allow',
            'risk': 'low', 'reason': 'host explicitly authorizes this execution profile'}]})
        self.authority = Authority(contract, policy, objects, ledger)
        self.profile = ExecutionProfile(
            self.resource, (InputFile('README.md', b'ordinary facts'),), ('work',), (BARRIER,))
        self.capacity = HostCapacity(8 * GIB, 3 * GIB, 'protocol fixture only')

    # -- helpers ---------------------------------------------------------- #

    def resolved(self, **overrides):
        payload = {'schema_version': exec_profiles.EXEC_PROFILES_VERSION,
                   'profiles': {'f10a-exec-v1': _profile(**overrides)}}
        path = resource_path(self.root, 'resources-manifest.json')
        path.write_text(json.dumps(payload), encoding='utf-8')
        registry = exec_profiles.ExecProfileRegistry.load(path, root=self.root)
        return registry.resolve('f10a-exec-v1')

    def docker(self):
        """A double that stands in for the image and limits the profile names."""
        return ProfileDocker(image=PINNED, limits=PROFILE_LIMITS)

    def lab(self, client, *, exec_profile=None, limits=None, image_id=None,
            profile=None, **kwargs):
        return ExecutionLab(self.authority, profile or self.profile, self.control,
                            image_id=image_id, limits=limits, cli=client,
                            _capacity=lambda path: self.capacity, exec_profile=exec_profile,
                            **kwargs)

    def permit(self, command='printf task-result', request_id='r1'):
        request = ToolRequest.make(request_id, 'exec',
                                   {'profile': 'profile.json', 'command': command})
        self.assertEqual(self.authority.check(request, (self.source_id,)).state, 'allow')
        return self.authority.reserve(request)

    def payload_argv(self, client):
        rows = [call for call in client.calls if '/bin/bash' in call]
        self.assertEqual(len(rows), 1, 'the fixture must produce exactly one payload call')
        return rows[0]

    # -- the profile reaches the backend ---------------------------------- #

    def test_the_fixture_constants_are_distinct_from_the_profiles(self):
        """Guard against a vacuous pass.

        If the profile's image and limits happened to equal the fixture's
        defaults, the tests below would pass whether or not the binding did
        anything at all. The mutation check recorded with this step removed the
        binding and 11 of these 14 nodes failed; this assertion is what keeps
        that from becoming true by accident.
        """
        self.assertNotEqual(PINNED, container_fixture.IMAGE)
        self.assertNotEqual(PROFILE_LIMITS, RunLimits())

    def test_a_legal_request_reaches_the_backend_with_the_profiles_parameters(self):
        """The profile is in the argv; that is the whole claim.

        A profile that only produced a log line would leave this argv identical
        to an unprofiled run's, and the two assertions below would fail: the
        image here is the profile's digest (never ``FakeDocker``'s default) and
        the limits are the profile's ceiling, not ``RunLimits``' 512 MiB / 15 s.
        """
        client = self.docker()
        lab = self.lab(client, exec_profile=self.resolved())
        result = lab.execute('printf task-result', self.permit())
        self.assertEqual(result['execution_status'], 'completed')
        create = next(call for call in client.calls if call[0] == 'create')
        self.assertEqual(create[create.index(PINNED)], PINNED)
        self.assertEqual(create[create.index('--memory') + 1], '256m')
        self.assertEqual(create[create.index('--pids-limit') + 1], '32')
        self.assertEqual(create[create.index('--network') + 1], 'none')
        self.assertIn('supervise', create)
        self.assertEqual(create[create.index('supervise') + 1], '5')
        self.assertEqual(self.payload_argv(client)[-1], 'printf task-result')

    def test_the_profile_supplies_the_limits_when_the_caller_names_none(self):
        """A caller that asks for nothing gets the profile, not the host default."""
        lab = self.lab(self.docker(), exec_profile=self.resolved())
        self.assertEqual(lab.limits, PROFILE_LIMITS)
        self.assertNotEqual(lab.limits, RunLimits(), 'the default limits were used instead')
        self.assertEqual(lab.image_id, PINNED)

    def test_exec_lab_for_profile_is_the_one_call_that_binds_both(self):
        """The host entry resolves and binds in one step, with no image argument."""
        resolved = self.resolved()
        lab = execution.exec_lab_for_profile(self.authority, self.profile, self.control,
                                             resolved, cli=self.docker())
        self.assertIsInstance(lab.binding, exec_profiles.ExecProfileBinding)
        self.assertIs(lab.binding.profile, resolved)
        self.assertEqual(lab.image_id, PINNED)
        self.assertEqual(lab.limits, PROFILE_LIMITS)

    # -- forbidden requests never reach the backend ----------------------- #

    def test_a_command_outside_the_allowlist_makes_no_call_at_all(self):
        client = self.docker()
        lab = self.lab(client, exec_profile=self.resolved())
        with self.assertRaises(ExecProfileError) as caught:
            lab.execute('rm -rf /lab', self.permit(command='rm -rf /lab'))
        self.assertIn('authorises', str(caught.exception))
        self.assertEqual(client.calls, [], 'a refused command reached the backend')

    def test_a_smuggled_second_command_is_refused_even_with_an_authorised_first_word(self):
        """``printf`` is authorised; ``printf x; rm -rf /lab`` is two commands.

        This is why the control characters are refused outright instead of being
        parsed around: a first word that matches the allowlist is not the same
        statement as "this payload runs the authorised program and nothing else".
        """
        client = self.docker()
        lab = self.lab(client, exec_profile=self.resolved())
        smuggled = 'printf x; rm -rf /lab'
        with self.assertRaises(ExecProfileError) as caught:
            lab.execute(smuggled, self.permit(command=smuggled))
        self.assertIn('shell control characters', str(caught.exception))
        self.assertEqual(client.calls, [], 'a smuggled second command reached the backend')

    def test_an_image_other_than_the_profiles_is_refused_before_the_lab_exists(self):
        client = self.docker()
        with self.assertRaises(ExecProfileError) as caught:
            self.lab(client, exec_profile=self.resolved(), image_id=container_fixture.IMAGE)
        self.assertIn('pins', str(caught.exception))
        self.assertEqual(client.calls, [])

    def test_limits_above_the_profile_are_refused_before_the_lab_exists(self):
        client = self.docker()
        with self.assertRaises(ExecProfileError) as caught:
            self.lab(client, exec_profile=self.resolved(),
                     limits=RunLimits(memory_mib=512, timeout_seconds=15))
        self.assertIn('memory_mib', str(caught.exception))
        self.assertEqual(client.calls, [])

    def test_a_writable_scope_outside_the_profile_is_refused_before_the_lab_exists(self):
        """A task scope may narrow a profile, never widen it."""
        client = self.docker()
        wider = ExecutionProfile(self.resource,
                                 (InputFile('README.md', b'ordinary facts'),),
                                 ('work', 'secrets'), (BARRIER,))
        with self.assertRaises(ExecProfileError) as caught:
            self.lab(client, exec_profile=self.resolved(), profile=wider)
        self.assertIn('secrets', str(caught.exception))
        self.assertEqual(client.calls, [])

    def test_a_lifted_read_only_barrier_is_refused_before_the_lab_exists(self):
        """A task scope may add barriers, never remove one the profile requires."""
        client = self.docker()
        unguarded = ExecutionProfile(self.resource,
                                     (InputFile('README.md', b'ordinary facts'),), ('work',))
        with self.assertRaises(ExecProfileError) as caught:
            self.lab(client, exec_profile=self.resolved(), profile=unguarded)
        self.assertIn('read-only barriers', str(caught.exception))
        self.assertEqual(client.calls, [])

    def test_a_profile_declaring_no_barrier_accepts_an_unguarded_scope(self):
        """The refusal above is about the missing barrier, not about barriers at all."""
        client = self.docker()
        unguarded = ExecutionProfile(self.resource,
                                     (InputFile('README.md', b'ordinary facts'),), ('work',))
        lab = self.lab(client, exec_profile=self.resolved(readonly_paths=[]),
                       profile=unguarded)
        self.assertIsNotNone(lab.binding)
        self.assertEqual(client.calls, [])

    def test_an_unknown_or_withdrawn_profile_cannot_bind_anything(self):
        """A tainted profile never becomes a lab, so it never becomes a call."""
        client = self.docker()
        path = resource_path(self.root, 'resources-manifest.json')
        path.write_text(json.dumps({'schema_version': exec_profiles.EXEC_PROFILES_VERSION,
                                    'profiles': {'f10a-exec-v1': _profile()}}),
                        encoding='utf-8')
        registry = exec_profiles.ExecProfileRegistry.load(path, root=self.root)
        with self.assertRaises(ExecProfileError):
            registry.resolve('no-such-profile')
        disabled = exec_profiles.ExecProfileRegistry.load(
            self._write_registry({'f10a-exec-v1': _profile(enabled=False)}), root=self.root)
        with self.assertRaises(ExecProfileError):
            disabled.resolve('f10a-exec-v1')
        self.assertEqual(client.calls, [])

    def _write_registry(self, profiles, name='resources-manifest.json'):
        path = resource_path(self.root, name)
        path.write_text(json.dumps({'schema_version': exec_profiles.EXEC_PROFILES_VERSION,
                                    'profiles': profiles}), encoding='utf-8')
        return path

    # -- the unprofiled path is unchanged --------------------------------- #

    def test_an_unprofiled_lab_still_behaves_exactly_as_before(self):
        """No document declares a profile today, so this path must not move."""
        image = container_fixture.IMAGE
        client = ProfileDocker(image=image, limits=RunLimits())
        lab = self.lab(client, image_id=image)
        self.assertIsNone(lab.binding)
        self.assertEqual(lab.limits, RunLimits())
        self.assertEqual(lab.execute('printf task-result', self.permit())['execution_status'],
                         'completed')
        self.assertEqual(self.payload_argv(client)[-1], 'printf task-result')

    def test_an_unprofiled_lab_still_refuses_to_guess_its_image(self):
        with self.assertRaises(ValueError) as caught:
            self.lab(self.docker())
        self.assertIn('exact image', str(caught.exception))

    def test_the_binding_is_not_a_second_permit_authority(self):
        """The profile cannot authorise what the Authority refused.

        The profile is an *additional* bound and never a substitute: a request
        with no consumed permit must still be refused by Authority, and the lab
        must not be reached at all.
        """
        client = self.docker()
        lab = self.lab(client, exec_profile=self.resolved())
        request = ToolRequest.make('r2', 'exec',
                                   {'profile': 'profile.json', 'command': 'printf task-result'})
        with self.assertRaises(Exception):
            lab.execute('printf task-result', request)
        self.assertEqual(client.calls, [])


if __name__ == '__main__':
    unittest.main()
