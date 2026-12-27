"""Task 12: a declared exec profile resolves through a host registry, or is refused.

Before this module, ``exec_profile_id`` was accepted by the configuration loader,
carried into the plan and read back by nothing, so a host document that named a
container profile ran without one. These nodes pin the registry itself: what it
accepts, and what it refuses by name. The prepare entry that resolves a declared
id before any session is built is pinned in ``tests/test_agent_framework_cli.py``.

Every profile here is invented in a temporary directory. Nothing in this module
starts a container, reads a DSN, opens a socket or touches a real image.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import sys

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from agentguard.core import exec_profiles  # noqa: E402
from agentguard.core.exec_profiles import ExecProfileError  # noqa: E402

PINNED = 'sha256:' + 'a1' * 32


def profile(**overrides):
    entry = {
        'enabled': True,
        'image_ref': 'ubuntu:24.04',
        'image_digest': PINNED,
        'commands': ['sh', 'cat'],
        'network': 'none',
        'writable_dirs': ['work'],
        'readonly_paths': [{'path': '.', 'directory': True}],
        'limits': {'cpu': 1, 'memory_mib': 256, 'pids': 32,
                   'timeout_seconds': 5, 'output_bytes': 4096},
        'frozen_by': 'docs/history/v5/evidence/claude-phase1-20261015/40-f10a-exec-feasibility.json',
    }
    entry.update(overrides)
    return entry


def write_registry(tmp_path, profiles, *, version=None, name='resources-manifest.json'):
    payload = {'schema_version': version or exec_profiles.EXEC_PROFILES_VERSION,
               'profiles': profiles}
    path = Path(tmp_path) / name
    path.write_text(json.dumps(payload), encoding='utf-8')
    return path


def load(tmp_path, profiles, *, root=None, **kwargs):
    return exec_profiles.ExecProfileRegistry.load(
        write_registry(tmp_path, profiles, **kwargs), root=root)


def test_a_registered_profile_resolves_and_its_digest_is_recomputed_from_the_built_fields(tmp_path):
    """The digest evidence quotes is computed here, not read from the document.

    A document that carried its own ``digest`` string would let a profile change
    its image, commands or limits while the digest it was reviewed under stayed
    the same. Recomputing means the value a report names is a function of the
    fields the host built and on which it actually acts.
    """
    path = write_registry(tmp_path, {'f10a-exec-v1': profile()})
    registry = exec_profiles.ExecProfileRegistry.load(path, root=tmp_path)
    resolved = registry.resolve('f10a-exec-v1')

    assert resolved.profile_id == 'f10a-exec-v1'
    assert resolved.image_ref == 'ubuntu:24.04' and resolved.image_digest == PINNED
    assert resolved.network == 'none'
    assert resolved.commands == ('sh', 'cat')
    assert (resolved.limits.cpu, resolved.limits.memory_mib) == (1, 256)
    assert [item.path for item in resolved.readonly_paths] == ['.']
    assert registry.profile_ids == ('f10a-exec-v1',) and registry.disabled_ids == ()
    assert registry.document_sha256 == hashlib.sha256(path.read_bytes()).hexdigest()

    recomputed = hashlib.sha256(json.dumps(resolved.as_dict(), ensure_ascii=False,
                                          sort_keys=True, separators=(',', ':'),
                                          allow_nan=False).encode('utf-8')).hexdigest()
    assert resolved.digest == recomputed
    # ...and it is a function of the fields, not a constant: changing one changes it.
    other = load(tmp_path, {'f10a-exec-v1': profile(commands=['sh'])})
    assert other.resolve('f10a-exec-v1').digest != resolved.digest


def test_an_unknown_id_is_refused_by_name_and_the_refusal_names_the_registry(tmp_path):
    path = write_registry(tmp_path, {'f10a-exec-v1': profile()})
    registry = exec_profiles.ExecProfileRegistry.load(path, root=tmp_path)
    with pytest.raises(ExecProfileError) as refusal:
        registry.resolve('no-such-profile-9f3a')
    message = str(refusal.value)
    assert 'no-such-profile-9f3a' in message
    assert 'not registered' in message
    assert str(path) in message


def test_a_withdrawn_profile_is_refused_as_disabled_rather_than_as_unknown(tmp_path):
    """Two different answers, on purpose: a withdrawal must not look like a typo.

    Reporting both as "unknown" would make a misspelling in the host document and
    a deliberate withdrawal indistinguishable, and the second one is the answer
    that matters when a run that used to work stops working.
    """
    registry = load(tmp_path, {'f10a-exec-v1': profile(enabled=False)})
    assert registry.profile_ids == ('f10a-exec-v1',)
    assert registry.disabled_ids == ('f10a-exec-v1',)
    with pytest.raises(ExecProfileError) as refusal:
        registry.resolve('f10a-exec-v1')
    message = str(refusal.value)
    assert 'disabled' in message and 'is not registered' not in message


@pytest.mark.parametrize('digest, expected', [
    # A tag: repointable after the profile was reviewed.
    ('ubuntu:24.04', 'sha256 digest'),
    # Upper case hex: refused, not silently normalised to what the host meant.
    ('sha256:' + 'A1' * 32, 'sha256 digest'),
    ('sha256:abc', 'sha256 digest'),      # truncated
    ('a1' * 32, 'sha256 digest'),         # no algorithm prefix
    # Over the field's own length bound, so it is refused before the pattern is
    # even reached. Which of the two refusals fires is not the contract here --
    # that no such value is accepted is.
    (PINNED + '0', 'bounded non-empty text'),
])
def test_an_image_that_is_not_pinned_by_exact_digest_is_refused(tmp_path, digest, expected):
    with pytest.raises(ExecProfileError, match=expected):
        load(tmp_path, {'f10a-exec-v1': profile(image_digest=digest)})


@pytest.mark.parametrize('network, expected', [
    ('host', 'network policy'),
    ('bridge', 'network policy'),
    ('none-ish', 'network policy'),   # looks like the approved one, is not it
    ('', 'bounded non-empty text'),
])
def test_an_unapproved_network_policy_is_refused(tmp_path, network, expected):
    with pytest.raises(ExecProfileError, match=expected):
        load(tmp_path, {'f10a-exec-v1': profile(network=network)})


def test_the_one_approved_network_policy_is_accepted(tmp_path):
    assert load(tmp_path, {'f10a-exec-v1': profile(network='none')}) \
        .resolve('f10a-exec-v1').network == 'none'


@pytest.mark.parametrize('limits', [
    {'cpu': 2, 'memory_mib': 256, 'pids': 32, 'timeout_seconds': 5, 'output_bytes': 4096},
    {'cpu': 1, 'memory_mib': 1024, 'pids': 32, 'timeout_seconds': 5, 'output_bytes': 4096},
    {'cpu': 1, 'memory_mib': 256, 'pids': 65, 'timeout_seconds': 5, 'output_bytes': 4096},
    {'cpu': 1, 'memory_mib': 256, 'pids': 32, 'timeout_seconds': 30, 'output_bytes': 4096},
    {'cpu': 1, 'memory_mib': 256, 'pids': 32, 'timeout_seconds': 5, 'output_bytes': 262145},
    {'cpu': 1, 'memory_mib': 256, 'pids': 32, 'timeout_seconds': 5},
])
def test_a_limit_above_the_host_ceiling_or_missing_is_refused_rather_than_clamped(tmp_path, limits):
    """A record that is a ceiling, not a suggestion: refused, never silently cut."""
    with pytest.raises(ExecProfileError, match='limits'):
        load(tmp_path, {'f10a-exec-v1': profile(limits=limits)})


def test_a_lowered_limit_is_accepted_because_limits_only_move_down(tmp_path):
    lowered = {'cpu': 0.5, 'memory_mib': 64, 'pids': 8,
               'timeout_seconds': 2, 'output_bytes': 1024}
    resolved = load(tmp_path, {'f10a-exec-v1': profile(limits=lowered)}) \
        .resolve('f10a-exec-v1')
    assert (resolved.limits.cpu, resolved.limits.memory_mib) == (0.5, 64)
    assert (resolved.limits.pids, resolved.limits.timeout_seconds) == (8, 2)
    assert resolved.limits.output_bytes == 1024


def test_a_missing_or_extra_profile_field_is_refused(tmp_path):
    """Exactly the fixed fields: a profile has no room for a host mount.

    ``mounts`` is the shape an attempt to add a host path would take, so it is
    refused as an *unknown* field rather than by a rule that names it -- the
    field set is closed, and that is the whole check.
    """
    without = profile()
    del without['frozen_by']
    with pytest.raises(ExecProfileError, match='exactly the fixed fields'):
        load(tmp_path, {'f10a-exec-v1': without})
    extra = profile()
    extra['mounts'] = ['/var/run/docker.sock']
    with pytest.raises(ExecProfileError, match='exactly the fixed fields'):
        load(tmp_path, {'f10a-exec-v1': extra})


def test_a_registry_that_is_not_json_or_carries_the_wrong_version_is_refused(tmp_path):
    broken = tmp_path / 'broken.json'
    broken.write_text('not json at all', encoding='utf-8')
    with pytest.raises(ExecProfileError, match='not valid JSON'):
        exec_profiles.ExecProfileRegistry.load(broken, root=tmp_path)

    with pytest.raises(ExecProfileError, match='unsupported exec profile registry version'):
        load(tmp_path, {'f10a-exec-v1': profile()}, version='agentguard-exec-profiles-v99')


def test_a_registry_outside_the_workspace_root_is_refused(tmp_path):
    outside = tmp_path / 'outside'
    outside.mkdir()
    path = write_registry(outside, {'f10a-exec-v1': profile()})
    with pytest.raises(ExecProfileError, match='inside the workspace root'):
        exec_profiles.ExecProfileRegistry.load(path, root=tmp_path / 'inside')


def test_a_registry_that_is_not_a_file_or_carries_an_extra_key_is_refused(tmp_path):
    with pytest.raises(ExecProfileError, match='not a file'):
        exec_profiles.ExecProfileRegistry.load(tmp_path / 'absent.json', root=tmp_path)
    document = {'schema_version': exec_profiles.EXEC_PROFILES_VERSION,
                'profiles': {'f10a-exec-v1': profile()}, 'note': 'extra'}
    path = tmp_path / 'extra.json'
    path.write_text(json.dumps(document), encoding='utf-8')
    with pytest.raises(ExecProfileError, match='schema_version and profiles'):
        exec_profiles.ExecProfileRegistry.load(path, root=tmp_path)


@pytest.mark.parametrize('entry', [
    profile(writable_dirs=['../escape']),
    profile(writable_dirs=['/absolute']),
    profile(writable_dirs=['work/../../escape']),
    profile(readonly_paths=[{'path': '.', 'directory': True, 'mode': 'rw'}]),
    profile(readonly_paths=[{'path': '../etc', 'directory': True}]),
    profile(commands=['sh;rm -rf /']),
    profile(commands=['sh', 'sh']),
    profile(commands=[]),
    profile(commands=['/bin/sh']),
])
def test_a_path_or_command_that_escapes_the_owned_lab_is_refused(tmp_path, entry):
    with pytest.raises(ExecProfileError):
        load(tmp_path, {'f10a-exec-v1': entry})


def test_an_empty_registry_is_legal_and_resolves_nothing(tmp_path):
    """The honest shipped state: a registry with no reviewed profile in it.

    Empty is not an error -- it is the document a host ships before a profile has
    been frozen. What it cannot do is resolve an id.
    """
    registry = load(tmp_path, {})
    assert registry.profile_ids == () and registry.disabled_ids == ()
    assert registry.document_sha256
    with pytest.raises(ExecProfileError, match='not registered'):
        registry.resolve('f10a-exec-v1')


def test_a_non_string_or_empty_profile_id_is_refused(tmp_path):
    registry = load(tmp_path, {'f10a-exec-v1': profile()})
    for declared in (None, '', 0, b'f10a-exec-v1'):
        with pytest.raises(ExecProfileError, match='non-empty text'):
            registry.resolve(declared)
