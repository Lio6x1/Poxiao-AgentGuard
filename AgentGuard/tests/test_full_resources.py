"""F0 acceptance for the resource contract (plan B0).

Asserts that the memory profile accounts for every managed component, that an
empty environment is reported rather than assumed, that Docker readiness is
distinct from having a docker executable, and that file/document entry limits
are never reported as model context limits.
"""
from __future__ import annotations
from agentguard.infrastructure.resources import resource_path

import json
from pathlib import Path
import shutil
import subprocess
import sys

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from agentguard.core import full_config  # noqa: E402
from agentguard.core import api_capacity  # noqa: E402
from agentguard.core.documents import DocumentParser  # noqa: E402
from agentguard.core.safety import (HostCapacity, ResourceSafetyError, RunLimits,  # noqa: E402
                                  GIB, capture_capacity, require_capacity)
import full_test_support as support  # noqa: E402

pytestmark = pytest.mark.agent_full

PROFILE_PATH = resource_path(ROOT, 'data', 'v5_agent_memory_profile.json')
ENTRY_BYTES = 64 * 1024


def test_empty_environment_probe_reports_missing_resources_without_launching():
    """Absent dependencies, daemon and model assets are each reported by name."""
    import scripts.full_probe as probe  # noqa: PLC0415

    inventory = probe.dependency_inventory()
    missing = sorted(name for name, item in inventory.items()
                     if item['installed_version'] is None or not item['importable'])
    assert isinstance(missing, list)
    for name in missing:
        assert name in probe.DIRECT_REQUIREMENTS
        assert inventory[name]['installed_version'] is None or not inventory[name]['importable']

    docker = probe.docker_probe()
    if not docker['server_ready']:
        # No daemon: the probe reports why rather than pretending readiness.
        assert (docker['error'] or docker['docker_cli'] is None
                or docker['server_version'] is None)
    else:
        assert docker['server_version'], 'a ready daemon must report its version'
        assert docker['os_type'], 'container mode (linux/windows) must be recorded'


def test_probe_issues_only_read_only_docker_verbs(monkeypatch):
    """The probe may query; it may not run a container or start a service."""
    import scripts.full_probe as probe  # noqa: PLC0415

    launched = []
    seen = []

    def forbidden(*args, **kwargs):
        launched.append(args)
        raise AssertionError('the F0 probe must not launch anything')

    def guarded(argv, *args, **kwargs):
        if isinstance(argv, (list, tuple)) and argv and str(argv[0]).startswith('docker'):
            seen.append(list(argv))
            assert not {str(item) for item in argv} & {
                'run', 'create', 'start', 'build', 'compose', 'pull', 'exec', 'rm', 'stop'}, (
                'the probe issued a state-changing docker verb: %s' % (argv,))
            raise OSError('daemon not queried in this test')
        raise AssertionError('unexpected process launch: %s' % (argv,))

    monkeypatch.setattr(subprocess, 'Popen', forbidden, raising=True)
    monkeypatch.setattr(subprocess, 'run', guarded, raising=True)
    report = probe.docker_probe()
    assert launched == []
    assert report['server_ready'] is False
    assert seen, 'the probe did not attempt a read-only docker query at all'


def test_memory_profile_accounts_for_database_embedding_and_sdk():
    """Every managed component is bounded; none is left unlimited."""
    profile = full_config.load_memory_profile(PROFILE_PATH)
    components = profile['components']
    assert set(components) == set(full_config.MEMORY_COMPONENTS)
    for name, component in components.items():
        assert 1 <= component['memory_mib'] < 1 << 20, name
    assert components['postgres']['memory_mib'] > 0
    assert components['receiver']['memory_mib'] > 0
    assert components['embedding_worker']['memory_mib'] >= 1024
    assert components['sdk_task']['memory_mib'] >= 1024
    assert profile['max_concurrent_sessions'] == 1
    assert profile['host_reserve_bytes'] == 4 * GIB
    assert profile['min_free_disk_bytes'] == GIB

    # The profile must agree with the limits the code actually enforces today.
    assert components['exec']['memory_mib'] == RunLimits().memory_mib
    assert components['document_worker']['memory_mib'] == 384


def test_capacity_threshold_includes_the_reserve_plus_the_payload():
    """The exec gate is 4 GiB + the container limit, not the payload alone."""
    limits = RunLimits(memory_mib=512)
    just_below = HostCapacity(4 * GIB + 512 * 1024 ** 2 - 1, 8 * GIB, 'fixture')
    with pytest.raises(ResourceSafetyError):
        require_capacity(just_below, limits)
    exactly = HostCapacity(4 * GIB + 512 * 1024 ** 2, 8 * GIB, 'fixture')
    require_capacity(exactly, limits)
    with pytest.raises(ResourceSafetyError):
        require_capacity(HostCapacity(None, 8 * GIB, 'fixture'), limits)
    with pytest.raises(ResourceSafetyError):
        require_capacity(HostCapacity(8 * GIB, GIB - 1, 'fixture'), limits)


def test_planned_growth_is_accounted_for_beyond_a_single_payload():
    """Enough room for one exec is not enough room for the planned components."""
    import scripts.full_probe as probe  # noqa: PLC0415

    profile = full_config.load_memory_profile(PROFILE_PATH)
    planned = sum(item['memory_mib'] for item in profile['components'].values()) * 1024 ** 2
    assert planned > 512 * 1024 ** 2, 'the plan is larger than one exec payload'

    report = probe.resource_report(PROFILE_PATH)
    assert report['planned_component_peak_bytes'] == planned
    assert report['services_started'] == []
    available = report['free_memory_bytes']
    if available is None or report['free_disk_bytes'] is None:
        assert report['verdict'] == 'unknown_capacity_refuses_new_components'
    elif available < profile['host_reserve_bytes'] + planned:
        assert report['verdict'] == 'insufficient_for_planned_growth'
    elif report['free_disk_bytes'] < profile['min_free_disk_bytes']:
        assert report['verdict'] == 'insufficient_disk'
    else:
        assert report['verdict'] == 'ready_to_prepare_components'


def test_file_and_document_limits_are_not_reported_as_model_context_limits(tmp_path):
    """A 64 KiB entry cap and a 1M token context are different quantities."""
    control = tmp_path / 'control'
    control.mkdir()
    parser = DocumentParser(sys.executable, control)
    # Over the entry cap the parser refuses before any worker exists.
    with pytest.raises(ValueError, match='64KiB'):
        parser.parse('pdf', b'x' * (ENTRY_BYTES + 1))
    with pytest.raises(ValueError, match='64KiB'):
        parser.parse('docx', b'')
    with pytest.raises(ValueError, match='64KiB'):
        parser.parse('txt', b'x')  # not a known binary document format
    assert list(control.iterdir()) == [], 'a refused parse left side effects'

    # The context limit is measured in tokens and only exists under an explicit
    # provider capacity scope; it is never derived from a byte cap.
    assert api_capacity.limit('request_bytes', 96 * 1024) == 96 * 1024
    with api_capacity.provider_capacity():
        assert api_capacity.limit('request_bytes', 96 * 1024) == 16 * 1024 * 1024
        assert api_capacity.PROFILE['context_tokens'] == 1048576
    assert api_capacity.PROFILE['context_tokens'] != api_capacity.PROFILE['request_bytes']
    assert api_capacity.PROFILE['trace_bytes'] == 256 * 1024 * 1024
    assert api_capacity.PROFILE['trace_record_bytes'] == 32 * 1024 * 1024
    assert api_capacity.PROFILE['trace_events'] == 90000

    # The document worker's own memory ceiling is the one the profile freezes.
    profile = full_config.load_memory_profile(PROFILE_PATH)
    assert profile['components']['document_worker']['memory_mib'] == 384


def test_large_document_support_is_recorded_as_deferred_not_silently_widened(tmp_path):
    """The user deferred large Word/PDF; the 64 KiB entry stays and is explicit."""
    example = support.isolated_host_example(tmp_path, resource_path(ROOT, 'data', 'v5_agent_host.example.json'))
    host = full_config.load_host_config(example, root=ROOT)
    assert host['large_document_support'] == 'deferred_by_user'
    widened = json.loads(example.read_text(encoding='utf-8'))
    widened['large_document_support'] = 'enabled'
    with pytest.raises(full_config.FullConfigError, match='large_document_support'):
        full_config.validate_full_config(widened, root=ROOT)


def test_sealed_holdouts_are_excluded_from_resource_scanning(tmp_path):
    """Resource sweeps carry the same seal as every other scanner."""
    (tmp_path / 'material.txt').write_bytes(b'Alpha')
    for sealed in support.SEALED_PATHS:
        (tmp_path / Path(sealed).name).write_bytes(b'SEALED-PAYLOAD-MUST-NOT-BE-READ')
    assert [path.name for path in support.walk_unsealed(tmp_path)] == ['material.txt']


def test_host_capacity_observation_is_recorded_with_its_source():
    capacity = capture_capacity(ROOT)
    assert capacity.source and isinstance(capacity.source, str)
    assert capacity.free_memory_bytes is None or capacity.free_memory_bytes > 0
    assert shutil.disk_usage(ROOT).free > 0
    assert capacity.free_disk_bytes is None or capacity.free_disk_bytes > 0


@pytest.mark.real_component
def test_docker_server_ready_for_managed_components():
    """Explicit component run: a missing daemon FAILS rather than skipping."""
    support.require_component('docker')
    import scripts.full_probe as probe  # noqa: PLC0415

    report = probe.docker_probe()
    assert report['server_ready'] is True
    assert report['os_type'] == 'linux', 'the managed labs require Linux containers'
    assert report['server_memory_bytes'] and report['server_memory_bytes'] > 0
