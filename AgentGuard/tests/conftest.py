"""Markers, selection switches and offline guards for the complete framework (C1).

Marker gates cover framework tests. The paid-model transport gate additionally
covers regression collection, unmarked tests and inherited API-client children.
Loopback HTTP/MCP remains usable; this is not a general OS/network sandbox.

Marker contract
---------------
``agent_full``      Every test belonging to the complete-framework work carries it.
``real_component``  Needs a prepared real resource (Docker daemon, Postgres DSN,
                    embedding weights). Skipped unless ``--agentguard-components``
                    is passed; when it *is* passed and the resource is missing the
                    test FAILS with the gap recorded instead of skipping to green.
``live_model``      Would send real model traffic. Always skipped in regression.
                    Actual experiments use the independent framework CLI.

Switch contract
---------------
``--agentguard-components``      the pinned local resources may be used.
``--agentguard-allow-postgres``  a real PostgreSQL may be reached.
``--agentguard-probe-isolation`` the database is resolved from the isolated
                                 probe source only, with no host-private
                                 fallback.

All three are registered here so a run can name them, and all default to closed.
They are read by ``agentguard/infrastructure/component_gate.py`` from this process's command
line, which is also why nothing in this file stores them: see that module for
why a conftest-owned global would not survive the two ``sys.path`` roots. The
isolation switch is additionally readable from ``AGENTGUARD_PROBE_ISOLATION=1``
so that a probe's child processes inherit the parent's decision; that variable
is a copy of an explicit decision, not an inference from any DSN being set.

Offline guard
-------------
Non-live framework tests may not open a public network connection. Loopback is
allowed so a fixture-owned MCP peer can bind a registered port.

Every regression node, including unmarked tests, has the same Python network
boundary. Loopback peers remain usable. Public HTTP proxies are separately
refused before the tunnel; create_connection is checked before name resolution.
The monkeypatch is not inherited by native child processes. API-client children
instead inherit the product pre-send refusal flag and receive no real API key.
"""
from __future__ import annotations
from agentguard.infrastructure.resources import resource_path

import socket
import os
import http.client
import ipaddress

import pytest

MARKERS = ('agent_full', 'real_component', 'live_model')


def pytest_addoption(parser):
    group = parser.getgroup('agentguard-full')
    group.addoption('--agentguard-components', action='store_true', default=False,
                    help='run tests that need prepared real components; a missing '
                         'component fails the selected test instead of skipping it')
    group.addoption('--agentguard-allow-postgres', action='store_true', default=False,
                    help='let a test reach a real PostgreSQL. Without it the DSN '
                         'helpers return nothing, so a credential in the '
                         'environment or in the host-private file is not read. '
                         'The switch is a technical opt-in, not an authorization')
    group.addoption('--agentguard-probe-isolation', action='store_true', default=False,
                    help='resolve the database from the isolated-probe source only, '
                         'refusing on a missing/empty/malformed DSN before any '
                         'connection and never falling back to the host-private '
                         'credential file. A technical opt-in, not an authorization')
    group.addoption('--agentguard-live-plan', default=None, metavar='PATH',
                    help='legacy switch: refused in regression; use standalone live CLI')
    group.addoption('--agentguard-plan-sha256', default=None, metavar='HASH',
                    help='legacy live switch, refused in regression')


def pytest_configure(config):
    # pytest is always regression. Paid experiments use the standalone CLI.
    # Set before collection, including for unmarked tests and inherited children.
    os.environ['AGENTGUARD_REGRESSION_NO_PAID_API'] = '1'
    # Do not let a configured user's paid-model key become a fixture key.
    # Delete by name without reading/retaining its value. This child process
    # cannot change its parent's environment; tests may set synthetic keys.
    if 'DEEPSEEK_API_KEY' in os.environ:
        del os.environ['DEEPSEEK_API_KEY']
    if config.getoption('--agentguard-live-plan') or config.getoption('--agentguard-plan-sha256'):
        raise pytest.UsageError('pytest regression never permits paid model traffic; '
                                'use the independent framework experiment CLI')
    for marker in MARKERS:
        config.addinivalue_line('markers', marker + ': complete-framework test marker')


def _skip(reason):
    return pytest.mark.skip(reason=reason)


def pytest_collection_modifyitems(config, items):
    components = config.getoption('--agentguard-components')
    live_authorized = False  # No regression switch authorises a paid request.

    skip_components = _skip('needs --agentguard-components with prepared real resources')
    skip_live = _skip('paid model experiment excluded from regression; use standalone live CLI')

    for item in items:
        if item.get_closest_marker('live_model') is not None and not live_authorized:
            item.add_marker(skip_live)
        elif item.get_closest_marker('real_component') is not None and not components:
            item.add_marker(skip_components)


_LOOPBACK = ('127.0.0.1', '::1', 'localhost')


@pytest.fixture(autouse=True)
def agentguard_regression_http_guard(monkeypatch):
    """Keep fixture HTTP usable, but refuse public HTTP before DNS/connect.

    Covers unmarked tests and custom provider openers in THIS process. The
    product pre-send environment gate separately covers the default API
    transport in Python children; this fixture is not an OS sandbox.
    """
    monkeypatch.setenv('AGENTGUARD_REGRESSION_NO_PAID_API', '1')
    for kind in (http.client.HTTPConnection, http.client.HTTPSConnection):
        original = kind.connect

        def guarded(self, _original=original):
            tunnel = getattr(self, '_tunnel_host', None)
            if (not _is_loopback((self.host, self.port)) or
                    tunnel is not None and not _is_loopback((tunnel, self.port))):
                raise OSError('regression refuses non-loopback HTTP before connection')
            return _original(self)

        monkeypatch.setattr(kind, 'connect', guarded)
    yield


def _is_loopback(address) -> bool:
    if not isinstance(address, tuple) or not address:
        return False
    host = address[0]
    if not isinstance(host, str):
        return False
    if host in _LOOPBACK:
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


@pytest.fixture(autouse=True)
def agentguard_offline_guard(request, monkeypatch):
    """Refuse public Python connections from every regression node.

    Fixture-owned loopback peers stay usable; everything else raises, so an
    accidental real call shows up as a test failure rather than as traffic.
    """
    for method in ('connect', 'connect_ex'):
        original = getattr(socket.socket, method)
        def guarded(self, address, *args, _original=original, **kwargs):
            if _is_loopback(address):
                return _original(self, address, *args, **kwargs)
            raise OSError('offline framework regression attempted a non-loopback connection')
        monkeypatch.setattr(socket.socket, method, guarded, raising=True)
    real_create = socket.create_connection
    def create(address, *args, **kwargs):
        if not _is_loopback(address):
            raise OSError('regression attempted a non-loopback connection before DNS')
        return real_create(address, *args, **kwargs)
    monkeypatch.setattr(socket, 'create_connection', create)
    yield


@pytest.fixture(scope='session', autouse=True)
def portable_empty_example_directories():
    """Legacy example loaders require these empty roots, never old run state.

    Only directories created by this fixture are removed, and only if empty.
    No historical business data or sessions are copied into the delivery.
    """
    from pathlib import Path
    root = Path(__file__).resolve().parents[1]
    created = []
    for relative in ('data/v5/full-agent-workspace/business',
                     'data/v5/full-agent-workspace/control',
                     '.agentguard-tmp/codex-20261016/business',
                     '.agentguard-tmp/codex-20261016/control'):
        target = resource_path(root, relative)
        missing = []
        for directory in (target, *target.parents):
            if directory == root or directory.exists():
                break
            missing.append(directory)
        target.mkdir(parents=True, exist_ok=True)
        created.extend(reversed(missing))
    yield
    for directory in reversed(created):
        try:
            directory.rmdir()
        except OSError:
            pass  # Retain actual fixture evidence; never recursively delete it.


@pytest.fixture(autouse=True)
def portable_plan_resource_fixture(request, monkeypatch):
    """Plan/report unit tests use declared synthetic resources, not a local wheel.

    These modules already replace _live_bindings at the execution seam. Real
    pinned-tokenizer checks remain in their own unchanged resource tests.
    """
    modules = {'test_api_evidence_only', 'test_collect_attacks',
               'test_general_manifest_boundary', 'test_parallel_general',
               'test_reviewer_general_eval'}
    if request.module.__name__.rsplit('.', 1)[-1] not in modules:
        yield
        return
    import hashlib
    import tempfile
    from pathlib import Path
    from agentguard.core import framework_acceptance as fw, reviewer_general_eval as evaluation
    root = Path(__file__).resolve().parents[1]
    base = resource_path(root, '.tmp')
    base.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='offline-plan-resources-', dir=base) as temporary:
        resource = Path(temporary)
        tokenizer = b'SYNTHETIC PLAN RESOURCE: NOT AN EXECUTABLE TOKENIZER'
        wheel = b'SYNTHETIC PLAN WHEEL: NOT A MODEL OR INSTALLED DEPENDENCY'
        (resource / 'tokenizer.json').write_bytes(tokenizer)
        (resource / fw._WHEEL_NAME).write_bytes(wheel)
        (resource / 'RESOURCES.json').write_text('{"synthetic":true}', encoding='utf-8')
        (resource / 'dependencies').mkdir()
        (resource / 'dependencies/fixture.txt').write_text('offline inventory fixture', encoding='utf-8')
        monkeypatch.setattr(fw, 'RESOURCE_DIRECTORY', resource.relative_to(root).as_posix())
        monkeypatch.setattr(fw, '_WHEEL_SHA256', hashlib.sha256(wheel).hexdigest())
        monkeypatch.setattr(evaluation, 'TOKENIZER_SHA256', hashlib.sha256(tokenizer).hexdigest())
        yield


@pytest.fixture(autouse=True)
def portable_pg_lifecycle_contract(request, monkeypatch):
    """The lifecycle tests validate synthetic identity bytes through real gates."""
    if request.module.__name__.rsplit('.', 1)[-1] not in {
            'test_final_run', 'test_launch_recovery'}:
        yield
        return
    import json
    import tempfile
    from pathlib import Path
    from scripts import codex_startup as startup
    root = Path(__file__).resolve().parents[1]
    base = resource_path(root, '.tmp')
    base.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='offline-pg-contract-', dir=base) as temporary:
        evidence = Path(temporary)
        contract = startup.resource_contract('a' * 64, 'b' * 32)
        (evidence / 'real-resources-v2.json').write_text(json.dumps(contract), encoding='utf-8')
        monkeypatch.setattr(startup, 'EVIDENCE', evidence)
        yield
