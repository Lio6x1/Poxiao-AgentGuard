"""The isolated-probe source: refused before connect, and never the fallback.

Every case here is offline. There is no Docker daemon, no database and no
network in this file: the container facts come from an injected inspector and
the connection comes from an injected connector, so "no connection was
attempted" can be asserted against a spy on the real socket entry points rather
than inferred from a missing server.

The two properties that carry the weight, both stated as *general* rules rather
than as facts about one file:

*refusal precedes the connection* -- for a missing, empty, malformed or
mis-targeted DSN, and for a container that does not prove out, the attempt
counter stays zero. "Rejected" and "never connected" are one event, not two
claims.

*the fallback is unreachable* -- in probe mode the host-private credential file
is neither read nor a fallback, on both the checkpoint and the memory chain, and
the same holds in a child process that inherited the switch.

The password in :data:`PROBE_DSN` is an invented string whose only job is to be
searched for: several cases assert it appears in no refusal message, no docker
command line and no exception text.
"""
from __future__ import annotations
from agentguard.infrastructure.resources import resource_path

import contextlib
import json
import os
import pathlib
import socket
import subprocess
import sys

import pytest

from agentguard.infrastructure import component_gate as gate
from tests import full_test_support as support
from agentguard.infrastructure import probe_isolation as probe

pytestmark = pytest.mark.agent_full

PROBE_DSN = 'postgresql://agprobe:round-trip-secret@127.0.0.1:55432/agentguard_probe'
PROBE_SECRET = 'round-trip-secret'
CONTAINER_ID = 'e' * 64
STALE_DSN = 'postgresql://someone:stale-password@db.internal:5432/real_db'

POSTGRES_SWITCH = '--agentguard-allow-postgres'
SWITCH_ENV = gate.PROBE_ISOLATION_ENV
DSN_ENV = probe.PROBE_DSN_ENV
ID_ENV = probe.PROBE_CONTAINER_ID_ENV

GOOD_LABELS = {probe.PROBE_LABEL_KEY: probe.PROBE_LABEL_VALUE}
GOOD_BINDINGS = {probe.PROBE_CONTAINER_PORT: [
    {'HostIp': probe.PROBE_HOST, 'HostPort': str(probe.PROBE_PORT)}]}


# --------------------------------------------------------------------------- #
# Harness: an inspector, a connector, and a spy on the real socket calls
# --------------------------------------------------------------------------- #

def without_switches(argv):
    return [argument for argument in argv if not argument.startswith('--agentguard-')]


def enter_probe_mode(monkeypatch, *, dsn=PROBE_DSN, container_id=CONTAINER_ID):
    """Put this process into probe mode through the documented mechanisms."""
    monkeypatch.setenv(SWITCH_ENV, '1')
    monkeypatch.setattr(sys, 'argv', without_switches(sys.argv) + [POSTGRES_SWITCH])
    if dsn is None:
        monkeypatch.delenv(DSN_ENV, raising=False)
    else:
        monkeypatch.setenv(DSN_ENV, dsn)
    if container_id is None:
        monkeypatch.delenv(ID_ENV, raising=False)
    else:
        monkeypatch.setenv(ID_ENV, container_id)


def inspect_replies(**overrides):
    """The four allow-listed answers, with whichever parts a case changes."""
    answers = {
        '{{.Id}}': CONTAINER_ID,
        '{{.State.Running}}': 'true',
        '{{json .Config.Labels}}': json.dumps(GOOD_LABELS),
        '{{json .HostConfig.PortBindings}}': json.dumps(GOOD_BINDINGS),
    }
    answers.update(overrides)
    calls = []

    def inspector(template):
        calls.append(template)
        assert template in probe.ALLOWED_INSPECT_TEMPLATES, \
            'an inspect outside the allow-list was requested: %r' % template
        answer = answers[template]
        if isinstance(answer, tuple):
            return answer
        return 0, answer, ''

    inspector.calls = calls
    return inspector


def failing_inspector(code=1, stderr='Error: No such object: agentguard-pg-probe'):
    def inspector(template):
        return code, '', stderr
    return inspector


class FakeCursor:
    def __init__(self, row):
        self.row = row
        self.statements = []
        self.closed = False

    def execute(self, sql):
        self.statements.append(sql)

    def fetchone(self):
        return self.row

    def close(self):
        self.closed = True


class FakeConnection:
    """Counts everything a caller could use to write, so zero is provable."""

    def __init__(self, row):
        self.cursor_object = FakeCursor(row)
        self.closed = False
        self.used = []

    def cursor(self):
        self.used.append('cursor')
        return self.cursor_object

    def close(self):
        self.closed = True
        self.used.append('close')


def fake_connector(row, log=None):
    """A connector that never touches a socket and records the DSN it was handed."""
    def connect(dsn):
        if log is not None:
            log.append(dsn)
        connection = FakeConnection(row)
        return connection
    return connect


@contextlib.contextmanager
def no_connection_possible(monkeypatch):
    """Fail loudly, and count, if anything tries to open a real connection."""
    attempts = []

    def deny(*args, **kwargs):
        attempts.append(args)
        raise AssertionError('a socket connection was attempted')

    monkeypatch.setattr(socket.socket, 'connect', deny)
    monkeypatch.setattr(socket.socket, 'connect_ex', deny)
    monkeypatch.setattr(socket, 'create_connection', deny)
    yield attempts


# --------------------------------------------------------------------------- #
# The switch is explicit, and is not inferred from a DSN being present
# --------------------------------------------------------------------------- #

def test_the_probe_switch_is_not_inferred_from_a_dsn_being_present(monkeypatch):
    """A DSN in the environment is a fact about the environment, not a decision.

    This is the case that would put the fallback back within reach: a shell that
    happens to carry a probe DSN must not, by itself, move the run off the
    ordinary source.
    """
    monkeypatch.setattr(sys, 'argv', without_switches(sys.argv))
    monkeypatch.delenv(SWITCH_ENV, raising=False)
    monkeypatch.setenv(DSN_ENV, PROBE_DSN)
    assert probe.probe_mode() is False

    with pytest.raises(probe.ProbeIsolationRefused) as refusal:
        probe.require_probe_mode()
    assert probe.REFUSED_EXIT in str(refusal.value)


def test_either_explicit_mechanism_opens_probe_mode(monkeypatch):
    monkeypatch.setattr(sys, 'argv', without_switches(sys.argv))
    monkeypatch.setenv(SWITCH_ENV, '1')
    assert probe.probe_mode() is True

    monkeypatch.delenv(SWITCH_ENV, raising=False)
    monkeypatch.setattr(sys, 'argv',
                        without_switches(sys.argv) + [gate.PROBE_ISOLATION_FLAG])
    assert probe.probe_mode() is True

    # Anything other than the exact token stays closed.
    monkeypatch.setattr(sys, 'argv', without_switches(sys.argv))
    monkeypatch.setenv(SWITCH_ENV, '0')
    assert probe.probe_mode() is False
    monkeypatch.setenv(SWITCH_ENV, 'true')
    assert probe.probe_mode() is False


# --------------------------------------------------------------------------- #
# T1-T5  The DSN must be present, non-blank, well-formed and on target
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize('value, expected_part', [
    (None, 'not set'),
    ('', 'empty or whitespace only'),
    ('   \t ', 'empty or whitespace only'),
    ('not-a-dsn', 'not of the form'),
    ('mysql://agprobe:x@127.0.0.1:55432/agentguard_probe', 'neither postgresql nor'),
    ('postgresql://agprobe:x@127.0.0.1:55432', 'not of the form'),
    ('postgresql://agprobe:x@127.0.0.1:55432/agentguard_probe?host=elsewhere',
     'not of the form'),
    ('postgresql://agprobe:x@db.internal:55432/agentguard_probe', 'host component'),
    ('postgresql://agprobe:x@localhost:55432/agentguard_probe', 'host component'),
    ('postgresql://agprobe:x@0.0.0.0:55432/agentguard_probe', 'host component'),
    ('postgresql://agprobe:x@127.0.0.1:5432/agentguard_probe', 'port component'),
    ('postgresql://agprobe:x@127.0.0.1:55432/production', 'database component'),
    ('postgresql://someone:x@127.0.0.1:55432/agentguard_probe', 'user component'),
])
def test_a_dsn_that_is_not_exactly_on_target_is_refused(
        monkeypatch, value, expected_part):
    """T1-T5: refused, and refused before anything could connect."""
    enter_probe_mode(monkeypatch, dsn=value)
    with no_connection_possible(monkeypatch) as attempts:
        with pytest.raises(probe.ProbeIsolationRefused) as refusal:
            probe.resolve_probe_dsn()
    assert attempts == [], 'a connection was attempted before the DSN was accepted'
    assert probe.REFUSED_EXIT in str(refusal.value)
    assert expected_part in str(refusal.value)


def test_the_refusal_never_repeats_the_value(monkeypatch):
    """No refusal may quote the credential, including the malformed-shape case."""
    enter_probe_mode(monkeypatch, dsn='postgresql://agprobe:%s@evil.example:55432/db'
                                      % PROBE_SECRET)
    with pytest.raises(probe.ProbeIsolationRefused) as refusal:
        probe.resolve_probe_dsn()
    assert PROBE_SECRET not in str(refusal.value)


def test_both_chains_refuse_before_connecting_rather_than_returning_none(monkeypatch):
    """The checkpoint chain and the memory chain behave identically.

    Returning ``None`` would make a caller skip, and a skip reads as green. In
    probe mode the run claimed it holds an isolated database, so a missing one is
    a refusal.
    """
    enter_probe_mode(monkeypatch, dsn=None)
    with no_connection_possible(monkeypatch) as attempts:
        for helper in (support.checkpoint_dsn, support.memory_dsn,
                       support.require_postgres):
            with pytest.raises(probe.ProbeIsolationRefused):
                helper()
    assert attempts == []


def test_probe_mode_on_with_the_dsn_completely_unset_is_the_named_negative(monkeypatch):
    """The original risk scenario, stated directly.

    Probe mode is on and ``AGENTGUARD_PROBE_DSN`` was never set. The failure this
    guards against is a run that quietly drops back to the ordinary source, so
    the assertion is not only "it refused" but "the refusal names the missing
    variable and the private reader never ran".
    """
    enter_probe_mode(monkeypatch, dsn=None)
    reads = []
    monkeypatch.setattr(support, '_private_dsn',
                        lambda name: reads.append(name) or STALE_DSN)

    with pytest.raises(probe.ProbeIsolationRefused) as refusal:
        support.require_postgres()
    message = str(refusal.value)
    assert DSN_ENV in message and 'is not set' in message
    assert reads == [], 'the ordinary resolver ran in probe mode'

    with pytest.raises(probe.ProbeIsolationRefused):
        support.checkpoint_dsn()
    with pytest.raises(probe.ProbeIsolationRefused):
        support.memory_dsn()
    assert reads == []


# --------------------------------------------------------------------------- #
# T6  The container must prove it is this round's container
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize('description, inspector, container_id', [
    ('the container does not exist', failing_inspector(), CONTAINER_ID),
    ('no container ID was recorded', inspect_replies(), None),
    ('the name resolves to a different container',
     inspect_replies(**{'{{.Id}}': 'f' * 64}), CONTAINER_ID),
    ('the container is not running',
     inspect_replies(**{'{{.State.Running}}': 'false'}), CONTAINER_ID),
    ('the round label is absent',
     inspect_replies(**{'{{json .Config.Labels}}': json.dumps({})}), CONTAINER_ID),
    ('the round label has another value',
     inspect_replies(**{'{{json .Config.Labels}}': json.dumps(
         {probe.PROBE_LABEL_KEY: 'some-other-round'})}), CONTAINER_ID),
    ('the port is published on every interface',
     inspect_replies(**{'{{json .HostConfig.PortBindings}}': json.dumps(
         {probe.PROBE_CONTAINER_PORT: [
             {'HostIp': '0.0.0.0', 'HostPort': str(probe.PROBE_PORT)}]})}),
     CONTAINER_ID),
    ('the port mapping is a different host port',
     inspect_replies(**{'{{json .HostConfig.PortBindings}}': json.dumps(
         {probe.PROBE_CONTAINER_PORT: [
             {'HostIp': probe.PROBE_HOST, 'HostPort': '5432'}]})}), CONTAINER_ID),
    ('nothing is published at all',
     inspect_replies(**{'{{json .HostConfig.PortBindings}}': json.dumps({})}),
     CONTAINER_ID),
])
def test_a_container_that_does_not_prove_out_is_refused(
        monkeypatch, description, inspector, container_id):
    """T6: an unattributable target is a conflict to report, not one to connect to."""
    enter_probe_mode(monkeypatch, container_id=container_id)
    with no_connection_possible(monkeypatch) as attempts:
        with pytest.raises(probe.ProbeIsolationRefused) as refusal:
            probe.verify_probe_container(container_id, inspector=inspector)
    assert attempts == []
    assert probe.REFUSED_EXIT in str(refusal.value), description


def test_the_container_that_proves_out_yields_the_attributing_facts(monkeypatch):
    """The positive control for T6: a correct target is not "refused anyway"."""
    enter_probe_mode(monkeypatch)
    inspector = inspect_replies()
    evidence = probe.verify_probe_container(CONTAINER_ID, inspector=inspector)
    assert evidence['container_id'] == CONTAINER_ID
    assert evidence['binding'] == '%s:%d -> %s' % (
        probe.PROBE_HOST, probe.PROBE_PORT, probe.PROBE_CONTAINER_PORT)
    assert sorted(inspector.calls) == sorted(probe.ALLOWED_INSPECT_TEMPLATES)


# --------------------------------------------------------------------------- #
# T7  The host-private file is not a fallback, on either chain
# --------------------------------------------------------------------------- #

def test_the_host_private_file_is_never_opened_in_probe_mode(monkeypatch, tmp_path):
    """The file exists and holds a usable-looking DSN, and stays shut.

    The positive control is inside the test: the same file, read through the same
    function, does yield its value once probe mode is off. Without that half the
    assertion would be satisfied by a file that was simply never there.
    """
    private = tmp_path / '.agentguard-private'
    private.mkdir()
    (private / ('memory-dsn' + '.env')).write_text(
        'AGENTGUARD_MEMORY_DSN=%s\nAGENTGUARD_CHECKPOINT_DSN=%s\n'
        % (STALE_DSN, STALE_DSN), encoding='utf-8')
    monkeypatch.setattr(support, 'REPOSITORY_ROOT', tmp_path)
    monkeypatch.delenv('AGENTGUARD_CHECKPOINT_DSN', raising=False)
    monkeypatch.delenv('AGENTGUARD_MEMORY_DSN', raising=False)

    # Positive control: with the ordinary switches the fallback really does yield.
    monkeypatch.delenv(SWITCH_ENV, raising=False)
    monkeypatch.setattr(sys, 'argv', without_switches(sys.argv) + [POSTGRES_SWITCH])
    assert support.checkpoint_dsn() == STALE_DSN
    assert support.memory_dsn() == STALE_DSN

    opened = []
    real_read_text = pathlib.Path.read_text

    def watched_read_text(self, *args, **kwargs):
        opened.append(str(self))
        return real_read_text(self, *args, **kwargs)

    monkeypatch.setattr(pathlib.Path, 'read_text', watched_read_text)
    enter_probe_mode(monkeypatch)
    # ``checkpoint_dsn``/``memory_dsn`` resolve *and* attribute the target in one
    # step, so the container has to prove out for this to reach the assertion
    # about the private file at all. The replies are this round's own answers.
    monkeypatch.setattr(probe, 'default_inspector', inspect_replies())

    assert support.checkpoint_dsn() == PROBE_DSN
    assert support.memory_dsn() == PROBE_DSN
    assert [path for path in opened if '.agentguard-private' in path] == [], \
        'the host-private file was opened in probe mode'

    # And the private reader refuses outright if anything reaches it directly.
    with pytest.raises(probe.ProbeIsolationRefused) as refusal:
        support._private_dsn('AGENTGUARD_CHECKPOINT_DSN')
    assert probe.REFUSED_EXIT in str(refusal.value)
    assert [path for path in opened if '.agentguard-private' in path] == []


def test_the_private_file_has_exactly_one_reader_in_the_repository():
    """A new reader would be a new fallback path, so it has to be declared here.

    The needle is assembled from parts so this file does not match itself; the
    scan never opens the sealed payloads or the host-private directory, and it
    stays inside the source tree.
    """
    needle = 'memory' + '-dsn' + '.env'
    # Audit current executable sources. Historical evidence is not executable
    # source and the takeover scope forbids indiscriminate history scanning.
    # Textual references below include explicit refusal filters and fixtures;
    # their focused tests separately prove refusal happens before any read.
    skip_directories = {'.git', '__pycache__', '.agentguard-private',
                        '.agentguard-models', '.tmp', 'full-agent-workspace',
                        'node_modules', '.pytest_cache', '.mypy_cache'}
    found = set()
    roots = [resource_path(support.REPOSITORY_ROOT, name) for name in ('agentguard', 'scripts', 'tests')]
    for directory, subdirectories, filenames in (
            entry for root in roots for entry in os.walk(root)):
        subdirectories[:] = [name for name in subdirectories
                             if name not in skip_directories
                             and not name.startswith('.venv')]
        for filename in filenames:
            if not filename.endswith('.py'):
                continue
            if filename in ('reviewer-holdout-20261012.json',
                            'reviewer-holdout-20261012-seal.json'):
                continue
            path = pathlib.Path(directory) / filename
            text = path.read_text(encoding='utf-8', errors='replace')
            if needle in text:
                found.add(path.relative_to(support.REPOSITORY_ROOT).as_posix())
    assert found == {
        'scripts/package_current_team.py',              # names it as refused
        'scripts/prepare_memory_stack.py',           # writes it
        'tests/full_test_support.py',                # the only reader
        'tests/test_migrated_release.py',               # an expected-listing string
        'tests/test_postgres_default_isolation.py',  # a temp-file fixture
        'agentguard/infrastructure/probe_isolation.py',                  # names it in the docstring
        'scripts/startup_preflight.py',              # refuses before resolving/reading
        'agentguard/core/algorithm_registry.py',          # explicit registered-path refusal
        'tests/test_startup_preflight.py',           # synthetic refused-path fixture
    }


# --------------------------------------------------------------------------- #
# T8-T10  The second layer, and the ordering that makes it meaningful
# --------------------------------------------------------------------------- #

def test_a_connection_to_another_database_is_refused_before_any_write(monkeypatch):
    """T8: identity is checked on the connection, before a caller can write."""
    enter_probe_mode(monkeypatch)
    connection = FakeConnection(('some_other_db', probe.PROBE_USER, 5432))
    with pytest.raises(probe.ProbeIsolationRefused) as refusal:
        probe.open_probe_connection(
            lambda dsn: connection, inspector=inspect_replies())
    assert probe.PROBE_DATABASE in str(refusal.value)
    assert connection.used == ['cursor', 'close'], \
        'nothing beyond the identity query and the close may touch the connection'
    assert connection.cursor_object.statements == [probe.IDENTITY_SQL]
    assert connection.closed is True, 'a refused connection is closed'


def test_a_connection_as_another_role_is_refused_before_any_write(monkeypatch):
    """T9: same, for the role."""
    enter_probe_mode(monkeypatch)
    connection = FakeConnection((probe.PROBE_DATABASE, 'someone_else', 5432))
    with pytest.raises(probe.ProbeIsolationRefused) as refusal:
        probe.open_probe_connection(
            lambda dsn: connection, inspector=inspect_replies())
    assert probe.PROBE_USER in str(refusal.value)
    assert connection.cursor_object.statements == [probe.IDENTITY_SQL]
    assert connection.closed is True


def test_the_query_declares_its_columns_under_the_aliases_the_row_is_read_by():
    """The alias list and the SQL are two spellings of one thing.

    Reading a ``dict_row`` result by alias only works while the query declares
    exactly those aliases, in the order the sequence branch assumes; this is the
    check that the two cannot drift apart.
    """
    positions = []
    for alias in probe.IDENTITY_ALIASES:
        marker = 'AS ' + alias
        assert marker in probe.IDENTITY_SQL, probe.IDENTITY_SQL
        positions.append(probe.IDENTITY_SQL.index(marker))
    assert positions == sorted(positions), probe.IDENTITY_SQL
    assert probe.IDENTITY_SQL.count(' AS ') == len(probe.IDENTITY_ALIASES)


@pytest.mark.parametrize('row', [
    pytest.param(dict(zip(probe.IDENTITY_ALIASES,
                          (probe.PROBE_DATABASE, probe.PROBE_USER, 5432))),
                 id='mapping'),
    pytest.param((probe.PROBE_DATABASE, probe.PROBE_USER, 5432), id='sequence'),
])
def test_the_server_port_is_recorded_and_not_asserted(monkeypatch, row):
    """The host maps 55432 to the container's 5432, so 5432 must be accepted."""
    evidence = probe.verify_session_identity(FakeCursor(row))
    assert evidence['server_port_diagnostic'] == 5432
    assert 'diagnostic only' in evidence['port_note']


@pytest.mark.parametrize('row', [
    pytest.param({'a': probe.PROBE_DATABASE, 'b': probe.PROBE_USER, 'c': 5432},
                 id='three-values-under-names-that-are-not-the-aliases'),
    pytest.param({probe.IDENTITY_ALIASES[0]: probe.PROBE_DATABASE},
                 id='one-alias-missing'),
    pytest.param(['a', 'list'], id='a-sequence-that-is-too-short'),
    pytest.param(5432, id='not-a-row-at-all'),
])
def test_a_row_this_query_did_not_produce_is_refused_by_name_not_by_crash(monkeypatch, row):
    """A near-miss is a refusal that names the gap, never an escaping ``KeyError``.

    ``pytest.raises`` would also pass on a ``KeyError`` subclass, so the type is
    asserted explicitly rather than left to the context manager.
    """
    with pytest.raises(probe.ProbeIsolationRefused) as refusal:
        probe.verify_session_identity(FakeCursor(row))
    assert probe.REFUSED_EXIT in str(refusal.value)
    assert not isinstance(refusal.value, KeyError)


def test_the_whole_target_being_right_yields_a_usable_connection(monkeypatch):
    """T10: the positive control, without which "it refuses" proves nothing.

    Everything is correct here, and the outcome must be the connection -- with
    the order of the gate visible in what the connector was handed.
    """
    enter_probe_mode(monkeypatch)
    handed = []
    connection = FakeConnection((probe.PROBE_DATABASE, probe.PROBE_USER, 5432))

    def connector(dsn):
        handed.append(dsn)
        return connection

    inspector = inspect_replies()
    opened, evidence = probe.open_probe_connection(connector, inspector=inspector)

    assert opened is connection
    assert handed == [PROBE_DSN], 'the connector was handed another DSN'
    assert evidence['database'] == probe.PROBE_DATABASE
    assert evidence['binding'] == '%s:%d -> %s' % (
        probe.PROBE_HOST, probe.PROBE_PORT, probe.PROBE_CONTAINER_PORT)
    assert sorted(inspector.calls) == sorted(probe.ALLOWED_INSPECT_TEMPLATES)
    assert connection.closed is False, 'an accepted connection must stay open'

    # The evidence dict is what a test writes into a report, so it must not be a
    # route by which the credential leaves the process.
    serialized = json.dumps(evidence)
    assert PROBE_SECRET not in serialized and 'postgresql://' not in serialized


def test_the_container_is_verified_before_the_connector_runs(monkeypatch):
    """The ordering itself: a bad container means the connector is never called."""
    enter_probe_mode(monkeypatch)
    handed = []
    with pytest.raises(probe.ProbeIsolationRefused):
        probe.open_probe_connection(
            fake_connector((probe.PROBE_DATABASE, probe.PROBE_USER, 5432), handed),
            inspector=failing_inspector())
    assert handed == [], 'the connector ran before the container was verified'


# --------------------------------------------------------------------------- #
# The credential does not travel
# --------------------------------------------------------------------------- #

def test_the_inspect_command_line_never_carries_the_credential(monkeypatch):
    """`docker inspect` is given a template and a name, never a DSN."""
    seen = []

    def spy(argv, **kwargs):
        seen.append(list(argv))
        return subprocess.CompletedProcess(
            argv, 0,
            stdout={'{{.Id}}': CONTAINER_ID,
                    '{{.State.Running}}': 'true',
                    '{{json .Config.Labels}}': json.dumps(GOOD_LABELS),
                    '{{json .HostConfig.PortBindings}}': json.dumps(GOOD_BINDINGS)
                    }[argv[3]].encode('utf-8'),
            stderr=b'')

    monkeypatch.setattr(probe.subprocess, 'run', spy)
    probe.verify_probe_container(CONTAINER_ID)

    assert len(seen) == len(probe.ALLOWED_INSPECT_TEMPLATES)
    for argv in seen:
        joined = ' '.join(argv)
        assert PROBE_SECRET not in joined
        assert 'postgresql://' not in joined
        assert argv[:3] == ['docker', 'inspect', '--format']
        assert argv[4] == probe.PROBE_CONTAINER_NAME


def test_the_full_container_document_can_never_be_requested(monkeypatch):
    """``Config.Env`` is where the container's password lives, so it is off-limits."""
    assert not any('Env' in template
                   for template in probe.ALLOWED_INSPECT_TEMPLATES)
    with pytest.raises(probe.ProbeIsolationRefused) as refusal:
        probe.default_inspector('{{json .Config.Env}}')
    assert probe.REFUSED_EXIT in str(refusal.value)


@pytest.mark.parametrize('dsn, description', [
    (None, 'the DSN was never set'),
    ('', 'the DSN is empty'),
    ('postgresql://agprobe:%s@10.0.0.9:55432/agentguard_probe' % PROBE_SECRET,
     'the DSN names another host but still carries the password'),
    ('not-a-dsn-at-all', 'the DSN is malformed'),
])
def test_a_refusal_echoes_nothing_to_stdout_or_stderr(monkeypatch, capsys,
                                                      dsn, description):
    """A refusal is raised, not printed: nothing reaches the streams.

    A refusal that narrated its own reason to a stream would put whatever the
    caller passed -- including a password -- into a log or a console transcript.
    So the check is behavioural rather than textual: after the refusal, both
    streams are still empty.
    """
    enter_probe_mode(monkeypatch, dsn=dsn)
    with pytest.raises(probe.ProbeIsolationRefused):
        probe.resolve_probe_dsn()
    captured = capsys.readouterr()
    assert captured.out == '' and captured.err == '', description


# --------------------------------------------------------------------------- #
# The child process inherits the constraint
# --------------------------------------------------------------------------- #

CHILD_SOURCE = (
    'import json, sys\n'
    'from agentguard.infrastructure import probe_isolation as probe\n'
    'out = {"probe_mode": probe.probe_mode()}\n'
    'try:\n'
    '    probe.resolve_probe_dsn()\n'
    '    out["resolved"] = True\n'
    '    out["refusal"] = None\n'
    'except probe.ProbeIsolationRefused as error:\n'
    '    out["resolved"] = False\n'
    '    out["refusal"] = str(error)\n'
    'sys.stdout.write("@@" + json.dumps(out) + "@@")\n'
)


def run_child(env_overrides):
    """A real second process with the DSN variables set exactly as given."""
    report, _output = run_child_capturing(env_overrides)
    return report


def run_child_capturing(env_overrides):
    """As :func:`run_child`, but also returns everything the child emitted.

    The raw text is what a caller would actually see in a terminal or a CI log,
    so it is the right surface for asking whether a credential escaped through a
    subprocess diagnostic.
    """
    child_env = dict(os.environ)
    for name in (DSN_ENV, ID_ENV, SWITCH_ENV,
                 'AGENTGUARD_CHECKPOINT_DSN', 'AGENTGUARD_MEMORY_DSN'):
        child_env.pop(name, None)
    child_env.update(env_overrides)
    completed = subprocess.run(
        [sys.executable, '-B', '-X', 'utf8', '-c', CHILD_SOURCE],
        capture_output=True, text=True, encoding='utf-8', timeout=120,
        cwd=str(support.REPOSITORY_ROOT), env=child_env)
    assert completed.returncode == 0, completed.stderr[-2000:]
    report = json.loads(completed.stdout.split('@@')[1])
    return report, completed.stdout + completed.stderr


def test_a_child_inherits_probe_mode_and_refuses_without_a_dsn():
    """The named negative, in a child: switch on, DSN never set, no fallback."""
    report = run_child({SWITCH_ENV: '1', ID_ENV: CONTAINER_ID})
    assert report['probe_mode'] is True
    assert report['resolved'] is False
    assert DSN_ENV in report['refusal'] and 'is not set' in report['refusal']


def test_a_child_does_not_fall_back_to_a_stale_legacy_variable():
    """Recovery: the child holds a stale legacy DSN and must still refuse."""
    report = run_child({SWITCH_ENV: '1', ID_ENV: CONTAINER_ID,
                        'AGENTGUARD_CHECKPOINT_DSN': STALE_DSN,
                        'AGENTGUARD_MEMORY_DSN': STALE_DSN})
    assert report['probe_mode'] is True
    assert report['resolved'] is False
    assert STALE_DSN not in report['refusal']


def test_a_child_with_the_switch_and_a_dsn_resolves_that_dsn():
    """The positive control for inheritance: the same child path does work."""
    report = run_child({SWITCH_ENV: '1', ID_ENV: CONTAINER_ID, DSN_ENV: PROBE_DSN})
    assert report['probe_mode'] is True
    assert report['resolved'] is True
    assert report['refusal'] is None


@pytest.mark.parametrize('overrides, leaked', [
    ({DSN_ENV: PROBE_DSN}, PROBE_SECRET),
    ({DSN_ENV: 'postgresql://agprobe:%s@10.0.0.9:55432/agentguard_probe'
               % PROBE_SECRET}, PROBE_SECRET),
    ({'AGENTGUARD_CHECKPOINT_DSN': STALE_DSN,
      'AGENTGUARD_MEMORY_DSN': STALE_DSN}, 'stale-password'),
])
def test_a_child_never_prints_the_credential_it_was_handed(overrides, leaked):
    """Nothing the child emits -- stdout or stderr -- carries the credential.

    This is the subprocess-diagnostic surface: a traceback, a diagnostic line or
    a stray print inside the child would land here, and any of them would put a
    password into a log the operator is about to paste into a report.
    """
    _report, output = run_child_capturing(
        dict(overrides, **{SWITCH_ENV: '1', ID_ENV: CONTAINER_ID}))
    assert leaked not in output
    assert 'postgresql://' not in output


def test_a_child_without_the_switch_stays_in_the_ordinary_mode():
    """Inheritance must not manufacture the switch where the parent had none."""
    report = run_child({DSN_ENV: PROBE_DSN})
    assert report['probe_mode'] is False


def test_pinning_a_child_environment_overwrites_a_stale_dsn(monkeypatch):
    """"Set if absent" would let an inherited stale value win; overwrite does not."""
    enter_probe_mode(monkeypatch)
    child_env = {'AGENTGUARD_CHECKPOINT_DSN': STALE_DSN,
                 'AGENTGUARD_MEMORY_DSN': STALE_DSN}

    support.pin_child_dsn(child_env, PROBE_DSN)

    assert child_env['AGENTGUARD_CHECKPOINT_DSN'] == PROBE_DSN
    assert child_env['AGENTGUARD_MEMORY_DSN'] == PROBE_DSN
    assert child_env[SWITCH_ENV] == '1'
    assert child_env[ID_ENV] == CONTAINER_ID
    assert STALE_DSN not in json.dumps(child_env)


def test_pinning_a_child_environment_is_inert_outside_probe_mode(monkeypatch):
    """The ordinary run's child environment keeps its exact previous shape."""
    monkeypatch.delenv(SWITCH_ENV, raising=False)
    monkeypatch.setattr(sys, 'argv', without_switches(sys.argv))
    child_env = {'UNCHANGED': 'yes', 'AGENTGUARD_CHECKPOINT_DSN': STALE_DSN}

    support.pin_child_dsn(child_env, PROBE_DSN)

    assert child_env == {'UNCHANGED': 'yes', 'AGENTGUARD_CHECKPOINT_DSN': STALE_DSN}
    assert support.pin_child_dsn({'A': 'b'}, None) == {'A': 'b'}


def test_a_probe_child_is_never_started_without_a_validated_dsn(monkeypatch):
    """The launch site refuses rather than spawning a child with no DSN."""
    enter_probe_mode(monkeypatch)
    with pytest.raises(probe.ProbeIsolationRefused) as refusal:
        support.pin_child_dsn({}, None)
    assert probe.REFUSED_EXIT in str(refusal.value)
