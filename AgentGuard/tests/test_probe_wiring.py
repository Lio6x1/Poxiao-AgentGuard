"""The probe guard on the real call chain -- not on the guard's own functions.

``test_probe_isolation.py`` proves the guard *reasons* correctly. This file
proves the guard is **reached**, at the entry points that actually run, with the
order of effects recorded by fake drivers rather than inferred:

* the two product connection sites -- ``deepagents_sessions.open_checkpoint_saver``
  and ``ManagedMemoryLab.open`` -- refuse a mismatch **before** ``setup()``, so no
  table, migration, ``DELETE`` or other write can happen on a connection that was
  never attributed;
* the support entry points that hand out a DSN refuse an unverifiable target
  before anything is connected, counted against a spy on the real socket calls;
* outside probe mode every one of those sites keeps its previous behaviour
  exactly -- no identity query, no import of the test tree, no Docker.

A source scan can show that a call site *mentions* a function. It cannot show
that the function runs before ``setup()``, on the connection that will be
written to. That is what the recorded call order here is for.
"""
from __future__ import annotations
from agentguard.infrastructure.resources import resource_path

import contextlib
import io
import json
import os
import socket
import sys
import tokenize
from pathlib import Path

import pytest

from agentguard.core import deepagents_memory_lab, deepagents_sessions
from agentguard.infrastructure import component_gate as gate
from tests import full_test_support as support
from agentguard.infrastructure import probe_isolation as probe

pytestmark = pytest.mark.agent_full

PROBE_DSN = 'postgresql://agprobe:round-trip-secret@127.0.0.1:55432/agentguard_probe'
SECRET = 'round-trip-secret'
CONTAINER_ID = 'e' * 64
CHECKPOINT_DSN_ENV = 'AGENTGUARD_PROBE_DSN'

# The four inspect templates the product is allowed to ask for. Spelled out
# rather than imported: this is the boundary under test, and a case that changes
# the product's templates has to change this list too.
ID = '{{.Id}}'
RUNNING = '{{.State.Running}}'
LABELS = '{{json .Config.Labels}}'
PORTS = '{{json .HostConfig.PortBindings}}'


# --------------------------------------------------------------------------- #
# Harness
# --------------------------------------------------------------------------- #

def enter_probe_mode(monkeypatch, *, dsn=PROBE_DSN, container_id=CONTAINER_ID):
    monkeypatch.setenv(gate.PROBE_ISOLATION_ENV, '1')
    monkeypatch.setattr(
        sys, 'argv',
        [argument for argument in sys.argv if not argument.startswith('--agentguard-')]
        + [gate.POSTGRES_FLAG])
    for name, value in ((probe.PROBE_DSN_ENV, dsn),
                        (probe.PROBE_CONTAINER_ID_ENV, container_id)):
        if value is None:
            monkeypatch.delenv(name, raising=False)
        else:
            monkeypatch.setenv(name, value)


def inspector(**overrides):
    """The four allow-listed answers, with whichever parts a case changes.

    Keyed by the template string the product actually asks for, so a case that
    names an answer the product never requests fails loudly instead of silently
    leaving the healthy value in place.
    """
    answers = {
        ID: CONTAINER_ID,
        RUNNING: 'true',
        LABELS: json.dumps({probe.PROBE_LABEL_KEY: probe.PROBE_LABEL_VALUE}),
        PORTS: json.dumps({probe.PROBE_CONTAINER_PORT: [
            {'HostIp': probe.PROBE_HOST, 'HostPort': str(probe.PROBE_PORT)}]}),
    }
    unknown = set(overrides) - set(answers)
    if unknown:
        raise AssertionError('not an allow-listed answer: %r' % (sorted(unknown),))
    answers.update(overrides)

    def answer(template):
        return 0, answers[template], ''

    return answer


@contextlib.contextmanager
def socket_attempts_counted(monkeypatch):
    """Count attempts to open a socket, and refuse them.

    Layer one's claim is "refused **before** a connection". Counting real calls
    into the socket layer is what makes that a measurement instead of a reading
    of the source.
    """
    attempts = []

    def refuse(*args, **kwargs):
        attempts.append(args)
        raise ConnectionRefusedError('this case must not open a socket')

    monkeypatch.setattr(socket.socket, 'connect', refuse)
    monkeypatch.setattr(socket.socket, 'connect_ex', refuse)
    monkeypatch.setattr(socket, 'create_connection', refuse)
    yield attempts


# --------------------------------------------------------------------------- #
# Layer one, at the entries that hand out a DSN
# --------------------------------------------------------------------------- #

# Each row is (what is wrong, the container ID the run was handed, and the
# inspect answers that come back). The container ID is its own axis: a run can
# be handed no ID at all, which refuses before any ``docker inspect`` happens.
REFUSING_TARGETS = [
    ('the container ID is missing', None, {}),
    ('the container is not the recorded one', 'f' * 64, {}),
    ('the container is not running', CONTAINER_ID, {RUNNING: 'false'}),
    ('the round label is absent', CONTAINER_ID, {LABELS: '{}'}),
    ('the port is bound elsewhere', CONTAINER_ID, {
        PORTS: json.dumps({probe.PROBE_CONTAINER_PORT: [
            {'HostIp': '0.0.0.0', 'HostPort': '55432'}]})}),
]
TARGET_IDS = [row[0] for row in REFUSING_TARGETS]

DSN_GETTERS = [
    ('checkpoint_dsn', lambda: support.checkpoint_dsn()),
    ('memory_dsn', lambda: support.memory_dsn()),
    ('probe_target', lambda: support.probe_target()),
]


def enter_broken_target(monkeypatch, container_id, answers):
    enter_probe_mode(monkeypatch, container_id=container_id)
    monkeypatch.setattr(probe, 'default_inspector', inspector(**answers))


@pytest.mark.parametrize('description,container_id,answers', REFUSING_TARGETS, ids=TARGET_IDS)
@pytest.mark.parametrize('name,getter', DSN_GETTERS, ids=[row[0] for row in DSN_GETTERS])
def test_a_dsn_getter_refuses_an_unverifiable_target_before_connecting(
        monkeypatch, description, container_id, answers, name, getter):
    enter_broken_target(monkeypatch, container_id, answers)
    with socket_attempts_counted(monkeypatch) as attempts:
        with pytest.raises(probe.ProbeIsolationRefused) as refusal:
            getter()
    assert attempts == [], description
    assert probe.REFUSED_EXIT in str(refusal.value)
    assert SECRET not in str(refusal.value)


@pytest.mark.parametrize('description,container_id,answers', REFUSING_TARGETS, ids=TARGET_IDS)
def test_require_postgres_refuses_an_unverifiable_target_before_connecting(
        monkeypatch, description, container_id, answers):
    """The gate a database test calls first refuses rather than skipping."""
    enter_broken_target(monkeypatch, container_id, answers)
    with socket_attempts_counted(monkeypatch) as attempts:
        with pytest.raises(probe.ProbeIsolationRefused):
            support.require_postgres()
    assert attempts == [], description


def test_the_verified_target_is_handed_out_unchanged(monkeypatch):
    """The positive control: the same entries do work when the target proves out."""
    enter_probe_mode(monkeypatch)
    monkeypatch.setattr(probe, 'default_inspector', inspector())
    with socket_attempts_counted(monkeypatch) as attempts:
        assert support.probe_target() == PROBE_DSN
        assert support.checkpoint_dsn() == PROBE_DSN
        assert support.memory_dsn() == PROBE_DSN
        assert support.require_postgres() is True
    assert attempts == []


def test_every_call_re_verifies_rather_than_reusing_an_earlier_answer(monkeypatch):
    """One process can be handed a new container ID; a cached answer would miss it.

    The second call is given a container ID that no longer matches, and the same
    process must refuse. A per-process cache taken from the first (correct) call
    would let this through, which is exactly why there is none.
    """
    enter_probe_mode(monkeypatch)
    monkeypatch.setattr(probe, 'default_inspector', inspector())
    assert support.probe_target() == PROBE_DSN

    monkeypatch.setenv(probe.PROBE_CONTAINER_ID_ENV, 'f' * 64)
    with pytest.raises(probe.ProbeIsolationRefused):
        support.probe_target()


# --------------------------------------------------------------------------- #
# Layer two, at the two product connection sites
# --------------------------------------------------------------------------- #

CHECKPOINT_CONFIG = {'checkpoint': {'dsn_env': CHECKPOINT_DSN_ENV}}

#: What the identity query returns on a real container. Both entry points open
#: their connection with ``row_factory=dict_row`` and a plain
#: ``connection.cursor()`` inherits the connection's factory, so the row is a
#: mapping keyed by the aliases the query declares. The tuple is the second shape
#: a connection can give (one opened without ``dict_row``); every shape is
#: exercised, because a fake that only ever returns the other shape is how a
#: guard that cannot pass on the legitimate path stays green.
GOOD_ROW = dict(zip(probe.IDENTITY_ALIASES,
                    (probe.PROBE_DATABASE, probe.PROBE_USER, 5432)))
GOOD_SHUFFLED_ROW = {probe.IDENTITY_ALIASES[2]: 5432,
                     probe.IDENTITY_ALIASES[0]: probe.PROBE_DATABASE,
                     probe.IDENTITY_ALIASES[1]: probe.PROBE_USER}
GOOD_TUPLE_ROW = (probe.PROBE_DATABASE, probe.PROBE_USER, 5432)
GOOD_ROWS = [pytest.param(GOOD_ROW, id='mapping'),
             pytest.param(GOOD_SHUFFLED_ROW, id='mapping-keys-shuffled'),
             pytest.param(GOOD_TUPLE_ROW, id='sequence')]
MISMATCHED_ROWS = [
    ('a different database answered',
     dict(GOOD_ROW, **{probe.IDENTITY_ALIASES[0]: 'agentguard_checkpoint'})),
    ('a different role answered',
     dict(GOOD_ROW, **{probe.IDENTITY_ALIASES[1]: 'postgres'})),
    ('a different database answered, as a sequence',
     ('agentguard_checkpoint', probe.PROBE_USER, 5432)),
    ('the identity query returned nothing', None),
    ('the row is missing one of the aliases the query declares',
     {alias: GOOD_ROW[alias] for alias in probe.IDENTITY_ALIASES[:2]}),
    ('the row carries three values under names that are not the aliases',
     {'a': probe.PROBE_DATABASE, 'b': probe.PROBE_USER, 'c': 5432}),
    ('the identity row is neither a mapping nor a sequence', 5432),
]



class FakeCursor:
    def __init__(self, row, log):
        self.row, self.log = row, log

    def execute(self, sql):
        self.log.append(('execute', sql))

    def fetchone(self):
        return self.row

    def close(self):
        self.log.append(('cursor.close', None))


class FakeConnection:
    def __init__(self, row, log):
        self.row, self.log, self.closed = row, log, False

    def cursor(self):
        self.log.append(('cursor', None))
        return FakeCursor(self.row, self.log)

    def close(self):
        self.closed = True
        self.log.append(('connection.close', None))


def fake_saver_module(monkeypatch, *, row=GOOD_ROW, log, connection=None):
    """A ``PostgresSaver`` whose connection and ``setup`` are both recorded."""
    connection = FakeConnection(row, log) if connection is None else connection

    class FakeSaver:
        def __init__(self):
            self.conn = connection

        def setup(self):
            log.append(('setup', None))

        def __enter__(self):
            return self

        def __exit__(self, *exception):
            return False

        @staticmethod
        def from_conn_string(dsn):
            log.append(('from_conn_string', dsn))
            return FakeSaver()

    monkeypatch.setattr('langgraph.checkpoint.postgres.PostgresSaver', FakeSaver)
    return connection


@pytest.mark.parametrize('row', GOOD_ROWS)
def test_the_product_checkpointer_verifies_before_setup(monkeypatch, row):
    """Order is the proof: the identity query runs, and ``setup`` runs after it.

    A mapping whose keys are shuffled is run alongside the ordered one purely
    because reading by alias is what makes the two the same answer; the sequence
    covers a connection opened without ``dict_row``. Every shape is run through
    the real entry point, because the shape is the driver's choice and the guard
    has to read it either way for a *correct* target to get past the check.
    """
    enter_probe_mode(monkeypatch)
    log = []
    fake_saver_module(monkeypatch, row=row, log=log)

    with deepagents_sessions.open_checkpoint_saver(CHECKPOINT_CONFIG):
        pass

    names = [name for name, _ in log]
    assert names == ['from_conn_string', 'cursor', 'execute', 'cursor.close', 'setup'], log
    assert log[2][1] == probe.IDENTITY_SQL


@pytest.mark.parametrize('description,row', MISMATCHED_ROWS,
                         ids=[row[0] for row in MISMATCHED_ROWS])
def test_the_product_checkpointer_refuses_before_any_write(monkeypatch, description, row):
    enter_probe_mode(monkeypatch)
    log = []
    connection = fake_saver_module(monkeypatch, row=row, log=log)

    with pytest.raises(probe.ProbeIsolationRefused):
        with deepagents_sessions.open_checkpoint_saver(CHECKPOINT_CONFIG):
            pass

    names = [name for name, _ in log]
    assert 'setup' not in names, description
    assert connection.closed is True, description


def test_the_product_checkpointer_is_untouched_outside_probe_mode(monkeypatch):
    """The ordinary product path keeps its exact previous behaviour.

    No identity query, and no import of the test tree: the product is not bound
    to Docker for the sake of a probe. The DSN is present and a *wrong* database
    answers it -- outside probe mode that is simply not this code's business.
    """
    monkeypatch.delenv(gate.PROBE_ISOLATION_ENV, raising=False)
    monkeypatch.setattr(
        sys, 'argv',
        [argument for argument in sys.argv if not argument.startswith('--agentguard-')])
    monkeypatch.setenv(CHECKPOINT_DSN_ENV, PROBE_DSN)
    log = []
    fake_saver_module(monkeypatch, row=('some_other_database', 'some_other_role', 5432),
                      log=log)

    with deepagents_sessions.open_checkpoint_saver(CHECKPOINT_CONFIG):
        pass

    assert [name for name, _ in log] == ['from_conn_string', 'setup']


# --- the memory chain ------------------------------------------------------- #

MEMORY_CONFIG = {
    'memory': {'dsn_env': CHECKPOINT_DSN_ENV, 'embedding_resource_id': 'resource-1',
               'namespace_prefix': 'probe'},
}


class FakeIdentity:
    resource_id = 'resource-1'
    dimensions = 8


class FakeProvider:
    identity = FakeIdentity()

    def embed_documents(self, texts):
        return [[0.0] * 8 for _ in texts]

    def start(self):
        return None

    def close(self):
        return None


def fake_store_module(monkeypatch, *, row=GOOD_ROW, log, connection=None):
    """A ``PostgresStore`` whose connection and ``setup`` are both recorded."""
    connection = FakeConnection(row, log) if connection is None else connection

    class FakeStore:
        def __init__(self):
            self.conn = connection

        def setup(self):
            log.append(('setup', None))

        def __enter__(self):
            return self

        def __exit__(self, *exception):
            return False

        @staticmethod
        def from_conn_string(dsn, index=None):
            log.append(('from_conn_string', dsn))
            return FakeStore()

    class FakeRows:
        def __init__(self, handle, namespace):
            pass

    class FakeGuarded:
        @staticmethod
        def open_managed(seal, ledger, store=None, namespace=None,
                         embedding_identity=None, provider=None):
            return object()

    # ``PostgresStore`` is imported inside ``open()``, so the driver is replaced
    # where that import resolves it from.
    monkeypatch.setattr('langgraph.store.postgres.PostgresStore', FakeStore)
    monkeypatch.setattr(deepagents_memory_lab, 'PostgresMemoryRows', FakeRows)
    monkeypatch.setattr(deepagents_memory_lab, 'GuardedMemoryStore', FakeGuarded)
    return connection


def open_memory_lab(tmp_path):
    """Drive the real memory entry point, with only the drivers faked."""
    return deepagents_memory_lab.ManagedMemoryLab.open(
        config=MEMORY_CONFIG, run_id='probe-run', control=tmp_path / 'control',
        locator=object(), ledger=object(), root=tmp_path, python=sys.executable,
        model_directory=tmp_path / 'model', provider=FakeProvider())


@pytest.mark.parametrize('row', GOOD_ROWS)
def test_the_product_memory_store_verifies_before_setup(monkeypatch, tmp_path, row):
    enter_probe_mode(monkeypatch)
    log = []
    fake_store_module(monkeypatch, row=row, log=log)

    open_memory_lab(tmp_path)

    assert [name for name, _ in log] == [
        'from_conn_string', 'cursor', 'execute', 'cursor.close', 'setup'], log
    assert log[2][1] == probe.IDENTITY_SQL


@pytest.mark.parametrize('description,row', MISMATCHED_ROWS,
                         ids=[row[0] for row in MISMATCHED_ROWS])
def test_the_product_memory_store_refuses_before_any_write(monkeypatch, tmp_path,
                                                           description, row):
    enter_probe_mode(monkeypatch)
    log = []
    connection = fake_store_module(monkeypatch, row=row, log=log)

    with pytest.raises(probe.ProbeIsolationRefused):
        open_memory_lab(tmp_path)

    assert 'setup' not in [name for name, _ in log], description
    assert connection.closed is True, description


def test_the_product_memory_store_is_untouched_outside_probe_mode(monkeypatch, tmp_path):
    monkeypatch.delenv(gate.PROBE_ISOLATION_ENV, raising=False)
    monkeypatch.setattr(
        sys, 'argv',
        [argument for argument in sys.argv if not argument.startswith('--agentguard-')])
    monkeypatch.setenv(CHECKPOINT_DSN_ENV, PROBE_DSN)
    log = []
    fake_store_module(monkeypatch, row=('other', 'other', 5432), log=log)

    open_memory_lab(tmp_path)

    assert [name for name, _ in log] == ['from_conn_string', 'setup']


# --------------------------------------------------------------------------- #
# A connection pool would be a different connection, so it is refused
# --------------------------------------------------------------------------- #

class FakePool:
    """What ``pool_config`` would make ``.conn`` become: no single connection.

    It has the pool's own interface and, like ``psycopg_pool.ConnectionPool``,
    no ``cursor()`` -- one checkout is one connection, and the next checkout is
    another one.
    """

    def getconn(self, timeout=None):
        raise AssertionError('a pool must not be asked for a connection here')

    def connection(self, timeout=None):
        raise AssertionError('a pool must not be asked for a connection here')


@pytest.mark.parametrize('chain', ['checkpoint', 'memory'])
def test_a_pool_is_refused_rather_than_checked_out_for_one_connection(monkeypatch,
                                                                     tmp_path, chain):
    """``pool_config`` is one line away in the store factory, so it is named.

    Checking a connection out of a pool would verify one connection while
    ``setup()`` and the writes used another. The guard refuses and says which
    new path has to be covered, rather than reporting a transient connection's
    identity as proof of the target.
    """
    enter_probe_mode(monkeypatch)
    log = []
    if chain == 'checkpoint':
        fake_saver_module(monkeypatch, log=log, connection=FakePool())
        drive = lambda: deepagents_sessions.open_checkpoint_saver(CHECKPOINT_CONFIG)
    else:
        fake_store_module(monkeypatch, log=log, connection=FakePool())
        drive = lambda: open_memory_lab(tmp_path)

    with pytest.raises(probe.ProbeIsolationRefused) as refusal:
        if chain == 'checkpoint':
            with drive():
                pass
        else:
            drive()

    assert 'setup' not in [name for name, _ in log], log
    assert probe.REFUSED_EXIT in str(refusal.value)
    assert 'pool' in str(refusal.value).lower(), str(refusal.value)


# --------------------------------------------------------------------------- #
# The switch the product reads is the switch the tests set
# --------------------------------------------------------------------------- #

GUARD_TOKENS = ('require_session_identity(', '_require_isolated_probe_target(',
                'require_database_identity(')
SCAN_WINDOW = 10
# This file is the instrument. It necessarily spells the pattern out as data --
# in the filter below and in the planted source the negative test writes -- and
# it opens no real connection, so scanning it would only report itself.
SCAN_MODULE = Path(__file__).name


def code_lines(path):
    """The file's lines with the text of every comment taken off.

    The scan is about calls, and a comment is not one. Both halves of it were
    reading prose as code: the resume test's own note that the identity check
    comes *before* the saver is set up was reported as a site that set up first
    -- a false alarm about a file whose order is right -- because the note spells
    the call it is describing. Taking the comments off cannot turn a real
    problem into silence: it only ever removes text, so a guard that was
    mentioned in a comment stops counting as a guard.

    A file that will not tokenise is scanned as written; unreadable prose is not
    worth a wrong answer about a call site.
    """
    text = path.read_text(encoding='utf-8')
    lines = text.splitlines()
    try:
        for token in tokenize.generate_tokens(io.StringIO(text).readline):
            if token.type == tokenize.COMMENT:
                row, column = token.start
                lines[row - 1] = lines[row - 1][:column]
    except (tokenize.TokenError, IndentationError, SyntaxError):
        return text.splitlines()
    return lines


def connection_sites(root):
    """Every place a real Postgres client is built, as (path, line number).

    Auxiliary to the behavioural tests above, not a substitute for them: a scan
    can show a call site *mentions* the guard, never that it runs first. What it
    can do is notice a **new** site added later, which the behavioural tests
    cannot -- they only cover the sites that existed when they were written.
    """
    sites = []
    for directory in ('agentguard', 'tests'):
        for path in sorted((resource_path(root, directory)).rglob('*.py')):
            if '__pycache__' in path.parts or path.name == SCAN_MODULE:
                continue
            for number, line in enumerate(code_lines(path), start=1):
                if '.from_conn_string(' not in line:
                    continue
                if 'def from_conn_string' in line or "'from_conn_string'" in line:
                    continue  # a fake driver, not a connection being opened
                sites.append((path, number))
    return sites


def unguarded_sites(root):
    """The sites in *root* that write before proving who answered."""
    problems = []
    for path, number in connection_sites(root):
        lines = code_lines(path)
        window = lines[number - 1:number - 1 + SCAN_WINDOW]
        guard = next((index for index, line in enumerate(window)
                      if any(token in line for token in GUARD_TOKENS)), None)
        setup = next((index for index, line in enumerate(window)
                      if 'setup()' in line), None)
        where = '%s:%d' % (path.relative_to(root), number)
        if guard is None:
            problems.append('%s opens a connection with no identity check' % where)
        elif setup is not None and setup < guard:
            problems.append('%s runs setup() before the identity check' % where)
    return problems


def test_every_connection_site_guards_the_connection_it_just_opened():
    sites = connection_sites(support.REPOSITORY_ROOT)
    assert len(sites) >= 5, sites
    assert unguarded_sites(support.REPOSITORY_ROOT) == []


def test_the_scan_would_notice_a_site_that_skipped_the_guard(tmp_path):
    """The scan's own negative: an unguarded site is reported, not waved through.

    Run against a root of this test's own, so nothing is written into the tree
    the scan is meant to protect.
    """
    planted = tmp_path / 'agentguard' / 'core' / '_planted.py'
    planted.parent.mkdir(parents=True)
    planted.write_text('with PostgresSaver.from_conn_string(dsn) as saver:\n'
                       '    saver.setup()\n', encoding='utf-8')

    problems = unguarded_sites(tmp_path)
    assert len(problems) == 1, problems
    assert '_planted.py:1' in problems[0], problems


def test_the_product_reads_the_same_switch_name_the_tests_set():
    """A literal kept in two places drifts; this is what stops it.

    The product cannot import the constant without depending on the test tree,
    so the name is written out there and checked here instead.
    """
    source = (deepagents_sessions.__file__, deepagents_memory_lab.__file__)
    for path in dict.fromkeys(source):
        with open(path, encoding='utf-8') as handle:
            text = handle.read()
        assert "os.environ.get('AGENTGUARD_PROBE_ISOLATION', '')" in text, path
    assert gate.PROBE_ISOLATION_ENV == 'AGENTGUARD_PROBE_ISOLATION'


# --------------------------------------------------------------------------- #
# A child that is missing a parameter refuses instead of degrading
# --------------------------------------------------------------------------- #

CHILD_SOURCE = (
    'import json, sys\n'
    'from tests.full_test_support import checkpoint_dsn\n'
    'out = {}\n'
    'try:\n'
    '    out["dsn"] = checkpoint_dsn() is not None\n'
    'except Exception as error:\n'
    '    out["error"] = "%s: %s" % (type(error).__name__, error)\n'
    'sys.stdout.write("@@" + json.dumps(out) + "@@")\n'
)


def test_a_child_missing_the_container_id_refuses_rather_than_connecting(monkeypatch):
    """The switch and a DSN but no container ID: nothing can be attributed."""
    child_env = dict(os.environ)
    for name in (probe.PROBE_DSN_ENV, probe.PROBE_CONTAINER_ID_ENV,
                 gate.PROBE_ISOLATION_ENV, 'AGENTGUARD_CHECKPOINT_DSN',
                 'AGENTGUARD_MEMORY_DSN'):
        child_env.pop(name, None)
    child_env[gate.PROBE_ISOLATION_ENV] = '1'
    child_env[probe.PROBE_DSN_ENV] = PROBE_DSN
    child_env['AGENTGUARD_CHECKPOINT_DSN'] = 'postgresql://someone:x@db.internal:5432/real'

    import subprocess
    completed = subprocess.run(
        [sys.executable, '-B', '-X', 'utf8', '-c', CHILD_SOURCE, gate.POSTGRES_FLAG],
        capture_output=True, text=True, encoding='utf-8', timeout=120,
        cwd=str(support.REPOSITORY_ROOT), env=child_env)

    assert completed.returncode == 0, completed.stderr[-2000:]
    report = json.loads(completed.stdout.split('@@')[1])
    assert 'dsn' not in report, report
    assert probe.REFUSED_EXIT in report['error'], report
    assert probe.PROBE_CONTAINER_ID_ENV in report['error'], report
    assert SECRET not in completed.stdout + completed.stderr
    assert 'db.internal' not in completed.stdout + completed.stderr
