"""Task 1: the default run must not reach a real PostgreSQL.

The property under test is not "the database is absent" but "a credential being
present is not what decides". Each case therefore *puts a credential where a
host would* -- in the environment, and in a private fallback file inside a
temporary repository root -- and then shows that a run without the opt-in
neither reads it nor reaches a client.

Nothing here connects anywhere, and the values used are fakes invented in the
test: no real DSN, no private file and no session data is opened.

The one case that needs the switch is the positive control at the bottom. It
skips by default on purpose; the flagged run is what proves the switch opens the
gate, and both outcomes are recorded rather than one being assumed from the
other.
"""
from __future__ import annotations
from agentguard.infrastructure.resources import resource_path

import contextlib
import importlib.util
import io
import json
import os
import pathlib
import socket
import sys
import types

import pytest

from agentguard.core import deepagents_sessions as sessions
from agentguard.infrastructure import component_gate as gate
from tests import full_test_support as support

pytestmark = pytest.mark.agent_full

FAKE_CHECKPOINT = 'postgresql://fake-user@127.0.0.1/fake_checkpoint'
FAKE_MEMORY = 'postgresql://fake-user@127.0.0.1/fake_memory'
PRIVATE_ENV = 'AGENTGUARD_MEMORY_DSN'
CHECKPOINT_ENV = 'AGENTGUARD_CHECKPOINT_DSN'
POSTGRES_SWITCH = '--agentguard-allow-postgres'
COMPONENTS_SWITCH = '--agentguard-components'

# A DSN that cannot work anywhere: ``.invalid`` is reserved and never resolves,
# and port 1 is privileged. It exists so a positive control can drive the
# checkpoint path without anything that could ever become a real target.
UNREACHABLE_FAKE_DSN = 'postgresql://fake:fake@agentguard.invalid:1/fake_db'
CHECKPOINT_CONFIG = {'checkpoint': {'dsn_env': CHECKPOINT_ENV}}


def without_switches(argv):
    """The same command line with both opt-in switches taken off."""
    return [argument for argument in argv if not argument.startswith('--agentguard-')]


def with_switch(argv, flag):
    return without_switches(argv) + [flag]


# --------------------------------------------------------------------------- #
# The switch itself
# --------------------------------------------------------------------------- #

def test_the_gate_is_closed_unless_this_process_was_started_with_the_switch(monkeypatch):
    monkeypatch.setattr(sys, 'argv', without_switches(sys.argv))
    assert support.postgres_allowed() is False
    # And it opens for that exact token -- the same mechanism the run uses.
    monkeypatch.setattr(sys, 'argv', with_switch(sys.argv, POSTGRES_SWITCH))
    assert support.postgres_allowed() is True
    # The two switches are separate: one does not imply the other.
    assert gate.components_allowed() is False


# --------------------------------------------------------------------------- #
# The credential is present and still not read
# --------------------------------------------------------------------------- #

def test_a_credential_in_the_environment_is_not_read_without_the_switch(monkeypatch):
    """Zero calls to the reader, so zero reads of either source."""
    monkeypatch.setattr(sys, 'argv', without_switches(sys.argv))
    reads = []
    monkeypatch.setattr(support, '_private_dsn',
                        lambda name: reads.append(name) or 'postgresql://would-have-been-read')
    monkeypatch.setenv('AGENTGUARD_CHECKPOINT_DSN', FAKE_CHECKPOINT)
    monkeypatch.setenv(PRIVATE_ENV, FAKE_MEMORY)

    assert support.checkpoint_dsn() is None
    assert support.memory_dsn() is None
    assert reads == [], 'the DSN reader ran while the gate was closed'


def test_a_private_fallback_file_is_not_opened_without_the_switch(monkeypatch, tmp_path):
    """The fallback file exists, holds a real-looking DSN, and stays shut.

    The positive control is inside this test: the same file, read through the
    same function, does yield its value. That is what makes the closed-gate
    assertion evidence rather than a tautology.
    """
    private = tmp_path / '.agentguard-private'
    private.mkdir()
    (private / 'memory-dsn.env').write_text(
        'AGENTGUARD_MEMORY_DSN=%s\nAGENTGUARD_CHECKPOINT_DSN=%s\n'
        % (FAKE_MEMORY, FAKE_CHECKPOINT), encoding='utf-8')
    monkeypatch.setattr(support, 'REPOSITORY_ROOT', tmp_path)
    monkeypatch.delenv('AGENTGUARD_CHECKPOINT_DSN', raising=False)
    monkeypatch.delenv(PRIVATE_ENV, raising=False)

    # Positive control first: the file is really there and really readable.
    assert support._private_dsn('AGENTGUARD_CHECKPOINT_DSN') == FAKE_CHECKPOINT

    opened = []
    real_read_text = pathlib.Path.read_text

    def watched_read_text(self, *args, **kwargs):
        opened.append(str(self))
        return real_read_text(self, *args, **kwargs)

    monkeypatch.setattr(pathlib.Path, 'read_text', watched_read_text)
    monkeypatch.setattr(sys, 'argv', without_switches(sys.argv))

    assert support.checkpoint_dsn() is None
    assert support.memory_dsn() is None
    assert [path for path in opened if '.agentguard-private' in path] == [], \
        'the private fallback file was opened while the gate was closed'


def test_the_component_checks_name_the_switch_instead_of_a_missing_credential(monkeypatch):
    """``--agentguard-components`` on its own is not a database authorization."""
    monkeypatch.setattr(sys, 'argv', with_switch(sys.argv, COMPONENTS_SWITCH))
    for component in ('memory_dsn', 'postgres'):
        with pytest.raises(pytest.fail.Exception) as caught:
            support.require_component(component)
        assert '--agentguard-allow-postgres' in str(caught.value), component


def test_a_node_that_needs_the_database_stops_as_not_run_by_default(monkeypatch):
    """The node-level gate: a reason naming the switch, not a silent pass."""
    monkeypatch.setattr(sys, 'argv', without_switches(sys.argv))
    with pytest.raises(pytest.skip.Exception) as caught:
        support.require_postgres()
    assert '--agentguard-allow-postgres' in str(caught.value)


# --------------------------------------------------------------------------- #
# The other half of the same hazard: loading the pinned weights by accident
# --------------------------------------------------------------------------- #

def test_the_embedding_provider_refuses_without_the_components_switch(monkeypatch):
    monkeypatch.setattr(sys, 'argv', without_switches(sys.argv))
    module = 'agentguard.core.embedding_provider'
    already_imported = module in sys.modules
    with pytest.raises(RuntimeError) as caught:
        support.embedding_provider()
    assert '--agentguard-components' in str(caught.value)
    assert (module in sys.modules) == already_imported, \
        'the weights were imported before the switch was consulted'


# --------------------------------------------------------------------------- #
# Positive control: only the flagged run can show the switch works
# --------------------------------------------------------------------------- #

def test_the_switch_opens_the_gate_and_only_then_is_the_credential_read(monkeypatch):
    """Skipped by default; the flagged run is what makes this pass.

    The value it reads is the fake one this test put in the environment, so the
    control proves the gate opened without touching the private file and without
    building a client.
    """
    if not support.postgres_allowed():
        pytest.skip('positive control for the flagged run: needs '
                    '--agentguard-allow-postgres')
    monkeypatch.setenv('AGENTGUARD_CHECKPOINT_DSN', FAKE_CHECKPOINT)
    monkeypatch.setenv(PRIVATE_ENV, FAKE_MEMORY)
    assert support.checkpoint_dsn() == FAKE_CHECKPOINT
    assert support.memory_dsn() == FAKE_MEMORY
    assert support.require_postgres() is True


# --------------------------------------------------------------------------- #
# Task 3 (doc 64): the driver side of the same gate
# --------------------------------------------------------------------------- #
#
# The cases above stop at the credential. The two below follow the path one step
# further, into ``deepagents_sessions.open_checkpoint_saver`` -- the only place a
# ``PostgresSaver`` is built -- and assert on *calls observed*, not on behaviour
# inferred: a recording stand-in for the driver module counts every import-time
# use, and a fail-fast ``socket.connect`` makes any real connection attempt fail
# the test immediately rather than reaching a network.

class _RecordingDriver:
    """Stand-in for ``langgraph.checkpoint.postgres`` that records instead of connecting."""

    def __init__(self, calls):
        self.calls = calls
        self.module = types.ModuleType('langgraph.checkpoint.postgres')
        self.module.PostgresSaver = type('PostgresSaver', (), {
            'from_conn_string': staticmethod(self._from_conn_string)})

    @contextlib.contextmanager
    def _from_conn_string(self, dsn):
        self.calls.append(('from_conn_string', dsn))
        saver = _RecordingSaver(self.calls)
        try:
            yield saver
        finally:
            saver.closed = True

    def install(self, monkeypatch):
        monkeypatch.setitem(sys.modules, 'langgraph.checkpoint.postgres', self.module)


class _RecordingSaver:
    """The saver object handed to the caller; every method here just records."""

    def __init__(self, calls):
        self.calls = calls
        self.closed = False

    def setup(self):
        self.calls.append(('setup', None))

    def list(self, config, limit=None):
        self.calls.append(('list', config['configurable']['thread_id']))
        return iter(())


def fail_fast_connect(calls):
    """Any real connection attempt fails the test instead of reaching a socket."""

    def connect(self, address, *args, **kwargs):
        calls.append(('connect', address))
        raise AssertionError('a real socket connection was attempted to %r' % (address,))

    return connect


def recording_driver(monkeypatch, calls):
    driver = _RecordingDriver(calls)
    driver.install(monkeypatch)
    monkeypatch.setattr(socket.socket, 'connect', fail_fast_connect(calls))
    return driver


def record_checkpoint_backend(root, backend):
    """Re-record which saver the stopped run actually used.

    ``auto`` resume is routed by the saver the stopped process *recorded*, not
    by whichever credentials the resuming environment happens to hold: a
    memory-backed run replays, an unidentified saver refuses, and only a state
    that recorded a PostgreSQL saver -- or one written before the fact was
    recorded at all -- consults the DSN. The two nodes at the bottom of this
    file are about that DSN-consuming path itself, so each hands the session the
    state it is about: the legacy state, which still selects by environment, and
    the persistent state, whose store cannot then be reached.

    The rewrite goes through the store's own API, so the head chain, the
    sequence and the content-addressed state all still hold: what a later
    process is handed is a state it could really have been given, not a file
    edited behind the store. ``None`` drops the fact, which is how a state
    written before saver identity was recorded reads.
    """
    from test_full_sdk_resume import session_directory

    store = sessions.SessionStore(session_directory(root))
    head = store.read()
    document = dict(store.state_document(head))
    if backend is None:
        document.pop('checkpoint_backend', None)
    else:
        document['checkpoint_backend'] = backend
    return store.write(state_sha256=store.put_state(document),
                       phase=head['phase'], ticket=head['ticket'], pending=head['pending'],
                       trace_path=head['trace_path'], trace_head=head['trace_head'],
                       note=head['note'])


def test_the_default_checkpoint_path_refuses_before_the_driver_is_reached(monkeypatch, tmp_path):
    """Gate closed: no DSN reaches the child, and the refusal needs no driver.

    Two mechanisms, both observed rather than assumed. First the gate: a config
    names the variable and a value is sitting in the environment, and the gated
    getter the suite uses to hand a child its DSN still returns nothing, so
    ``stop_a_run`` passes no ``checkpoint_dsn`` and the child's environment has
    none. Then the refusal itself: with no DSN in the environment,
    ``open_checkpoint_saver`` stops before the driver is imported, so zero
    driver calls and zero socket connections are observed. The private fallback
    file is pointed at a temporary root so no real credential store is in reach.
    """
    monkeypatch.setattr(sys, 'argv', without_switches(sys.argv))
    monkeypatch.setattr(support, 'REPOSITORY_ROOT', tmp_path)
    monkeypatch.setenv(CHECKPOINT_ENV, UNREACHABLE_FAKE_DSN)
    calls = []
    recording_driver(monkeypatch, calls)

    # The gate keeps the credential out of the child environment.
    assert support.postgres_allowed() is False
    assert support.checkpoint_dsn() is None
    child_dsn = support.checkpoint_dsn()
    assert ({} if child_dsn is None else {'checkpoint_dsn': child_dsn}) == {}, \
        'a closed gate handed the child a DSN'

    # And with no DSN the saver refuses, naming the variable, without a driver.
    monkeypatch.delenv(CHECKPOINT_ENV, raising=False)
    with pytest.raises(sessions.SessionStateError) as caught:
        with sessions.open_checkpoint_saver(CHECKPOINT_CONFIG):
            pytest.fail('a checkpoint saver was yielded with no DSN in the environment')
    assert CHECKPOINT_ENV in str(caught.value)
    assert calls == [], 'the driver was reached while the gate was closed'


def test_the_switch_opens_the_checkpoint_path_against_a_recording_driver(monkeypatch, tmp_path):
    """Gate open, in this process only: one driver call, one connection, none real.

    The switch is put on ``sys.argv`` inside the test rather than on the pytest
    command line, the DSN is the unreachable fake above, and the driver module
    itself is replaced by a recorder. What is asserted is the count: the driver
    is entered exactly once, with exactly the fake DSN, ``setup`` runs once and
    the caller reaches the store through the same accessor a real saver would be
    used through -- while no socket connection is attempted at all.
    """
    monkeypatch.setattr(sys, 'argv', with_switch(sys.argv, POSTGRES_SWITCH))
    monkeypatch.setattr(support, 'REPOSITORY_ROOT', tmp_path)
    monkeypatch.setenv(CHECKPOINT_ENV, UNREACHABLE_FAKE_DSN)
    calls = []
    recording_driver(monkeypatch, calls)

    assert support.postgres_allowed() is True
    assert support.checkpoint_dsn() == UNREACHABLE_FAKE_DSN
    # The fail-fast guard is proved live before its silence is relied on: a
    # connection attempted right here fails the test, so "no connect recorded"
    # below is an observation rather than a blind spot.
    with pytest.raises(AssertionError):
        with socket.socket() as probe:
            probe.connect(('127.0.0.1', 1))
    calls.clear()

    with sessions.open_checkpoint_saver(CHECKPOINT_CONFIG) as saver:
        assert saver is not None
        assert sessions.checkpoint_holds(saver, 'f9-thread') is False

    assert [name for name, _ in calls] == ['from_conn_string', 'setup', 'list'], calls
    assert [value for _, value in calls if value is not None] == [UNREACHABLE_FAKE_DSN, 'f9-thread']
    assert [value for name, value in calls if name == 'connect'] == []


# --------------------------------------------------------------------------- #
# Task 11 (doc 64) item 1: the credential's *value* stays out of what a run writes
# --------------------------------------------------------------------------- #
#
# What a frozen configuration carries is the *name* of the environment variable a
# credential lives in, never the credential. That is the design and nothing in
# the suite checked it. The cases above follow the value as far as the driver and
# prove the default path never reaches one; they do not prove the value stops
# there. A DSN that reached a plan, a session document, a journal or an exception
# message would be a credential written to disk by a run that connected to
# nothing -- the leak that costs most, because it is durable.
#
# So both cases below put a *distinctive* value into the environment and then
# read everything the run wrote back. The scanner is proved live inside each case
# by finding the variable's **name** in those same files: a scan that came back
# empty because it opened nothing would otherwise be indistinguishable from one
# that came back empty because there was nothing to find.
#
# The third case is item 3 of the same task: the old read path stays explicitly
# ``checkpointer=None``, and adding persistence must not change that silently.
# It is here because it needs the recorder for the same reason the driver cases
# do -- "the store was not used" is a call that never happened.

MARKER_CHECKPOINT = 'postgresql://marker:do-not-write-this-8f21@marker.invalid:1/cp'
MARKER_MEMORY = 'postgresql://marker:do-not-write-this-8f21@marker.invalid:1/mem'


def _occurrences(root, needle) -> list:
    """The files under ``root`` whose own bytes contain ``needle``."""
    found = []
    for path in sorted(pathlib.Path(root).rglob('*')):
        if not path.is_file():
            continue
        with contextlib.suppress(OSError):
            if needle.encode('utf-8') in path.read_bytes():
                found.append(path.relative_to(root).as_posix())
    return found


def _session_command():
    """The session CLI as a module, loaded the way the resume harness loads it."""
    root = pathlib.Path(support.REPOSITORY_ROOT)
    for entry in (str(root), str(resource_path(root, 'scripts')), str(resource_path(root, 'tests'))):
        if entry not in sys.path:
            sys.path.insert(0, entry)
    spec = importlib.util.spec_from_file_location(
        'v5_agent_session_under_test', resource_path(root, 'scripts', 'agent_session.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_a_frozen_plan_carries_the_variable_name_and_not_the_credential(monkeypatch, tmp_path):
    """A plan may name where a DSN lives; it may not hold one.

    ``prepare`` validates the host document, and a validated document is what the
    plan embeds. The credential is in the environment at the time -- both of the
    variables the shipped example names -- so a resolver that inlined the value
    into the resolved configuration would put it in ``plan.json`` and
    ``resolved-config.json``. The scanner finding the *name* in those same files
    is what makes its silence about the value a reading.
    """
    from scripts.agent_framework import main as framework_main

    host = support.isolated_host_example(
        tmp_path, resource_path(support.REPOSITORY_ROOT, 'data/v5_agent_host.example.json'))
    monkeypatch.setenv(CHECKPOINT_ENV, MARKER_CHECKPOINT)
    monkeypatch.setenv(PRIVATE_ENV, MARKER_MEMORY)
    out = tmp_path / 'plan'

    code = framework_main([
        'prepare', '--config', str(host),
        '--models', str(resource_path(support.REPOSITORY_ROOT, 'data/v5_agent_models.scripted.example.json')),
        '--task', str(resource_path(support.REPOSITORY_ROOT, 'data/v5_agent_task.example.json')),
        '--execution-kind', 'scripted', '--output', str(out)])
    assert code == 0

    # The name is there -- twice, once per variable the example names -- so the
    # plan does record where the credentials come from.
    assert _occurrences(out, CHECKPOINT_ENV), (
        'the scanner read nothing: the plan does not seem to carry the variable name')
    assert _occurrences(out, PRIVATE_ENV), _occurrences(out, PRIVATE_ENV)
    # The values are not, in any file, under any name.
    assert _occurrences(out, MARKER_CHECKPOINT) == []
    assert _occurrences(out, MARKER_MEMORY) == []

    plan = json.loads((out / 'plan.json').read_text(encoding='utf-8'))
    assert plan['host_config']['checkpoint']['dsn_env'] == CHECKPOINT_ENV, (
        'the plan stopped naming the variable, so the absence of the value above '
        'would no longer be about a resolved credential')


def test_the_session_never_writes_the_credential_it_opened_the_store_with(monkeypatch, tmp_path):
    """The one path that does consume the value hands it to the driver and nowhere else.

    The session command's checkpoint resume is the only place in the product that
    reads a DSN out of the environment, so it is the only place the value could
    escape from. The driver is a recorder, so the value reaching it is observable
    exactly once; the refusal that follows -- the recorder's store holds no
    checkpoint for this run -- is the run's own words about the store, and the
    value is in neither the message nor anything the command left on disk.
    """
    from test_full_sdk_resume import session_directory, stop_a_run

    report = stop_a_run(tmp_path)
    assert report['stopped'] is True, report['stderr']
    request_id = report['inspect']['request_id']

    # This run stopped on an in-memory saver, and v6.1 routes ``auto`` by the
    # saver the stopped process recorded -- so the node hands the session the
    # legacy state instead, which is the other state whose ``auto`` resume still
    # consults the DSN. What is under test below is where the credential goes on
    # that path, not the routing rule, which ``test_checkpoint_entry``
    # covers directly.
    record_checkpoint_backend(tmp_path, None)

    monkeypatch.setenv(CHECKPOINT_ENV, MARKER_CHECKPOINT)
    calls = []
    recording_driver(monkeypatch, calls)

    printed = io.StringIO()
    with contextlib.redirect_stdout(printed):
        code = _session_command().main([
            'resume', '--session', str(session_directory(tmp_path)),
            '--request-id', request_id, '--checkpointer', 'auto'])
    output = printed.getvalue()

    # Where it was supposed to go: the driver, once, and no socket anywhere.
    assert [value for name, value in calls if name == 'from_conn_string'] == [MARKER_CHECKPOINT], calls
    assert [value for name, value in calls if name == 'connect'] == []

    # And nowhere else. The command refused, and neither its output nor what it
    # wrote carries the value.
    assert code != 0
    payload = json.loads(output[output.find('{'):])
    assert payload['ok'] is False, payload
    # *Why* it refused, named -- this is Task 11's error-matrix row for a store
    # that does not hold this run's thread, and it is the recorder's empty
    # ``list`` that produces it: the probe asked the store about this thread and
    # the store had nothing, so the graph was not re-entered. Asserting only a
    # nonzero exit would also pass for a connection failure, a missing
    # credential, or a bad command line.
    assert 'holds no checkpoint' in (payload.get('error') or ''), payload
    assert MARKER_CHECKPOINT not in output
    assert MARKER_CHECKPOINT not in str(payload)

    # The scanner reads this tree -- the variable's name is in the session
    # document it wrote -- and the value is in none of it.
    assert _occurrences(tmp_path, CHECKPOINT_ENV), (
        'the scanner read nothing: the session document does not carry the name')
    assert _occurrences(tmp_path, MARKER_CHECKPOINT) == []


def test_an_explicit_replay_still_does_not_reach_a_store_that_is_in_reach(monkeypatch, tmp_path):
    """The legacy continuation keeps its meaning now that persistence exists.

    Doc 64 Task 11 item 3: the old read path stays explicitly ``checkpointer=None``
    and the new persistence must not change its semantics behind its back. The
    question is answered where it is sharpest -- the credential *is* in the
    environment and the driver *is* a recorder -- so "it did not use the store" is
    a call that is absent from ``calls``, not merely a file that was not written.
    A command that had quietly upgraded the caller's request into a store
    re-entry would leave ``from_conn_string`` in that list.
    """
    from test_full_sdk_resume import session_directory, stop_a_run

    report = stop_a_run(tmp_path)
    assert report['stopped'] is True, report['stderr']
    request_id = report['inspect']['request_id']
    binding = report['inspect']['binding_sha256']

    monkeypatch.setenv(CHECKPOINT_ENV, MARKER_CHECKPOINT)
    calls = []
    recording_driver(monkeypatch, calls)

    # The credential is in reach, and the gate that reads it is open: the
    # refusal below has to be the caller's request rather than a missing DSN.
    monkeypatch.setattr(sys, 'argv', with_switch(sys.argv, POSTGRES_SWITCH))
    assert support.postgres_allowed() is True
    assert support.checkpoint_dsn() == MARKER_CHECKPOINT, (
        'the credential has to be in reach for this node to be about a refusal')

    module = _session_command()
    session = str(session_directory(tmp_path))
    printed = io.StringIO()
    with contextlib.redirect_stdout(printed):
        approved = module.main(['approve', '--session', session, '--request-id',
                                request_id, '--binding-sha256', binding])
        assert approved == 0, printed.getvalue()
        calls.clear()
        printed.truncate(0)
        printed.seek(0)
        module.main(['resume', '--session', session, '--request-id', request_id,
                     '--checkpointer', 'replay'])
    output = printed.getvalue()
    payload = json.loads(output[output.find('{'):])
    from test_full_sdk_resume import resumed_or_skip
    payload = resumed_or_skip(types.SimpleNamespace(stdout=output, stderr=''), payload)

    assert calls == [], (
        'an explicitly replayed continuation reached the checkpoint driver: %r' % (calls,))
    assert payload['reentered'] == 'replay', payload


class _UnreachableDriver(_RecordingDriver):
    """The driver that cannot be reached: entering it fails, as a dead server does."""

    @contextlib.contextmanager
    def _from_conn_string(self, dsn):
        self.calls.append(('from_conn_string', dsn))
        raise ConnectionRefusedError('the server refused the connection')
        yield  # pragma: no cover - unreachable; kept so this stays a generator


def test_a_store_that_cannot_be_reached_is_not_reported_as_a_replay(monkeypatch, tmp_path):
    """A failed connection is an unavailable resource, never a silent downgrade.

    Task 11 item 2 forbids swapping in a memory stand-in and calling the run a
    persistent resume. The same hazard has a second door: a store that *was*
    chosen and then could not be reached, where falling back to the replay would
    report a continuation the caller did not get and did not ask for. The two
    outcomes differ in exactly one way that matters to a reader -- the replay
    says ``reentered``, and this must not.

    The driver fails on entry rather than on use, which is what a refused
    connection looks like from here, and the assertion is on the *absence* of the
    claim: no ``reentered`` key, a resource-unavailable exit, and the session
    left in the phase it was in. Nothing about the credential is printed -- the
    command reports the type of the failure and no more, which is the rule that
    makes a DSN safe to hold in the environment at all.
    """
    from test_full_sdk_resume import business_file, session_directory, stop_a_run

    report = stop_a_run(tmp_path)
    assert report['stopped'] is True, report['stderr']
    request_id = report['inspect']['request_id']
    binding = report['inspect']['binding_sha256']

    monkeypatch.setenv(CHECKPOINT_ENV, MARKER_CHECKPOINT)
    calls = []
    _UnreachableDriver(calls).install(monkeypatch)
    monkeypatch.setattr(socket.socket, 'connect', fail_fast_connect(calls))

    module = _session_command()
    session = str(session_directory(tmp_path))
    printed = io.StringIO()
    with contextlib.redirect_stdout(printed):
        approved = module.main(['approve', '--session', session, '--request-id',
                                request_id, '--binding-sha256', binding])
        assert approved == 0, printed.getvalue()
        calls.clear()
        printed.truncate(0)
        printed.seek(0)
        # The store the run is about to be resumed against is the one this state
        # recorded -- a persistent one -- because that is what "a store that was
        # chosen" means to the command now. ``approve`` re-commits the state from
        # the reopened run, so the fact is recorded after it rather than before.
        record_checkpoint_backend(tmp_path, 'postgres')
        code = module.main(['resume', '--session', session, '--request-id', request_id,
                            '--checkpointer', 'auto'])
    output = printed.getvalue()
    payload = json.loads(output[output.find('{'):])

    # The durable path really was the one taken, so this is not a node about a
    # store that was never consulted.
    assert [value for name, value in calls if name == 'from_conn_string'] == [MARKER_CHECKPOINT], calls
    assert code == 3, output
    assert payload['ok'] is False, payload
    assert payload['refused'] is False, payload
    assert payload['error_type'] == 'ConnectionRefusedError', payload
    assert 'reentered' not in payload, (
        'a resume whose store could not be reached reported a %r continuation'
        % payload.get('reentered'))
    assert MARKER_CHECKPOINT not in output
    # And nothing ran: the operation is still waiting on the confirmation the
    # store was going to carry, in the phase the approval left it in.
    assert business_file(tmp_path, 'report.txt') == b''
    inspected = io.StringIO()
    with contextlib.redirect_stdout(inspected):
        assert module.main(['inspect', '--session', session]) == 0
    head = json.loads(inspected.getvalue()[inspected.getvalue().find('{'):])
    assert head['phase'] == 'confirmed', head
