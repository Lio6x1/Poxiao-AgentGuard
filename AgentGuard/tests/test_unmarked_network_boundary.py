"""Task 4 (doc 64, B6): the egress boundary of one unmarked node, scoped to it.

The node examined here is

``tests/test_api_agent_entry.py::ApiAgentEntryTests::test_http_transport_reaches_all_six_owned_main_child_grandchild_peers``

It was selected from the frozen 9c collection (``.tmp/ag-862a42ec/junit.xml``:
present, 3.216 s, no skip) and from the loopback whitelist in
``docs/history/v5/evidence/claude-phase2-20261015/09-task9-final-regression.md`` §1.5 --
not by scanning the repository. It carries neither ``real_component`` nor
``live_model``, and the module it lives in carries no ``pytestmark`` at all, so
the framework guard in ``tests/conftest.py`` (autouse, but only for ``agent_full``
tests) does not cover it. That is the gap this module closes, for this group.

Its real call chain, read from the source rather than inferred from a marker:

* subprocess -- ``MCPTransport`` launches every peer as
  ``[sys.executable, '-I', '-S', '-u', '-c', <host-owned code>, ...]``
  (``agentguard/core/transport.py:449``), and ``OwnedHTTPClient`` starts it through
  ``ProcessTree(subprocess.Popen)`` (``agentguard/core/mcp_http.py:127``).
* local service -- the child runs ``agentguard.core.mcp_http_server.main()`` and
  binds ``HTTPServer(('127.0.0.1', 0))`` (``mcp_http_server.py:112``).
* HTTP + socket -- the parent connects with
  ``http.client.HTTPConnection('127.0.0.1', self.port)`` (``mcp_http.py:172``) to
  the port the child reported in its own descriptor, after checking that the
  descriptor's ``process_id`` is that child's pid (``mcp_http.py:144-150``).
* model HTTP -- already faked: the node injects ``WireFixture`` as the client's
  ``_opener``, so no model traffic leaves the process at all.

The only real egress is therefore loopback traffic to six host-created peers.
What this module adds is not a claim about how the node *looks* but an
observation made under a guard: every outbound attempt is recorded, anything that
is not loopback is refused **before** the real call, and the ports actually
contacted are compared with the ports the node's own peers reported.

What this module deliberately does not do:

* It is not an autouse fixture, and it carries no framework marker. A global
  socket deny would break the loopback peers the suite legitimately runs
  (``tests/test_model.py``, ``tests/test_receiver.py``, ``tests/test_mcp_http.py``),
  and doc 64 forbids an OS firewall as this task's answer. The framework guard's
  own scope stays exactly what it was; ``tests/conftest.py`` is unchanged in
  behaviour. The module is unmarked on purpose: it examines the *unmarked*
  surface, and marking it ``agent_full`` would install the framework guard over
  these tests as well, which would make it impossible to attribute a refusal to
  the scoped guard this file is about.
* It does not claim the child processes are constrained. A monkeypatch belongs to
  the process that installed it -- proved below without attempting any
  connection -- so the six peers the selected node starts have no *verified*
  egress constraint from this mechanism. That item is recorded as
  NOT VERIFIED / blocked in the Task 4 report: unverifiable child egress is not
  "sealed", and nothing here says it is.

Nothing in this module opens a real file outside a temporary directory, touches
a real MCP service, or reaches any network other than loopback services this
module created and closes.
"""
from __future__ import annotations

import http.client
import json
import socket
import subprocess
import sys
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

import conftest
import test_api_agent_entry
import test_mcp_http
from agentguard.core.audit import verify_trace

REPOSITORY_ROOT = Path(__file__).resolve().parents[1]
PYTHON = sys.executable

SELECTED_MODULE = 'tests/test_api_agent_entry.py'
SELECTED_METHOD = 'test_http_transport_reaches_all_six_owned_main_child_grandchild_peers'
SELECTED_NODE = SELECTED_MODULE + '::ApiAgentEntryTests::' + SELECTED_METHOD

# The local MCP contract node used as the second positive control.
MCP_CONTRACT_METHOD = 'test_both_http_response_modes_execute_exact_signed_write_and_record_real_peer'

REFUSAL = 'the scoped offline guard refused a non-loopback egress attempt'

# Synthetic, never-routable targets. ``198.51.100.0/24`` is reserved for
# documentation (RFC 5737) and ``.invalid`` is a reserved name that cannot
# resolve, so neither can become a real destination even if the guard were wrong.
# The negative case below goes further and replaces the real functions with
# fail-fast recorders, so no socket call can happen regardless of the guard.
SYNTHETIC_IP = '198.51.100.7'
SYNTHETIC_NAME = 'agentguard-scoped-probe.invalid'


class ScopedEgressGuard:
    """Loopback-only egress for one test, with every attempt recorded.

    The predicate is ``tests/conftest.py``'s own ``_is_loopback``, imported
    rather than copied: the framework guard and this one must never disagree
    about what counts as loopback, and one definition cannot drift from itself.

    Both a connection and a name resolution are refused, because a name that is
    resolved has already left the process as surely as a connection that is
    opened. A refusal happens *before* the real function is entered, so the
    caller sees an :class:`OSError` with :data:`REFUSAL` in it rather than a
    socket-layer error, and the attempt is in ``attempts`` with ``False``.
    """

    def __init__(self):
        self.attempts = []
        self.real_connect = socket.socket.connect
        self.real_getaddrinfo = socket.getaddrinfo

    def connect(self, sock, address, *args, **kwargs):
        if not conftest._is_loopback(address):
            self.attempts.append(('connect', address, False))
            raise OSError('%s: %r' % (REFUSAL, (address,)))
        self.attempts.append(('connect', address, True))
        return self.real_connect(sock, address, *args, **kwargs)

    def getaddrinfo(self, host, port, *args, **kwargs):
        if not conftest._is_loopback((host, port)):
            self.attempts.append(('getaddrinfo', (host, port), False))
            raise OSError('%s: %r' % (REFUSAL, (host, port)))
        self.attempts.append(('getaddrinfo', (host, port), True))
        return self.real_getaddrinfo(host, port, *args, **kwargs)

    def install(self, monkeypatch):
        """Install both guards, as functions rather than bound methods.

        On ``socket.socket`` the installed object is looked up on the class, so
        it must be a plain function taking the socket first: a bound method
        stored there does not re-bind and the socket would arrive as the
        address. On the module, a callable is called directly. The two closures
        are also what a child process is asked to name below, so their names are
        part of the evidence and are left as declared.
        """
        def guarded_connect(sock, address, *args, **kwargs):
            return self.connect(sock, address, *args, **kwargs)

        def guarded_getaddrinfo(host, port, *args, **kwargs):
            return self.getaddrinfo(host, port, *args, **kwargs)

        monkeypatch.setattr(socket.socket, 'connect', guarded_connect, raising=True)
        monkeypatch.setattr(socket, 'getaddrinfo', guarded_getaddrinfo, raising=True)
        return self

    @property
    def refused(self):
        return [row for row in self.attempts if not row[2]]

    @property
    def allowed(self):
        return [row for row in self.attempts if row[2]]

    def ports(self, kind):
        """The ports of every *allowed* attempt of one kind."""
        return {address[1] for name, address, allowed in self.allowed if name == kind}

    def hosts(self):
        return {address[0] for _, address, _ in self.allowed}


def pytest_child(argv, timeout=120):
    """One bounded pytest child process for the collection evidence below."""
    return subprocess.run(
        [PYTHON, '-B', '-X', 'utf8', '-m', 'pytest', '-p', 'no:cacheprovider',
         '-q', '--collect-only', *argv],
        cwd=str(REPOSITORY_ROOT), capture_output=True, text=True,
        encoding='utf-8', timeout=timeout)


def run_node_body(case_class, method):
    """Run one node's own body in this process, exactly as pytest would.

    ``unittest.TestCase.run`` drives ``setUp``/method/``tearDown`` and then
    ``doCleanups``; calling the method directly would skip the cleanups these
    nodes rely on, so the case object is used rather than a copy of its code.

    The class is fetched through its module at the call site, never bound to a
    name in this module: pytest collects *any* ``unittest.TestCase`` subclass it
    finds in a test module's namespace, whatever the name, so an alias here
    would silently add that whole legacy class to the denominator.
    """
    case = case_class(method)
    result = unittest.TestResult()
    case.run(result)
    assert result.testsRun == 1, (case_class.__name__, method, result.testsRun)
    assert result.skipped == [], (case_class.__name__, method, result.skipped)
    assert result.wasSuccessful(), (case_class.__name__, method,
                                    [text for _, text in result.failures + result.errors])
    return result


def one(rows, kind):
    found = [row for row in rows if row['type'] == kind]
    assert len(found) == 1, (kind, len(found))
    return found[0]


# --------------------------------------------------------------------------- #
# The node is in the frozen collection and carries no component marker
# --------------------------------------------------------------------------- #

def test_the_selected_node_is_collected_and_carries_no_component_marker():
    """Both halves from the current tree, not from an earlier run's summary.

    The second half is the one that matters for scope: if this module were
    marked, the framework guard would already cover it and the per-node guard
    below would be redundant rather than a closure of a real gap.
    """
    alone = pytest_child([SELECTED_NODE])
    assert alone.returncode == 0, alone.stdout + alone.stderr
    assert SELECTED_NODE in alone.stdout
    assert '1 test collected' in alone.stdout

    marked = pytest_child(['-m', 'real_component or live_model', SELECTED_MODULE])
    # Exit 5 is pytest's "nothing was selected", which is the finding here.
    assert marked.returncode == 5, marked.stdout + marked.stderr
    assert 'no tests collected (8 deselected)' in marked.stdout


# --------------------------------------------------------------------------- #
# Negative: a synthetic non-loopback target is refused before the real call
# --------------------------------------------------------------------------- #

def test_a_synthetic_non_loopback_target_is_refused_before_any_network_call(monkeypatch):
    """The guard is not what keeps this offline -- the recorders are.

    The real ``connect``/``getaddrinfo`` are replaced by recorders that raise
    before touching the OS, and *then* the guard is installed over them. So if
    the guard ever failed to refuse first, the test would fail with the
    recorder's own AssertionError instead of reaching a network, and ``reached``
    would say so. The refusal is asserted to be an ``OSError`` carrying the
    guard's message, which a socket-layer error would not carry.
    """
    reached = []

    def recorder(kind):
        def call(*args, **kwargs):
            reached.append((kind, args, kwargs))
            raise AssertionError('the real %s was entered; the guard did not refuse first' % kind)
        return call

    monkeypatch.setattr(socket.socket, 'connect', recorder('connect'), raising=True)
    monkeypatch.setattr(socket, 'getaddrinfo', recorder('getaddrinfo'), raising=True)
    guard = ScopedEgressGuard().install(monkeypatch)

    with pytest.raises(OSError) as refused:
        with socket.socket() as probe:
            probe.connect((SYNTHETIC_IP, 443))
    assert REFUSAL in str(refused.value) and SYNTHETIC_IP in str(refused.value)

    with pytest.raises(OSError) as refused:
        socket.getaddrinfo(SYNTHETIC_NAME, 443)
    assert REFUSAL in str(refused.value) and SYNTHETIC_NAME in str(refused.value)

    assert reached == [], 'a real network call was reached'
    assert guard.refused == [('connect', (SYNTHETIC_IP, 443), False),
                             ('getaddrinfo', (SYNTHETIC_NAME, 443), False)]
    assert guard.allowed == []


# --------------------------------------------------------------------------- #
# Positive controls: the loopback services the suite legitimately uses still work
# --------------------------------------------------------------------------- #

class _FixtureHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        body = b'loopback fixture only'
        self.send_response(200)
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


def test_a_fixture_owned_loopback_service_still_answers_under_the_scoped_guard(monkeypatch):
    """What the guard must *not* refuse, with the port the fixture itself bound.

    The service is created by this test on ``('127.0.0.1', 0)`` and closed here,
    so the port contacted is verifiable against the object that owns it rather
    than inferred from the address family.
    """
    server = ThreadingHTTPServer(('127.0.0.1', 0), _FixtureHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        guard = ScopedEgressGuard().install(monkeypatch)
        connection = http.client.HTTPConnection('127.0.0.1', server.server_port, timeout=2)
        try:
            connection.request('GET', '/')
            response = connection.getresponse()
            body = response.read()
        finally:
            connection.close()
        assert (response.status, body) == (200, b'loopback fixture only')
        assert guard.refused == [], guard.refused
        assert guard.hosts() == {'127.0.0.1'}
        assert guard.ports('connect') == {server.server_port}, guard.attempts
        assert guard.ports('getaddrinfo') == {server.server_port}, guard.attempts
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)
    assert thread.is_alive() is False


def test_the_local_mcp_contract_node_still_passes_under_the_scoped_guard(monkeypatch):
    """The second positive control doc 64 names: a local MCP contract test.

    The node drives real host-owned peers over loopback HTTP; it must keep
    passing under the guard, and the guard must have seen nothing but loopback.
    Its ports are not checked against a fixture here -- this node owns its
    transports internally -- that check is in the two cases above and below.
    """
    guard = ScopedEgressGuard().install(monkeypatch)
    run_node_body(test_mcp_http.OwnedMcpHTTPTests, MCP_CONTRACT_METHOD)
    assert guard.refused == [], guard.refused
    assert guard.hosts() == {'127.0.0.1'}
    assert guard.ports('connect') == guard.ports('getaddrinfo')
    assert len(guard.ports('connect')) >= 2, guard.attempts


# --------------------------------------------------------------------------- #
# The target itself: the unmarked node, run under the guard
# --------------------------------------------------------------------------- #

def test_the_selected_unmarked_node_connects_only_to_the_peers_it_started(monkeypatch):
    """The node's own body, its own assertions, plus what the guard observed.

    The node already asserts that six distinct MCP instances were created and
    that their transport is the one requested. What is added here is the
    binding between those instances and the traffic: the ports this process
    connected to are exactly the six ports its own peers reported in their
    descriptors, and no attempt was refused, so the node's real egress is
    loopback to its own children and nothing else.
    """
    guard = ScopedEgressGuard().install(monkeypatch)
    case = test_api_agent_entry.ApiAgentEntryTests(SELECTED_METHOD)
    try:
        case.setUp()
        # The node's own body, including every assertion it makes.
        getattr(case, SELECTED_METHOD)()
        report = json.loads(case.output.read_text(encoding='utf-8'))
        record = report['run']['record']
        rows = verify_trace(record['trace_path'], expected_head=record['trace_head'])
        child_return = one(rows, 'subagent_return')
        child = verify_trace(child_return['trace_path'], expected_head=child_return['trace_head'])
        grand_return = one(child, 'subagent_return')
        grand = verify_trace(grand_return['trace_path'], expected_head=grand_return['trace_head'])
    finally:
        case.doCleanups()

    instances = [row for chain in (rows, child, grand)
                 for row in chain if row['type'] == 'mcp_instance']
    assert len(instances) == 6, len(instances)
    assert {row.get('transport') for row in instances} == {'http-sse'}
    endpoints = [row['endpoint'] for row in instances]
    assert {url.split('://', 1)[1].rsplit(':', 1)[0] for url in endpoints} == {'127.0.0.1'}
    ports = {int(url.rsplit(':', 1)[1].split('/', 1)[0]) for url in endpoints}
    assert len(ports) == 6, ports

    assert guard.refused == [], guard.refused
    assert guard.hosts() == {'127.0.0.1'}, guard.hosts()
    assert guard.ports('connect') == ports, (guard.ports('connect'), ports)
    assert guard.ports('getaddrinfo') == ports, (guard.ports('getaddrinfo'), ports)


# --------------------------------------------------------------------------- #
# The boundary this mechanism does not cross
# --------------------------------------------------------------------------- #

CHILD_PROBE = ('import socket; print(socket.socket.connect.__name__, '
               'socket.getaddrinfo.__name__)')


def test_an_in_process_guard_is_not_inherited_by_a_child_process(monkeypatch):
    """A monkeypatch belongs to the process that installed it.

    The child is asked only to *name* the functions it holds; it is not asked to
    connect anywhere, so this proves non-inheritance without an egress attempt
    to a synthetic address. The consequence is the recorded limit, not a claim:
    the six MCP peers the selected node starts are children of this process, so
    this guard does not constrain them, and Task 4 reports that item as
    NOT VERIFIED / blocked rather than as sealed.
    """
    guard = ScopedEgressGuard().install(monkeypatch)
    assert socket.socket.connect.__name__ == 'guarded_connect'
    assert socket.getaddrinfo.__name__ == 'guarded_getaddrinfo'

    child = subprocess.run([PYTHON, '-I', '-B', '-X', 'utf8', '-c', CHILD_PROBE],
                           cwd=str(REPOSITORY_ROOT), capture_output=True, text=True,
                           encoding='utf-8', timeout=60)
    assert child.returncode == 0, child.stderr
    assert child.stdout.split() == ['connect', 'getaddrinfo'], child.stdout

    # Still installed here, and nothing in this test attempted an egress.
    assert socket.socket.connect.__name__ == 'guarded_connect'
    assert guard.attempts == []
