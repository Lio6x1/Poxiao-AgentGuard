"""The isolated-probe database source: one origin, validated before any connect.

Why this module exists
----------------------
The ordinary test-support path resolves a DSN from an environment variable and,
when that variable is absent, from ``.agentguard-private/memory-dsn.env``
(``tests/full_test_support.py``). That fallback is fine for a machine whose
private file points where the operator intends. It is *not* fine for a
one-off integration run whose whole point is "touch this round's container and
nothing else", because the gate that authorizes a connection
(``--agentguard-allow-postgres``) asks whether a database may be reached, never
*which* one -- so a stale private file silently redirects the run.

Probe mode removes the choice instead of policing it. When the explicit probe
switch is on (``--agentguard-probe-isolation``, or ``AGENTGUARD_PROBE_ISOLATION=1``
for children that are not pytest):

* the only source is ``AGENTGUARD_PROBE_DSN``;
* missing, empty, whitespace-only, malformed, or a DSN naming anything other
  than this round's host/port/database/user is **refused before a connection**;
* the host-private file is not a fallback *and is not read*;
* the container the DSN names must prove, by read-only and answer-limited
  ``docker inspect`` calls, that it is the container this round created.

The switch is deliberately not "is ``AGENTGUARD_PROBE_DSN`` set?". A variable
being exported is a fact about the environment; it does not record a decision,
and it would put the fallback back within reach of any shell that happened to
carry one.

Credential discipline
---------------------
The DSN is a credential. Nothing in this module puts it -- or the password
inside it -- into a refusal message, an exception argument, a log line, a
``docker`` command line, or a returned diagnostic dict. Refusals name the
*failing part* (``the password component is missing``), never the value. Where
a reason has to quote an external tool, it quotes that tool's own stderr, which
is about container *names*, not credentials.
"""
from __future__ import annotations

import json
import os
import re
import subprocess
from collections.abc import Mapping, Sequence

from agentguard.infrastructure import component_gate as component_gate

#: The one and only credential source probe mode will read.
PROBE_DSN_ENV = 'AGENTGUARD_PROBE_DSN'

#: The container ID ``docker run -d`` returned when this round created it.
PROBE_CONTAINER_ID_ENV = 'AGENTGUARD_PROBE_CONTAINER_ID'

#: Fixed by the round's template; a mismatch is a refusal, not a warning.
PROBE_CONTAINER_NAME = 'agentguard-pg-probe'
PROBE_HOST = '127.0.0.1'
PROBE_PORT = 55432
PROBE_CONTAINER_PORT = '5432/tcp'
PROBE_DATABASE = 'agentguard_probe'
PROBE_USER = 'agprobe'
PROBE_LABEL_KEY = 'agentguard.core.probe'
PROBE_LABEL_VALUE = 'pg-20261015'

#: ``postgresql://user:password@host:port/database`` -- nothing else, and no
#: query string or fragment, so there is no second way to redirect the target.
_DSN_SHAPE = re.compile(
    r'^(?P<scheme>[A-Za-z][A-Za-z0-9+.\-]*)://'
    r'(?P<user>[^:/@]+):(?P<password>[^@/]*)@'
    r'(?P<host>[^:/@\[\]]+):(?P<port>[0-9]{1,5})/'
    r'(?P<database>[^/?\s]+)$'
)

#: Every ``docker inspect`` template this module is allowed to run, and what it
#: is for. Nothing here can reach ``Config.Env``, which is where the container's
#: PostgreSQL password lives -- that is the point of the allow-list.
ALLOWED_INSPECT_TEMPLATES = {
    '{{.Id}}': 'identity',
    '{{.State.Running}}': 'liveness',
    '{{json .Config.Labels}}': 'round label',
    '{{json .HostConfig.PortBindings}}': 'loopback port mapping',
}

#: A refusal that happened *before* anything was connected. Callers may let this
#: fail a node outright: it is not a skip, and it is not a fallback.
REFUSED_EXIT = 'refused-before-connect'


class ProbeIsolationRefused(RuntimeError):
    """Raised instead of connecting. The message never contains the DSN."""


def probe_mode() -> bool:
    """True when this run explicitly selected the isolated-probe source."""
    return component_gate.probe_isolation_enabled()


def require_probe_mode() -> None:
    """Refuse unless probe mode is on -- this round's database entry points.

    Called by :func:`tests.full_test_support.require_probe_postgres` so a
    probe run cannot silently degrade into the ordinary source. Refusing is the
    point: degrading is the failure this exists to prevent.
    """
    if not probe_mode():
        raise ProbeIsolationRefused(
            '%s: %s' % (REFUSED_EXIT, component_gate.probe_isolation_refusal()))


def child_environment() -> dict:
    """The variables a probe child must inherit to be held to the same rule.

    Only the switch and the container ID are propagated. The DSN is propagated
    by the caller, which is the code that already holds the validated value; it
    is not re-read here so there is exactly one place that resolves it.
    """
    inherited = {
        component_gate.PROBE_ISOLATION_ENV: '1',
        PROBE_CONTAINER_ID_ENV: os.environ.get(PROBE_CONTAINER_ID_ENV, ''),
    }
    return {name: value for name, value in inherited.items() if value}


def resolve_probe_dsn(environ=None) -> str:
    """Return this round's DSN, or refuse. There is no third outcome.

    Every refusal happens here, which is before any client is constructed, so
    "the value was rejected" and "no connection was attempted" are the same
    event rather than two claims that have to be reconciled.
    """
    environ = os.environ if environ is None else environ
    raw = environ.get(PROBE_DSN_ENV)
    if raw is None:
        raise ProbeIsolationRefused(
            '%s: %s is not set. Probe mode has no second source and '
            'does not fall back to the host-private credential file.'
            % (REFUSED_EXIT, PROBE_DSN_ENV))
    if not raw.strip():
        raise ProbeIsolationRefused(
            '%s: %s is set but empty or whitespace only. Probe mode '
            'has no second source and does not fall back to the host-private '
            'credential file.' % (REFUSED_EXIT, PROBE_DSN_ENV))
    parts = _parse(raw)
    _require_target(parts)
    return raw


def _parse(raw: str) -> dict:
    """Split a DSN into its parts, refusing by name without echoing the value."""
    match = _DSN_SHAPE.match(raw.strip())
    if match is None:
        raise ProbeIsolationRefused(
            '%s: the value is not of the form '
            'postgresql://user:password@host:port/database (no query string, no '
            'fragment). The value is deliberately not repeated here.'
            % REFUSED_EXIT)
    parts = match.groupdict()
    if parts['scheme'] not in ('postgresql', 'postgres'):
        raise ProbeIsolationRefused(
            '%s: the scheme component is neither postgresql nor '
            'postgres.' % REFUSED_EXIT)
    return parts


def _require_target(parts: dict) -> None:
    """The four parts that pin the DSN to this round's container."""
    if parts['host'] != PROBE_HOST:
        raise ProbeIsolationRefused(
            '%s: the host component is not %s (the value is not '
            'repeated here).' % (REFUSED_EXIT, PROBE_HOST))
    if parts['port'] != str(PROBE_PORT):
        raise ProbeIsolationRefused(
            '%s: the port component is not %d.' % (REFUSED_EXIT, PROBE_PORT))
    if parts['database'] != PROBE_DATABASE:
        raise ProbeIsolationRefused(
            '%s: the database component is not %s.'
            % (REFUSED_EXIT, PROBE_DATABASE))
    if parts['user'] != PROBE_USER:
        raise ProbeIsolationRefused(
            '%s: the user component is not %s.'
            % (REFUSED_EXIT, PROBE_USER))


def describe_probe_target() -> dict:
    """The non-secret shape of the target, for a report or a diagnostic line."""
    return {'host': PROBE_HOST, 'port': PROBE_PORT, 'database': PROBE_DATABASE,
            'user': PROBE_USER, 'container_name': PROBE_CONTAINER_NAME,
            'container_port': PROBE_CONTAINER_PORT}


def default_inspector(template: str) -> tuple:
    """Run one allow-listed, read-only ``docker inspect --format`` call.

    Returns ``(returncode, stdout, stderr)``. Never called with a template
    outside :data:`ALLOWED_INSPECT_TEMPLATES`, and never with a name other than
    this round's container, so no other container is enumerated or read.
    """
    if template not in ALLOWED_INSPECT_TEMPLATES:
        raise ProbeIsolationRefused(
            '%s: %r is not an allow-listed inspect template; the full '
            'container document (which carries Config.Env) is never requested.'
            % (REFUSED_EXIT, template))
    try:
        completed = subprocess.run(
            ['docker', 'inspect', '--format', template, PROBE_CONTAINER_NAME],
            capture_output=True, timeout=30)
    except (OSError, subprocess.SubprocessError) as error:
        return 127, '', type(error).__name__
    return (completed.returncode,
            completed.stdout.decode('utf-8', 'replace'),
            completed.stderr.decode('utf-8', 'replace'))


def verify_probe_container(container_id: str, *, inspector=None) -> dict:
    """Prove the DSN's port belongs to *this round's* container. No connection.

    The ID that ``docker run -d`` returned is the primary key: the container is
    looked up by its fixed name and then required to *be* that ID. Existence,
    liveness, the round label and the loopback port mapping are the supporting
    facts. Any failure refuses, and a refusal never reaches a database -- a port
    held by something else is reported as a conflict, not connected to.
    """
    inspector = default_inspector if inspector is None else inspector
    if not container_id:
        raise ProbeIsolationRefused(
            '%s: %s is not set, so the container this round created '
            'cannot be identified.' % (REFUSED_EXIT, PROBE_CONTAINER_ID_ENV))

    observed_id = _inspect_value(inspector, '{{.Id}}').strip()
    if observed_id != container_id.strip():
        raise ProbeIsolationRefused(
            '%s: the container named %s is not the container this '
            'round created (the recorded ID does not match).'
            % (REFUSED_EXIT, PROBE_CONTAINER_NAME))

    running = _inspect_value(inspector, '{{.State.Running}}').strip()
    if running != 'true':
        raise ProbeIsolationRefused(
            '%s: the round container is not running.'
            % REFUSED_EXIT)

    labels = _inspect_json(inspector, '{{json .Config.Labels}}')
    if not isinstance(labels, dict) or labels.get(PROBE_LABEL_KEY) != PROBE_LABEL_VALUE:
        raise ProbeIsolationRefused(
            '%s: the round container does not carry %s=%s.'
            % (REFUSED_EXIT, PROBE_LABEL_KEY, PROBE_LABEL_VALUE))

    bindings = _inspect_json(inspector, '{{json .HostConfig.PortBindings}}')
    if not _is_loopback_binding(bindings):
        raise ProbeIsolationRefused(
            '%s: %s is not bound exactly as %s:%s -> %s. If the host '
            'port is held by something else, that is a conflict to report, and '
            'the existing service is not connected to.'
            % (REFUSED_EXIT, PROBE_CONTAINER_PORT, PROBE_HOST, PROBE_PORT,
               PROBE_CONTAINER_PORT))

    return {'container_id': observed_id, 'running': True,
            'label': '%s=%s' % (PROBE_LABEL_KEY, PROBE_LABEL_VALUE),
            'binding': '%s:%d -> %s' % (PROBE_HOST, PROBE_PORT, PROBE_CONTAINER_PORT)}


def _inspect_value(inspector, template: str) -> str:
    code, out, err = inspector(template)
    if code != 0:
        raise ProbeIsolationRefused(
            '%s: reading %s did not succeed (docker exit %s: %s).'
            % (REFUSED_EXIT, ALLOWED_INSPECT_TEMPLATES[template], code,
               _one_line(err)))
    return out


def _inspect_json(inspector, template: str):
    code, out, err = inspector(template)
    if code != 0:
        raise ProbeIsolationRefused(
            '%s: reading %s did not succeed (docker exit %s: %s).'
            % (REFUSED_EXIT, ALLOWED_INSPECT_TEMPLATES[template], code,
               _one_line(err)))
    try:
        return json.loads(out.strip() or 'null')
    except ValueError:
        raise ProbeIsolationRefused(
            '%s: %s did not return JSON.'
            % (REFUSED_EXIT, ALLOWED_INSPECT_TEMPLATES[template]))


def _one_line(text: str, limit: int = 200) -> str:
    collapsed = ' '.join((text or '').split())
    return collapsed[:limit]


def _is_loopback_binding(bindings) -> bool:
    entries = bindings.get(PROBE_CONTAINER_PORT) if isinstance(bindings, dict) else None
    if not isinstance(entries, list) or len(entries) != 1:
        return False
    entry = entries[0]
    return (isinstance(entry, dict)
            and entry.get('HostIp') == PROBE_HOST
            and str(entry.get('HostPort')) == str(PROBE_PORT))


IDENTITY_SQL = 'SELECT current_database(), current_user, inet_server_port()'

#: The aliases :data:`IDENTITY_SQL` gives its three columns, in SELECT order. The
#: query is ours, so the names are too: an alias cannot collide with another
#: expression in the list, and a ``dict_row`` result can then be read by name
#: without depending on the order a mapping happens to keep.
IDENTITY_ALIASES = ('probe_current_database', 'probe_current_user',
                    'probe_server_port')

IDENTITY_SQL = ('SELECT current_database() AS %s, current_user AS %s, '
                'inet_server_port() AS %s' % IDENTITY_ALIASES)


def _identity_values(row) -> tuple:
    """Read the three aliased columns from whichever shape the driver handed back.

    Both entry points this guard is wired into open their connection with
    ``row_factory=dict_row`` -- ``PostgresSaver.from_conn_string`` and
    ``PostgresStore.from_conn_string`` -- and ``psycopg.Cursor.__init__`` sets
    ``self._row_factory = row_factory or connection.row_factory``, so a plain
    ``connection.cursor()`` inherits it. On a real container ``fetchone()`` is
    therefore a **mapping**, while a test double is free to return a tuple.
    Reading only one of the two shapes is how a check passes in tests and cannot
    pass against the container.

    A mapping is read **by alias**, not by position: the aliases are ours, so a
    mapping whose keys are ordered differently, or whose values are right but
    whose keys are not the aliases, still gets read correctly or refused by name.
    A missing alias is a refusal that names the alias -- never a ``KeyError``
    escaping from here. A sequence is read by position, which is the SELECT
    order the aliases are declared in, and anything else is refused rather than
    guessed at.
    """
    if isinstance(row, Mapping):
        missing = [alias for alias in IDENTITY_ALIASES if alias not in row]
        if missing:
            raise ProbeIsolationRefused(
                '%s: the identity row has no %s column. The query aliases its '
                'three columns, so a row without them is not this query\'s '
                'answer.' % (REFUSED_EXIT, ', '.join(missing)))
        return tuple(row[alias] for alias in IDENTITY_ALIASES)
    if isinstance(row, Sequence) and not isinstance(row, (str, bytes, bytearray)):
        if len(row) < len(IDENTITY_ALIASES):
            raise ProbeIsolationRefused(
                '%s: the identity query returned no usable row.' % REFUSED_EXIT)
        return tuple(row[:len(IDENTITY_ALIASES)])
    raise ProbeIsolationRefused(
        '%s: the identity row is neither a mapping nor a sequence of columns.'
        % REFUSED_EXIT)


def verify_session_identity(cursor) -> dict:
    """The second layer: who we are actually talking to, before any write.

    Runs the identity query and refuses unless the database and role match the
    round's. ``inet_server_port()`` is recorded as a diagnostic only and is
    **not** asserted: the host binds 55432 to the container's 5432, so requiring
    the server to report 55432 would be wrong.

    The database and role matching is *not* treated as sufficient on its own --
    identities can be recreated elsewhere -- which is why
    :func:`verify_probe_container` runs first and both facts together are what
    make the connection attributable.

    The row is read by :func:`_identity_values`, which accepts the mapping a
    ``dict_row`` connection returns and the tuple a test double returns: the
    cursor here is the caller's, so its row factory is the library's, not this
    module's, and assuming either shape would decide whether the guard can pass
    on the legitimate path from the shape a *test* happens to use.
    """
    cursor.execute(IDENTITY_SQL)
    row = cursor.fetchone()
    if not row:
        raise ProbeIsolationRefused(
            '%s: the identity query returned no usable row.'
            % REFUSED_EXIT)
    database, user, server_port = _identity_values(row)
    if database != PROBE_DATABASE:
        raise ProbeIsolationRefused(
            '%s: the connected database is not %s. Nothing is '
            'created, migrated or written.'
            % (REFUSED_EXIT, PROBE_DATABASE))
    if user != PROBE_USER:
        raise ProbeIsolationRefused(
            '%s: the connected role is not %s. Nothing is created, '
            'migrated or written.' % (REFUSED_EXIT, PROBE_USER))
    return {'database': database, 'user': user,
            'server_port_diagnostic': server_port,
            'port_note': 'diagnostic only; the host maps %d to the container\'s 5432'
                         % PROBE_PORT}


def _identity_cursor(connection):
    """A cursor on the connection the library will actually write with.

    ``setup()`` and every write resolve through the library's own
    ``get_connection(self.conn)``, which accepts either a single
    ``psycopg.Connection`` or a ``psycopg_pool.ConnectionPool``. Every site in
    this repository passes a connection string, so ``.conn`` is a single
    connection: one cursor is that connection's, and there is no second one for
    the writes to be diverted to.

    ``pool_config`` is the one argument that changes that, and it is one line
    away in ``PostgresStore.from_conn_string``. A pool hands out a *different*
    connection per checkout, so a cursor taken from the pool would be checking a
    connection the writes do not use -- an identity check that passes while the
    write lands somewhere else. Today that would fail anyway (``ConnectionPool``
    has no ``cursor``), but by accident of the library rather than by design, and
    an accident is not a guarantee. So the pool case is refused by name, and the
    refusal says which new path has to be covered instead of implying it is.
    """
    if not hasattr(connection, 'cursor'):
        raise ProbeIsolationRefused(
            '%s: what was handed to the identity check is not a single '
            'connection (it has no cursor()), so the check and the write could be '
            'resolved to different connections. If a connection pool has been '
            'introduced here, its new-connection path has to be covered '
            'explicitly; the guard refuses rather than check a transient '
            'connection and report it as proof.' % REFUSED_EXIT)
    return connection.cursor()


def require_session_identity(connection):
    """The second layer, run on the connection the caller is about to use.

    Called with the **live** connection -- the one the saver or the store will
    run ``setup()``, its migrations and its writes on -- never with a separate
    check connection. Verifying one connection and then handing an unverified
    one to the saver would prove nothing about what actually gets written, and a
    pool that opens a new connection later would slip past a check done on an
    earlier one. :func:`_identity_cursor` is where that second case is refused
    rather than assumed away.

    Outside probe mode this is a no-op, so the ordinary product path keeps its
    exact previous behaviour and nothing is bound to Docker for the sake of a
    test. Inside probe mode a mismatch closes the connection **before it can be
    used** and raises: the caller never reaches ``setup()``, a migration, a
    ``DELETE`` or any other write.

    Returns the evidence dict, or ``None`` when probe mode is off.
    """
    if not probe_mode():
        return None
    try:
        cursor = _identity_cursor(connection)
        try:
            evidence = verify_session_identity(cursor)
        finally:
            _close_quietly(cursor)
    except BaseException:
        _close_quietly(connection)
        raise
    return evidence


def open_probe_connection(connector, *, environ=None, inspector=None,
                          container_id=None) -> tuple:
    """The whole gate, in order, ending in a connection that may be written to.

    Order is the guarantee: switch -> source -> DSN validity -> container
    identity -> *then* connect -> session identity. ``connector`` is injected so
    the ordering can be exercised without a database; the connection is only
    handed back after the session check, so a caller cannot reach
    ``saver.setup()`` or a ``DELETE`` ahead of it.

    Returns ``(connection, evidence)``. On any refusal the connection, if one
    was opened, is closed first.
    """
    require_probe_mode()
    if not component_gate.postgres_allowed():
        raise ProbeIsolationRefused(
            '%s: %s is also required.'
            % (REFUSED_EXIT, component_gate.POSTGRES_FLAG))
    dsn = resolve_probe_dsn(environ)
    evidence = verify_probe_container(
        os.environ.get(PROBE_CONTAINER_ID_ENV, '') if container_id is None else container_id,
        inspector=inspector)
    connection = connector(dsn)
    try:
        cursor = connection.cursor()
        try:
            evidence.update(verify_session_identity(cursor))
        finally:
            close = getattr(cursor, 'close', None)
            if close is not None:
                close()
    except ProbeIsolationRefused:
        _close_quietly(connection)
        raise
    return connection, evidence


def _close_quietly(connection) -> None:
    """Close without letting a teardown error replace the refusal being raised."""
    close = getattr(connection, 'close', None)
    if close is None:
        return
    try:
        close()
    except Exception:  # noqa: BLE001 - the refusal is the interesting failure
        pass
