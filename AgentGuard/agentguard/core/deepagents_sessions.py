"""F9: the session that outlives its process.

A run that stops for a person is not finished, and the process that stopped it
is gone by the time the person answers. Everything needed to continue *that*
run -- and to prove the continuation is the same run -- therefore has to be
written down before the graph stops, and revalidated before a second process
acts on it.

Three pieces do that, and the plan fixes what each one is:

* the **session state** (``export_session_state`` / ``restore_session_runtime``)
  is the host-private document a later process rebuilds the run from: the
  ledger with its original source ids, the authority chain with its uses,
  reservations and pending requests, the runtime's reviewed call history, and
  the trace it adopts by path and trusted head;
* the **execution journal** is what makes an effect happen once. LangGraph
  re-enters the node it stopped in, so the same logical tool call arrives again
  in the resuming process with nothing in memory to say it was already done.
  The journal is the answer, and both answers it can give are refusals to act:
  reuse the sealed receipt verbatim, or stop because a dispatch has no receipt;
* the **confirmation ticket** is the human decision. It is written down with the
  deadline it was issued with, never re-minted on resume, and it is invalid if
  the host, the boot or the clock it was issued under is not the one it is being
  spent under.

What this module deliberately does not do is hold a permit, a lock, or a
callback across processes: a permit does not cross a process boundary at all,
and everything here is a bounded, verifiable document that a later process
either accepts whole or refuses.
"""
from __future__ import annotations

import contextlib
import dataclasses
import hashlib
import json
import os
import platform
import subprocess
import sys
import threading
import time
import uuid
from pathlib import Path

from .authority import TICKET_LIFETIME
from .model_contract import digest_json

# The private state version. A reader that does not know this string refuses the
# document rather than reading the fields it happens to recognise.
STATE_VERSION = 'agentguard-session-state-v1'
SESSION_VERSION = 'agentguard-session-head-v1'
JOURNAL_VERSION = 'agentguard-execution-journal-v1'
CLOCK_VERSION = 'agentguard-host-clock-v2'
MAX_SAMPLE_SPAN_NS = 50_000_000
MAX_ERROR_BOUND_NS = 100_000_000

# A host confirmation lives at most this long, and the deadline is fixed when it
# is issued. Resuming never extends it: the plan's rule is that a ticket which
# expired while the run was stopped is expired. The number itself belongs to the
# authority that enforces it; this name is what the store records beside the
# deadline it writes down, so the two cannot be read as two different lifetimes.
TICKET_LIFETIME_SECONDS = float(TICKET_LIFETIME)

SESSION_DIRECTORY = 'session'
HEAD_FILE = 'session-head.json'
HEAD_PREVIOUS = 'session-head.previous.json'
STATE_DIRECTORY = 'state'
JOURNAL_FILE = 'journal.jsonl'
LOCK_FILE = 'session.lock'

# A canonical session id names the run, but it does not have to name the
# directory the platform lays the store out in. On Windows a path of 260
# characters or more cannot be opened without opt-in long-path support, and the
# durable store's deepest write is ``state/<64 hex>.json.staged`` -- the write
# R4's supplementary normal conditions failed on. When that full path would
# exceed this budget the directory under ``sessions`` is derived from the id,
# and the record beside it states the derivation, so the mapping is recomputed
# and checked rather than remembered. The budget leaves headroom for the staged
# name and the diagnostic copy written beside the head.
SESSION_PATH_BUDGET = 250
SESSION_MAP_SUFFIX = '.session.json'
SESSION_MAP_VERSION = 1
SESSION_MAP_DERIVATION = 'sha256(session_id)[:16]'


def _derived_session_name(session_id):
    return 's-' + hashlib.sha256(session_id.encode('utf-8')).hexdigest()[:16]


def _session_mapping_record(session_id, directory):
    return {'version': SESSION_MAP_VERSION, 'session_id': session_id,
            'directory': directory, 'derivation': SESSION_MAP_DERIVATION}


def _session_mapping_path(root):
    return root.parent / (root.name + SESSION_MAP_SUFFIX)


def _read_session_mapping(root):
    """The canonical id a derived directory states, verified, or ``None``.

    A directory that carries such a record is not trusted to say what session
    it holds: the stated id must derive exactly this directory name. A record
    that fails that check is refused, not overridden by the directory name.
    """
    path = _session_mapping_path(root)
    if not path.is_file():
        return None
    try:
        record = json.loads(path.read_text(encoding='utf-8'))
    except (OSError, ValueError) as error:
        raise SessionStateError('the session path record is not readable') from error
    session_id = record.get('session_id') if type(record) is dict else None
    if (type(record) is not dict or record.get('version') != SESSION_MAP_VERSION
            or record.get('directory') != root.name
            or type(session_id) is not str
            or _derived_session_name(session_id) != root.name):
        raise SessionStateError(
            'the session path record does not derive this directory')
    return session_id


def session_directory(root, *, session_id=None):
    """The physical directory one canonical session id is stored in.

    ``root`` is the directory the id would name; ``session_id`` is the id when
    the caller already knows it (the root's own name otherwise). An id whose
    deepest state path fits the budget keeps exactly that directory, so every
    existing session stays where it was. One that does not is stored under a
    digest of the id, with a record beside it that derives the name; the session
    head, checkpoints and receipts keep the canonical id unchanged.
    """
    root = Path(root)
    canonical = session_id or root.name
    probe = root / STATE_DIRECTORY / ('0' * 64 + '.json.staged')
    if len(os.path.abspath(str(probe))) <= SESSION_PATH_BUDGET:
        return root
    directory = _derived_session_name(canonical)
    physical = root.parent / directory
    record = _session_mapping_record(canonical, directory)
    path = _session_mapping_path(physical)
    if path.is_file():
        if _read_session_mapping(physical) != canonical:
            raise SessionStateError(
                'the session path record names another session')
    else:
        path.parent.mkdir(parents=True, exist_ok=True)
        staged = path.with_name(path.name + '.staged')
        with staged.open('wb') as stream:
            stream.write(_canonical(record))
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(staged, path)
    return physical

# Events the journal reads state from. They are the runtime's own trace event
# names, and the journal stores the event id beside every entry so a journal row
# and a chain record can never describe two different things.
_PROPOSAL = 'tool_proposal'
_DISPATCH = 'tool_dispatch'
_RETURNED = 'tool_return'
_UNKNOWN = 'dispatch_unknown'
_SEALING = frozenset({'file_observation', 'memory_observation', 'execution_observation',
                      'http_observation', 'git_observation', 'operation_observation',
                      'url_read_observation', 'source_observation'})

# A dispatch whose receipt never arrived: the effect may or may not have
# happened, and no later process may retry it.
_UNRESOLVED = frozenset({'dispatched'})


class SessionStateError(RuntimeError):
    """The private session state could not be verified, so nothing may resume."""


def _canonical(value) -> bytes:
    return json.dumps(value, ensure_ascii=False, sort_keys=True,
                      separators=(',', ':'), allow_nan=False).encode('utf-8')


def _digest(value) -> str:
    """The project's one canonical digest, so journal keys match trace keys."""
    return digest_json(value)


def _hex(value, field):
    if (type(value) is not str or len(value) != 64
            or any(char not in '0123456789abcdef' for char in value)):
        raise ValueError('%s requires a lowercase sha256 digest' % field)
    return value


# --------------------------------------------------------------------------- #
# The host clock and boot identity (execution-details M2)
# --------------------------------------------------------------------------- #

def _parse_windows_boot_output(stdout_bytes: bytes, stderr_bytes: bytes, returncode: int) -> str:
    """Validate and extract the boot time string from raw process outputs."""
    if returncode != 0:
        err_msg = stderr_bytes.decode('utf-8', errors='replace').strip() if stderr_bytes else ''
        detail = f': {err_msg}' if err_msg else f' (exit code {returncode})'
        raise SessionStateError(f'the host boot time could not be read{detail}')

    try:
        raw_text = stdout_bytes.decode('utf-8-sig')
    except UnicodeDecodeError as exc:
        raise SessionStateError(
            f'the host boot time query output could not be decoded as utf-8: {exc}'
        ) from exc

    value = raw_text.strip()
    if not value:
        raise SessionStateError('the host boot time query returned nothing')

    import re
    iso_pattern = r'^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$'
    if not re.match(iso_pattern, value):
        raise SessionStateError(f'the host boot time query returned an invalid timestamp: {value!r}')

    return value


def _parse_native_boot_time(raw, returned_size):
    """Read a checked Windows TimeOfDay buffer, never UTC minus uptime.

    The native layout is host-specific. Unknown size/status/order falls back
    to the independent WMI query; neither source available means refusal.
    """
    import datetime
    import struct
    if returned_size != 48 or len(raw) != 48:
        raise SessionStateError('the native boot time layout is unavailable')
    boot, current = struct.unpack_from('<qq', raw)
    if not 116444736000000000 < boot <= current:
        raise SessionStateError('the native boot time is invalid')
    try:
        value = datetime.datetime(1601, 1, 1, tzinfo=datetime.timezone.utc)
        value += datetime.timedelta(microseconds=boot // 10)
    except (OverflowError, ValueError) as error:
        raise SessionStateError('the native boot time is out of range') from error
    return value.isoformat()


def _windows_native_boot_time():
    """Bounded read-only query from System32; no process or elevated access."""
    import ctypes
    if os.name != 'nt':
        return None
    try:
        query = ctypes.WinDLL('ntdll.dll', winmode=0x800).NtQuerySystemInformation
        query.argtypes = [ctypes.c_uint32, ctypes.c_void_p, ctypes.c_uint32,
                          ctypes.POINTER(ctypes.c_uint32)]
        query.restype = ctypes.c_long
        raw = ctypes.create_string_buffer(48)
        size = ctypes.c_uint32()
        if query(3, raw, len(raw), ctypes.byref(size)) != 0:
            return None
        return _parse_native_boot_time(raw.raw, size.value)
    except (AttributeError, OSError, SessionStateError):
        return None


def _windows_boot_time():
    """``Win32_OperatingSystem.LastBootUpTime``, through a fixed query.

    The command is a literal: it carries no model string, no user text and no
    argument that could be rephrased into a different query, because the point
    of reading the boot time at all is that it is the host's own fact rather
    than something the run supplied.

    Process output is captured as raw bytes to prevent unhandled decoding
    errors in background reader threads under non-UTF-8 console environments
    or `-X utf8` modes.
    """
    native = _windows_native_boot_time()
    if native is not None:
        return native
    command = ['powershell', '-NoProfile', '-NonInteractive', '-Command',
               "$ErrorActionPreference = 'Stop'; "
               "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; "
               '(Get-CimInstance -ClassName Win32_OperatingSystem).LastBootUpTime'
               '.ToUniversalTime().ToString("o")']
    try:
        from .model_process import minimal_child_environment
        completed = subprocess.run(command, stdout=subprocess.PIPE,
                                   stderr=subprocess.PIPE, timeout=30,
                                   check=False, env=minimal_child_environment())
    except subprocess.TimeoutExpired as exc:
        raise SessionStateError('the host boot time query timed out') from exc
    except OSError as exc:
        raise SessionStateError(f'the host boot time query failed to launch: {exc}') from exc

    return _parse_windows_boot_output(completed.stdout, completed.stderr, completed.returncode)



def _posix_boot_time():
    """A boot identity from ``/proc`` where it exists, never a guess.

    ``/proc/stat`` carries the boot moment as seconds since the epoch, which is
    a fact of the running kernel; a host without it reports an unknown boot
    identity and every ticketed resume on it is refused rather than trusted.
    """
    try:
        for line in Path('/proc/stat').read_text(encoding='utf-8').splitlines():
            if line.startswith('btime '):
                return 'btime:' + line.split()[1]
    except OSError:
        pass
    raise SessionStateError('this host exposes no boot identity')


def read_host_clock_binding() -> dict:
    """What a ticket is bound to: the host, the boot, and how time is read.

    Bracketed sampling: m0 -> utc -> m1.
    The true monotonic moment corresponding to the UTC sample is bounded by [m0, m1].
    The duration of the bracket (m1 - m0) must not exceed MAX_SAMPLE_SPAN_NS.
    """
    from .model_contract import digest_json
    if os.name == 'nt':
        boot = _windows_boot_time()
    else:
        boot = _posix_boot_time()

    m_info = getattr(time, 'get_clock_info')('monotonic')
    u_info = getattr(time, 'get_clock_info')('time')

    m0 = time.monotonic_ns()
    u = time.time_ns()
    m1 = time.monotonic_ns()

    span_ns = m1 - m0
    if span_ns > MAX_SAMPLE_SPAN_NS:
        raise SessionStateError(
            'clock sampling span exceeded upper bound: %d ns > %d ns' % (span_ns, MAX_SAMPLE_SPAN_NS))

    m_res_ns = max(1, int(m_info.resolution * 1e9))
    u_res_ns = max(1, int(u_info.resolution * 1e9))
    m_ns = m0 + span_ns // 2

    binding = {
        'version': CLOCK_VERSION,
        'host': platform.node(),
        'machine': platform.machine(),
        'platform': sys.platform,
        'python': '%d.%d' % sys.version_info[:2],
        'boot': boot,
        'clock': m_info.implementation,
        'monotonic_ns': m_ns,
        'monotonic_before_ns': m0,
        'monotonic_after_ns': m1,
        'utc': u,
        'monotonic_resolution_ns': m_res_ns,
        'utc_resolution_ns': u_res_ns,
        'sample_span_ns': span_ns,
    }
    return dict(binding, binding_sha256=digest_json(binding))


def clock_binding_matches(stored, current) -> bool:
    """Whether a stored deadline can be compared with this process's clock.

    Strict identity checks (version, host, machine, platform, python, boot, clock),
    monotonic progression verification, bounded bracket sampling verification,
    and rigorous uncertainty-interval offset verification.
    """
    if type(stored) is not dict or type(current) is not dict:
        return False
    keys = ('version', 'host', 'machine', 'platform', 'python', 'boot', 'clock')
    if any(stored.get(key) != current.get(key) for key in keys):
        return False
    for row in (stored, current):
        if type(row.get('monotonic_ns')) is not int or type(row.get('utc')) is not int:
            return False

    m_stored = stored['monotonic_ns']
    m_current = current['monotonic_ns']

    # Monotonic progression check: monotonic cannot jump backward within the same boot
    m_s_before = stored.get('monotonic_before_ns', m_stored)
    m_c_after = current.get('monotonic_after_ns', m_current)
    if m_c_after < m_s_before:
        return False

    # Bracket span upper bound check
    span_s = stored.get('sample_span_ns', 0)
    span_c = current.get('sample_span_ns', 0)
    if span_s > MAX_SAMPLE_SPAN_NS or span_c > MAX_SAMPLE_SPAN_NS:
        return False

    # Offset difference check
    offset_s = stored['utc'] - m_stored
    offset_c = current['utc'] - m_current
    offset_diff = abs(offset_c - offset_s)

    m_res = max(stored.get('monotonic_resolution_ns', 0), current.get('monotonic_resolution_ns', 0), 1_000_000)
    u_res = max(stored.get('utc_resolution_ns', 0), current.get('utc_resolution_ns', 0), 1_000_000)

    # Uncertainty bound: phase error on both clocks (up to 2 * res) + sampling spans + minimal dispatch slack
    error_bound = 2 * (m_res + u_res) + span_s + span_c + 5_000_000
    error_bound = min(error_bound, MAX_ERROR_BOUND_NS)

    return offset_diff <= error_bound


# --------------------------------------------------------------------------- #
# The cross-process session lock
# --------------------------------------------------------------------------- #

class SessionLock:
    """One writer at a time across processes, on the session root.

    Reuses the idea the private memory snapshot already relies on: an exclusive
    advisory lock on a file that exists only to be locked (``msvcrt`` on
    Windows, ``flock`` elsewhere). It is not a security boundary -- a process
    that ignores it can still write -- which is why every document it protects
    is separately verified: the lock removes the race, the digests catch the
    tampering.

    Sibling children share their ancestor's journal (execution-details M2), so
    they take this same lock around the same root rather than a lock of their
    own.

    The lock is re-entrant *within a process*, and has to be. Both kinds of
    operating-system lock here are per-process: a process that takes the lock
    twice through two handles is refused by its own earlier acquisition, not
    admitted by it. The resume path holds the lock for the whole resumed run,
    and that run dispatches -- which persists state through the same store --
    so the nesting is the ordinary case rather than an accident. The outermost
    entry takes the operating-system lock and every entry nested inside it is
    admitted without one, which leaves the cross-process guarantee exactly as
    it was; two threads of one process are kept from interleaving their head
    writes by the store's own lock, which every read and write of the head
    already takes.

    What is counted here is the *process*, not the thread, and that is not a
    detail. The resumed run takes the lock on the thread that started the
    resume and dispatches on a worker thread of the SDK's tool executor, so a
    thread-scoped re-entrant mutex is not a nesting in this path at all: it
    holds the run with its dispatch already written to the trace and the
    durable ``dispatching`` record the effect ordering rule waits for never
    written -- a hang where a refusal was intended, and one that no timeout
    can end. Whether an entry is nested is therefore decided by whether this
    process already holds the operating-system lock, and the entry itself --
    not the ``SessionLock`` instance, which is made fresh for every
    ``store.lock()`` -- owns the depth, the handle and the condition the
    threads of this process wait on.
    """

    _PROCESS_LOCKS = {}
    _PROCESS_GUARD = threading.Lock()

    def __init__(self, path, *, timeout=30.0, owner=None):
        self.path = Path(path)
        self.timeout = timeout
        if owner is None:
            owner = object()
        self.owner = owner
        self._entry = None

    @classmethod
    def _process_entry(cls, key):
        with cls._PROCESS_GUARD:
            entry = cls._PROCESS_LOCKS.get(key)
            if entry is None:
                entry = {'condition': threading.Condition(), 'state': 'idle',
                         'depth': 0, 'stream': None, 'owner': None,
                         'holder_thread': None}
                cls._PROCESS_LOCKS[key] = entry
            return entry

    def __enter__(self):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        entry = self._process_entry(str(self.path.resolve()))
        deadline = time.monotonic() + self.timeout
        current_thread = threading.get_ident()
        with entry['condition']:
            while entry['state'] == 'acquiring' or (
                    entry['state'] == 'held'
                    and entry.get('holder_thread') != current_thread
                    and (entry.get('owner') is None or entry.get('owner') is not self.owner)):
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise SessionStateError(
                        'another process holds the session lock') from None
                entry['condition'].wait(min(remaining, 0.05))

            if entry['state'] == 'held':
                entry['depth'] += 1
                self._entry = entry
                return self

            entry['state'] = 'acquiring'
            try:
                entry['stream'] = self.path.open('a+b')
                while True:
                    try:
                        _take_os_lock(entry['stream'])
                        break
                    except OSError:
                        remaining = deadline - time.monotonic()
                        if remaining <= 0:
                            raise SessionStateError(
                                'another process holds the session lock') from None
                        entry['condition'].wait(min(remaining, 0.05))
            except BaseException:
                _release_entry(entry, locked=False)
                self._entry = None
                entry['state'] = 'idle'
                entry['owner'] = None
                entry['holder_thread'] = None
                entry['condition'].notify_all()
                raise
            entry['state'] = 'held'
            entry['owner'] = self.owner
            entry['holder_thread'] = current_thread
            entry['depth'] = 1
            self._entry = entry
            entry['condition'].notify_all()
        return self

    def __exit__(self, *exception):
        entry = self._entry
        if entry is None:
            return False
        self._entry = None
        with entry['condition']:
            try:
                entry['depth'] -= 1
                if entry['depth']:
                    return False
                entry['state'] = 'idle'
                entry['owner'] = None
                entry['holder_thread'] = None
                # The release follows the depth rather than the instance: the
                # outermost entry may leave before one of the entries nested
                # inside it, and the last one out is the one that owns the file.
                _release_entry(entry, locked=True)
            finally:
                entry['condition'].notify_all()
        return False


def _take_os_lock(stream) -> None:
    """Try for the exclusive lock, refusing rather than waiting for it."""
    if os.name == 'nt':
        import msvcrt
        stream.seek(0)
        msvcrt.locking(stream.fileno(), msvcrt.LK_NBLCK, 1)
    else:
        import fcntl
        fcntl.flock(stream.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)


def _release_entry(entry, *, locked) -> None:
    """Give back the operating-system lock and the handle that held it.

    Called on the ordinary way out and on the failure path, and it never
    raises: ``locked`` says whether the handle ever got the lock, a handle
    that cannot be unlocked is released by closing it either way, and the
    threads waiting on this entry have to be told the state it is in even when
    the closing itself goes wrong.
    """
    stream = entry['stream']
    entry['stream'] = None
    if stream is None:
        return
    try:
        if locked:
            if os.name == 'nt':
                import msvcrt
                stream.seek(0)
                msvcrt.locking(stream.fileno(), msvcrt.LK_UNLCK, 1)
            else:
                import fcntl
                fcntl.flock(stream.fileno(), fcntl.LOCK_UN)
    except OSError:
        pass
    finally:
        try:
            stream.close()
        except OSError:
            pass


# --------------------------------------------------------------------------- #
# The execution journal
# --------------------------------------------------------------------------- #

class ExecutionJournal:
    """What was dispatched, in one append-only, hash-chained file.

    The journal is keyed by the *logical operation*: the agent, the host tool
    and the exact arguments. That is the identity a second process can rebuild,
    because it is the same triple the runtime's own request is built from --
    whereas the SDK's tool call id, the host request id and the permit handle
    are all minted and none of them can be recomputed.

    The SDK's tool call id is recorded beside it and used when it is present: a
    graph that re-enters the node it stopped in re-presents the same call id,
    and matching on it is the strongest statement available. A journal entry
    written by a *host-driven* dispatch has no call id, which is why the file
    also carries the logical identity rather than only the call.
    """

    def __init__(self, path, *, process_id=None):
        self.path = Path(path)
        self.process = process_id or uuid.uuid4().hex
        self._lock = __import__('threading').RLock()
        # Set by the session store: what has to be durable *before* an effect is
        # performed (consumed ticket, incremented uses, dispatch intent).
        self.before_effect = None

    # -- reading --------------------------------------------------------------- #

    def rows(self) -> tuple:
        """Every complete entry, with the chain re-checked as it is read.

        A partial final line is not repaired and not skipped: an interrupted
        append means the journal cannot say whether the effect it was about to
        record happened, so the whole file is refused and the session stops
        rather than resuming on a truncated history.
        """
        if not self.path.is_file():
            return ()
        payload = self.path.read_bytes()
        if payload and not payload.endswith(b'\n'):
            raise SessionStateError('the execution journal ends in a partial entry')
        rows, previous = [], '0' * 64
        for line in payload.splitlines():
            try:
                row = json.loads(line)
            except ValueError as error:
                raise SessionStateError('the execution journal is not readable JSON') from error
            if type(row) is not dict or row.get('version') != JOURNAL_VERSION:
                raise SessionStateError('the execution journal carries a foreign entry')
            digest = row.get('head')
            unsigned = {key: value for key, value in row.items() if key != 'head'}
            if (row.get('previous_head') != previous or row.get('seq') != len(rows) + 1
                    or digest != _digest(unsigned)):
                raise SessionStateError('the execution journal chain does not verify')
            rows.append(row)
            previous = digest
        return tuple(rows)

    def _project_attempts(self) -> dict:
        """Project chronological rows into structured attempt lifecycles keyed by request_id."""
        attempts = {}
        for row in self.rows():
            request_id = row.get('request_id')
            if not request_id:
                continue
            att = attempts.get(request_id)
            if att is None:
                att = {
                    'request_id': request_id,
                    'identity': list(row.get('identity') or ()),
                    'call': row.get('call'),
                    'sources': set(row.get('sources') or ()),
                    'dispatched': False,
                    'returned': False,
                    'observed': False,
                    'sealed': False,
                    'outcome': None,
                    'processes': set(),
                    'unknown': False,
                }
                attempts[request_id] = att

            if row.get('process'):
                att['processes'].add(row['process'])
            if row.get('identity') and not att['identity']:
                att['identity'] = list(row['identity'])
            if row.get('call') and (not att['call'] or row.get('kind') == 'outcome'):
                att['call'] = row['call']
            if row.get('sources'):
                att['sources'].update(row['sources'])

            kind = row.get('kind')
            state = row.get('state')

            if kind == _DISPATCH or state == 'dispatched':
                att['dispatched'] = True
                att['returned'] = False
                att['observed'] = False
                att['sealed'] = False
            elif kind == _RETURNED:
                att['returned'] = True
            elif kind in _SEALING:
                att['observed'] = True
                if att['dispatched'] and att['returned']:
                    att['sealed'] = True
            elif kind == _UNKNOWN or state == 'unknown':
                att['unknown'] = True
            elif kind == 'outcome':
                outcome_data = row.get('outcome')
                if isinstance(outcome_data, dict):
                    att['outcome'] = outcome_data
                    if outcome_data.get('state') == 'unknown':
                        att['unknown'] = True
                if state == 'sealed':
                    att['sealed'] = True
                elif state == 'unknown':
                    att['unknown'] = True
                if row.get('sources'):
                    att['sources'].update(row['sources'])
        return attempts

    def reusable(self, identity, *, call=None, sources=()):
        """The sealed result of this exact operation, if another process has one.

        Three conditions, each of which is load-bearing:

        * the entry was written by a **different process** -- this process's own
          repeated calls are already refused by the session's claim set, and
          reusing an in-process entry here would turn a re-execution into a
          silent no-op;
        * the operation identity matches exactly (and the SDK call id when both
          sides have one), so "the same operation" is the same agent, tool and
          canonical arguments;
        * the entry is **sealed**, meaning the effect was performed *and*
          independently observed through the host's own handles. A ``returned``
          entry without its observation is not a receipt, and the plan's word
          for what may be reused is exactly this one.

        The entry's own sources must also still be carried by this run: a
        receipt made on inputs the resumed run does not have is not evidence
        about this run's data. A resumed run that carries *more* -- which is the
        ordinary case, because the effect it just performed registers the
        content it returned -- still qualifies, since its inputs are a superset
        of the ones the receipt was made on.
        """
        if type(sources) not in {tuple, list}:
            raise ValueError('reuse requires the run\'s carried source set')
        carried = set(sources)
        target_identity = list(identity)
        attempts = self._project_attempts()

        # Rule 1: Fail closed if ANY attempt for this identity is unresolved
        for att in attempts.values():
            if att['identity'] != target_identity:
                continue
            if self.process in att['processes'] and len(att['processes']) == 1:
                continue
            if att['unknown'] or (att['dispatched'] and not att['sealed']):
                return None

        # Rule 2: Find a matching sealed attempt from another process
        found = None
        for att in attempts.values():
            if att['identity'] != target_identity:
                continue
            if not att['sealed'] or att['outcome'] is None:
                continue
            if self.process in att['processes'] and len(att['processes']) == 1:
                continue
            if call is not None and att.get('call') not in (None, call):
                continue
            att_sources = att['sources']
            if not att_sources <= carried:
                continue
            found = att
            break

        return None if found is None else found.get('outcome')

    def require_no_unresolved(self, identity, *, call=None):
        """Refuse to dispatch when another process dispatched this and no receipt came back.

        This is the fail-closed half of the same question ``reusable`` answers.
        A second process cannot know whether an unacknowledged dispatch reached
        the filesystem, the network or a child, so the only honest answer is to
        stop and keep the unknown; retrying is the one thing the plan forbids
        outright.
        """
        target_identity = list(identity)
        attempts = self._project_attempts()
        for att in attempts.values():
            if att['identity'] != target_identity:
                continue
            if self.process in att['processes'] and len(att['processes']) == 1:
                continue
            if att['unknown'] or (att['dispatched'] and not att['sealed']):
                raise SessionStateError(
                    'an earlier process dispatched this operation without a receipt; '
                    'its effect is unknown and must not be repeated')

    # -- writing --------------------------------------------------------------- #

    def _append(self, row) -> dict:
        with self._lock:
            rows = self.rows()
            entry = dict(row, version=JOURNAL_VERSION, seq=len(rows) + 1,
                         previous_head='0' * 64 if not rows else rows[-1]['head'],
                         process=self.process, monotonic=time.monotonic(),
                         utc=time.time_ns())
            entry['head'] = _digest(entry)
            line = _canonical(entry) + b'\n'
            self.path.parent.mkdir(parents=True, exist_ok=True)
            with self.path.open('ab') as stream:
                stream.write(line)
                stream.flush()
                os.fsync(stream.fileno())
            return entry

    def observe(self, kind, event_id, values, *, agent_id) -> None:
        """The runtime's trace events, as journal state transitions.

        The runtime calls this for every event it writes, so the journal and the
        chain are two readings of one run. Only the events that describe an
        operation's progress become entries; a registration or a task contract
        is not a dispatch and does not belong in a file whose whole purpose is
        to answer "was this effect performed".
        """
        if kind in {_PROPOSAL, _DISPATCH, _RETURNED, _UNKNOWN}:
            if kind == _DISPATCH:
                before = self.before_effect
                if before is not None:
                    # Before the effect, and before this entry is written: the
                    # consumed ticket and the incremented use count are what a
                    # later process must not undo, so they are persisted while a
                    # failure can still mean "nothing was dispatched".
                    before(values)
            state = {_PROPOSAL: 'proposed', _DISPATCH: 'dispatched',
                     _RETURNED: 'returned', _UNKNOWN: 'unknown'}[kind]
            identity = self._identity(values, agent_id)
            self._append({'kind': kind, 'state': state, 'event_id': event_id,
                          'request_id': values.get('request_id'), 'identity': identity,
                          'call': values.get('call'),
                          'sources': list(values.get('source_ids') or ()),
                          'outcome': None})
            return
        if kind in _SEALING:
            request_id = values.get('request_id')
            has_dispatch = any(row for row in self.rows()
                               if row.get('kind') == _DISPATCH and row.get('request_id') == request_id)
            has_return = any(row for row in self.rows()
                             if row.get('kind') == _RETURNED and row.get('request_id') == request_id)
            sealed = has_dispatch and has_return
            call = values.get('call')
            sources = list(values.get('source_ids') or ())
            identity = self._identity(values, agent_id)
            if not identity or call is None or not sources:
                for row in self.rows():
                    if row.get('request_id') == request_id:
                        if not identity and row.get('identity'):
                            identity = list(row['identity'])
                        if call is None and row.get('call'):
                            call = row['call']
                        if not sources and row.get('sources'):
                            sources = list(row['sources'])
            self._append({'kind': kind, 'state': 'sealed' if sealed else 'observed',
                          'event_id': event_id, 'request_id': request_id,
                          'identity': identity, 'call': call,
                          'sources': sources, 'outcome': None})
            return

    def record_outcome(self, identity, *, call, request_id, outcome, sources=None) -> None:
        """The exact outcome one dispatch reported, kept for a later reuse.

        The *outcome*, not a summary: what a resumed run rebuilds from this is
        the tool result the SDK already saw, so a receipt that had been reduced
        to its decision would make the model's second reading of it different
        from its first.
        """
        rows = self.rows()
        if sources is None:
            for row in rows:
                if row.get('request_id') == request_id and row.get('sources'):
                    sources = list(row['sources'])
                    break
        if sources is None:
            sources = []
        else:
            sources = list(sources)
        sealed = any(row['state'] == 'sealed' and row.get('request_id') == request_id
                     for row in rows)
        outcome_state = outcome.get('state') if isinstance(outcome, dict) else None
        if outcome_state == 'unknown':
            state = 'unknown'
        elif outcome_state in {'ask', 'block'}:
            state = 'returned'
        elif sealed or (outcome_state == 'allow' and sealed):
            state = 'sealed'
        else:
            state = 'returned'
        self._append({'kind': 'outcome', 'state': state,
                      'event_id': outcome.get('event_id') if isinstance(outcome, dict) else None,
                      'request_id': request_id, 'identity': list(identity),
                      'call': call, 'sources': sources, 'outcome': _frozen(outcome)})

    def _identity(self, values, agent_id):
        """The operation this event belongs to, in the identity vocabulary.

        The arguments digest is taken from the event's own canonical arguments
        rather than from a caller's copy, so the journal's idea of "the same
        operation" is the one the host actually dispatched -- the same triple
        (agent, tool, canonical arguments) the session builds its claim from.

        Not every event in an operation's life carries those arguments: the
        return and the unknown-outcome event name the request and nothing else.
        For those the identity is the one already recorded for the same request,
        read back out of the journal, so every row of one operation agrees about
        which operation it was instead of the later rows carrying nothing.
        """
        arguments = values.get('arguments')
        if type(arguments) is dict:
            return [agent_id, str(values.get('tool')), _digest(arguments)]
        request_id = values.get('request_id')
        for row in self.rows():
            if row.get('request_id') == request_id and row.get('identity'):
                return list(row['identity'])
        return []


def _frozen(value):
    """The outcome as JSON data, with anything unserialisable refused."""
    try:
        return json.loads(json.dumps(value, ensure_ascii=False, sort_keys=True,
                                     separators=(',', ':'), allow_nan=False))
    except (TypeError, ValueError) as error:
        raise SessionStateError('an operation outcome is not JSON data') from error


# --------------------------------------------------------------------------- #
# The private session store
# --------------------------------------------------------------------------- #

class SessionStore:
    """The session's private directory: one head, one state area, one journal.

    The layout states the trust relationships:

    * ``session-head.json`` is the commit point. It names the trace head, the
      digest of the exported run state, the request the run is waiting for and
      the ticket that answers it -- and it carries its own monotonic sequence and
      the head of the generation before it, so a reader can tell a superseded
      file from a current one. Every write fsyncs the new content and then
      replaces the file atomically, keeping the previous generation beside it for
      diagnosis;
    * ``state/<digest>.json`` holds the exported run state, content-addressed by
      the digest the head names. A state document no head points at is not used,
      and a head whose document is missing is not used either -- a partially
      written or inconsistent pair is reported, never repaired by picking
      whichever file looks newer;
    * ``journal.jsonl`` is the effects journal, the one file here that is
      appended to rather than replaced.
    """

    def __init__(self, root, *, session_id=None):
        self.root = Path(root)
        if session_id is None:
            # A derived directory carries the id it stands for; opening that
            # directory directly (resume, CLI inspection) must still name the
            # same session, and the record is what makes that verifiable.
            session_id = _read_session_mapping(self.root)
        self.session_id = session_id or self.root.name
        self.head_path = self.root / HEAD_FILE
        self.previous_path = self.root / HEAD_PREVIOUS
        self.state_dir = self.root / STATE_DIRECTORY
        self.journal = ExecutionJournal(self.root / JOURNAL_FILE)
        self._lock = threading.RLock()

    # -- the cross-process lock ------------------------------------------------ #

    def lock(self, *, timeout=30.0, owner=None):
        self.root.mkdir(parents=True, exist_ok=True)
        if owner is None:
            owner = getattr(self, '_active_owner', None) or self
        return SessionLock(self.root / LOCK_FILE, timeout=timeout, owner=owner)

    # -- the head -------------------------------------------------------------- #

    def read(self):
        """The current head, verified, or ``None`` when there is no session yet.

        The verification is over the document's own claims: it must hash to the
        head it carries, its sequence must follow the generation before it, and
        the state it names must actually be readable here. A file that fails any
        of these is a state the host cannot vouch for, so it is refused rather
        than read leniently.
        """
        with self._lock:
            if not self.head_path.is_file():
                return None
            try:
                document = json.loads(self.head_path.read_text(encoding='utf-8'))
            except (OSError, ValueError) as error:
                raise SessionStateError('the session head is not readable') from error
            if type(document) is not dict or document.get('version') != SESSION_VERSION:
                raise SessionStateError('the session head is not this version')
            head = document.get('head')
            body = {key: value for key, value in document.items() if key != 'head'}
            if head != digest_json(body):
                raise SessionStateError('the session head does not match its own content')
            if type(document.get('sequence')) is not int or document['sequence'] < 1:
                raise SessionStateError('the session head has no monotonic sequence')
            if document.get('session_id') != self.session_id:
                raise SessionStateError('the session head belongs to another session')
            previous = self._previous()
            if previous is not None and document['sequence'] != previous['sequence'] + 1:
                raise SessionStateError('the session head skips a generation')
            if self.state_document(document) is None:
                raise SessionStateError('the session head names a state this host cannot read')
            return document

    def _previous(self):
        if not self.previous_path.is_file():
            return None
        try:
            document = json.loads(self.previous_path.read_text(encoding='utf-8'))
        except (OSError, ValueError):
            return None
        if type(document) is not dict:
            return None
        body = {key: value for key, value in document.items() if key != 'head'}
        return None if document.get('head') != digest_json(body) else document

    def write(self, **fields):
        """Commit one new generation, atomically, after its state exists.

        ``previous_head`` is the head of the generation this one supersedes,
        which is what makes the sequence and the chain the same statement.
        """
        with self._lock:
            current = self.read()
            document = dict(fields)
            document.update({
                'version': SESSION_VERSION,
                'session_id': self.session_id,
                'sequence': 1 if current is None else current['sequence'] + 1,
                'previous_head': None if current is None else current['head'],
            })
            document.setdefault('journal_head', self._journal_head())
            document['head'] = digest_json(document)
            self._replace(self.head_path, document, previous=self.previous_path)
            return document

    @staticmethod
    def _replace(path, document, *, previous):
        path.parent.mkdir(parents=True, exist_ok=True)
        staged = path.with_name(path.name + '.staged')
        with staged.open('wb') as stream:
            stream.write(_canonical(document))
            stream.flush()
            os.fsync(stream.fileno())
        if path.is_file() and previous is not None:
            previous.write_bytes(path.read_bytes())
        os.replace(staged, path)

    def _journal_head(self):
        rows = self.journal.rows()
        return None if not rows else rows[-1]['head']

    # -- the exported run state ------------------------------------------------ #

    def put_state(self, document) -> str:
        """Store one exported run state and return its digest."""
        self.state_dir.mkdir(parents=True, exist_ok=True)
        digest = digest_json(document)
        path = self.state_dir / (digest + '.json')
        if not path.is_file():
            staged = path.with_name(path.name + '.staged')
            with staged.open('wb') as stream:
                stream.write(_canonical(document))
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(staged, path)
        if _digest(json.loads(path.read_text(encoding='utf-8'))) != digest:
            raise SessionStateError('a stored session state does not match its digest')
        return digest

    def state_document(self, head):
        """The run state a head names, re-hashed before it is returned.

        ``None`` when there is none -- a head committed before its state would be
        a session a later process could start from with no run in it, which is
        exactly what the write order exists to prevent.
        """
        digest = head.get('state_sha256') if type(head) is dict else None
        if type(digest) is not str:
            return None
        path = self.state_dir / (digest + '.json')
        if not path.is_file():
            return None
        try:
            document = json.loads(path.read_text(encoding='utf-8'))
        except (OSError, ValueError) as error:
            raise SessionStateError('a stored session state is not readable') from error
        if _digest(document) != digest:
            raise SessionStateError('a stored session state does not match its digest')
        return document

    # -- the ticket ------------------------------------------------------------ #

    def ticket(self, request_id):
        """The confirmation recorded for one request, or ``None``.

        Read, never re-derived: the deadline here is the one the approving
        process fixed, and the clock binding is the one it was fixed under.
        """
        head = self.read()
        if head is None:
            return None
        stored = head.get('ticket')
        if type(stored) is not dict or stored.get('request_id') != request_id:
            return None
        return stored


# --------------------------------------------------------------------------- #
# Exporting a stopped run, and rebuilding it
# --------------------------------------------------------------------------- #

def session_state_document(runtime, *, session_id, config, directory,
                           memory_locator=None, prompt=None, algorithm=None,
                           workspace_root=None, entry_deliveries=None) -> dict:
    """The run as one private document, built the same way on every path.

    There is one builder rather than one per caller because the piece that
    matters is not any single field but that the export a stopped process writes
    and the export a *running* process writes while it dispatches are the same
    shape. A resumed process reads whichever of them the head names, and a
    second, slightly different builder is a second thing that has to be kept in
    step with the reader.
    """
    from .objects import bindings_digest
    directory = None if directory is None else Path(directory)
    document = {
        'version': STATE_VERSION,
        'session_id': session_id,
        'trace_path': str(runtime.trace_path),
        'trace_head': runtime.trace.head,
        'contract': dataclasses.asdict(runtime.authority.contract),
        'task_binding': (None if getattr(runtime, '_host_task_binding_json', None) is None
                         else json.loads(runtime._host_task_binding_json)),
        'algorithm': None if algorithm is None else dataclasses.asdict(algorithm),
        'ledger': runtime.authority.ledger.export_snapshot(),
        'authority': runtime.authority.export_state(),
        'runtime': runtime.export_resume_state(),
        'objects_sha256': None if directory is None else bindings_digest(
            directory / 'object-bindings.json'),
        'directory': None if directory is None else str(directory),
        'config': config,
        # A Host fact about the saver actually supplied, not a model claim or
        # an inference from whichever credentials a later process happens to see.
        'checkpoint_backend': getattr(runtime, '_host_checkpoint_backend', 'unknown'),
        'workspace_root': workspace_root,
        'memory_locator': memory_locator,
        'prompt': prompt,
        'pending': runtime.pending_request(),
    }
    deliveries = tuple(entry_deliveries or ())
    if deliveries and (len(deliveries) > 1 or any(d.get('external_source_ids') for d in deliveries)):
        document['entry_deliveries'] = [
            {'prompt': d.get('prompt'),
             'external_source_ids': list(d.get('external_source_ids') or ())}
            for d in deliveries
        ]
    return document


def export_session_state(runtime, *, session_id, store=None, directory=None,
                         config=None, memory_locator=None, prompt=None,
                         algorithm=None, workspace_root=None) -> dict:
    """Write this run's private state down and return the descriptor naming it.

    Called while the run is stopped and before the graph is released, because
    what a stopped run has to hand over is not a checkpoint id but the run
    itself: the ledger with its original ids, the authority with its uses and its
    pending request, the runtime's reviewed calls, and the trace. The caller
    holds the session's cross-process lock.

    Returns a descriptor -- not the state -- so a later process reads the run
    from the store under the lock rather than from a document handed around the
    same conversation that produced it.
    """
    if store is None:
        if directory is None:
            raise ValueError('an export needs the session store or the run directory')
        store = SessionStore(Path(directory) / SESSION_DIRECTORY, session_id=session_id)
    document = session_state_document(runtime, session_id=session_id, config=config,
                                      directory=directory, memory_locator=memory_locator,
                                      prompt=prompt, algorithm=algorithm,
                                      workspace_root=workspace_root)
    return {'version': STATE_VERSION, 'session_id': session_id,
            'store': str(store.root), 'trace_path': document['trace_path'],
            'trace_head': document['trace_head'], 'state_sha256': store.put_state(document)}


def restore_session_runtime(descriptor, *, expected_head, gateway, algorithm):
    """Rebuild a stopped run's runtime, ready to be resumed or confirmed.

    The plan's named repair path, and the only one: everything it does is
    verified before the object it returns can dispatch anything, and a piece of
    state that cannot be validated stops the session instead of being skipped.
    """
    return restore_agent_session(descriptor, expected_head=expected_head,
                                 gateway=gateway, algorithm=algorithm).guarded.runtime


def restore_agent_session(descriptor, *, expected_head, gateway, algorithm,
                          checkpointer=None):
    """Rebuild the whole stopped session: runtime, guard and graph.

    The session is rebuilt rather than re-attached because the graph is built
    from the same components the first process built, and one of those
    components -- the guarded backend, and the middleware over it -- reaches the
    runtime. Restoring the runtime alone would leave a graph dispatching through
    a session that never verified anything.
    """
    if type(descriptor) is not dict or descriptor.get('version') != STATE_VERSION:
        raise SessionStateError('a session descriptor of this version is required')
    if type(expected_head) is not str or len(expected_head) != 64:
        raise SessionStateError('a separately trusted trace head is required')
    store = SessionStore(Path(descriptor['store']), session_id=descriptor['session_id'])
    with store.lock():
        head = store.read()
        if head is None:
            raise SessionStateError('this session has no committed head')
        if head['state_sha256'] != descriptor['state_sha256']:
            raise SessionStateError('the session moved on since this descriptor was taken')
        document = store.state_document(head)
        if document is None:
            raise SessionStateError('the session head names no readable run state')
        if document['trace_head'] != expected_head:
            raise SessionStateError('the session state was taken at another trace head')
        return _rebuild(document, head=head, store=store, gateway=gateway,
                        algorithm=algorithm, checkpointer=checkpointer,
                        directory=descriptor.get('directory'))


def _rebuild(document, *, head, store, gateway, algorithm, checkpointer, directory):
    """Reconstruct the run from a verified state document.

    The order is the one the plan fixes: the objects the first process registered
    are adopted from the run directory (never re-resolved, which would mint new
    ids), the ledger is restored from the record with its original ids, the
    authority is rebuilt through its own trusted factory on top of those two, and
    only then is a runtime constructed.
    """
    from . import deepagents_host as host
    from .objects import bindings_digest

    directory = document.get('directory') if directory is None else directory
    directory = None if directory is None else Path(directory)
    if directory is not None and document.get('objects_sha256') is not None:
        path = directory / host.SESSION_BINDINGS
        if not path.is_file() or bindings_digest(path) != document['objects_sha256']:
            raise SessionStateError(
                'the run directory no longer holds the object identities this state names')
    config = document.get('config')
    if type(config) is not dict:
        raise SessionStateError('the session state carries no host configuration')
    if document['session_id'] != head['session_id']:
        raise SessionStateError('the run state belongs to another session')
    if algorithm is None and document.get('algorithm') is not None:
        # The selection the stopped run made, restated to the composition root
        # so it can refuse a run whose configuration now resolves to a different
        # algorithm. A caller that names one explicitly overrides the document
        # and is checked against it by the same comparison.
        from .algorithm_contract import AlgorithmSpec
        algorithm = AlgorithmSpec(**document['algorithm'])
    return host.build_agent_session(
        config, gateway=gateway, directory=directory,
        memory_locator=document.get('memory_locator'),
        resume={'document': document, 'store': store, 'head': head},
        checkpointer=checkpointer, algorithm=algorithm,
        workspace_root=document.get('workspace_root'))


# --------------------------------------------------------------------------- #
# The checkpoint store a stopped run re-enters
# --------------------------------------------------------------------------- #

def checkpoint_thread_id(config, directory) -> str:
    """The thread a run's graph is checkpointed under, derived the same way twice.

    Not a stored value: it is a function of the run directory name and the host
    id, both of which the durable state already carries, so the process that
    stopped the run and the process that re-enters it agree without either one
    having to be told. The graph's own ``_config()`` derives it by the same
    function -- ``components_run_id`` -- which is what keeps this from being a
    second naming of the same thread.
    """
    from . import deepagents_host as host
    return host.components_run_id(directory, config)


def _require_isolated_probe_target(opened) -> None:
    """No-op unless this run declared itself an isolated probe.

    Ordinary runs return here immediately, so the product keeps no dependency on
    Docker and none on the test tree: the shared check is imported lazily, after
    the switch has been read, and a normal process never reaches the import.

    What it adds under the switch is the difference between "a connection could
    be opened" and "the connection the saver is about to run ``setup()`` and its
    writes on is the one attributed to this round's container". Without it a
    probe run could write into whatever database happens to hold the port.

    The *opened object* is what is passed, and ``.conn`` is read here rather than
    at the call site. ``saver.conn`` in an argument list is evaluated before this
    function is entered, so writing it there would make every ordinary run touch
    an attribute of one particular driver -- binding the product to that driver
    for the sake of a test that is not even running.
    """
    if os.environ.get('AGENTGUARD_PROBE_ISOLATION', '').strip() != '1':
        return
    from agentguard.infrastructure.probe_isolation import require_session_identity
    require_session_identity(opened.conn)


def checkpoint_backend(checkpointer):
    """Name supported saver identities without opening a connection."""
    if checkpointer is None:
        return 'none'
    from langgraph.checkpoint.memory import InMemorySaver
    if isinstance(checkpointer, InMemorySaver):
        return 'memory'
    from langgraph.checkpoint.postgres import PostgresSaver
    if isinstance(checkpointer, PostgresSaver):
        return 'postgres'
    return 'unknown'


@contextlib.contextmanager
def open_checkpoint_saver(config):
    """Open the run's Postgres checkpointer, from the DSN the config names.

    The DSN is a credential and is read the way every other credential in this
    project is read: from the environment variable the *validated* configuration
    names, at the moment the client is built, and never from a document, a
    message or a default. A configuration that names no variable, or an
    environment that does not hold it, is a refusal rather than an uncheckpointed
    run -- a run whose graph cannot be re-entered must not look like one that
    merely was not.
    """
    checkpoint = (config or {}).get('checkpoint')
    name = checkpoint.get('dsn_env') if type(checkpoint) is dict else None
    dsn = os.environ.get(name) if type(name) is str and name else None
    if not dsn:
        raise SessionStateError(
            'the checkpoint DSN is not in this host environment (env: %r)' % (name,))
    from langgraph.checkpoint.postgres import PostgresSaver
    with PostgresSaver.from_conn_string(dsn) as saver:
        _require_isolated_probe_target(saver)
        saver.setup()
        yield saver


def checkpoint_holds(saver, thread_id) -> bool:
    """Whether the store already holds a checkpoint for this thread.

    Asked before a checkpointed resume, because a ``Command(resume=...)`` aimed
    at a thread the store has never seen would start the graph from the entry
    point with the decision unused -- a second run dressed as a continuation.
    The answer is about *this* thread, so an unrelated thread in the same
    database cannot stand in for it.
    """
    if saver is None or type(thread_id) is not str or not thread_id:
        return False
    return next(iter(saver.list({'configurable': {'thread_id': thread_id}},
                                limit=1)), None) is not None


# --------------------------------------------------------------------------- #
# The session keeper: the four host operations over one durable session
# --------------------------------------------------------------------------- #

class SessionKeeper:
    """One durable session, and the operations a person performs on it.

    The keeper is what a CLI holds, and it holds nothing a model may reach: the
    store's path, the session id, the gateway that rebuilds the run's adapters,
    and the code that rebuilds the session. Everything it does happens under the
    session's cross-process lock and in the order the plan fixes -- verify the
    head and the state, take the decision or spend it, and only then let an
    effect run.

    ``approve``, ``reject`` and ``resume`` each run in their own process in the
    plan's three-process flow, and each of them rebuilds the run from the store
    rather than being handed anything by the process before it. That is the
    point of the store: what a person approves is the request as it was
    reviewed, not as some later process remembers it.
    """

    def __init__(self, root, *, session_id=None, gateway):
        # ``session_id=None`` means the session is named by its own directory,
        # which is the convention the state was written under. A caller that
        # names a different one is not corrected here: the store's own
        # verification refuses a head that belongs to another session. The id
        # is kept whole whatever the platform can put on one path: when the
        # store would not fit, only its physical directory is derived, and the
        # record beside that directory derives it back.
        root = Path(root)
        canonical = session_id or root.name
        self.store = SessionStore(session_directory(root, session_id=canonical),
                                  session_id=canonical)
        self.session_id = self.store.session_id
        self.gateway = gateway
        self._live_session = None
        self._live_graph = None
        self._live_checkpointer = None

    # -- attaching to a live run ----------------------------------------------- #

    def attach(self, session, *, prompt=None) -> dict:
        """Make one live session durable before it is allowed to run.

        The journal is attached here, before the caller gets the session back,
        so every dispatch of this run is journalled from its first event rather
        than from the moment somebody remembered to switch it on.
        """
        session.check_task_binding()
        if prompt is not None:
            session._check_prompt(prompt)
        if session.components.checkpointer is None:
            # A run that cannot be stopped cannot stop *for a person*: the
            # interrupt the middleware raises needs a checkpoint to save the
            # graph into. Attaching the pause hook anyway would turn the host's
            # ``ask`` into a crash, so the refusal is here, at build time.
            raise SessionStateError(
                'a durable session needs a checkpointer to stop and resume in')
        if prompt is not None:
            session.prompt = prompt
        runtime = session.guarded.runtime
        runtime.journal = self.store.journal
        self.store.journal.before_effect = self._before_effect(session)
        session.guarded.attach_pause(self._pause(session))
        session.session_keeper = self
        self._live_session = session
        self._live_graph = session.graph
        self._live_checkpointer = session.components.checkpointer
        return self._locked_record(session, phase='running')

    @contextlib.contextmanager
    def _transaction(self):
        token = object()
        prev = getattr(self, '_active_owner', None)
        self._active_owner = token
        try:
            yield token
        finally:
            self._active_owner = prev

    def _locked_record(self, session, *, phase, ticket=None, note=None) -> dict:
        owner = getattr(self, '_active_owner', None) or self.store
        with self.store.lock(owner=owner):
            return self.record(session, phase=phase, ticket=ticket, note=note)

    def record(self, session, *, phase, ticket=None, note=None) -> dict:
        """Commit the run's state and the head that names it.

        The state is written before the head, always: a head naming a state that
        does not exist would be a session a later process could start from with
        nothing in it. The caller holds the session's cross-process lock --
        except on the two paths that are called from inside the run itself,
        which take it here.
        """
        runtime = session.guarded.runtime
        document = session_state_document(
            runtime, session_id=self.session_id, config=session.host_config,
            directory=session.directory, memory_locator=session.memory_locator,
            prompt=session.prompt, algorithm=session.algorithm,
            workspace_root=session.workspace_root,
            entry_deliveries=getattr(session, 'entry_deliveries', ()))
        digest = self.store.put_state(document)
        return self.store.write(phase=phase, state_sha256=digest,
                               trace_path=document['trace_path'],
                               trace_head=document['trace_head'],
                               pending=document['pending'], ticket=ticket, note=note)

    def _pause(self, session):
        """What happens when this run reaches a decision only a person may make.

        The run is written down first and the payload returned second, so the
        graph is never stopped by an interrupt whose state no later process can
        read. What the payload carries is what the *person* needs -- which
        request, about which tool, for which reasons -- and never the
        confirmation, which is not created until somebody actually approves.
        """
        def handler(sdk_call_id, asked, tool_call):
            head = self._locked_record(session, phase='awaiting-confirmation')
            return {'session_id': self.session_id,
                    'request_id': asked['request_id'],
                    'tool': tool_call.get('name'),
                    'reasons': list(asked.get('reasons') or ()),
                    'phase': head['phase'], 'head': head['head'],
                    'next': 'approve or reject with scripts/agent_session.py, then resume'}
        return handler

    def _before_effect(self, session):
        """The plan's ordering rule, made into the only path an effect can take.

        A dispatch reaches this through the journal, after the authority has
        reserved the request -- so the spent ticket, the incremented use count
        and the new state of the request are all durable *before* the effect is
        performed. A crash during the effect therefore cannot be read afterwards
        as "the approval is still unused".

        The write is then read back off the disk rather than trusted because it
        returned. ``SessionStore.write`` fsyncs and replaces atomically, but the
        one state the ordering rule exists to forbid is an effect performed on a
        session whose spent use lives only in this process's memory, so the last
        thing before the effect is a second reading of the file.
        """
        def handler(values):
            self._locked_record(session, phase='dispatching')
            self._prove_dispatch_is_durable(session)
        return handler

    def _prove_dispatch_is_durable(self, session):
        """Read the private head back and require it to agree with the live run.

        Two facts, both about the file: the head says this session is
        dispatching, and the accounting it names -- every chain level's spent
        uses and reserved request ids -- is the accounting the live authority
        holds. A head behind the run would let a crash during the effect be read
        afterwards as "nothing was spent"; a head the run has moved past is a
        write that did not land. Either is a refusal before the effect, not a
        warning after it.
        """
        head = self.store.read()
        document = None if head is None else self.store.state_document(head)
        if document is None or head.get('phase') != 'dispatching':
            raise SessionStateError(
                'the dispatch intent is not durably recorded; no effect may be performed')
        stored = _authority_accounting(document.get('authority'))
        live = _authority_accounting(session.guarded.runtime.authority.export_state())
        if stored is None or stored != live:
            raise SessionStateError(
                'the durable authorisation accounting differs from the run; '
                'no effect may be performed')

    # -- reading --------------------------------------------------------------- #

    def inspect(self) -> dict:
        """What a person needs in order to decide, and nothing that decides it.

        Every field is read from the durable state rather than recomputed here:
        the arguments are the canonical ones the request was reviewed with, the
        binding is the digest the authority itself computed for it, the decision
        is the one the host recorded, and the task is the frozen contract this
        run was built under. Nothing in this answer is a secret -- the ticket is
        summarised, never handed out -- and nothing in it is a decision: reading
        a session is not answering it.
        """
        head = self.store.read()
        if head is None:
            raise SessionStateError('this session has not started')
        document = self.store.state_document(head)
        pending = head.get('pending')
        ticket = head.get('ticket')
        if not pending and head['phase'] == 'rejected':
            # A refusal is the reason the head has no row here: it makes the
            # request permanently invalid, and the authority's own record goes
            # with it. What was refused is still a fact about this session, so
            # it is read from where the run itself wrote it down rather than
            # reported as nothing.
            pending = _restored_pending(document)
        contract = document.get('contract') or {}
        row = _pending_row(document, pending)
        uncertainty = None
        if pending:
            for level in (document.get('authority') or {}).get('chain') or []:
                for entry in level.get('uncertain_receipts') or []:
                    if entry.get('request_id') == pending['request_id']:
                        value = entry.get('receipt') or {}
                        uncertainty = {
                            'policy': value.get('policy_version'),
                            # One initial review plus the one focused re-review.
                            'attempts': 2,
                            'focus_used': True,
                            'action_alignment': value.get('action_alignment'),
                            'action_risk': value.get('action_risk'),
                            'first_event_id': value.get('first_event_id'),
                            'second_event_id': value.get('second_event_id'),
                        }
        return {
            'session_id': self.session_id, 'phase': head['phase'],
            'head': head['head'], 'sequence': head['sequence'],
            'trace_head': head['trace_head'], 'journal_head': head.get('journal_head'),
            'task': {'task_id': contract.get('task_id'), 'version': contract.get('version'),
                     'goal': contract.get('goal'), 'purpose': contract.get('purpose'),
                     'agent_id': contract.get('agent_id')},
            'request_id': None if not pending else pending['request_id'],
            'tool': None if not pending else pending['tool'],
            'arguments': None if not pending else json.loads(pending['arguments_json']),
            'source_ids': None if not pending else list(pending['source_ids']),
            'decision': None if row is None else row.get('decision'),
            'uncertainty': uncertainty,
            'binding': None if row is None else row.get('binding'),
            'binding_sha256': None if row is None else row.get('binding'),
            'note': head.get('note'),
            'confirmed': None if not ticket else {
                'request_id': ticket['request_id'], 'consumed': bool(ticket.get('consumed')),
                'issued_utc': ticket['issued_utc'], 'expires_utc': ticket['expires_utc'],
                'expires_monotonic': ticket['expires_monotonic'],
                'clock_sha256': ticket['clock']['binding_sha256']},
        }

    # -- the three processes --------------------------------------------------- #

    def continue_live(self, session, *, request_id, binding_sha256, decision,
                      decision_source='human', reason=''):
        """Answer this live run's exact ASK and return its next RunRecord.

        The worker retains its gateway, checkpoint, tree budget and resource
        owners. Only the Keeper can bind an answer to the persisted proposal;
        no restored process or replacement execution lab is constructed here.
        """
        from .api_capacity import capacity_scope
        if decision not in {'approve', 'reject'}:
            raise ValueError('a live ASK accepts only approve or reject')
        if decision_source not in {'human', 'test-policy', 'test-simulation'}:
            raise ValueError('a live ASK needs an explicit host decision source')
        if decision_source == 'test-policy' and decision != 'reject':
            raise PermissionError('a test policy cannot approve an operation')
        if type(reason) is not str or len(reason) > 2048:
            raise ValueError('a bounded host decision reason is required')
        reason = reason or ('default test-policy refusal' if decision_source == 'test-policy'
                            else 'test simulation answered ' + decision if decision_source == 'test-simulation'
                            else 'the person answered ' + decision)
        if (session is not self._live_session or getattr(session, 'session_keeper', None) is not self
                or session.gateway is not self.gateway or session.closed
                or session.graph is not self._live_graph
                or session.components.checkpointer is not self._live_checkpointer):
            raise SessionStateError('the original open live session is required')
        with capacity_scope(session._capacity_profile), self._transaction() as tx:
            with self.store.lock(owner=tx):
                guarded, runtime = session.guarded, session.guarded.runtime
                # Release these thread locks before graph.invoke: the SDK's
                # guarded tool executor may run on another thread. The Keeper
                # transaction remains held through the whole continuation.
                with guarded.serialised(), runtime._lock:
                    head, document, _ = self._awaiting(request_id, binding_sha256=binding_sha256)
                    session.check_resume_input(None)
                    runtime._require_resolved_effects()
                    if (session.components.run_id != self.session_id
                            or runtime.journal is not self.store.journal
                            or runtime.journal.before_effect is None):
                        raise SessionStateError('the live run has another session or journal binding')
                    current = session_state_document(runtime,
                        session_id=self.session_id, config=session.host_config,
                        directory=session.directory, memory_locator=session.memory_locator,
                        prompt=session.prompt, algorithm=session.algorithm,
                        workspace_root=session.workspace_root,
                        entry_deliveries=getattr(session, 'entry_deliveries', ()))
                    if (digest_json(current) != head['state_sha256']
                            or current['trace_head'] != head['trace_head']
                            or head.get('journal_head') != self.store._journal_head()):
                        raise SessionStateError('the live run moved since its ASK was recorded')
                    from .audit import verify_trace
                    verify_trace(runtime.trace_path, expected_head=head['trace_head'])
                    pending = runtime.pending_request()
                    if (pending is None or pending != document.get('pending')
                            or pending['request_id'] != request_id):
                        raise SessionStateError('the live run has no single matching ASK')
                    if not checkpoint_holds(self._live_checkpointer, self.session_id):
                        raise SessionStateError('the live ASK has no original checkpoint')
                    # LangGraph normalises a root invoke's namespace to "".
                    # State reads instead treat a nonempty namespace as a
                    # subgraph address, so the component display name is not
                    # the root checkpoint address. Keep the original thread.
                    state_config = session._config()
                    state_config['configurable'] = dict(state_config['configurable'],
                                                        checkpoint_ns='')
                    snapshot = session.graph.get_state(state_config)
                    interrupts = [item for task in snapshot.tasks for item in task.interrupts]
                    live_interrupts = (session.state or {}).get('__interrupt__') or ()
                    if (len(interrupts) != 1 or len(live_interrupts) != 1
                            or interrupts[0].id != live_interrupts[0].id):
                        raise SessionStateError('the live checkpoint is not the one interrupted ASK')
                    payload = interrupts[0].value
                    if (type(payload) is not dict or payload.get('request_id') != request_id
                            or payload.get('session_id') != self.session_id
                            or payload.get('head') != head['head']):
                        raise SessionStateError('the checkpoint answers another request or head')
                    reentry = guarded.check_live_ask(request_id)
                    ticket = None
                    try:
                        if decision == 'approve':
                            clock = read_host_clock_binding()
                            token = runtime.authority.approve(request_id)
                            issued = runtime.authority._clock()
                            expires = runtime.authority._tickets[token][1]
                            ticket = dict(version='agentguard-confirmation-ticket-v1',
                                request_id=request_id, token=token,
                                issued_monotonic=issued, expires_monotonic=expires,
                                issued_utc=clock['utc'], expires_utc=clock['utc'] + int(
                                    round((expires - issued) * 1e9)), clock=clock, consumed=False)
                            answer = dict(request_id=request_id, ticket=token)
                            runtime.arm_resume_approval(answer,decision_source=decision_source)
                        else:
                            runtime.authority.invalidate_request(request_id)
                            answer = dict(request_id=request_id, reason=reason)
                            runtime.arm_resume_rejection(answer, decision_source=decision_source)
                        runtime._event('ask_resolution', parents=(pending['event_id'],),
                            request_id=request_id, binding_sha256=binding_sha256,
                            decision=decision, decision_source=decision_source, reason=reason)
                        self.record(session, phase='confirmed' if ticket else 'rejected',
                                    ticket=ticket, note=reason)
                        self.record(session, phase='resuming', ticket=ticket, note=reason)
                        guarded.begin_live_ask(request_id, reentry, answer=answer)
                    except BaseException:
                        runtime.authority.invalidate_request(request_id)
                        guarded.fence('live ASK answer could not be made durable')
                        raise
                try:
                    if decision == 'approve':
                        outcome = session.resume(answer, from_checkpoint=True)
                    else:
                        outcome = session.resume_rejection(answer, from_checkpoint=True)
                    guarded.finish_live_ask()
                    if outcome.state == 'stopped' and runtime.pending_request() is not None:
                        # The pause callback already wrote the head carried by
                        # this new checkpoint. Do not supersede that anchor.
                        current_head = self.store.read()
                        if current_head['phase'] != 'awaiting-confirmation':
                            raise SessionStateError('the next ASK lacks its durable pause')
                    else:
                        spent = None if ticket is None else dict(ticket, consumed=True)
                        self.record(session, phase='resumed', ticket=spent, note=reason)
                    return outcome
                except BaseException:
                    guarded.fence('live ASK continuation failed')
                    raise
                finally:
                    # Never lend this one-entry allowance to a later graph run.
                    guarded._live_reentry = None

    def approve(self, request_id, *, binding_sha256) -> dict:
        """Confirm one request once, keeping the deadline it was issued with.

        The ticket is not created here in the sense that matters: the authority
        mints it, and this method only writes down the deadline the authority
        gave it, beside the host and boot it was issued on. Nothing about the
        deadline is computed here, which is what keeps a resume from extending
        it -- there is no second computation to disagree with the first.

        ``binding_sha256`` is the digest ``inspect`` showed the person. It is
        required and compared against the request the session is *currently*
        waiting for, because a confirmation is a decision about one exact
        proposal: approving whatever happens to be pending when the command runs
        would let a proposal the person never saw be the one that got confirmed.
        """
        clock = read_host_clock_binding()
        with self._transaction() as tx:
            with self.store.lock(owner=tx):
                head, document, _ = self._awaiting(request_id, binding_sha256=binding_sha256)
                session = self._reopen(head, document)
                try:
                    authority = session.guarded.runtime.authority
                    token = authority.approve(request_id)
                    issued = authority._clock()
                    expires = authority._tickets[token][1]
                    ticket = {'version': 'agentguard-confirmation-ticket-v1',
                              'request_id': request_id, 'token': token,
                              'issued_monotonic': issued, 'expires_monotonic': expires,
                              'issued_utc': clock['utc'],
                              'expires_utc': clock['utc'] + int(
                                  round((expires - issued) * 1e9)),
                              'clock': clock, 'consumed': False}
                    record = self.record(session, phase='confirmed', ticket=ticket)
                finally:
                    session.close()
                return {'session_id': self.session_id, 'request_id': request_id,
                        'expires_monotonic': expires, 'head': record['head'],
                        'note': 'the confirmation is spent by the resume process, not this one'}

    def reject(self, request_id, *, binding_sha256, reason) -> dict:
        """Answer "no" without ending the run.

        The request is made permanently invalid rather than merely unanswered:
        an old ticket must not be able to revive it, while a *different* legal
        action may still be proposed afterwards. What is refused is this
        operation, not the task.

        The binding digest is required here for the same reason it is required
        to approve: a person answers one exact proposal, and both answers carry
        that decision's identity rather than the id of whatever is pending.
        """
        if type(reason) is not str or not reason:
            raise ValueError('a rejection reason is required')
        with self._transaction() as tx:
            with self.store.lock(owner=tx):
                head, document, _ = self._awaiting(request_id, binding_sha256=binding_sha256)
                session = self._reopen(head, document)
                try:
                    session.guarded.runtime.authority.invalidate_request(request_id)
                    record = self.record(session, phase='rejected', note=reason)
                finally:
                    session.close()
                return {'session_id': self.session_id, 'request_id': request_id,
                        'head': record['head']}

    def resume(self, *, request_id=None, checkpointer=None, prompt=None,
               from_checkpoint=None) -> dict:
        """Continue the stopped run, spending the confirmation exactly once.

        None of this order may be rearranged: take the lock, verify the head and
        the state, verify the clock binding and the *original* deadline, put the
        ticket back unchanged, arm it for this one request, write that down, and
        only then let the graph run. Everything the resumed run achieves is
        achieved through the ordinary guarded path -- nothing here performs an
        operation itself -- so the effect cannot bypass the review, the permit
        or the journal.

        A caller that names the request it is resuming must be naming the one
        the stored confirmation answers; the ticket is never chosen for the
        caller, and nothing here re-issues one.

        The other answer to the same stop is a *refusal*, and it is continued
        the same way and on the same order of steps -- what differs is only what
        the run is given: a rejection authorises nothing, so there is no ticket,
        no deadline and nothing to spend, and what the run is handed is the
        answer to the request it stopped on. That is what makes a rejection an
        answer the model can act on rather than the end of the session.
        """
        if from_checkpoint is None:
            from_checkpoint = checkpointer is not None
        clock = read_host_clock_binding()
        with self._transaction() as tx:
            with self.store.lock(owner=tx):
                head = self.store.read()
                if head is None:
                    raise SessionStateError('this session has not started')
                if head['phase'] not in {'confirmed', 'dispatching', 'awaiting-confirmation',
                                         'rejected'}:
                    raise SessionStateError('this session is not in a resumable phase')
                document = self.store.state_document(head)
                if not from_checkpoint and len(document.get('entry_deliveries') or ()) > 1:
                    raise SessionStateError(
                        'non-checkpoint replay cannot reconstruct multi-turn conversation '
                        'history without a checkpointer; pending ASK is preserved for '
                        'checkpoint resume')
                if from_checkpoint and not checkpoint_holds(
                        checkpointer, checkpoint_thread_id(document.get('config') or {},
                                                           document.get('directory'))):
                    # Re-entering a thread the store has never seen would start the
                    # graph from its entry point with the decision unused -- the
                    # second run this method exists to prevent -- so the absence is a
                    # refusal and not a fallback to the replay path.
                    raise SessionStateError(
                        'the checkpoint store holds no checkpoint for this run')
                if head['phase'] == 'rejected':
                    refused = _restored_pending(document)
                    if refused is None:
                        raise SessionStateError(
                            'this session holds no single refused request to continue from')
                    if request_id is not None and request_id != refused['request_id']:
                        raise SessionStateError('that request is not the one this session refused')
                    return self._continue_run(
                        head, document,
                        {'request_id': refused['request_id'],
                         'reason': head.get('note') or 'a person refused this request'},
                        decision='rejected', checkpointer=checkpointer, prompt=prompt,
                        from_checkpoint=from_checkpoint)
                ticket = head.get('ticket')
                if not isinstance(ticket, dict) or head.get('pending') is None:
                    raise SessionStateError('this session holds no confirmation to spend')
                if request_id is not None and request_id != ticket['request_id']:
                    raise SessionStateError('that request holds no confirmation in this session')
                if not clock_binding_matches(ticket['clock'], clock):
                    raise SessionStateError(
                        'the confirmation was issued on another host, boot or clock')
                if clock['monotonic_ns'] >= ticket['expires_monotonic'] * 1e9:
                    raise SessionStateError('the original confirmation deadline has passed')
                if clock['utc'] >= ticket['expires_utc']:
                    raise SessionStateError('the original confirmation deadline has passed')
                return self._continue_run(
                    head, document,
                    {'request_id': ticket['request_id'], 'ticket': ticket['token']},
                    decision='confirmed', ticket=ticket, checkpointer=checkpointer,
                    prompt=prompt, from_checkpoint=from_checkpoint)

    def _continue_run(self, head, document, answer, *, decision, ticket=None,
                      checkpointer=None, prompt=None, from_checkpoint=True) -> dict:
        """Rebuild the run, hand it the host's answer, and write down what it did.

        One shape for both answers, because everything around them is the same:
        the run is rebuilt from its own state, the answer is armed against the
        one request it belongs to, the phase is written as ``resuming`` before
        the graph is allowed to run, and the outcome is written as ``resumed``
        afterwards. Nothing here performs an operation: everything the resumed
        run achieves it achieves through the ordinary guarded path, so the
        answer cannot bypass the review, the permit or the journal.

        The arming is the one part that is not shared, and deliberately so. A
        confirmation is put back into the authority at its *original* deadline
        -- which is what keeps a resume from extending it -- and armed against
        the request it was issued for. A rejection is armed against the request
        it answers and spends nothing.
        """
        session = self._reopen(head, document,
                               checkpointer=checkpointer if from_checkpoint else None)
        record, outcome = None, None
        try:
            session.check_resume_input(prompt, from_checkpoint=from_checkpoint)
            runtime = session.guarded.runtime
            if decision == 'confirmed':
                runtime.authority.restore_ticket(
                    answer['request_id'], answer['ticket'],
                    expires_monotonic=ticket['expires_monotonic'])
                runtime.arm_resume_approval(answer)
                spent = dict(ticket, consumed=True)
                self.record(session, phase='resuming', ticket=spent)
                outcome = session.resume(answer, prompt=prompt,
                                         from_checkpoint=from_checkpoint)
                if outcome is not None and outcome.state == 'stopped' and runtime.pending_request() is not None:
                    record = self.record(session, phase='awaiting-confirmation', ticket=None)
                else:
                    record = self.record(session, phase='resumed', ticket=spent)
            else:
                reason = answer['reason']
                runtime.arm_resume_rejection(answer)
                self.record(session, phase='resuming', note=reason)
                outcome = session.resume_rejection(answer, prompt=prompt,
                                                   from_checkpoint=from_checkpoint)
                if outcome is not None and outcome.state == 'stopped' and runtime.pending_request() is not None:
                    record = self.record(session, phase='awaiting-confirmation', ticket=None)
                else:
                    record = self.record(session, phase='resumed', note=reason)
        finally:
            session.close()
        return {'session_id': self.session_id, 'request_id': answer['request_id'],
                'answer': decision, 'head': record['head'],
                'run': None if outcome is None else {
                    'state': outcome.state, 'model_turns': outcome.model_turns,
                    'tool_calls': outcome.tool_calls,
                    'request_ids': list(outcome.request_ids),
                    'terminal_error': outcome.terminal_error}}

    def cancel(self, *, reason) -> dict:
        """End the session for good, keeping everything it already produced."""
        if type(reason) is not str or not reason:
            raise ValueError('a cancel reason is required')
        with self._transaction() as tx:
            with self.store.lock(owner=tx):
                head = self.store.read()
                if head is None:
                    raise SessionStateError('this session has not started')
                # The head names the state it was written against rather than
                # carrying a second copy of it: cancelling changes the phase and
                # releases the confirmation, and the run state itself is untouched.
                record = self.store.write(phase='cancelled', note=reason,
                                          state_sha256=head['state_sha256'],
                                          trace_path=head['trace_path'],
                                          trace_head=head['trace_head'],
                                          pending=head['pending'], ticket=None)
                return {'session_id': self.session_id, 'head': record['head']}

    # -- rebuilding ------------------------------------------------------------ #

    def _awaiting(self, request_id, *, binding_sha256):
        """The head, state and request row of the decision being answered.

        ``binding_sha256`` is what ``inspect`` displayed. Comparing it here, under
        the session's cross-process lock and against the request the store
        actually holds, is what makes "the person approved what they read" a
        property of the host rather than of the order somebody typed two
        commands in.
        """
        head = self.store.read()
        if head is None:
            raise SessionStateError('this session has not started')
        if head['phase'] != 'awaiting-confirmation' or not head.get('pending'):
            raise SessionStateError('this session is not waiting for a decision')
        if head['pending']['request_id'] != request_id:
            raise SessionStateError('that is not the request this session is waiting for')
        document = self.store.state_document(head)
        row = _pending_row(document, head['pending'])
        if row is None:
            raise SessionStateError('the stored request has no host binding to confirm')
        if type(binding_sha256) is not str or not binding_sha256:
            raise SessionStateError(
                'the binding digest shown by inspect is required to answer a request')
        if binding_sha256 != row.get('binding'):
            raise SessionStateError(
                'the request this session is waiting for is not the one that was read')
        return head, document, row

    def _reopen(self, head, document, *, checkpointer=None):
        """Rebuild the run from the state its own process wrote down."""
        descriptor = {'version': STATE_VERSION, 'session_id': self.session_id,
                      'store': str(self.store.root),
                      'trace_head': document['trace_head'],
                      'state_sha256': head['state_sha256']}
        session = restore_agent_session(
            descriptor, expected_head=document['trace_head'], gateway=self.gateway,
            algorithm=None, checkpointer=checkpointer)
        session.prompt = document.get('prompt')
        session.entry_deliveries = tuple(document.get('entry_deliveries') or ())
        session.memory_locator = document.get('memory_locator')
        session.workspace_root = document.get('workspace_root')
        session.guarded.attach_pause(self._pause(session))
        # The callback goes on the journal the *rebuilt* run dispatches through.
        # ``restore_agent_session`` builds its own store, so its journal is a
        # second ``ExecutionJournal`` over the same file: binding here on this
        # keeper's journal would install the callback on an object nothing in the
        # restored run ever reaches, and the durable "dispatching" record would
        # stop being written before an effect with no error anywhere. The file is
        # compared rather than the object, because a store that has been made to
        # share the keeper's journal is the other honest way to satisfy this and
        # both readings have to keep the run on one journal.
        journal = session.guarded.runtime.journal
        if journal is None or Path(journal.path) != Path(self.store.journal.path):
            raise SessionStateError(
                'the rebuilt run does not dispatch through this session\'s journal')
        journal.before_effect = self._before_effect(session)
        return session


def _authority_accounting(authority_state):
    """Every chain level's spent uses and reserved requests, in chain order.

    The two fields a later process must never re-derive: how many times each
    grant has already been used, and which requests are already reserved. They
    are read as a plain pair so the authority document on disk and the live
    authority can be compared without either being converted into the other's
    shape -- and ``None`` for anything that is not a whole chain document, so a
    missing or malformed record is a difference rather than an empty match.
    """
    if type(authority_state) is not dict:
        return None
    chain = authority_state.get('chain')
    if type(chain) is not list or not chain:
        return None
    levels = []
    for level in chain:
        if type(level) is not dict:
            return None
        uses, reserved = level.get('uses'), level.get('reserved_ids')
        if type(uses) is not list or type(reserved) is not list:
            return None
        levels.append((tuple(uses), tuple(sorted(reserved))))
    return tuple(levels)


def _restored_pending(document):
    """The one request this run stopped on, out of the run's own export.

    Read from the same list the resumed process adopts its pending requests
    from, so the request a person refused and the request the resumed run
    answers cannot be two different ones. ``None`` unless there is exactly one:
    a run with two open asks is not a state this host produces, and picking one
    of several would be guessing which proposal a person answered.

    This is where the request survives a *rejection* in particular. A refusal
    makes the request permanently invalid, and the authority's record of it is
    cleared by that -- which is the point of the refusal -- so the head's
    ``pending`` row and the authority's own request row are both gone by the
    time the rejection is written down.
    """
    rows = (document.get('runtime') or {}).get('pending') or []
    return rows[0] if len(rows) == 1 else None


def _pending_row(document, pending):
    """The authority's own record of the request a session is waiting on.

    Taken from the restored authority's own record rather than recomputed here:
    what the person approves and what the run later verifies then have one
    source, and cannot be two descriptions that agree today. The record lives on
    the chain level that made the request -- a child's request is its own
    level's -- so every level is searched and the ids are unique.
    """
    if not pending:
        return None
    for level in document.get('authority', {}).get('chain', ()):
        for row in level.get('requests', ()):
            if row.get('request_id') == pending['request_id']:
                return row
    return None
