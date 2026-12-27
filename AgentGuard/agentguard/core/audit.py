"""Bounded single-host causal trace outside all model-visible object views.

A hash chain checks integrity against a separately trusted head; it does not
authenticate a head supplied by the same attacker who can replace the log.
MCP processes must send events to the owning host, not concurrently append here.
"""
from __future__ import annotations
from .api_capacity import limit as capacity_limit, chunk_limit

import hashlib
import json
import math
import os
from pathlib import Path
import stat
import threading
import time
import uuid


_MAX_BYTES = 16 * 1024 ** 2
_MAX_EVENTS = 4096
_MAX_RECORD = 256 * 1024
_ZERO = '0' * 64
_RESERVED = {'event_id', 'sequence', 'time_ns', 'previous_hash', 'hash'}


def _canonical(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True,
                      separators=(',', ':'), allow_nan=False).encode('utf-8')


def _freeze(value):
    nodes, byte_cost = 0, 0
    pending = [(value, 0)]
    while pending:
        item, depth = pending.pop()
        nodes += 1
        if nodes > 4096 or depth > 16:
            raise ValueError('trace payload exceeds structural budget')
        if type(item) is dict:
            if nodes + len(pending) + 2 * len(item) > 4096:
                raise ValueError('trace collection exceeds budget')
            if any(type(key) is not str for key in item):
                raise ValueError('trace object keys must be strings')
            pending.extend((child, depth + 1) for child in item.values())
            pending.extend((key, depth + 1) for key in item)
        elif type(item) in {tuple, list}:
            if nodes + len(pending) + len(item) > 4096:
                raise ValueError('trace collection exceeds budget')
            pending.extend((child, depth + 1) for child in item)
        elif type(item) is str:
            if len(item) > capacity_limit('trace_record_bytes',_MAX_RECORD) - byte_cost:
                raise ValueError('trace payload exceeds byte budget')
            byte_cost += len(item.encode('utf-8'))
        elif type(item) is float:
            if not math.isfinite(item):
                raise ValueError('trace numbers must be finite')
        elif type(item) is int:
            if item.bit_length() > 64:
                raise ValueError('trace integer exceeds bounded representation')
        elif item is not None and type(item) is not bool:
            raise ValueError('trace values must be JSON data')
        if byte_cost > capacity_limit('trace_record_bytes',_MAX_RECORD):
            raise ValueError('trace payload exceeds byte budget')
    encoded = _canonical(value)
    if len(encoded) > capacity_limit('trace_record_bytes',_MAX_RECORD):
        raise ValueError('trace record exceeds byte budget')
    return json.loads(encoded)


def _event_fields(event, known):
    for field in ('type', 'agent_id'):
        value = event.get(field)
        if type(value) is not str or not value or len(value) > 128:
            raise ValueError('trace event type and host agent identity required')
    parents = event.get('parents', [])
    if (type(parents) is not list or len(parents) > 32
            or any(type(parent) is not str or parent not in known for parent in parents)
            or len(set(parents)) != len(parents)):
        raise ValueError('causal parents must be distinct earlier host events')


def _signature(info):
    if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
            or getattr(info, 'st_file_attributes', 0) & getattr(stat, 'FILE_ATTRIBUTE_REPARSE_POINT', 1024)):
        raise ValueError('trace object was replaced by a link or special object')
    return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns)


class TraceLog:
    def __init__(self, path, *, max_bytes=None, max_events=None):
        if max_bytes is None:max_bytes=capacity_limit('trace_bytes',_MAX_BYTES)
        if max_events is None:max_events=capacity_limit('trace_events',_MAX_EVENTS)
        if (type(max_bytes) is not int or not 1 <= max_bytes <= capacity_limit('trace_bytes',_MAX_BYTES)
                or type(max_events) is not int or not 1 <= max_events <= capacity_limit('trace_events',_MAX_EVENTS)):
            raise ValueError('trace budgets can only be lowered')
        self._path = Path(path).absolute()
        self._lock = threading.RLock()
        self._max_bytes, self._max_events = max_bytes, max_events
        self._known, self._head, self._bytes = set(), _ZERO, 0
        self._failed = False
        with self._path.open('xb') as stream:
            self._signature = _signature(os.fstat(stream.fileno()))

    @property
    def head(self):
        with self._lock:
            return self._head

    @classmethod
    def adopt(cls, path, *, expected_head, max_bytes=None, max_events=None) -> 'TraceLog':
        """Continue an existing chain in a later process, from its trusted head.

        F9 needs this and nothing else does: a run that stops for a human
        decision is resumed by another process, and the resumed process has to
        append to the *same* chain -- a second file would make the approved
        request and the effect that fulfils it two unrelated pieces of evidence.

        The whole stored chain is recomputed against ``expected_head`` before the
        object exists, so a file that was truncated, reordered or edited is
        refused here rather than being appended to. The ownership signature is
        taken from the opened handle, which is the same identity check
        :meth:`append` makes on every write, so nothing may swap the file
        underneath an adopted log either.
        """
        if max_bytes is None:max_bytes=capacity_limit('trace_bytes',_MAX_BYTES)
        if max_events is None:max_events=capacity_limit('trace_events',_MAX_EVENTS)
        if (type(max_bytes) is not int or not 1 <= max_bytes <= capacity_limit('trace_bytes',_MAX_BYTES)
                or type(max_events) is not int or not 1 <= max_events <= capacity_limit('trace_events',_MAX_EVENTS)):
            raise ValueError('trace budgets can only be lowered')
        path = Path(path).absolute()
        rows = verify_trace(path, expected_head=expected_head)
        if len(rows) > max_events:
            raise ValueError('adopted trace already exceeds the event budget')
        log = cls.__new__(cls)
        log._path = path
        log._lock = threading.RLock()
        log._max_bytes, log._max_events = max_bytes, max_events
        with path.open('rb') as stream:
            signature = _signature(os.fstat(stream.fileno()))
            size = os.fstat(stream.fileno()).st_size
        if size > max_bytes:
            raise ValueError('adopted trace already exceeds the byte budget')
        log._known = {row['event_id'] for row in rows}
        log._head, log._bytes, log._failed = expected_head, size, False
        log._signature = signature
        return log

    def append(self, event) -> str:
        with self._lock:
            if type(event) is not dict or any(field in event for field in _RESERVED):
                raise ValueError('host-generated trace fields cannot be supplied by a caller')
            snapshot = _freeze(event)
            _event_fields(snapshot, self._known)
            if self._failed or _signature(self._path.lstat()) != self._signature:
                raise ValueError('trace object changed; further append refused')
            event_id = 'event-' + uuid.uuid4().hex
            record = dict(snapshot, event_id=event_id, sequence=len(self._known) + 1,
                          time_ns=time.time_ns(), previous_hash=self._head)
            record.setdefault('parents', [])
            digest = hashlib.sha256(_canonical(record)).hexdigest()
            record['hash'] = digest
            # Readers validate the entire stored record, including the host
            # envelope. Reject it before changing the file or trusted head.
            record = _freeze(record)
            line = _canonical(record) + b'\n'
            if (len(self._known) >= self._max_events or self._bytes + len(line) > self._max_bytes
                    or len(line) > capacity_limit('trace_record_bytes',_MAX_RECORD)):
                raise ValueError('trace budget exceeded before append')
            try:
                with self._path.open('ab') as stream:
                    if _signature(os.fstat(stream.fileno())) != self._signature:
                        raise ValueError('opened trace handle does not match the owned object')
                    stream.write(line)
                    stream.flush()
                    os.fsync(stream.fileno())
                    signature = _signature(os.fstat(stream.fileno()))
            except (OSError, ValueError):
                self._failed = True
                raise
            self._signature = signature
            self._known.add(event_id)
            self._head, self._bytes = digest, self._bytes + len(line)
            return event_id


def verify_trace(path, *, expected_head, prefix=False) -> list[dict]:
    """Recompute a chain or explicitly sealed prefix against its trusted head.

    Prefix mode authenticates only complete records through expected_head. It
    never authenticates or returns a later suffix, even a syntactically valid one.
    """
    if type(prefix) is not bool:
        raise ValueError('explicit trace prefix mode required')
    if (type(expected_head) is not str or len(expected_head) != 64
            or any(c not in '0123456789abcdef' for c in expected_head)):
        raise ValueError('a separately trusted final digest is required')
    with Path(path).open('rb') as stream:
        if os.fstat(stream.fileno()).st_size > capacity_limit('trace_bytes',_MAX_BYTES):
            raise ValueError('trace exceeds total byte budget')
        payload = stream.read(min(os.fstat(stream.fileno()).st_size + 1, capacity_limit('trace_bytes',_MAX_BYTES) + 1))
    return verify_trace_bytes(payload, expected_head=expected_head, prefix=prefix)


def verify_trace_bytes(payload, *, expected_head, prefix=False) -> list[dict]:
    """Verify already pinned bytes; no path reopen or filesystem access.

    Private observers supply bytes from their own bounded, identity-checked
    handles. The trust anchor and prefix semantics are identical to verify_trace.
    """
    if type(payload) is not bytes:
        raise ValueError('exact trace bytes required')
    if type(prefix) is not bool:
        raise ValueError('explicit trace prefix mode required')
    if (type(expected_head) is not str or len(expected_head) != 64
            or any(c not in '0123456789abcdef' for c in expected_head)):
        raise ValueError('a separately trusted final digest is required')
    if len(payload) > capacity_limit('trace_bytes',_MAX_BYTES) or (not prefix and payload and not payload.endswith(b'\n')):
        raise ValueError('trace is oversized or has a partial record')
    records, known, previous = [], set(), _ZERO
    for line in payload.splitlines(keepends=True):
        if not line.endswith(b'\n'):
            raise ValueError('trace contains a partial authenticated record')
        if len(records) >= capacity_limit('trace_events',_MAX_EVENTS) or len(line) > capacity_limit('trace_record_bytes',_MAX_RECORD):
            raise ValueError('trace exceeds record budget')
        try:
            record = _freeze(json.loads(line))
        except (ValueError, TypeError, RecursionError) as error:
            raise ValueError('trace contains invalid JSON data') from error
        if type(record) is not dict or not _RESERVED.issubset(record):
            raise ValueError('trace record is missing host identity fields')
        event_id, digest = record['event_id'], record['hash']
        if (type(event_id) is not str or not event_id or event_id in known
                or type(record['sequence']) is not int or record['sequence'] != len(records) + 1
                or type(record['time_ns']) is not int or record['time_ns'] <= 0
                or record['previous_hash'] != previous):
            raise ValueError('trace identity, sequence or parent hash is inconsistent')
        _event_fields(record, known)
        unsigned = dict(record)
        del unsigned['hash']
        if type(digest) is not str or hashlib.sha256(_canonical(unsigned)).hexdigest() != digest:
            raise ValueError('trace record hash does not match its actual payload')
        known.add(event_id)
        records.append(record)
        previous = digest
        if prefix and digest == expected_head:
            break
    if previous != expected_head:
        raise ValueError('trace final digest does not match the trusted frozen record')
    return records
