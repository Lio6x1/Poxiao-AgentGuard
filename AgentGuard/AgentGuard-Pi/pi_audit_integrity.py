"""Verify an exact Pi audit snapshot and distinguish the origins of its anchors."""
from dataclasses import dataclass
from hashlib import sha256
from hmac import compare_digest
import json
import os
import re
import stat
from typing import Optional


VERSION = 15
MAX_LOG_BYTES = 4_000_000
MAX_ANCHOR_BYTES = 1024
MAX_RECORDS = 4096
ANCHOR_KEYS = frozenset({'version', 'session', 'records', 'bytes', 'sha256'})
_WINDOWS = os.name == 'nt'
REPARSE_POINT = getattr(stat, 'FILE_ATTRIBUTE_REPARSE_POINT', 1024)


class IntegrityError(ValueError):
    def __init__(self, state, message):
        super().__init__(message)
        self.state = state


@dataclass(frozen=True)
class AuditSnapshot:
    rows: list
    state: str
    checkpoint_matched: Optional[bool] = None
    digest: Optional[str] = None
    byte_count: Optional[int] = None

    @property
    def verified(self):
        return True if self.state == 'trusted_anchor_matched' else None

    def public_status(self):
        return dict(state=self.state, independently_verified=self.verified,
                    local_checkpoint_matched=self.checkpoint_matched, records=len(self.rows),
                    bytes=self.byte_count, sha256=self.digest)


def _identity(info):
    if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
            or getattr(info, 'st_file_attributes', 0) & REPARSE_POINT):
        raise ValueError('expected an ordinary single-link file')
    # On Windows, lstat and fstat may give st_ctime_ns different meanings.
    # Compare creation time across the two APIs and ctime within each API.
    timestamp = getattr(info, 'st_birthtime_ns', info.st_ctime_ns) if _WINDOWS else info.st_ctime_ns
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, timestamp


def read_pinned(path, limit):
    """Read one bounded regular file and reject replacement or concurrent edits."""
    if getattr(path.parent.lstat(), 'st_file_attributes', 0) & REPARSE_POINT or path.parent.resolve() != path.parent:
        raise ValueError('unexpected file directory')
    initial = path.lstat()
    before = _identity(initial)
    if before[2] > limit:
        raise ValueError('file exceeds byte budget')
    with path.open('rb') as stream:
        opened = os.fstat(stream.fileno())
        if _identity(opened) != before:
            raise ValueError('opened a different file')
        data = stream.read(limit + 1)
        finished = os.fstat(stream.fileno())
        if (len(data) != before[2] or _identity(finished) != before
                or finished.st_ctime_ns != opened.st_ctime_ns):
            raise ValueError('file changed during read')
    final = path.lstat()
    if _identity(final) != before or final.st_ctime_ns != initial.st_ctime_ns:
        raise ValueError('file changed after read')
    return data


def _unique_object(items):
    result = {}
    for key, value in items:
        if key in result:
            raise ValueError('duplicate JSON field')
        result[key] = value
    return result


def _reject_constant(_):
    raise ValueError('unexpected JSON constant')


def _decode(data):
    return json.loads(data.decode('utf8'), object_pairs_hook=_unique_object,
                      parse_constant=_reject_constant)


def _anchor(data, session):
    if len(data) > MAX_ANCHOR_BYTES:
        raise ValueError('invalid checkpoint size')
    value = _decode(data)
    if (type(value) is not dict or value.keys() != ANCHOR_KEYS
            or type(value['version']) is not int or value['version'] != VERSION
            or value['session'] != session
            or type(value['records']) is not int or not 0 <= value['records'] <= MAX_RECORDS
            or type(value['bytes']) is not int or not 0 <= value['bytes'] <= MAX_LOG_BYTES
            or type(value['sha256']) is not str or not re.fullmatch('[0-9a-f]{64}', value['sha256'])):
        raise ValueError('invalid checkpoint format')
    return value


def verify_audit(log, checkpoint, *, trusted_anchor=None):
    """Compare against a separately supplied snapshot, never infer trust from a sidecar."""
    try:
        if checkpoint.parent.is_symlink():
            raise ValueError('unexpected checkpoint directory')
        local = _anchor(read_pinned(checkpoint, MAX_ANCHOR_BYTES), log.stem)
    except FileNotFoundError:
        local = None
    except (OSError, ValueError, RecursionError):
        raise IntegrityError('checkpoint_invalid', '本地审计检查点无法读取或格式无效。') from None

    trusted = None
    if trusted_anchor is not None:
        try:
            trusted = _anchor(trusted_anchor, log.stem)
        except (TypeError, ValueError, RecursionError):
            raise IntegrityError('trusted_anchor_invalid', '独立快照的会话或格式无效。') from None
        if local is None:
            raise IntegrityError('checkpoint_missing', '本地审计检查点缺失。') from None
        if local != trusted:
            raise IntegrityError('checkpoint_changed', '本地审计检查点与独立快照不一致。') from None

    try:
        payload = read_pinned(log, MAX_LOG_BYTES)
    except FileNotFoundError:
        raise IntegrityError('audit_missing', '审计日志缺失。') from None
    except (OSError, ValueError):
        raise IntegrityError('audit_unreadable', '审计日志无法安全读取，可能已改变。') from None

    observed = sha256(payload).hexdigest()
    if local is not None and (local['bytes'] != len(payload) or not compare_digest(local['sha256'], observed)):
        raise IntegrityError('audit_changed', '审计日志字节数或摘要与检查点不一致。') from None
    try:
        # Legacy files can have CRLF or lack the trailing newline.
        raw_rows = payload.split(b'\n')
        if raw_rows[-1] == b'':
            raw_rows.pop()
        if len(raw_rows) > MAX_RECORDS:
            raise ValueError('audit record budget exceeded')
        rows = [_decode(line) for line in raw_rows]
        if any(type(row) is not dict for row in rows):
            raise ValueError('invalid audit row')
    except (ValueError, RecursionError):
        raise IntegrityError('audit_malformed', '审计日志包含损坏或无法识别的记录。') from None

    if local is None and not any('audit_version' in row for row in rows):
        return AuditSnapshot(rows, 'legacy_unverified')
    if local is None:
        raise IntegrityError('checkpoint_missing', '审计日志缺少本地检查点。') from None
    if (local['records'] != len(rows) or (payload and not payload.endswith(b'\n'))
            or any(type(row.get('audit_version')) is not int or row['audit_version'] != VERSION
                   for row in rows)):
        raise IntegrityError('audit_format_mismatch', '日志记录数或版本与检查点不一致。') from None
    previous = '0' * 64
    for index, (row, raw) in enumerate(zip(rows, raw_rows, strict=True), 1):
        if (row.get('session') != log.stem or type(row.get('sequence')) is not int
                or row['sequence'] != index or row.get('previous_sha256') != previous):
            raise IntegrityError('chain_mismatch', '日志序号、会话或前一条记录的摘要不一致。')
        previous = sha256(raw + b'\n').hexdigest()
    state = 'trusted_anchor_matched' if trusted is not None else 'local_checkpoint_only'
    return AuditSnapshot(rows, state, True, observed, len(payload))
