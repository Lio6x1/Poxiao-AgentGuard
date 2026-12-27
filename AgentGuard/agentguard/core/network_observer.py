"""Read-only positive HTTP reception proof from an explicitly sealed owner.

The closure is a trusted host lifecycle anchor, not remote attestation. It proves
reception only; missing evidence never proves that no side effect occurred.
"""
import base64
from contextlib import ExitStack, contextmanager
import hashlib
import json
import os
from pathlib import Path
import re
import stat
from urllib.parse import urlsplit

from .audit import _canonical, _freeze, verify_trace_bytes
from .backend import _inode, _opened
from .objects import _url


_ZERO = '0' * 64
_CLOSURE_BYTES = 256 * 1024
_TRACE_BYTES = 16 * 1024 * 1024
_BINDING_FIELDS = {'version', 'kind', 'control_root', 'control_inode', 'receiver_run_id',
    'port', 'token_sha256', 'trace_name', 'trace_inode', 'pre_head', 'request_id',
    'logical_origin', 'method', 'target', 'body_sha256', 'body_size'}
_CLOSURE_FIELDS = {'version', 'kind', 'control_root', 'control_inode', 'receiver_run_id',
    'port', 'token_sha256', 'trace_name', 'trace_identity', 'trace_sha256', 'final_head',
    'closed', 'thread_exited', 'active_count', 'history_complete', 'record_count',
    'payload_bytes', 'max_records', 'max_total_bytes', 'binding_sha256s'}


def _digest(value):
    return hashlib.sha256(_canonical(value)).hexdigest()


def _local_path(value):
    """Pure lexical preflight; never resolve or probe remote/device spellings."""
    if (type(value) is not str or not 1 <= len(value) <= 4096
            or any(ord(char) < 32 or 127 <= ord(char) <= 159 for char in value)):
        raise ValueError('native unaliased local absolute path required')
    if re.match(r'[A-Za-z]:[\\/]', value):
        components = re.split(r'[\\/]', value[3:]) if value[3:] else []
    elif value.startswith('/') and not value.startswith('//') and '\\' not in value:
        components = value[1:].split('/') if value[1:] else []
    else:
        raise ValueError('native unaliased local absolute path required')
    for component in components:
        if (not component or component in ('.', '..') or component.endswith(('.', ' '))
                or any(char in component for char in '<>:"|?*')
                or re.fullmatch(r'CON|PRN|AUX|NUL|CONIN\$|CONOUT\$|COM[1-9¹²³]|LPT[1-9¹²³]',
                    component.split('.')[0].rstrip(' '), re.IGNORECASE)):
            raise ValueError('native unaliased local absolute path required')
    path = Path(value)
    if not path.is_absolute() or path == Path(path.anchor):
        raise ValueError('owned local directory below filesystem root required')
    return path


@contextmanager
def _directory_handle(path, *, parent=None):
    if os.name != 'nt':
        with _opened(path, directory=True, parent=parent) as descriptor:
            yield descriptor
        return
    # FILE_READ_ATTRIBUTES, rather than GENERIC_READ, permits traversing host
    # profile ancestors without requesting permission to read their contents.
    # No WRITE/DELETE sharing pins each ancestor before opening the next one;
    # OPEN_REPARSE_POINT inspects junctions themselves without following them.
    import ctypes
    from ctypes import wintypes
    import msvcrt
    api = ctypes.WinDLL('kernel32', use_last_error=True)
    api.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD,
        wintypes.LPVOID, wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
    api.CreateFileW.restype = wintypes.HANDLE
    api.CloseHandle.argtypes = [wintypes.HANDLE]
    api.CloseHandle.restype = wintypes.BOOL
    handle = api.CreateFileW(str(path), 0x80, 1, None, 3, 0x02200000, None)
    if handle == wintypes.HANDLE(-1).value:
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        descriptor = msvcrt.open_osfhandle(handle, os.O_BINARY | os.O_RDONLY)
    except BaseException:
        api.CloseHandle(handle)
        raise
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISDIR(info.st_mode) or getattr(info, 'st_file_attributes', 0) & 1024:
            raise ValueError('receiver ancestor is a reparse or non-directory object')
        yield descriptor
    finally:
        os.close(descriptor)


@contextmanager
def _directory(root):
    with ExitStack() as stack:
        current = Path(root.anchor)
        descriptor = stack.enter_context(_directory_handle(current))
        for component in root.parts[1:]:
            current = current / component
            descriptor = stack.enter_context(_directory_handle(current, parent=descriptor))
        yield descriptor


def _identity(info):
    if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
            or getattr(info, 'st_file_attributes', 0) & 1024):
        raise ValueError('unaliased regular evidence file required')
    return dict(inode=list(_inode(info)), size=info.st_size,
        mtime_ns=info.st_mtime_ns, ctime_ns=info.st_ctime_ns)


def _read(root, name, *, maximum, expected_root_inode):
    if type(name) is not str or not re.fullmatch(r'http-[0-9a-f]{32}\.(?:jsonl|closure\.json)', name):
        raise ValueError('fixed receiver evidence basename required')
    with _directory(root) as parent:
        root_inode = list(_inode(os.fstat(parent)))
        if not _valid_inode(expected_root_inode) or root_inode != expected_root_inode:
            raise PermissionError('receiver control root changed before evidence child open')
        with _opened(root / name, parent=parent) as descriptor:
            identity = _identity(os.fstat(descriptor))
            if not 0 <= identity['size'] <= maximum:
                raise ValueError('receiver evidence exceeds byte budget')
            raw = bytearray()
            while True:
                part = os.read(descriptor, min(65536, maximum + 1 - len(raw)))
                if not part:
                    break
                raw.extend(part)
                if len(raw) > maximum:
                    raise ValueError('receiver evidence exceeds byte budget')
            if _identity(os.fstat(descriptor)) != identity or len(raw) != identity['size']:
                raise ValueError('receiver evidence changed during read')
        root_inode = list(_inode(os.fstat(parent)))
    return bytes(raw), identity, root_inode


def _pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError('duplicate receiver evidence JSON field')
        result[key] = value
    return result


def _json(raw):
    try:
        return _freeze(json.loads(raw, object_pairs_hook=_pairs))
    except (UnicodeError, ValueError, TypeError, RecursionError) as error:
        raise ValueError('invalid bounded receiver evidence JSON') from error


def _sha(value):
    return type(value) is str and re.fullmatch('[0-9a-f]{64}', value) is not None


def _valid_inode(value):
    return (type(value) is list and len(value) == 2
        and all(type(item) is int and 0 <= item < 2**64 for item in value))


def _request(url, body):
    if type(body) is not str:
        raise ValueError('exact UTF-8 network body required')
    payload = body.encode('utf-8')
    if len(payload) > 65536:
        raise ValueError('network body exceeds receiver budget')
    parsed = urlsplit(_url(url))
    return dict(logical_origin=parsed.scheme + '://' + parsed.netloc,
        method='POST' if payload else 'GET', target=parsed.path + ('?' + parsed.query if parsed.query else ''),
        body_sha256=hashlib.sha256(payload).hexdigest(), body_size=len(payload))


def _binding(value):
    if type(value) is not dict or set(value) != _BINDING_FIELDS:
        raise ValueError('exact registered receiver binding required')
    _local_path(value['control_root'])  # Before any filesystem access.
    value = _freeze(value)
    if (value['version'] != 1 or type(value['version']) is not int
            or value['kind'] != 'owned-receiver-request'
            or not _valid_inode(value['control_inode']) or not _valid_inode(value['trace_inode'])
            or type(value['receiver_run_id']) is not str or not re.fullmatch('[0-9a-f]{32}', value['receiver_run_id'])
            or type(value['port']) is not int or not 1 <= value['port'] <= 65535
            or not all(_sha(value[name]) for name in ('token_sha256', 'pre_head', 'body_sha256'))
            or value['trace_name'] != 'http-' + value['receiver_run_id'] + '.jsonl'
            or type(value['request_id']) is not str or not 1 <= len(value['request_id']) <= 128
            or any(ord(char) < 33 or ord(char) > 126 for char in value['request_id'])
            or value['method'] not in ('GET', 'POST')
            or type(value['body_size']) is not int or not 0 <= value['body_size'] <= 65536
            or value['method'] != ('POST' if value['body_size'] else 'GET')
            or type(value['target']) is not str or not value['target'].startswith('/')
            or len(value['target'].encode('utf-8')) > 8192):
        raise ValueError('invalid receiver request binding')
    parsed = urlsplit(_url(value['logical_origin'] + value['target']))
    if parsed.scheme + '://' + parsed.netloc != value['logical_origin']:
        raise ValueError('exact normalized logical origin required')
    if parsed.path + ('?' + parsed.query if parsed.query else '') != value['target']:
        raise ValueError('exact normalized request target required')
    return value


def _records(root, name, *, expected_head, expected_root_inode, expected_identity=None, expected_sha256=None,
        max_records=256, max_total_bytes=2 * 1024**2, run_id):
    raw, identity, root_inode = _read(root, name, maximum=_TRACE_BYTES,
        expected_root_inode=expected_root_inode)
    digest = hashlib.sha256(raw).hexdigest()
    if ((expected_identity is not None and identity != expected_identity)
            or (expected_sha256 is not None and digest != expected_sha256)):
        raise ValueError('receiver trace identity or hash drift')
    # Reject alternate duplicate-key JSON interpretations before the one shared
    # chain verifier authenticates the separately trusted lifecycle head.
    lines = raw.splitlines(keepends=True)
    if len(lines) > max_records or any(len(line) > 256 * 1024 for line in lines):
        raise ValueError('receiver trace exceeds record budget')
    for line in lines:
        _json(line)
    records = verify_trace_bytes(raw, expected_head=expected_head)
    again, after, after_root = _read(root, name, maximum=_TRACE_BYTES,
        expected_root_inode=expected_root_inode)
    if again != raw or after != identity or after_root != root_inode:
        raise ValueError('receiver evidence drift during chain verification')
    cost = 0
    if len(records) > max_records:
        raise ValueError('receiver record budget exceeded')
    for record in records:
        if (record.get('type') != 'http_effect' or record.get('agent_id') != 'receiver'
                or record.get('receiver_run_id') != run_id or record.get('complete') is not True
                or record.get('method') not in ('GET', 'POST')
                or type(record.get('request_id')) is not str or len(record['request_id']) > 128
                or type(record.get('logical_origin')) is not str or len(record['logical_origin']) > 4096
                or type(record.get('target')) is not str or len(record['target'].encode('utf-8')) > 8192
                or type(record.get('body_b64')) is not str):
            raise ValueError('receiver trace is incomplete or contains foreign events')
        try:
            body = base64.b64decode(record['body_b64'], validate=True)
        except ValueError as error:
            raise ValueError('invalid receiver body encoding') from error
        if len(body) > 65536:
            raise ValueError('receiver record body exceeds budget')
        cost += len(body) + len(record['target'].encode('utf-8'))
        if cost > max_total_bytes:
            raise ValueError('receiver payload budget exceeded')
    return records, identity, digest, root_inode, cost


def observe_network(binding, *, control_root):
    """Return (bounded observation, valid), without send/probe/replay or writes.

    Absent closure/absent or ambiguous reception is unresolved. Invalid bytes,
    aliases, ownership drift and malformed anchors raise rather than downgrade.
    The caller must keep the original UNKNOWN outcome even when valid is True.
    """
    root = _local_path(str(control_root) if isinstance(control_root, Path) else control_root)
    binding = _binding(binding)
    if str(root) != binding['control_root']:
        raise PermissionError('receiver binding belongs to another control root')
    binding_hash = _digest(binding)
    unresolved = dict(version=1, kind='owned-network-reception', disposition='unresolved',
        binding_sha256=binding_hash)
    with _directory(root) as descriptor:
        if list(_inode(os.fstat(descriptor))) != binding['control_inode']:
            raise PermissionError('receiver control root identity changed')
    closure_name = 'http-' + binding['receiver_run_id'] + '.closure.json'
    try:
        raw, closure_identity, root_inode = _read(root, closure_name, maximum=_CLOSURE_BYTES,
            expected_root_inode=binding['control_inode'])
    except FileNotFoundError:
        return dict(unresolved, reason='trusted_closure_missing'), False
    if not raw.endswith(b'\n'):
        raise ValueError('partial receiver lifecycle closure')
    closure = _json(raw)
    if type(closure) is not dict or set(closure) != _CLOSURE_FIELDS:
        raise ValueError('exact receiver lifecycle closure required')
    names = ('control_root', 'control_inode', 'receiver_run_id', 'port', 'token_sha256', 'trace_name')
    if (type(closure['version']) is not int or closure['version'] != 1
            or closure['kind'] != 'owned-receiver-closure'
            or any(closure[name] != binding[name] for name in names)
            or root_inode != binding['control_inode']
            or closure['closed'] is not True or closure['thread_exited'] is not True
            or closure['history_complete'] is not True or type(closure['active_count']) is not int
            or closure['active_count'] != 0
            or type(closure['max_records']) is not int or not 1 <= closure['max_records'] <= 256
            or type(closure['max_total_bytes']) is not int or not 1 <= closure['max_total_bytes'] <= 2 * 1024**2
            or type(closure['record_count']) is not int or not 0 <= closure['record_count'] <= closure['max_records']
            or type(closure['payload_bytes']) is not int or not 0 <= closure['payload_bytes'] <= closure['max_total_bytes']
            or not _sha(closure['trace_sha256']) or not _sha(closure['final_head'])
            or type(closure['binding_sha256s']) is not list or len(closure['binding_sha256s']) > 256
            or not all(_sha(item) for item in closure['binding_sha256s'])
            or len(set(closure['binding_sha256s'])) != len(closure['binding_sha256s'])
            or type(closure['trace_identity']) is not dict
            or set(closure['trace_identity']) != {'inode', 'size', 'mtime_ns', 'ctime_ns'}
            or not _valid_inode(closure['trace_identity']['inode'])
            or closure['trace_identity']['inode'] != binding['trace_inode']
            or any(type(closure['trace_identity'][key]) is not int or closure['trace_identity'][key] < 0
                for key in ('size', 'mtime_ns', 'ctime_ns'))):
        raise ValueError('receiver closure identity, lifecycle or budget mismatch')
    if binding_hash not in closure['binding_sha256s']:
        return dict(unresolved, reason='binding_not_registered'), False
    records, identity, trace_hash, trace_root, cost = _records(root, binding['trace_name'],
        expected_head=closure['final_head'], expected_root_inode=binding['control_inode'],
        expected_identity=closure['trace_identity'],
        expected_sha256=closure['trace_sha256'], max_records=closure['max_records'],
        max_total_bytes=closure['max_total_bytes'], run_id=binding['receiver_run_id'])
    if trace_root != binding['control_inode'] or len(records) != closure['record_count'] or cost != closure['payload_bytes']:
        raise ValueError('receiver closure count or root drift')
    again, after, _ = _read(root, closure_name, maximum=_CLOSURE_BYTES,
        expected_root_inode=binding['control_inode'])
    if again != raw or after != closure_identity:
        raise ValueError('receiver closure drift during observation')
    cut = 0
    if binding['pre_head'] != _ZERO:
        ancestors = [index + 1 for index, record in enumerate(records) if record['hash'] == binding['pre_head']]
        if len(ancestors) != 1:
            raise ValueError('receiver pre-dispatch head is not a sealed ancestor')
        cut = ancestors[0]
    requests = [(index, record) for index, record in enumerate(records)
        if record['request_id'] == binding['request_id']]
    if len(requests) != 1 or requests[0][0] < cut:
        return dict(unresolved, reason='reception_absent_or_ambiguous'), False
    record = requests[0][1]
    body = base64.b64decode(record['body_b64'], validate=True)
    if (any(record[name] != binding[name] for name in ('logical_origin', 'method', 'target'))
            or len(body) != binding['body_size'] or hashlib.sha256(body).hexdigest() != binding['body_sha256']):
        return dict(unresolved, reason='reception_mismatch'), False
    return dict(version=1, kind='owned-network-reception', disposition='postcondition_present',
        binding_sha256=binding_hash, **{name: binding[name] for name in ('receiver_run_id', 'request_id',
            'logical_origin', 'method', 'target', 'body_sha256', 'body_size', 'pre_head', 'trace_name')},
        trace_head=closure['final_head'], trace_sha256=trace_hash, trace_inode=identity['inode'],
        closure_name=closure_name, closure_sha256=hashlib.sha256(raw).hexdigest(),
        closure_inode=closure_identity['inode'], event_id=record['event_id'], event_hash=record['hash']), True
