"""Bounded remote wire values and private host-owned state; never authority."""
from __future__ import annotations

import ctypes
import hashlib
import ipaddress
import json
import math
import logging
import os
from pathlib import Path
import re
import secrets
from urllib.parse import urlsplit

# Dedicated silent logger prevents global DEBUG handlers logging bearer frames.
WIRE_LOG = logging.Logger('agentguard.remote.transport', level=logging.CRITICAL)
WIRE_LOG.addHandler(logging.NullHandler())
WIRE_LOG.propagate = False

MAX_MESSAGE = 768 * 1024
MAX_STATE = 16 * 1024 * 1024
ACTIONS = frozenset({'list', 'read', 'propose', 'apply', 'run', 'tool'})
EFFECTS = frozenset({'propose', 'apply', 'run', 'tool'})
TERMINAL = frozenset({'completed', 'failed', 'cancelled', 'expired', 'unknown', 'revoked'})


def identifier(value):
    if type(value) is not str or not re.fullmatch(r'[A-Za-z0-9_-]{1,128}', value):
        raise ValueError('invalid remote identifier')
    return value


def bounded(value, depth=0):
    if depth > 16:
        raise ValueError('remote value too deeply nested')
    if value is None or type(value) in (bool, int):
        if type(value) is int and abs(value) > 2**53:
            raise ValueError('remote integer too large')
    elif type(value) is float:
        if not math.isfinite(value):
            raise ValueError('remote number is not finite')
    elif type(value) is str:
        if len(value.encode('utf-8')) > MAX_MESSAGE or '\x00' in value:
            raise ValueError('remote text exceeds bounds')
    elif type(value) in (dict, list):
        if len(value) > 1000:
            raise ValueError('remote collection exceeds bounds')
        for item in (value.values() if type(value) is dict else value):
            bounded(item, depth + 1)
        if type(value) is dict and any(type(k) is not str or len(k) > 128 for k in value):
            raise ValueError('invalid remote field')
    else:
        raise ValueError('unsupported remote value')
    return value


def encode(value):
    bounded(value)
    raw = json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(',', ':'), allow_nan=False)
    if len(raw.encode('utf-8')) > MAX_MESSAGE:
        raise ValueError('remote message exceeds limit')
    return raw


def _pairs(items):
    value = {}
    for key, item in items:
        if key in value:
            raise ValueError('duplicate remote field')
        value[key] = item
    return value


def decode(raw):
    if type(raw) is not str or len(raw.encode('utf-8')) > MAX_MESSAGE:
        raise ValueError('invalid remote message size/type')
    value = bounded(json.loads(raw, object_pairs_hook=_pairs))
    if type(value) is not dict or type(value.get('type')) is not str:
        raise ValueError('remote message needs a type')
    return value


def digest(value):
    return hashlib.sha256(encode(value).encode('utf-8')).hexdigest()


def token_hash(value):
    if type(value) is not str or not 16 <= len(value) <= 256:
        raise PermissionError('remote authentication refused')
    return hashlib.sha256(value.encode('utf-8')).hexdigest()


def loopback(host):
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return host == 'localhost'


def validate_uri(uri, allow_insecure_loopback=False):
    if type(uri) is not str or len(uri) > 2048:
        raise ValueError('invalid relay URL')
    parsed = urlsplit(uri)
    if (not parsed.hostname or parsed.username or parsed.password or parsed.query or parsed.fragment
            or parsed.path not in ('', '/')):
        raise ValueError('relay URL cannot contain credentials, query or path')
    if parsed.scheme == 'wss':
        return uri
    if parsed.scheme == 'ws' and allow_insecure_loopback and loopback(parsed.hostname):
        return uri
    raise ValueError('WSS required; plaintext needs explicit loopback development flag')


def _dpapi(raw, encrypt):
    """Windows current-user protection, UI forbidden; fail closed on errors."""
    from ctypes import wintypes
    class Blob(ctypes.Structure):
        _fields_ = [('size', wintypes.DWORD), ('data', ctypes.POINTER(ctypes.c_ubyte))]
    buffer = ctypes.create_string_buffer(raw)
    source = Blob(len(raw), ctypes.cast(buffer, ctypes.POINTER(ctypes.c_ubyte)))
    target = Blob()
    crypt = ctypes.WinDLL('crypt32', use_last_error=True)
    kernel = ctypes.WinDLL('kernel32', use_last_error=True)
    kernel.LocalFree.argtypes = [ctypes.c_void_p]
    kernel.LocalFree.restype = ctypes.c_void_p
    signature = [ctypes.POINTER(Blob), ctypes.c_void_p, ctypes.POINTER(Blob),
                 ctypes.c_void_p, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(Blob)]
    crypt.CryptProtectData.argtypes = signature
    crypt.CryptProtectData.restype = wintypes.BOOL
    crypt.CryptUnprotectData.argtypes = signature
    crypt.CryptUnprotectData.restype = wintypes.BOOL
    if encrypt:
        ok = crypt.CryptProtectData(ctypes.byref(source), None, None, None, None, 1, ctypes.byref(target))
    else:
        ok = crypt.CryptUnprotectData(ctypes.byref(source), None, None, None, None, 1, ctypes.byref(target))
    if not ok:
        raise OSError('private remote state protection failed')
    try:
        return ctypes.string_at(target.data, target.size)
    finally:
        kernel.LocalFree(target.data)


class PrivateJSON:
    """Atomic single-process host state. Windows secrets use user-bound DPAPI."""
    def __init__(self, path, *, secret=False):
        self.path, self.secret = Path(path).absolute(), secret
        from agentguard.workspaces.projects import check_path
        check_path(self.path)
        check_path(self.path.parent).mkdir(parents=True, exist_ok=True)
        check_path(self.path)

    def read(self, default):
        from agentguard.workspaces.projects import _read_bytes
        if not self.path.exists():
            return default
        if self.secret and os.name != 'nt' and self.path.stat().st_mode & 0o077:
            raise PermissionError('private state file permissions must be 0600')
        raw = _read_bytes(self.path, MAX_STATE)
        if self.secret and os.name == 'nt':
            if not raw.startswith(b'AGDPAPI1\n'):
                raise PermissionError('unprotected connector credentials refused')
            raw = _dpapi(raw[9:], False)
        value = json.loads(raw.decode('utf-8'), object_pairs_hook=_pairs)
        if type(value) is not dict:
            raise ValueError('invalid remote state')
        return value

    def write(self, value):
        from agentguard.workspaces.projects import check_path, pinned_directory
        raw = json.dumps(value, ensure_ascii=False, sort_keys=True, allow_nan=False).encode('utf-8')
        if len(raw) > MAX_STATE:
            raise ValueError('remote state full; retain receipts and export/archive manually')
        if self.secret and os.name == 'nt':
            raw = b'AGDPAPI1\n' + _dpapi(raw, True)
        with pinned_directory(self.path.parent, mutable=True):
            check_path(self.path)
            temp = self.path.with_name('.remote-' + secrets.token_hex(12))
            fd = os.open(temp, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            try:
                with os.fdopen(fd, 'wb') as stream:
                    stream.write(raw)
                    stream.flush()
                    os.fsync(stream.fileno())
                os.replace(temp, self.path)
            finally:
                if temp.exists():
                    temp.unlink()
