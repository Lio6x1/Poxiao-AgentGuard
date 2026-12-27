"""Explicit single-host web authentication; never a source of task ownership."""
from __future__ import annotations

from collections import deque
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field
import hashlib
import ipaddress
import math
from pathlib import Path
import re
import secrets
import threading
import time
from urllib.parse import urlsplit

from agentguard.remote.protocol import PrivateJSON


_SCHEMA = 'agentguard-web-auth-v1'
_CONFIG_ERROR = 'Web authentication configuration refused.'
_COOKIE_NAME = '__Host-AgentGuard'
_COOKIE_ATTRIBUTES = 'Path=/; Secure; HttpOnly; SameSite=Strict'
_IDLE_SECONDS = 1800
_FAILURE_SECONDS = 900
_MAX_FAILURES = 5
_MAX_IPS = 1024
_SCRYPT_N, _SCRYPT_R, _SCRYPT_P, _SCRYPT_BYTES = 32768, 8, 1, 32
_SCRYPT_MEMORY = 64 * 1024 * 1024
_OPAQUE = re.compile(r'[A-Za-z0-9_-]{43}')
_COOKIE_KEY = re.compile(r"[!#$%&'*+\-.^_\x60|~0-9A-Za-z]+")
_REQUEST_STOP = ContextVar('agentguard_web_request_stop', default=None)


class AuthError(PermissionError):
    def __init__(self):
        super().__init__('Web authentication refused.')


class LoginLimited(AuthError):
    def __init__(self):
        PermissionError.__init__(self, 'Web login temporarily limited.')


def _valid_username(value):
    try:
        return (type(value) is str and 1 <= len(value) <= 64
            and value == value.strip() and value.isprintable()
            and len(value.encode('utf-8')) <= 128)
    except UnicodeError:
        return False


def _password_bytes(value):
    if type(value) is not str:
        raise ValueError(_CONFIG_ERROR)
    raw = value.encode('utf-8')
    if not 1 <= len(raw) <= 1024:
        raise ValueError(_CONFIG_ERROR)
    return raw


def _derive(password, salt):
    return hashlib.scrypt(_password_bytes(password), salt=salt,
        n=_SCRYPT_N, r=_SCRYPT_R, p=_SCRYPT_P, dklen=_SCRYPT_BYTES,
        maxmem=_SCRYPT_MEMORY)


def derive_password_config(username, password, *, salt=None):
    """Derive one verifier; callers obtain passwords through a hidden prompt."""
    try:
        if not _valid_username(username):
            raise ValueError(_CONFIG_ERROR)
        _password_bytes(password)
        salt = secrets.token_bytes(16) if salt is None else salt
        if type(salt) is not bytes or not 16 <= len(salt) <= 32:
            raise ValueError(_CONFIG_ERROR)
        return dict(schema=_SCHEMA, username=username, algorithm='scrypt',
            n=_SCRYPT_N, r=_SCRYPT_R, p=_SCRYPT_P, dklen=_SCRYPT_BYTES,
            salt=salt.hex(), verifier=_derive(password, salt).hex())
    except Exception:
        raise ValueError(_CONFIG_ERROR) from None


def _validated_config(config):
    fields = {'schema', 'username', 'algorithm', 'n', 'r', 'p', 'dklen', 'salt', 'verifier'}
    try:
        if type(config) is not dict or set(config) != fields:
            raise ValueError(_CONFIG_ERROR)
        if config['schema'] != _SCHEMA or config['algorithm'] != 'scrypt' or not _valid_username(config['username']):
            raise ValueError(_CONFIG_ERROR)
        for name, required in (('n', _SCRYPT_N), ('r', _SCRYPT_R), ('p', _SCRYPT_P), ('dklen', _SCRYPT_BYTES)):
            if type(config[name]) is not int or config[name] != required:
                raise ValueError(_CONFIG_ERROR)
        salt, verifier = config['salt'], config['verifier']
        if (type(salt) is not str or not re.fullmatch(r'[0-9a-f]{32,64}', salt)
                or len(salt) % 2 or type(verifier) is not str
                or not re.fullmatch(r'[0-9a-f]{64}', verifier)):
            raise ValueError(_CONFIG_ERROR)
        return {name: config[name] for name in fields}
    except Exception:
        raise ValueError(_CONFIG_ERROR) from None


def load_auth_config(path):
    """Read exactly one operator-selected protected file, without discovery."""
    try:
        selected = Path(path).absolute()
        # PrivateJSON may create its parent; a missing configuration must not.
        if not selected.is_file() or not 0 < selected.stat().st_size <= 64 * 1024:
            raise ValueError(_CONFIG_ERROR)
        return _validated_config(PrivateJSON(selected, secret=True).read(None))
    except Exception:
        raise ValueError(_CONFIG_ERROR) from None


def _validated_origin(origin):
    try:
        if (type(origin) is not str or len(origin) > 2048
                or any(ord(char) <= 32 or ord(char) == 127 for char in origin)
                or any(char in origin for char in ('*', '\\', ','))):
            raise ValueError(_CONFIG_ERROR)
        parsed = urlsplit(origin)
        if (parsed.scheme != 'https' or not parsed.hostname
                or parsed.username is not None or parsed.password is not None
                or parsed.path or parsed.query or parsed.fragment
                or origin != 'https://' + parsed.netloc
                or parsed.netloc.endswith(':')
                or parsed.port is not None and not 1 <= parsed.port <= 65535):
            raise ValueError(_CONFIG_ERROR)
        return origin
    except Exception:
        raise ValueError(_CONFIG_ERROR) from None


def _verify_password(password, config):
    return secrets.compare_digest(_derive(password, bytes.fromhex(config['salt'])),
        bytes.fromhex(config['verifier']))


def _cookie_hash(value):
    return hashlib.sha256(value.encode('ascii')).hexdigest()


def _cookie_value(header):
    try:
        if (type(header) is not str or not 0 < len(header) <= 4096
                or any(not 32 <= ord(char) <= 126 for char in header)):
            raise AuthError()
        seen, selected = set(), None
        for item in header.split(';'):
            name, value = item.strip(' ').split('=', 1)
            if (not _COOKIE_KEY.fullmatch(name) or name in seen
                    or any(ord(char) <= 32 or char in '"\\,;' for char in value)):
                raise AuthError()
            seen.add(name)
            if name == _COOKIE_NAME:
                if not _OPAQUE.fullmatch(value):
                    raise AuthError()
                selected = value
        if selected is None:
            raise AuthError()
        return selected
    except Exception:
        raise AuthError() from None


def _peer_ip(value):
    try:
        if type(value) is not str:
            raise AuthError()
        address = ipaddress.ip_address(value)
        return str(getattr(address, 'ipv4_mapped', None) or address)
    except Exception:
        raise AuthError() from None


@dataclass(repr=False)
class _LoginState:
    failures: deque = field(default_factory=deque)
    inflight: int = 0


@dataclass(repr=False)
class _SessionState:
    cookie_hash: str
    username: str
    csrf: str
    created_at: float
    last_seen: float
    issuer: object
    revoked: bool = False
    stop: threading.Event = field(init=False)


class _SessionStop(threading.Event):
    """One authority's event checks expiry without requiring an HTTP observer."""
    def __init__(self, check):
        super().__init__()
        self._check = check

    def is_set(self):
        if not threading.Event.is_set(self):
            self._check()
        return threading.Event.is_set(self)


@dataclass(frozen=True, repr=False)
class WebSession:
    """A request view; the authority stores only its private state and hash."""
    cookie_value: str
    _state: _SessionState

    @property
    def csrf(self):
        return self._state.csrf

    @property
    def stop(self):
        return self._state.stop

    @property
    def username(self):
        return self._state.username

    @property
    def created_at(self):
        return self._state.created_at

    @property
    def last_seen(self):
        return self._state.last_seen


class WebAuth:
    """One configured user controls the existing host, never a supplied owner."""
    def __init__(self, config, *, origin, clock=time.monotonic, verifier=None):
        self._config = _validated_config(config)
        self.origin = _validated_origin(origin)
        if not callable(clock) or verifier is not None and not callable(verifier):
            raise ValueError(_CONFIG_ERROR)
        self._clock = clock
        self._verifier = _verify_password if verifier is None else verifier
        self._state_lock = threading.RLock()
        self._dispatch_lock = threading.Lock()
        self._login_slots = threading.BoundedSemaphore(4)
        self._ips = {}
        self._sessions = {}
        self._issuer = object()

    def _now(self):
        try:
            value = float(self._clock())
            if not math.isfinite(value):
                raise AuthError()
            return value
        except Exception:
            raise AuthError() from None

    def _revoke(self, state):
        state.revoked = True
        threading.Event.set(state.stop)
        if self._sessions.get(state.cookie_hash) is state:
            self._sessions.pop(state.cookie_hash)

    def _live(self, state, now):
        if state.issuer is not self._issuer:
            return False
        if (state.revoked or self._sessions.get(state.cookie_hash) is not state
                or threading.Event.is_set(state.stop)
                or now - state.last_seen >= _IDLE_SECONDS):
            self._revoke(state)
            return False
        return True

    def _check_stop(self, state):
        with self._state_lock:
            try:
                self._live(state, self._now())
            except AuthError:
                self._revoke(state)

    def _view_state(self, session):
        if (not isinstance(session, WebSession)
                or session._state.issuer is not self._issuer
                or type(session.cookie_value) is not str
                or not _OPAQUE.fullmatch(session.cookie_value)
                or _cookie_hash(session.cookie_value) != session._state.cookie_hash):
            raise AuthError()
        return session._state

    def _prune_ips(self, now):
        cutoff = now - _FAILURE_SECONDS
        for peer, state in tuple(self._ips.items()):
            while state.failures and state.failures[0] <= cutoff:
                state.failures.popleft()
            if not state.failures and not state.inflight:
                self._ips.pop(peer)

    def login(self, username, password, peer_ip):
        """Origin is checked by the HTTP host before this bounded admission."""
        peer, admitted = _peer_ip(peer_ip), self._now()
        with self._state_lock:
            self._prune_ips(admitted)
            state = self._ips.get(peer)
            if state is None and len(self._ips) >= _MAX_IPS:
                raise LoginLimited()
            state = state if state is not None else _LoginState()
            if len(state.failures) + state.inflight >= _MAX_FAILURES:
                raise LoginLimited()
            if not self._login_slots.acquire(blocking=False):
                raise LoginLimited()
            self._ips[peer] = state
            state.inflight += 1
        succeeded = False
        try:
            _password_bytes(password)
            # Even an unknown bounded username incurs the same password work.
            verified = self._verifier(password, dict(self._config))
            matched = (_valid_username(username) and secrets.compare_digest(
                username.encode('utf-8'), self._config['username'].encode('utf-8')))
            if verified is not True or not matched:
                raise AuthError()
            value, csrf, now = secrets.token_urlsafe(32), secrets.token_urlsafe(32), self._now()
            session_state = _SessionState(_cookie_hash(value), self._config['username'],
                csrf, now, now, self._issuer)
            session_state.stop = _SessionStop(lambda: self._check_stop(session_state))
            with self._state_lock:
                # A successful new login revokes all previous browser authority.
                for old in tuple(self._sessions.values()):
                    self._revoke(old)
                self._sessions[session_state.cookie_hash] = session_state
                succeeded = True
            return WebSession(value, session_state)
        except Exception:
            raise AuthError() from None
        finally:
            try:
                with self._state_lock:
                    state.inflight -= 1
                    if not succeeded:
                        try:
                            failed_at = self._now()
                        except AuthError:
                            failed_at = admitted
                        state.failures.append(failed_at)
            finally:
                self._login_slots.release()

    def require_session(self, cookie_header, *, touch=False):
        value = _cookie_value(cookie_header)
        with self._state_lock:
            state = self._sessions.get(_cookie_hash(value))
            now = self._now()
            if state is None or not self._live(state, now):
                raise AuthError()
            if touch:
                state.last_seen = max(state.last_seen, now)
            return WebSession(value, state)

    def require_csrf(self, session, token):
        with self._state_lock:
            state = self._view_state(session)
            if (not self._live(state, self._now()) or type(token) is not str
                    or not _OPAQUE.fullmatch(token)
                    or not secrets.compare_digest(token, state.csrf)):
                raise AuthError()

    def active(self, session, *, touch=False):
        with self._state_lock:
            try:
                state, now = self._view_state(session), self._now()
                if not self._live(state, now):
                    return False
                if touch:
                    state.last_seen = max(state.last_seen, now)
                return True
            except AuthError:
                return False

    def logout(self, session):
        # Never acquire the dispatch lock: already-running tasks need stop now.
        with self._state_lock:
            state=self._view_state(session)
            if not self._live(state,self._now()):raise AuthError()
            self._revoke(state)

    @contextmanager
    def operation(self, session):
        """Recheck after waiting; a queued old POST cannot regain authority."""
        with self._dispatch_lock:
            with self._state_lock:
                state, now = self._view_state(session), self._now()
                if not self._live(state, now):
                    raise AuthError()
                state.last_seen = max(state.last_seen, now)
            yield session

    @staticmethod
    def cookie_header(session):
        if (not isinstance(session, WebSession) or type(session.cookie_value) is not str
                or not _OPAQUE.fullmatch(session.cookie_value)):
            raise AuthError()
        return _COOKIE_NAME + '=' + session.cookie_value + '; ' + _COOKIE_ATTRIBUTES

    @staticmethod
    def clear_cookie():
        return _COOKIE_NAME + '=; ' + _COOKIE_ATTRIBUTES + '; Max-Age=0'


@contextmanager
def web_request_scope(session):
    """Only the trusted HTTP host enters this scope; no request owner is read."""
    if session is not None and not isinstance(session, WebSession):
        raise AuthError()
    token = _REQUEST_STOP.set(None if session is None else session.stop)
    try:
        yield
    finally:
        _REQUEST_STOP.reset(token)


def current_request_stop():
    return _REQUEST_STOP.get()


class LinkedRequestStop(threading.Event):
    """Task-local stop also observes every original, independently owned stop."""
    def __init__(self, *parents):
        super().__init__()
        if any(not isinstance(parent, threading.Event) for parent in parents):
            raise ValueError('Original stop events required.')
        self._parents = tuple(parents)

    def is_set(self):
        return threading.Event.is_set(self) or any(parent.is_set() for parent in self._parents)

    def wait(self, timeout=None):
        deadline = None if timeout is None else time.monotonic() + max(0, timeout)
        while not self.is_set():
            remaining = None if deadline is None else deadline - time.monotonic()
            if remaining is not None and remaining <= 0:
                return False
            threading.Event.wait(self, .05 if remaining is None else min(.05, remaining))
        return True
