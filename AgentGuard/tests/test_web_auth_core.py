"""Single-host web login has bounded secrets, admission and revocable authority."""
import copy
import hashlib
import importlib
import importlib.util
import threading
import time

import pytest


USER = 'fixture-user'
PASSWORD = 'fixture-only-password'
ORIGIN = 'https://localhost:9443'
COOKIE = '__Host-AgentGuard'
SALT = bytes.fromhex('00112233445566778899aabbccddeeff')


def api():
    assert importlib.util.find_spec('judge_ui.auth') is not None, 'G2 web authentication core is missing'
    return importlib.import_module('judge_ui.auth')


@pytest.fixture(scope='module')
def config():
    # Independent stdlib derivation pins the UTF-8 bytes and the production cost.
    verifier = hashlib.scrypt(PASSWORD.encode('utf-8'), salt=SALT,
        n=32768, r=8, p=1, dklen=32, maxmem=64 * 1024 * 1024)
    return dict(schema='agentguard-web-auth-v1', username=USER, algorithm='scrypt',
        n=32768, r=8, p=1, dklen=32, salt=SALT.hex(), verifier=verifier.hex())


class Clock:
    def __init__(self):
        self.value = 1000.0

    def __call__(self):
        return self.value

    def advance(self, seconds):
        self.value += seconds


def host(module, config, *, clock=None, verifier=None):
    return module.WebAuth(copy.deepcopy(config), origin=ORIGIN,
        clock=clock or time.monotonic,
        verifier=verifier or (lambda password, supplied: password == PASSWORD))


def cookie(session):
    return COOKIE + '=' + session.cookie_value


def test_password_config_uses_fixed_scrypt_and_never_stores_plaintext(config):
    module = api()
    derived = module.derive_password_config(USER, PASSWORD, salt=SALT)
    assert derived == config
    assert PASSWORD not in repr(derived)
    unicode_password = '临时口令'
    unicode_config = module.derive_password_config(USER, unicode_password, salt=SALT)
    expected = hashlib.scrypt(unicode_password.encode('utf-8'), salt=SALT,
        n=32768, r=8, p=1, dklen=32, maxmem=64 * 1024 * 1024)
    assert unicode_config['verifier'] == expected.hex()


def test_default_salt_is_random_and_each_verifier_authenticates():
    module = api()
    first = module.derive_password_config(USER, PASSWORD)
    second = module.derive_password_config(USER, PASSWORD)
    assert first['salt'] != second['salt']
    assert first['verifier'] != second['verifier']
    assert 16 <= len(bytes.fromhex(first['salt'])) <= 32
    for supplied in (first, second):
        auth = module.WebAuth(supplied, origin=ORIGIN)
        assert auth.active(auth.login(USER, PASSWORD, '127.0.0.1'))


@pytest.mark.parametrize('username,password', [
    ('', PASSWORD), ('u' * 65, PASSWORD), ('user\nname', PASSWORD),
    (None, PASSWORD), (USER, ''), (USER, None),
    (USER, 'fixture-private-sentinel-' + 'x' * 1024),
])
def test_password_configuration_rejects_unbounded_input_without_echo(username, password):
    module = api()
    with pytest.raises(ValueError) as error:
        module.derive_password_config(username, password, salt=SALT)
    assert 'fixture-private-sentinel' not in str(error.value)
    assert PASSWORD not in str(error.value)


@pytest.mark.parametrize('salt', [b'x' * 15, b'x' * 33, 'not-bytes', 16])
def test_password_configuration_rejects_invalid_salt(salt):
    module = api()
    with pytest.raises(ValueError):
        module.derive_password_config(USER, PASSWORD, salt=salt)


def test_password_limit_counts_utf8_bytes():
    module = api()
    exact = 'é' * 512
    supplied = module.derive_password_config(USER, exact, salt=SALT)
    auth = module.WebAuth(supplied, origin=ORIGIN)
    assert auth.active(auth.login(USER, exact, '127.0.0.1'))
    with pytest.raises(ValueError):
        module.derive_password_config(USER, exact + 'é', salt=SALT)


@pytest.mark.parametrize('field,value', [
    ('schema', 'another-schema'), ('algorithm', 'sha256'), ('n', 65536),
    ('n', True), ('r', 4), ('p', 2), ('dklen', 64),
    ('salt', '00' * 15), ('salt', 'zz' * 16), ('verifier', '00' * 31),
    ('username', 'invalid\rname'), ('password', 'fixture-private-sentinel'),
])
def test_host_rejects_changed_or_unbounded_password_configuration(config, field, value):
    module = api()
    supplied = {**config, field: value}
    with pytest.raises(ValueError) as error:
        module.WebAuth(supplied, origin=ORIGIN)
    assert 'fixture-private-sentinel' not in str(error.value)


@pytest.mark.parametrize('origin', [
    'http://localhost:9443', 'https://*.example.test', 'null',
    'https://localhost:9443/path', 'https://localhost:9443?token=private',
    'https://user:private@localhost:9443', 'https://localhost:9443#fragment',
])
def test_host_refuses_ambiguous_or_non_https_origin(config, origin):
    module = api()
    with pytest.raises(ValueError):
        module.WebAuth(config, origin=origin)


def test_load_reads_only_the_explicit_protected_configuration(tmp_path, config):
    module = api()
    from agentguard.remote.protocol import PrivateJSON
    selected = tmp_path / 'explicit-auth.json'
    PrivateJSON(selected, secret=True).write(config)
    loaded = module.load_auth_config(selected)
    assert loaded == config
    auth = module.WebAuth(loaded, origin=ORIGIN)
    assert auth.active(auth.login(USER, PASSWORD, '127.0.0.1'))


def test_missing_auth_config_does_not_create_parent_directories(tmp_path):
    module = api()
    missing = tmp_path / 'uncreated' / 'auth.json'
    with pytest.raises(ValueError):
        module.load_auth_config(missing)
    assert not missing.parent.exists()


def test_config_protection_failure_has_no_fallback_or_secret_in_error(tmp_path, monkeypatch):
    module = api()
    from agentguard.remote.protocol import PrivateJSON
    selected = tmp_path / 'explicit-auth.json'
    original = b'fixture-only-protected-data'
    selected.write_bytes(original)

    def refused(self, default):
        raise OSError('fixture-private-sentinel: protected account unavailable')

    monkeypatch.setattr(PrivateJSON, 'read', refused)
    with pytest.raises(ValueError) as error:
        module.load_auth_config(selected)
    assert 'fixture-private-sentinel' not in str(error.value)
    assert selected.read_bytes() == original


def test_real_password_verifier_rejects_wrong_password_and_username(config):
    module = api()
    auth = module.WebAuth(config, origin=ORIGIN)
    for username, password in ((USER, 'wrong-password'), ('other-user', PASSWORD)):
        with pytest.raises(module.AuthError):
            auth.login(username, password, '127.0.0.1')
    session = auth.login(USER, PASSWORD, '127.0.0.1')
    assert auth.require_session(cookie(session)).username == USER


def test_cookie_is_host_only_and_credentials_are_hidden_from_repr(config):
    module = api()
    auth = host(module, config)
    session = auth.login(USER, PASSWORD, '127.0.0.1')
    header = auth.cookie_header(session)
    assert header.startswith(cookie(session) + ';')
    for attribute in ('Path=/', 'Secure', 'HttpOnly', 'SameSite=Strict'):
        assert attribute in header.split('; ')
    assert 'Domain=' not in header
    assert len(session.cookie_value) >= 43 and len(session.csrf) >= 43
    assert session.cookie_value != session.csrf
    for secret in (session.cookie_value, session.csrf, PASSWORD):
        assert secret not in repr(session)
        assert secret not in repr(auth)
    assert auth.require_session(cookie(session)).stop is session.stop


@pytest.mark.parametrize('template', [
    '{name}={value}; {name}={value}',
    '{name}={value}; {name}=different-value',
    'other=one; other=two; {name}={value}',
    '{name}="{value}"', '{name}={value}%3Bextra',
    '{name}={value}\r\nX-Forwarded-User: owner',
    '{name}={value}; broken', '{value}', 'other=opaque',
])
def test_cookie_parser_rejects_ambiguity_and_non_cookie_tokens(config, template):
    module = api()
    auth = host(module, config)
    session = auth.login(USER, PASSWORD, '127.0.0.1')
    supplied = template.format(name=COOKIE, value=session.cookie_value)
    with pytest.raises(module.AuthError):
        auth.require_session(supplied)
    assert auth.active(session)


def test_csrf_requires_this_hosts_active_session(config):
    module = api()
    auth = host(module, config)
    session = auth.login(USER, PASSWORD, '127.0.0.1')
    auth.require_csrf(session, session.csrf)
    for token in ('', None, session.cookie_value, 'wrong-csrf'):
        with pytest.raises(module.AuthError):
            auth.require_csrf(session, token)
    foreign = host(module, config).login(USER, PASSWORD, '127.0.0.1')
    assert auth.active(foreign) is False
    with pytest.raises(module.AuthError):
        auth.require_csrf(foreign, foreign.csrf)
    assert auth.active(None) is False


def test_logout_revokes_cookie_csrf_and_the_original_stop_event(config):
    module = api()
    auth = host(module, config)
    session = auth.login(USER, PASSWORD, '127.0.0.1')
    assert not session.stop.is_set()
    auth.logout(session)
    assert session.stop.is_set() and auth.active(session) is False
    with pytest.raises(module.AuthError):
        auth.require_session(cookie(session))
    with pytest.raises(module.AuthError):
        auth.require_csrf(session, session.csrf)
    cleared = auth.clear_cookie()
    assert cleared.startswith(COOKIE + '=')
    for attribute in ('Path=/', 'Secure', 'HttpOnly', 'SameSite=Strict', 'Max-Age=0'):
        assert attribute in cleared.split('; ')


def test_new_successful_login_revokes_the_previous_web_session(config):
    module = api()
    auth = host(module, config)
    old = auth.login(USER, PASSWORD, '127.0.0.1')
    new = auth.login(USER, PASSWORD, '127.0.0.1')
    assert old.stop.is_set() and not new.stop.is_set()
    assert auth.active(old) is False and auth.active(new) is True
    with pytest.raises(module.AuthError):
        auth.require_session(cookie(old))
    with pytest.raises(module.AuthError):
        auth.require_csrf(new, old.csrf)
    auth.require_csrf(new, new.csrf)


def test_idle_expiry_at_1800_seconds_is_not_extended_by_passive_reads(config):
    module = api()
    clock = Clock()
    auth = host(module, config, clock=clock)
    session = auth.login(USER, PASSWORD, '127.0.0.1')
    assert session.created_at == 1000.0 and session.last_seen == 1000.0
    clock.advance(1799)
    assert auth.active(auth.require_session(cookie(session)))
    clock.advance(1)
    assert auth.active(session) is False and session.stop.is_set()
    with pytest.raises(module.AuthError):
        auth.require_session(cookie(session), touch=True)


def test_only_explicit_touch_extends_idle_time_before_expiry(config):
    module = api()
    clock = Clock()
    auth = host(module, config, clock=clock)
    session = auth.login(USER, PASSWORD, '127.0.0.1')
    clock.advance(1799)
    auth.require_session(cookie(session), touch=True)
    assert session.last_seen == 2799.0
    clock.advance(1799)
    assert auth.active(session)
    clock.advance(1)
    assert auth.active(session) is False


def test_session_stop_expires_background_work_without_an_http_activity_check(config):
    module = api()
    clock = Clock()
    auth = host(module, config, clock=clock)
    session = auth.login(USER, PASSWORD, '127.0.0.1')
    task = threading.Event()
    linked = module.LinkedRequestStop(task, session.stop)
    assert isinstance(session.stop, threading.Event)
    clock.advance(1799)
    assert not session.stop.is_set() and not linked.is_set()
    clock.advance(1)
    # No require_session()/active()/SSE poll is allowed to cause this expiry.
    assert session.stop.is_set() and linked.is_set()
    assert not task.is_set()
    session.stop.clear()
    assert session.stop.is_set()
    with pytest.raises(module.AuthError):
        auth.require_session(cookie(session))


def test_session_stop_uses_the_latest_explicit_touch_for_background_work(config):
    module = api()
    clock = Clock()
    auth = host(module, config, clock=clock)
    session = auth.login(USER, PASSWORD, '127.0.0.1')
    clock.advance(1799)
    auth.require_session(cookie(session), touch=True)
    clock.advance(1799)
    assert not session.stop.is_set()
    clock.advance(1)
    assert session.stop.is_set()


def test_five_failures_block_further_verification_until_900_seconds(config):
    module = api()
    clock, calls = Clock(), []

    def verify(password, supplied):
        calls.append(password)
        return password == PASSWORD

    auth = host(module, config, clock=clock, verifier=verify)
    for _ in range(5):
        with pytest.raises(module.AuthError):
            auth.login(USER, 'wrong', '127.0.0.1')
    with pytest.raises(module.LoginLimited):
        auth.login(USER, PASSWORD, '127.0.0.1')
    assert len(calls) == 5
    clock.advance(899)
    with pytest.raises(module.LoginLimited):
        auth.login(USER, PASSWORD, '127.0.0.1')
    clock.advance(1)
    assert auth.active(auth.login(USER, PASSWORD, '127.0.0.1'))
    assert len(calls) == 6


def test_success_does_not_erase_failures_inside_the_same_window(config):
    module = api()
    auth = host(module, config)
    for _ in range(4):
        with pytest.raises(module.AuthError):
            auth.login(USER, 'wrong', '127.0.0.1')
    auth.login(USER, PASSWORD, '127.0.0.1')
    with pytest.raises(module.AuthError):
        auth.login(USER, 'wrong', '127.0.0.1')
    with pytest.raises(module.LoginLimited):
        auth.login(USER, PASSWORD, '127.0.0.1')


def test_ip_failure_table_is_bounded_and_expired_entries_release_capacity(config):
    module = api()
    clock = Clock()
    auth = host(module, config, clock=clock)
    for position in range(1, 1025):
        with pytest.raises(module.AuthError) as error:
            auth.login(USER, 'wrong', '2001:db8::' + format(position, 'x'))
        assert not isinstance(error.value, module.LoginLimited)
    with pytest.raises(module.LoginLimited):
        auth.login(USER, PASSWORD, '2001:db8::ffff')
    clock.advance(900)
    assert auth.active(auth.login(USER, PASSWORD, '2001:db8::ffff'))


def test_failure_limit_uses_canonical_ip_and_refuses_proxy_header_text(config):
    module = api()
    auth = host(module, config)
    for _ in range(5):
        with pytest.raises(module.AuthError):
            auth.login(USER, 'wrong', '2001:db8::1')
    with pytest.raises(module.LoginLimited):
        auth.login(USER, PASSWORD, '2001:0db8:0:0:0:0:0:1')
    with pytest.raises(module.AuthError):
        auth.login(USER, PASSWORD, '127.0.0.1, 198.51.100.1')


def test_global_login_verification_admits_four_and_never_queues_the_fifth(config):
    module = api()
    entered, release, fifth_done = threading.Event(), threading.Event(), threading.Event()
    counter_lock = threading.Lock()
    count = [0, 0]
    results, threads = [], []

    def verify(password, supplied):
        with counter_lock:
            count[0] += 1
            count[1] = max(count)
            if count[0] == 4:
                entered.set()
        try:
            assert release.wait(3), 'fixture verifier was not released'
            return True
        finally:
            with counter_lock:
                count[0] -= 1

    auth = host(module, config, verifier=verify)

    def attempt(position, done=None):
        try:
            results.append(auth.login(USER, PASSWORD, '127.0.0.' + str(position)))
        except Exception as error:
            results.append(error)
        finally:
            if done is not None:
                done.set()

    try:
        for position in range(1, 5):
            thread = threading.Thread(target=attempt, args=(position,), daemon=True)
            threads.append(thread)
            thread.start()
        assert entered.wait(2), 'four independent verifier calls did not enter'
        fifth = threading.Thread(target=attempt, args=(5, fifth_done), daemon=True)
        threads.append(fifth)
        fifth.start()
        assert fifth_done.wait(.5), 'fifth login queued instead of being refused'
        assert len(results) == 1 and isinstance(results[0], module.LoginLimited)
        assert count[1] == 4
    finally:
        release.set()
        for thread in threads:
            thread.join(2)
    assert all(not thread.is_alive() for thread in threads)
    assert sum(isinstance(result, module.WebSession) for result in results) == 4


def test_same_ip_inflight_verification_reserves_the_fifth_failure_slot(config):
    module = api()
    entered, release = threading.Event(), threading.Event()
    outcomes = []

    def verify(password, supplied):
        if password == 'last-pending-failure':
            entered.set()
            assert release.wait(3), 'fixture verifier was not released'
            return False
        return password == PASSWORD

    auth = host(module, config, verifier=verify)
    for _ in range(4):
        with pytest.raises(module.AuthError):
            auth.login(USER, 'wrong', '127.0.0.1')

    def pending():
        try:
            auth.login(USER, 'last-pending-failure', '127.0.0.1')
        except Exception as error:
            outcomes.append(error)

    thread = threading.Thread(target=pending, daemon=True)
    thread.start()
    try:
        assert entered.wait(2)
        with pytest.raises(module.LoginLimited):
            auth.login(USER, PASSWORD, '127.0.0.1')
    finally:
        release.set()
        thread.join(2)
    assert not thread.is_alive()
    assert len(outcomes) == 1 and isinstance(outcomes[0], module.AuthError)
    with pytest.raises(module.LoginLimited):
        auth.login(USER, PASSWORD, '127.0.0.1')


def test_verifier_errors_are_redacted_and_release_global_admission(config):
    module = api()
    attempts = []

    def verify(password, supplied):
        attempts.append(1)
        if len(attempts) <= 4:
            raise OSError('fixture-private-sentinel: provider password')
        return True

    auth = host(module, config, verifier=verify)
    for position in range(1, 5):
        with pytest.raises(module.AuthError) as error:
            auth.login(USER, PASSWORD, '127.0.0.' + str(position))
        assert 'fixture-private-sentinel' not in str(error.value)
        assert PASSWORD not in str(error.value)
    assert auth.active(auth.login(USER, PASSWORD, '127.0.0.5'))


def test_logout_does_not_wait_for_operation_and_queued_old_operation_is_refused(config):
    module = api()
    auth = host(module, config)
    session = auth.login(USER, PASSWORD, '127.0.0.1')
    queued, logged_out = threading.Event(), threading.Event()
    actions, outcomes = [], []

    def second_operation():
        queued.set()
        try:
            with auth.operation(session):
                actions.append('forbidden-dispatch')
        except Exception as error:
            outcomes.append(error)

    def revoke():
        auth.logout(session)
        logged_out.set()

    with auth.operation(session):
        actions.append('admitted-before-logout')
        worker = threading.Thread(target=second_operation, daemon=True)
        worker.start()
        assert queued.wait(1)
        logout = threading.Thread(target=revoke, daemon=True)
        logout.start()
        try:
            assert logged_out.wait(.5), 'logout waited for the business dispatch lock'
            assert session.stop.is_set()
        finally:
            logout.join(.1)
    worker.join(2)
    logout.join(2)
    assert not worker.is_alive() and not logout.is_alive()
    assert actions == ['admitted-before-logout']
    assert len(outcomes) == 1 and isinstance(outcomes[0], module.AuthError)


def test_operation_is_an_explicit_touch_but_cannot_revive_expired_authority(config):
    module = api()
    clock = Clock()
    auth = host(module, config, clock=clock)
    session = auth.login(USER, PASSWORD, '127.0.0.1')
    clock.advance(1799)
    with auth.operation(session):
        assert session.last_seen == 2799.0
    clock.advance(1800)
    with pytest.raises(module.AuthError):
        with auth.operation(session):
            pytest.fail('expired session dispatched an operation')


def test_request_scope_restores_nested_context_and_never_leaks_to_new_threads(config):
    module = api()
    session = host(module, config).login(USER, PASSWORD, '127.0.0.1')
    seen = []
    assert module.current_request_stop() is None
    with pytest.raises(RuntimeError):
        with module.web_request_scope(session):
            assert module.current_request_stop() is session.stop
            thread = threading.Thread(target=lambda: seen.append(module.current_request_stop()))
            thread.start()
            thread.join(1)
            assert seen == [None]
            with module.web_request_scope(None):
                assert module.current_request_stop() is None
            assert module.current_request_stop() is session.stop
            raise RuntimeError('fixture scope exit')
    assert module.current_request_stop() is None


def test_linked_stop_observes_each_parent_and_never_clears_them():
    module = api()
    task, web = threading.Event(), threading.Event()
    linked = module.LinkedRequestStop(task, web)
    assert linked.is_set() is False and linked.wait(.01) is False
    linked.set()
    assert linked.is_set() and not task.is_set() and not web.is_set()
    linked.clear()
    assert linked.is_set() is False
    for parent in (task, web):
        parent.set()
        linked.clear()
        assert linked.is_set() and linked.wait(0)
        assert parent.is_set()
        parent.clear()
    assert linked.is_set() is False


def test_linked_wait_wakes_on_session_revocation_without_a_task_stop(config):
    module = api()
    auth = host(module, config)
    session = auth.login(USER, PASSWORD, '127.0.0.1')
    task = threading.Event()
    linked = module.LinkedRequestStop(task, session.stop)
    waiting, results = threading.Event(), []

    def wait_for_stop():
        waiting.set()
        results.append(linked.wait())

    thread = threading.Thread(target=wait_for_stop, daemon=True)
    thread.start()
    assert waiting.wait(1)
    auth.logout(session)
    thread.join(1)
    assert not thread.is_alive() and results == [True]
    assert linked.is_set() and not task.is_set()
    linked.clear()
    assert linked.is_set() and session.stop.is_set()
