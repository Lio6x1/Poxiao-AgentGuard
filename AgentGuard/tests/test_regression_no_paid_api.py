"""No real provider transport in regression, including inherited child mode."""
import http.client
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
from types import SimpleNamespace

import pytest

from agentguard.core.api_model import ApiModelClient, ApiModelError
from agentguard.core import api_model
from tests.test_api_model import WireFixture

FLAG = 'AGENTGUARD_REGRESSION_NO_PAID_API'


def test_fixture_provider_stays_usable_and_keeps_exchange():
    wire = WireFixture()
    client = ApiModelClient(api_key='SYNTHETIC-ONLY', _opener=wire)
    result = client.chat([{'role': 'user', 'content': 'synthetic fixture'}])
    assert result['role'] == 'assistant'
    assert len(wire.requests) == 1
    assert client.evidence_of_last_call().exchange.response_sha256


def test_default_provider_is_refused_before_transport_and_sent_receipt(monkeypatch):
    monkeypatch.setenv(FLAG, '1')
    client = ApiModelClient(api_key='SYNTHETIC-ONLY')
    calls = []
    def transport(*args):
        calls.append(1)
        raise AssertionError('transport reached')
    monkeypatch.setattr(client, '_transport', transport)
    with pytest.raises(ApiModelError):
        client.chat([{'role': 'user', 'content': 'hello'}])
    assert calls == []
    assert client.requests_attempted == 0
    assert client.evidence_of_last_call().sent is False


@pytest.mark.parametrize('opener', [None, WireFixture()])
def test_regression_default_client_does_not_read_real_credentials_or_old_file(monkeypatch, opener):
    calls = []
    def read(*args, **kwargs):
        calls.append(1)
        return 'SYNTHETIC-ONLY'
    monkeypatch.setenv(FLAG, '1')
    monkeypatch.setattr(api_model, 'read_api_key', read)
    with pytest.raises(ApiModelError, match='regression'):
        ApiModelClient(credential_file='never-opened-private.env', _opener=opener)
    assert calls == []


def test_unmarked_http_provider_is_refused_before_dns_or_socket(monkeypatch):
    calls = []
    def connect(*args, **kwargs):
        calls.append(1)
        raise OSError('synthetic socket sentinel')
    monkeypatch.setattr(socket, 'create_connection', connect)
    with pytest.raises(OSError, match='regression'):
        http.client.HTTPSConnection('api.deepseek.com').connect()
    assert calls == []


@pytest.mark.parametrize('host, tunnel', [
    ('127.provider.invalid', None), ('127.0.0.1', 'api.deepseek.com'),
])
def test_dns_prefix_and_loopback_proxy_do_not_bypass_http_guard(monkeypatch, host, tunnel):
    calls = []
    def connect(*args, **kwargs):
        calls.append(1)
        raise OSError('synthetic socket sentinel')
    monkeypatch.setattr(socket, 'create_connection', connect)
    client = http.client.HTTPSConnection(host)
    if tunnel:
        client.set_tunnel(tunnel)
    with pytest.raises(OSError, match='regression'):
        client.connect()
    assert calls == []


def test_child_default_provider_inherits_refusal_without_a_monkeypatch(monkeypatch):
    monkeypatch.setenv(FLAG, '1')
    code = '''
import json
from agentguard.core.api_model import ApiModelClient, ApiModelError
c=ApiModelClient(api_key='SYNTHETIC-ONLY')
def forbidden(*args): raise AssertionError('real transport reached')
c._transport=forbidden
try: c.chat([{'role':'user','content':'synthetic'}])
except ApiModelError: pass
print(json.dumps({'attempts':c.requests_attempted,'sent':c.evidence_of_last_call().sent}))
'''
    result = subprocess.run([sys.executable, '-B', '-X', 'utf8', '-c', code],
                            cwd=Path(__file__).resolve().parents[1],
                            capture_output=True, timeout=15)
    assert result.returncode == 0
    assert json.loads(result.stdout) == {'attempts': 0, 'sent': False}


@pytest.mark.parametrize('method', ['connect', 'connect_ex', 'create_connection'])
def test_unmarked_socket_transport_cannot_reach_a_provider(monkeypatch, method):
    # Replace the OS seam with a sentinel BEFORE exercising the fixture. Even
    # the red version sends nothing: the test observes admission to the seam.
    from tests import conftest as guards
    calls = []
    def sent(*args, **kwargs):
        calls.append(1)
        return 0
    if method == 'create_connection':
        monkeypatch.setattr(socket, method, sent)
    else:
        monkeypatch.setattr(socket.socket, method, sent)
    request = SimpleNamespace(node=SimpleNamespace(get_closest_marker=lambda *a: None))
    guard = guards.agentguard_offline_guard.__wrapped__(request, monkeypatch)
    next(guard)
    try:
        with pytest.raises(OSError, match='non-loopback'):
            if method == 'create_connection':
                socket.create_connection(('api.deepseek.com', 443))
            else:
                with socket.socket() as client:
                    getattr(client, method)(('api.deepseek.com', 443))
        assert calls == []
        if method == 'create_connection':
            assert socket.create_connection(('127.0.0.1', 443)) == 0
        else:
            with socket.socket() as client:
                assert getattr(client, method)(('127.0.0.1', 443)) == 0
        assert calls == [1]
    finally:
        guard.close()
