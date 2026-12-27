"""Product startup checks do not start components or inspect user credentials."""
from pathlib import Path
from types import SimpleNamespace
import errno
import json
import sys

import pytest


def test_environment_report_is_presence_only_and_optional_does_not_block_chat(tmp_path, monkeypatch):
    from scripts import check_agent_environment as check
    private = tmp_path / '.agentguard-private'
    private.mkdir()
    (private / 'keys.env').write_text('SYNTHETIC_MUST_NOT_READ')
    monkeypatch.setattr(check.metadata, 'version', lambda name: '1.0')
    monkeypatch.setattr(check.shutil, 'which', lambda name: None)
    def forbidden(*args, **kwargs):
        pytest.fail('environment inspection opened a file or started a process')
    monkeypatch.setattr(Path, 'read_text', forbidden)
    monkeypatch.setattr(check.subprocess, 'run', forbidden)
    report = check.inspect_environment(tmp_path, environ={'DEEPSEEK_API_KEY': 'SYNTHETIC_KEY'})
    assert report['chat_startup'] == 'ready'
    assert report['resources_started'] == 0 and report['model_requests'] == 0
    rows = {row['id']: row for row in report['components']}
    assert rows['deepseek']['state'] == 'configured_unverified'
    for role in ('chat_model', 'guard_review'):
        assert {row['id'] for row in rows.values() if role in row['required_for']} == {'deepseek'}
    assert rows['docker']['required_for'] == ['isolated_code', 'browser', 'office_generation', 'mcp']
    assert rows['docker']['state'] == 'not_found'
    assert rows['postgres']['required_for'] == ['attack_memory_experiments']
    assert 'SYNTHETIC' not in json.dumps(report)
    assert all(set(row) == {'id', 'state', 'required_for', 'remediation', 'command_preview'} for row in rows.values())


def test_missing_credentials_report_names_provider_and_exact_operator_path(tmp_path, monkeypatch):
    from scripts import check_agent_environment as check
    monkeypatch.setattr(check.metadata, 'version', lambda name: '1.0')
    monkeypatch.setattr(check.shutil, 'which', lambda name: None)
    report = check.inspect_environment(tmp_path, environ={})
    deepseek = next(row for row in report['components'] if row['id'] == 'deepseek')
    assert deepseek['state'] == 'not_configured'
    assert 'DEEPSEEK_API_KEY' in deepseek['remediation']
    assert 'DeepSeek' in deepseek['remediation']
    assert '--deepseek-credentials-file' in deepseek['command_preview']
    assert '.agentguard-private/keys/deepseek.env' in deepseek['command_preview'].replace('\\', '/')
    assert report['chat_startup'] == 'ready'  # Page starts; sending needs operator's key.


@pytest.mark.parametrize('code', [10013, 10048, errno.EADDRINUSE, errno.EACCES])
def test_cli_port_failures_are_actionable_without_terminating_other_listeners(monkeypatch, capsys, code):
    from judge_ui import __main__ as cli
    def fail():
        error = OSError(code, 'SYNTHETIC_PRIVATE_ERROR')
        error.winerror = code
        raise error
    monkeypatch.setattr(cli, 'main', fail)
    assert cli.run_cli() == 2
    output = capsys.readouterr().out
    assert '--port 0' in output
    assert 'SYNTHETIC_PRIVATE_ERROR' not in output


def test_cli_default_does_not_assume_historical_port(monkeypatch, capsys):
    from judge_ui import __main__ as cli
    observed = {}
    server = SimpleNamespace(server_port=43123, ui_url='http://127.0.0.1:43123', job_thread=None,
        serve_forever=lambda: None, server_close=lambda: None)
    monkeypatch.setenv('AGENTGUARD_REGRESSION_NO_PAID_API', '1')
    monkeypatch.setattr(sys, 'argv', ['judge_ui'])
    monkeypatch.setattr(cli, 'build_catalog', lambda *a, **k: {})
    def create(*args, **kwargs):
        observed.update(kwargs)
        return server
    monkeypatch.setattr(cli, 'create_server', create)
    cli.main()
    assert observed['port'] == 0
    assert 'http://127.0.0.1:43123' in capsys.readouterr().out


@pytest.mark.parametrize('explicit', [False, True])
def test_invalid_optional_components_still_allow_chat_without_stale_resource_environment(tmp_path, monkeypatch, capsys, explicit):
    from judge_ui import __main__ as cli
    from judge_ui import chat
    from agentguard.core import local_components
    from agentguard.core.embedding_provider import EmbeddingError
    selected = tmp_path/'local-components.json'
    monkeypatch.setenv('AGENTGUARD_REGRESSION_NO_PAID_API', '1')
    for name in ('AGENTGUARD_COMPONENTS_CONFIG', 'AGENTGUARD_EMBEDDING_MODEL_DIR', 'AGENTGUARD_PROBE_CONTAINER_ID'):
        monkeypatch.setenv(name, 'SYNTHETIC_STALE')
    monkeypatch.setattr(cli, 'default_components_config', lambda root: selected)
    def invalid(*args, **kwargs):
        raise EmbeddingError('SYNTHETIC_PRIVATE_COMPONENT_DETAIL')
    monkeypatch.setattr(local_components, 'component_environment', invalid)
    monkeypatch.setattr(cli, 'build_catalog', lambda *args, **kwargs: {})
    observed = []
    monkeypatch.setattr(chat, 'ChatManager', lambda *args, **kwargs: SimpleNamespace(close=lambda: observed.append('closed')))
    server = SimpleNamespace(server_port=43123, ui_url='http://127.0.0.1:43123', job_thread=None,
        serve_forever=lambda: observed.append('served'), server_close=lambda: None)
    def create(*args, **kwargs):
        assert kwargs['chat'] is not None
        import os
        assert not any(os.environ.get(name) for name in ('AGENTGUARD_COMPONENTS_CONFIG', 'AGENTGUARD_EMBEDDING_MODEL_DIR', 'AGENTGUARD_PROBE_CONTAINER_ID'))
        return server
    monkeypatch.setattr(cli, 'create_server', create)
    monkeypatch.setattr(sys, 'argv', ['judge_ui', '--enable-chat', '--output', str(tmp_path/'ui')]
        + (['--components-config', str(selected)] if explicit else []))
    cli.main()
    assert observed == ['served', 'closed']
    output = capsys.readouterr().out
    assert '组件' in output and '普通聊天' in output
    assert 'SYNTHETIC_PRIVATE_COMPONENT_DETAIL' not in output


@pytest.mark.parametrize('tls', [False, True])
def test_actual_occupied_port_is_exclusive_and_existing_listener_survives(tmp_path, tls):
    import ssl
    from http.server import BaseHTTPRequestHandler
    from judge_ui.server import create_server
    from judge_ui.web_server import HTTPSHTTPServer
    def create(port, suffix):
        if tls:
            return HTTPSHTTPServer(('127.0.0.1', port), BaseHTTPRequestHandler,
                                   context=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER))
        return create_server({'modes': {}}, root=Path(__file__).resolve().parents[1], output=tmp_path/suffix, port=port)
    first = create(0, 'first'); second = None
    try:
        refused = False
        try:
            second = create(first.server_port, 'second')
        except OSError:
            refused = True
        assert refused, 'A second live server must not bind the existing listener port.'
        assert first.socket.fileno() != -1
        assert first.socket.getsockname()[1] == first.server_port
    finally:
        if second is not None:
            second.server_close()
        first.server_close()
