"""Startup uses only synthetic, explicitly registered local credential files."""
import os
import sys
import threading
from pathlib import Path
from types import SimpleNamespace

import pytest


KEY_NAMES = ('DEEPSEEK_API_KEY', 'UNSUPPORTED_API_KEY')


def startup(tmp_path, monkeypatch, *, arguments=(), offline=False):
    from judge_ui import __main__ as launcher
    from judge_ui import chat, local_runner

    root = tmp_path / 'project'
    root.mkdir(exist_ok=True)
    observed = {}
    monkeypatch.setattr(launcher, '__file__', str(root / 'judge_ui/__main__.py'))
    monkeypatch.setattr(sys, 'argv', ['judge_ui', *arguments])
    monkeypatch.setenv('AGENTGUARD_REGRESSION_NO_PAID_API', '1' if offline else '0')
    monkeypatch.setattr(launcher, 'default_components_config', lambda root: None)
    monkeypatch.setattr(launcher, 'default_project_state', lambda output: root / 'project-state')
    monkeypatch.setattr(launcher, 'build_catalog', lambda *args, **kwargs: {'modes': {}})
    monkeypatch.setattr(local_runner, 'LocalTestRunner', lambda root: object())

    class Chat:
        def __init__(self, *args, **kwargs):
            observed['chat_credentials'] = {name: os.environ.get(name) for name in KEY_NAMES}

        def close(self):
            observed['chat_closed'] = True

    def create_server(*args, **kwargs):
        observed['server_credentials'] = {name: os.environ.get(name) for name in KEY_NAMES}
        return SimpleNamespace(server_port=0, ui_url='http://127.0.0.1:0',
            job_thread=None, stop_event=threading.Event(), serve_forever=lambda: None,
            server_close=lambda: None)

    monkeypatch.setattr(chat, 'ChatManager', Chat)
    monkeypatch.setattr(launcher, 'create_server', create_server)
    launcher.main()
    return observed


def named_file(tmp_path, filename, body):
    path = tmp_path / 'project/.agentguard-private/keys' / filename
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(body, encoding='utf-8')
    return path


@pytest.fixture(autouse=True)
def isolated_credentials(monkeypatch):
    for name in KEY_NAMES:
        # Register the original absence with MonkeyPatch before startup mutates env.
        monkeypatch.setenv(name, '')
        monkeypatch.delenv(name, raising=False)


@pytest.mark.parametrize('argument', ['--enable-chat', '--enable-tests'])
def test_chat_startup_loads_registered_defaults_before_manager_and_bootstrap(tmp_path, monkeypatch, argument):
    named_file(tmp_path, 'deepseek.env', 'DEEPSEEK_API_KEY=synthetic-default-deepseek\n')
    named_file(tmp_path, 'unsupported.env', 'UNSUPPORTED_API_KEY=synthetic-default-unsupported\n')
    observed = startup(tmp_path, monkeypatch, arguments=(argument,))
    expected = dict(DEEPSEEK_API_KEY='synthetic-default-deepseek', UNSUPPORTED_API_KEY=None)
    assert observed['chat_credentials'] == observed['server_credentials'] == expected
    assert observed['chat_closed'] is True


def test_existing_environment_has_priority_over_default_files(tmp_path, monkeypatch):
    monkeypatch.setenv('DEEPSEEK_API_KEY', 'synthetic-existing-deepseek')
    named_file(tmp_path, 'deepseek.env', 'DEEPSEEK_API_KEY=synthetic-default-deepseek\n')
    observed = startup(tmp_path, monkeypatch, arguments=('--enable-chat',))
    assert observed['chat_credentials']['DEEPSEEK_API_KEY'] == 'synthetic-existing-deepseek'


def test_explicit_cli_file_still_has_priority_over_existing_environment(tmp_path, monkeypatch):
    monkeypatch.setenv('DEEPSEEK_API_KEY', 'synthetic-existing-deepseek')
    named_file(tmp_path, 'deepseek.env', 'DEEPSEEK_API_KEY=synthetic-default-deepseek\n')
    explicit = tmp_path / 'explicit.env'
    explicit.write_text('DEEPSEEK_API_KEY=synthetic-explicit-deepseek\n', encoding='utf-8')
    observed = startup(tmp_path, monkeypatch,
        arguments=('--enable-chat', '--deepseek-credentials-file', str(explicit)))
    assert observed['chat_credentials']['DEEPSEEK_API_KEY'] == 'synthetic-explicit-deepseek'


def test_startup_only_reads_registered_deepseek_file(tmp_path, monkeypatch):
    from agentguard.core import api_model

    target = named_file(tmp_path, 'deepseek.env', 'DEEPSEEK_API_KEY=synthetic-default-deepseek\n')
    named_file(tmp_path, 'unsupported.env', 'UNSUPPORTED_API_KEY=synthetic-unused\n')
    original = api_model.read_api_key
    def read_only(name, *, credential_file, **kwargs):
        assert name == 'DEEPSEEK_API_KEY' and credential_file == target
        return original(name, credential_file=credential_file, **kwargs)
    monkeypatch.setattr(api_model, 'read_api_key', read_only)
    observed = startup(tmp_path, monkeypatch, arguments=('--enable-chat',))
    assert observed['chat_credentials']['DEEPSEEK_API_KEY'] == 'synthetic-default-deepseek'
    assert observed['chat_credentials']['UNSUPPORTED_API_KEY'] is None


def test_generic_cli_option_uses_only_deepseek_from_a_legacy_file(tmp_path, monkeypatch):
    supplied = tmp_path / 'explicit.env'
    supplied.write_text('DEEPSEEK_API_KEY=synthetic-selected\nUNSUPPORTED_API_KEY=synthetic-unused\n',
                        encoding='utf-8')
    observed = startup(tmp_path, monkeypatch, arguments=('--enable-chat', '--credentials-file', str(supplied)))
    assert observed['chat_credentials'] == dict(DEEPSEEK_API_KEY='synthetic-selected', UNSUPPORTED_API_KEY=None)


def test_cli_help_exposes_only_current_credentials_and_neutral_archive_option(tmp_path, monkeypatch, capsys):
    with pytest.raises(SystemExit) as exc:
        startup(tmp_path, monkeypatch, arguments=('--help',))
    assert exc.value.code == 0
    usage = capsys.readouterr().out
    assert '--deepseek-credentials-file' in usage and '--case-index' not in usage
    assert '--unsupported-credentials-file' not in usage


def test_removed_provider_cli_flag_never_resolves_credentials(tmp_path, monkeypatch):
    from agentguard.core import api_model
    monkeypatch.setattr(api_model, 'read_api_key', lambda *args, **kwargs: pytest.fail('unexpected lookup'))
    with pytest.raises(SystemExit) as exc:
        startup(tmp_path, monkeypatch, arguments=('--enable-chat', '--unsupported-credentials-file', 'unused.env'))
    assert exc.value.code == 2


@pytest.mark.parametrize('arguments,offline', [((), False), (('--enable-chat',), True)])
def test_browsing_or_offline_regression_never_reads_default_private_files(tmp_path, monkeypatch, arguments, offline):
    from agentguard.core import api_model

    monkeypatch.setattr(api_model, 'read_api_key', lambda *args, **kwargs: pytest.fail('Private credential lookup forbidden'))
    startup(tmp_path, monkeypatch, arguments=arguments, offline=offline)


def test_missing_defaults_keep_the_chat_page_available(tmp_path, monkeypatch):
    named_file(tmp_path, 'unregistered.env', 'DEEPSEEK_API_KEY=synthetic-do-not-discover\n')
    observed = startup(tmp_path, monkeypatch, arguments=('--enable-chat',))
    assert observed['chat_credentials'] == {name: None for name in KEY_NAMES}
