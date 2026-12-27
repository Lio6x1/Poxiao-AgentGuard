"""Opening the local page never dispatches a model or starts a component."""
import sys
import os
import shutil
import subprocess
from pathlib import Path
import webbrowser
from types import SimpleNamespace

import pytest


@pytest.fixture(autouse=True)
def no_real_machine_components(monkeypatch):
    monkeypatch.setenv('AGENTGUARD_REGRESSION_NO_PAID_API', '1')


@pytest.mark.parametrize('browser_result', [True, False, OSError('no desktop')])
def test_browser_opens_only_after_successful_bind_and_server_still_runs(monkeypatch, browser_result):
    from judge_ui import __main__ as cli
    calls = []
    server = SimpleNamespace(server_port=12345, job_thread=None,
        serve_forever=lambda: calls.append('serve'), server_close=lambda: calls.append('close'))
    monkeypatch.setattr(sys, 'argv', ['judge_ui', '--port', '0', '--open-browser'])
    monkeypatch.setattr(cli, 'build_catalog', lambda *a, **k: {})
    def bind(*a, **k):
        calls.append('bind')
        return server
    monkeypatch.setattr(cli, 'create_server', bind)
    def open_page(url):
        calls.append(url)
        if isinstance(browser_result, Exception):
            raise browser_result
        return browser_result
    monkeypatch.setattr(webbrowser, 'open', open_page)
    cli.main()
    assert calls == ['bind', 'http://127.0.0.1:12345/', 'serve', 'close']


def test_no_browser_is_opened_when_port_bind_fails(monkeypatch):
    from judge_ui import __main__ as cli
    monkeypatch.setattr(sys, 'argv', ['judge_ui', '--open-browser'])
    monkeypatch.setattr(cli, 'build_catalog', lambda *a, **k: {})
    def occupied(*a, **k):
        raise OSError('port occupied')
    monkeypatch.setattr(cli, 'create_server', occupied)
    monkeypatch.setattr(webbrowser, 'open', lambda *a, **k: pytest.fail('not bound'))
    with pytest.raises(OSError, match='occupied'):
        cli.main()


def test_delivery_includes_only_current_launchers_without_git(tmp_path):
    import json
    from scripts.delivery import candidates_for
    from scripts.package_agent import WINDOWS_LAUNCHERS
    retired = {'setup_review.cmd', 'start_review.cmd', '启动HTML界面.cmd', '启动验证台.cmd'}
    (tmp_path/'DELIVERY_MANIFEST.json').write_text(json.dumps({'files': dict.fromkeys(retired)}))
    (tmp_path/'tools').mkdir()
    for name in (*WINDOWS_LAUNCHERS, 'tools/unlisted.cmd', *retired):
        (tmp_path/name).write_text('@echo off\n')
    assert {name for name in candidates_for(tmp_path) if name.endswith('.cmd')} == set(WINDOWS_LAUNCHERS)


def test_workbench_includes_new_assets_before_first_commit(tmp_path, monkeypatch):
    from scripts.delivery import candidates_for
    (tmp_path/'.git').mkdir()
    monkeypatch.setattr(subprocess, 'check_output', lambda *args, **kwargs: b'')
    assets = {'judge_ui/assets/trace.html', 'judge_ui/assets/compare_archive.js',
              'judge_ui/local_status.py', 'docs/current/环境配置指南.md'}
    for name in assets | {'judge_ui/assets/unlisted.js'}:
        path = tmp_path/name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.touch()
    inventory = candidates_for(tmp_path)
    assert assets <= inventory
    assert 'judge_ui/assets/unlisted.js' not in inventory


@pytest.mark.skipif(os.name != 'nt', reason='Windows batch launchers')
@pytest.mark.parametrize('arguments,guard,expected', [
    ([], False, ['--chat', '--live-exec']),
    ([], True, ['--offline']),
    (['--offline', '--no-browser'], False, ['--offline', '--no-browser']),
    (['--offline', '--no-browser'], True, ['--offline', '--no-browser']),
])
def test_chinese_launcher_forwards_arguments_without_starting_the_app(tmp_path, arguments, guard, expected):
    """Exercise the real batch files, substituting an inert, local argument recorder."""
    import json
    source = Path(__file__).resolve().parents[1]
    clean = tmp_path/'中文 复验'/'AgentGuard-Final'
    (clean/'tools').mkdir(parents=True)
    (clean/'judge_ui').mkdir()
    for name in ('启动破晓智盾.cmd', 'tools/start_review.cmd'):
        shutil.copyfile(source/name, clean/name)
    (clean/'judge_ui/offline.py').write_text(
        'import sys,json,os\nprint(json.dumps([os.getcwd(),sys.argv[1:]]))\n', encoding='utf8')
    env = {name: os.environ[name] for name in ('SystemRoot','WINDIR','COMSPEC','PATH','TEMP','TMP')
           if name in os.environ}
    env.update(POXIAO_PYTHON=sys.executable)
    if guard:
        env['AGENTGUARD_REGRESSION_NO_PAID_API'] = '1'
    cmd = str(Path(env['SystemRoot'])/'System32/cmd.exe')
    command = f'"{cmd}" /d /s /c ""{clean / "启动破晓智盾.cmd"}" {" ".join(arguments)}"'
    result = subprocess.run(command, cwd=tmp_path, env=env, stdin=subprocess.DEVNULL,
                            capture_output=True, check=True, timeout=30)
    cwd, argv = json.loads(result.stdout.splitlines()[-1])
    assert Path(cwd).samefile(clean)
    assert argv == expected


@pytest.mark.parametrize('args,guard,chat_on,live_on', [
    (['--chat', '--live-exec', '--offline'], False, False, False),
    (['--offline', '--live-exec'], False, False, False),
    (['--chat', '--live-exec'], True, False, False),
    (['--live-exec'], False, True, True),
    (['--chat'], False, True, False),
])
def test_offline_and_no_paid_flags_survive_isolated_restart(monkeypatch, args, guard, chat_on, live_on):
    from unittest.mock import MagicMock
    from judge_ui import __main__, chat, offline, server
    env = {'DEEPSEEK_API_KEY': 'dummy', 'UNSUPPORTED_API_KEY': 'dummy',
           'SystemDrive': 'C:', 'ProgramData': r'C:\ProgramData'}
    if guard:
        env['AGENTGUARD_REGRESSION_NO_PAID_API'] = '1'
    cli = SimpleNamespace(flags=SimpleNamespace(isolated=False), path=[],
                          argv=['offline.py', '--no-browser', *args], executable=sys.executable)
    child = MagicMock(return_value=0)
    monkeypatch.setattr(sys, 'argv', cli.argv)
    monkeypatch.setattr(offline, 'sys', cli)
    monkeypatch.setattr(offline, 'os', SimpleNamespace(environ=env))
    monkeypatch.setattr(offline, 'subprocess', SimpleNamespace(call=child))
    assert offline.main() == 0
    clean = child.call_args.kwargs['env']
    assert ('DEEPSEEK_API_KEY' in clean) is chat_on
    assert 'UNSUPPORTED_API_KEY' not in clean
    assert clean['SystemDrive'] == 'C:' and clean['ProgramData'] == env['ProgramData']
    assert (clean.get('AGENTGUARD_REGRESSION_NO_PAID_API') == '1') is not chat_on
    cli.flags.isolated = True
    offline.os.environ = clean
    bind, load_credentials = MagicMock(), MagicMock()
    monkeypatch.setattr(server, 'create_server', bind)
    monkeypatch.setattr(chat, 'ChatManager', MagicMock())
    monkeypatch.setattr(__main__, 'load_default_chat_credentials', load_credentials)
    assert offline.main() == 0
    assert load_credentials.called is chat_on
    assert bind.call_args.kwargs['interactive_chat'] is chat_on
    assert bind.call_args.kwargs['live_exec'] is live_on


def test_benchmark_credentials_are_project_local_and_respect_no_paid(tmp_path, monkeypatch):
    from scripts import temp0_benchmark_runner as runner
    env = {'AGENTGUARD_REGRESSION_NO_PAID_API': '1', 'DEEPSEEK_API_KEY': 'dummy'}
    monkeypatch.setattr(runner, 'os', SimpleNamespace(environ=env))
    checked = []
    monkeypatch.setattr(Path, 'is_file', lambda path: checked.append(path) or False)
    with pytest.raises(RuntimeError, match='禁止'):
        runner.resolve_deepseek_credentials(tmp_path)
    assert not checked
    del env['AGENTGUARD_REGRESSION_NO_PAID_API']
    assert runner.resolve_deepseek_credentials(tmp_path) == {'api_key': 'dummy'}
    assert checked == [tmp_path / '.agentguard-private/keys/deepseek.env']


@pytest.mark.parametrize('args', [['-m', 'unittest', 'test_mcp_discovery.DiscoveryTests'], ['test_pi.py']])
def test_missing_pi_prerequisite_is_not_a_successful_skip(tmp_path, args):
    folder = Path(__file__).resolve().parents[1] / 'AgentGuard-Pi'
    env = {name: os.environ[name] for name in ('SystemRoot', 'WINDIR', 'TEMP', 'TMP') if name in os.environ}
    env.update(AG_PI_CLI=str(tmp_path / 'missing-cli.js'), AGENTGUARD_REGRESSION_NO_PAID_API='1')
    result = subprocess.run([sys.executable, '-B', '-X', 'utf8', *args], cwd=folder, env=env,
                            capture_output=True, timeout=30)
    assert result.returncode != 0
    assert b'AG_PI_CLI' in result.stderr
