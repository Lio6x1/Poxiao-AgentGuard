"""Only synthetic tmp credentials; no provider request or real private lookup."""
import os
from pathlib import Path
import subprocess
import sys
from types import SimpleNamespace

import pytest


ROOT = Path(__file__).resolve().parents[1]
SECRET = 'synthetic-wizard-secret'


def test_cli_rejects_key_arguments_without_echo_or_configuration(tmp_path):
    result = subprocess.run([sys.executable, '-B', '-X', 'utf8', '-m',
        'scripts.configure_api', '--key', SECRET], cwd=ROOT,
        text=True, encoding='utf-8', capture_output=True, timeout=10)
    assert result.returncode == 2
    assert SECRET not in result.stdout + result.stderr
    assert 'Traceback' not in result.stderr


@pytest.fixture
def project(tmp_path, monkeypatch):
    from scripts import configure_api
    root = tmp_path/'project'
    root.mkdir()
    monkeypatch.setattr(configure_api, 'secure_directory',
                        lambda path: path.mkdir(parents=True, exist_ok=True))
    return root, configure_api


def inputs(values):
    iterator = iter(values)
    return lambda prompt: next(iterator)


def key_file(root, provider='deepseek', value='synthetic-old-key'):
    name = 'DEEPSEEK_API_KEY' if provider == 'deepseek' else 'UNSUPPORTED_API_KEY'
    path = root/'.agentguard-private/keys'/(provider+'.env')
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(name+'='+value+'\n', encoding='utf-8')
    return path


def test_default_deepseek_saves_only_its_fixed_file_without_echo(project, monkeypatch):
    root, module = project
    from agentguard.core.api_model import read_api_key
    monkeypatch.setenv('DEEPSEEK_API_KEY', 'synthetic-existing-env')
    shown = []
    result = module.configure(root, hidden_input=inputs([SECRET]),
                              prompt=lambda text: pytest.fail('unexpected prompt'), emit=shown.append)
    target = root/'.agentguard-private/keys/deepseek.env'
    assert read_api_key('DEEPSEEK_API_KEY', credential_file=target, environ={}) == SECRET
    assert result['saved'] == ['deepseek'] and result['failed'] == []
    assert sorted(p.name for p in target.parent.iterdir()) == ['deepseek.env']
    assert SECRET not in '\n'.join(shown) and 'synthetic-existing-env' not in '\n'.join(shown)
    assert any('DEEPSEEK_API_KEY' in line for line in shown)
    assert os.environ['DEEPSEEK_API_KEY'] == 'synthetic-existing-env'


def test_removed_dual_provider_option_cannot_prompt_or_save(project):
    root, module = project
    with pytest.raises(ValueError):
        module.configure(root, '2', hidden_input=lambda text: pytest.fail('removed provider prompted'))
    assert not (root/'.agentguard-private').exists()


def test_keep_existing_validates_file_even_if_environment_exists(project, monkeypatch):
    root, module = project
    path = key_file(root, value='invalid key with spaces')
    before = path.read_bytes()
    monkeypatch.setenv('DEEPSEEK_API_KEY', 'synthetic-valid-env')
    result = module.configure(root, prompt=inputs(['']),
        hidden_input=lambda text: pytest.fail('retained key prompted'), emit=lambda text: None)
    assert result['failed'] == ['deepseek'] and result['saved'] == []
    assert path.read_bytes() == before


def test_existing_file_is_kept_by_default_without_reading_unselected_provider(project, monkeypatch):
    root, module = project
    path = key_file(root)
    other = key_file(root, 'unsupported', 'invalid unused key')
    before, other_before = path.read_bytes(), other.read_bytes()
    original = module.read_api_key
    def reader(name, **kwargs):
        assert name == 'DEEPSEEK_API_KEY'
        return original(name, **kwargs)
    monkeypatch.setattr(module, 'read_api_key', reader)
    result = module.configure(root, prompt=inputs(['']),
        hidden_input=lambda text: pytest.fail('retained key prompted'), emit=lambda text: None)
    assert result['kept'] == ['deepseek'] and result['saved'] == []
    assert path.read_bytes() == before and other.read_bytes() == other_before


@pytest.mark.parametrize('action,new_key', [('0', SECRET), ('U', 'invalid key value')])
def test_cancel_or_invalid_update_preserves_existing_bytes(project, action, new_key):
    root, module = project
    path = key_file(root)
    before = path.read_bytes()
    result = module.configure(root, prompt=inputs([action]),
        hidden_input=inputs([new_key]), emit=lambda text: None)
    assert result['saved'] == []
    assert path.read_bytes() == before


def test_explicit_update_atomically_replaces_selected_existing_file(project):
    root, module = project
    path = key_file(root)
    result = module.configure(root, prompt=inputs(['U']),
        hidden_input=inputs([SECRET]), emit=lambda text: None)
    assert result['saved'] == ['deepseek'] and result['failed'] == []
    assert path.read_text('utf-8') == 'DEEPSEEK_API_KEY='+SECRET+'\n'


def test_bad_initial_input_cannot_create_credential_directory(project):
    root, module = project
    result = module.configure(root, hidden_input=inputs(['invalid key']), emit=lambda text: None)
    assert result['saved'] == [] and result['failed'] == ['deepseek']
    assert not (root/'.agentguard-private').exists()


@pytest.mark.parametrize('mistaken_input', [
    'DEEPSEEK_API_KEY=synthetic-token', 'UNSUPPORTED_API_KEY=synthetic-token',
    '<your-key>', 'xxxx', 'YOUR_API_KEY', '0', '1', '2', '"synthetic-token"', "'synthetic-token'",
])
def test_assignment_quotes_and_document_placeholders_are_not_saved(project, mistaken_input):
    root, module = project
    path = key_file(root)
    before = path.read_bytes()
    shown = []
    result = module.configure(root, prompt=inputs(['U']),
        hidden_input=inputs([mistaken_input]), emit=shown.append)
    assert result['failed'] == ['deepseek'] and result['saved'] == []
    assert path.read_bytes() == before
    assert mistaken_input not in '\n'.join(shown)


def test_write_failure_preserves_existing_files_and_redacts_errors(project, monkeypatch):
    root, module = project
    target = key_file(root)
    other = key_file(root, 'unsupported')
    before = target.read_bytes(), other.read_bytes()
    def fail(temporary, target, **kwargs):
        raise PermissionError('synthetic-private-error '+SECRET)
    monkeypatch.setattr(module, 'replace_private_file', fail)
    shown = []
    result = module.configure(root, prompt=inputs(['U']), hidden_input=inputs([SECRET]), emit=shown.append)
    assert result['saved'] == [] and result['failed'] == ['deepseek']
    assert (target.read_bytes(), other.read_bytes()) == before
    assert SECRET not in '\n'.join(shown) and 'synthetic-private-error' not in '\n'.join(shown)
    assert sorted(p.name for p in other.parent.iterdir()) == ['deepseek.env', 'unsupported.env']


def test_concurrent_existing_file_change_is_not_overwritten(project):
    root, module = project
    path = key_file(root)
    def changed(text):
        path.write_text('DEEPSEEK_API_KEY=synthetic-concurrent-key\n', encoding='utf-8')
        return SECRET
    result = module.configure(root, prompt=inputs(['U']), hidden_input=changed, emit=lambda text: None)
    assert result['failed'] == ['deepseek'] and result['saved'] == []
    assert path.read_text('utf-8') == 'DEEPSEEK_API_KEY=synthetic-concurrent-key\n'


def test_change_at_atomic_helper_entry_still_binds_original_confirmation(project, monkeypatch):
    root, module = project
    path = key_file(root)
    original = module.replace_private_file
    def concurrent(temporary, target, **kwargs):
        target.write_text('DEEPSEEK_API_KEY=synthetic-last-moment-change\n', encoding='utf-8')
        original(temporary, target, **kwargs)
    monkeypatch.setattr(module, 'replace_private_file', concurrent)
    result = module.configure(root, prompt=inputs(['U']), hidden_input=inputs([SECRET]), emit=lambda text: None)
    assert result['failed'] == ['deepseek'] and result['saved'] == []
    assert path.read_text('utf-8') == 'DEEPSEEK_API_KEY=synthetic-last-moment-change\n'


def test_save_phase_interrupt_reports_unconfirmed_state(project, monkeypatch, capsys):
    root, module = project
    target = key_file(root)
    before = target.read_bytes()
    monkeypatch.delenv('AGENTGUARD_REGRESSION_NO_PAID_API', raising=False)
    monkeypatch.setattr(module, '__file__', str(root/'scripts/configure_api.py'))
    monkeypatch.setattr(module.sys, 'stdin', SimpleNamespace(isatty=lambda: True))
    monkeypatch.setattr('builtins.input', inputs(['U']))
    monkeypatch.setattr(module.getpass, 'getpass', inputs([SECRET]))
    def interrupt(*args, **kwargs):
        raise KeyboardInterrupt
    monkeypatch.setattr(module, 'replace_private_file', interrupt)
    assert module.main([]) == 1
    shown = capsys.readouterr().out
    assert '保存状态未确认' in shown and '已取消，未更改配置' not in shown
    assert target.read_bytes() == before
    assert SECRET not in shown


def test_new_file_race_never_overwrites_another_writer(project, monkeypatch):
    root, module = project
    original = module.publish_upload
    def race(temporary, target):
        target.write_text('DEEPSEEK_API_KEY=synthetic-raced-key\n', encoding='utf-8')
        original(temporary, target)
    monkeypatch.setattr(module, 'publish_upload', race)
    result = module.configure(root, hidden_input=inputs([SECRET]), emit=lambda text: None)
    assert result['failed'] == ['deepseek'] and result['saved'] == []
    assert (root/'.agentguard-private/keys/deepseek.env').read_text('utf-8') == 'DEEPSEEK_API_KEY=synthetic-raced-key\n'


def test_private_permissions_are_prepared_before_secret_publication(project, monkeypatch):
    root, module = project
    prepared = []
    def secure(path):
        path.mkdir(parents=True, exist_ok=True)
        prepared.append(path)
    original = module.publish_upload
    def publish(temporary, target):
        assert prepared == [target.parent]
        original(temporary, target)
    monkeypatch.setattr(module, 'secure_directory', secure)
    monkeypatch.setattr(module, 'publish_upload', publish)
    assert module.configure(root, hidden_input=inputs([SECRET]), emit=lambda text: None)['failed'] == []


def test_inaccessible_ancestor_is_rejected_before_staging_a_key(project, monkeypatch):
    root, module = project
    def denied(*args, **kwargs):
        raise PermissionError('unavailable parent')
    def unexpected(*args, **kwargs):
        pytest.fail('a key must not be staged before the parent chain is pinned')
    monkeypatch.setattr(module, 'pinned_directory', denied)
    monkeypatch.setattr(module, '_save_pinned', unexpected)
    shown = []
    result = module.configure(root, hidden_input=inputs([SECRET]), emit=shown.append)
    assert result['failed'] == ['deepseek']
    assert not any((root / '.agentguard-private/keys').iterdir())
    assert SECRET not in str(shown) and '上级目录' in str(shown)


def test_hardlinked_named_file_is_refused_before_hidden_input(project):
    root, module = project
    source = root/'synthetic-other.env'
    source.write_text('DEEPSEEK_API_KEY=synthetic-old-key\n', encoding='utf-8')
    target = root/'.agentguard-private/keys/deepseek.env'
    target.parent.mkdir(parents=True)
    os.link(source, target)
    before = source.read_bytes()
    result = module.configure(root,
        hidden_input=lambda text: pytest.fail('unsafe target prompted'), emit=lambda text: None)
    assert result['failed'] == ['deepseek']
    assert source.read_bytes() == before and target.read_bytes() == before


@pytest.mark.parametrize('failed_boundary', ['permissions', 'flush'])
def test_permission_or_staged_write_failure_preserves_old_file_and_cleans_own_stage(
        project, monkeypatch, failed_boundary):
    root, module = project
    target = key_file(root)
    before = target.read_bytes()
    def fail(*args):
        raise PermissionError('synthetic-private-error '+SECRET)
    if failed_boundary == 'permissions':
        monkeypatch.setattr(module, 'secure_directory', fail)
    else:
        monkeypatch.setattr(module.os, 'fsync', fail)
    shown = []
    result = module.configure(root, prompt=inputs(['U']), hidden_input=inputs([SECRET]), emit=shown.append)
    assert result['failed'] == ['deepseek'] and result['saved'] == []
    assert target.read_bytes() == before
    assert [path.name for path in target.parent.iterdir()] == ['deepseek.env']
    assert SECRET not in '\n'.join(shown)


@pytest.mark.parametrize('exc', [EOFError, KeyboardInterrupt])
def test_hidden_input_cancellation_does_not_save_key(project, exc):
    root, module = project
    def hidden(text):
        raise exc
    result = module.configure(root, hidden_input=hidden, emit=lambda text: None)
    assert result['cancelled'] is True and result['saved'] == []
    assert not (root/'.agentguard-private').exists()


def test_nonterminal_input_and_getpass_fallback_are_refused_without_values(project, monkeypatch, capsys):
    root, module = project
    monkeypatch.delenv('AGENTGUARD_REGRESSION_NO_PAID_API', raising=False)
    monkeypatch.setattr(module, '__file__', str(root/'scripts/configure_api.py'))
    monkeypatch.setattr(module.sys, 'stdin', SimpleNamespace(isatty=lambda: False))
    monkeypatch.setattr(module.getpass, 'getpass', lambda text: pytest.fail('unsafe hidden input reached'))
    assert module.main([]) == 1
    assert not (root/'.agentguard-private').exists()
    monkeypatch.setattr(module.sys, 'stdin', SimpleNamespace(isatty=lambda: True))
    monkeypatch.setattr('builtins.input', lambda _: pytest.fail('unexpected provider menu'))
    def fallback(text):
        import warnings
        warnings.warn('synthetic fallback '+SECRET, module.getpass.GetPassWarning)
        return SECRET
    monkeypatch.setattr(module.getpass, 'getpass', fallback)
    assert module.main([]) == 1
    captured = capsys.readouterr()
    assert SECRET not in captured.out + captured.err
    assert not (root/'.agentguard-private/keys/deepseek.env').exists()


def test_main_regression_refuses_before_default_root_or_prompt(project, monkeypatch, capsys):
    root, module = project
    monkeypatch.setenv('AGENTGUARD_REGRESSION_NO_PAID_API', '1')
    monkeypatch.setattr('builtins.input', lambda text: pytest.fail('regression prompted'))
    monkeypatch.setattr(module, 'configure', lambda *a, **k: pytest.fail('regression touched configuration'))
    assert module.main([]) == 2
    assert '离线' in capsys.readouterr().out


def test_main_prompts_only_for_deepseek_key_on_first_run(project, monkeypatch, capsys):
    root, module = project
    monkeypatch.delenv('AGENTGUARD_REGRESSION_NO_PAID_API', raising=False)
    monkeypatch.setattr(module, '__file__', str(root/'scripts/configure_api.py'))
    monkeypatch.setattr(module.sys, 'stdin', SimpleNamespace(isatty=lambda: True))
    monkeypatch.setattr('builtins.input', lambda _: pytest.fail('unexpected provider menu'))
    monkeypatch.setattr(module.getpass, 'getpass', inputs([SECRET]))
    assert module.main([]) == 0
    shown = capsys.readouterr().out
    assert SECRET not in shown and '启动破晓智盾.cmd' in shown
    assert '已保存 DeepSeek 配置' in shown and 'deepseek.env' in shown and '未请求 API' in shown
    folder = root/'.agentguard-private/keys'
    assert sorted(p.name for p in folder.iterdir()) == ['deepseek.env']
    assert (folder/'deepseek.env').is_file()


def test_exit_or_unknown_selection_never_touches_named_files(project):
    root, module = project
    assert module.configure(root, '0', emit=lambda text: None)['cancelled'] is True
    with pytest.raises(ValueError):
        module.configure(root, 'unsupported-only', emit=lambda text: None)
    assert not (root/'.agentguard-private').exists()
