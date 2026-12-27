"""A new project configures synthetic keys that the real startup loader accepts."""
import os
import socket

import pytest


def test_new_project_configuration_reaches_the_existing_startup_defaults(tmp_path, monkeypatch):
    from scripts.configure_api import configure
    from judge_ui.__main__ import load_default_chat_credentials
    from agentguard.core.api_model import read_api_key

    project = tmp_path / 'new-project'
    project.mkdir()
    monkeypatch.setenv('AGENTGUARD_REGRESSION_NO_PAID_API', '0')
    for name in ('DEEPSEEK_API_KEY', 'UNSUPPORTED_API_KEY'):
        monkeypatch.setenv(name, '')
        monkeypatch.delenv(name)
    monkeypatch.setattr(socket, 'create_connection',
        lambda *args, **kwargs: pytest.fail('Configuration cannot open a network connection'))
    key = 'synthetic-onboarding-deepseek'
    inputs = iter([key])
    messages = []
    result = configure(project, hidden_input=lambda message: next(inputs),
        prompt=lambda message: pytest.fail('A fresh project has no existing configuration'),
        emit=messages.append)
    assert result['status'] == 'CONFIGURED' and result['failed'] == []
    assert result['saved'] == ['deepseek']
    path = project / '.agentguard-private/keys/deepseek.env'
    assert read_api_key('DEEPSEEK_API_KEY', credential_file=path, environ={}) == key
    load_default_chat_credentials(project)
    assert os.environ['DEEPSEEK_API_KEY'] == key
    assert 'UNSUPPORTED_API_KEY' not in os.environ
    assert set(path.parent.iterdir()) == {path}
    assert key not in '\n'.join(messages)
