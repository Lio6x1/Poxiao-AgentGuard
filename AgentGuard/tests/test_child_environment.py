"""Synthetic credentials must not enter default native transports."""
import os
import subprocess
import sys
from unittest.mock import patch

import pytest

from agentguard.core import model_process, process_tree, deepagents_sessions
from agentguard.core.execution import BoundedCLI


def test_default_environment_uses_names_allowlist_and_propagates_regression_guard(monkeypatch):
    for name in ('DEEPSEEK_API_KEY', 'CUSTOM_CREDENTIAL_ENV', 'AGENTGUARD_MEMORY_DSN'):
        monkeypatch.setenv(name, 'SYNTHETIC_NEVER_REAL_SECRET')
    monkeypatch.setenv('AGENTGUARD_REGRESSION_NO_PAID_API', '1')
    env = model_process.minimal_child_environment()
    assert env['AGENTGUARD_REGRESSION_NO_PAID_API'] == '1'
    assert all(env.get(name) is None for name in
               ('DEEPSEEK_API_KEY', 'CUSTOM_CREDENTIAL_ENV', 'AGENTGUARD_MEMORY_DSN'))


def test_process_tree_default_environment_and_explicit_environment(monkeypatch):
    monkeypatch.setenv('CUSTOM_CREDENTIAL_ENV', 'SYNTHETIC_NEVER_REAL_SECRET')
    for supplied in (None, {'EXPLICIT_HOST_VALUE': 'synthetic'}):
        with patch.object(process_tree.os, 'name', 'posix'), patch.object(process_tree.subprocess, 'Popen') as popen:
            popen.return_value.poll.return_value = 0
            tree = process_tree.ProcessTree([sys.executable], env=supplied)
            try:
                env = popen.call_args.kwargs['env']
                assert env is not None and 'CUSTOM_CREDENTIAL_ENV' not in env
                if supplied is not None:
                    assert env == supplied
            finally:
                tree.close()


def test_bounded_cli_freezes_a_minimal_default_environment(monkeypatch):
    monkeypatch.setenv('CUSTOM_CREDENTIAL_ENV', 'SYNTHETIC_NEVER_REAL_SECRET')
    cli = BoundedCLI(sys.executable)
    assert cli._environment is not None
    assert 'CUSTOM_CREDENTIAL_ENV' not in cli._environment


def test_boot_time_query_receives_no_host_credentials(monkeypatch):
    monkeypatch.setenv('CUSTOM_CREDENTIAL_ENV', 'SYNTHETIC_NEVER_REAL_SECRET')
    # Exercise the fallback transport specifically; a native Windows boot
    # identity legitimately returns without starting any child process.
    monkeypatch.setattr(deepagents_sessions,'_windows_native_boot_time',lambda:None)
    completed = subprocess.CompletedProcess([], 0, b'2026-10-16T00:00:00Z', b'')
    with patch.object(deepagents_sessions.subprocess, 'run', return_value=completed) as run:
        deepagents_sessions._windows_boot_time()
    assert run.call_args.kwargs.get('env') is not None
    assert 'CUSTOM_CREDENTIAL_ENV' not in run.call_args.kwargs['env']
