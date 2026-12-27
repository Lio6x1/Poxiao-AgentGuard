"""Synthetic contracts for this round's environment-only resource launcher."""
from agentguard.infrastructure.resources import resource_path
import copy
import json
from pathlib import Path
from types import SimpleNamespace

import pytest


def test_owned_identity_refuses_stale_container_or_weakened_limits():
    from scripts import codex_startup as startup
    manifest = startup.resource_contract('a' * 64, 'b' * 32)
    proof = startup.expected_container(manifest)
    startup.validate_container(manifest, proof)
    for key, value in [('Id', 'c' * 64), ('Image', 'sha256:' + '0' * 64),
                       ('State', {'Running': False})]:
        broken = copy.deepcopy(proof)
        broken[key] = value
        with pytest.raises(startup.StartupRefused):
            startup.validate_container(manifest, broken)
    broken = copy.deepcopy(proof)
    broken['HostConfig']['PidsLimit'] = 0
    with pytest.raises(startup.StartupRefused):
        startup.validate_container(manifest, broken)
    broken = copy.deepcopy(proof)
    broken['Config']['Labels']['agentguard.core.owner_nonce'] = 'd' * 32
    with pytest.raises(startup.StartupRefused):
        startup.validate_container(manifest, broken)


def test_component_environment_never_reads_key_and_overwrites_stale_dsns(monkeypatch):
    from scripts import codex_startup as startup
    monkeypatch.setattr(startup, 'verified_resources', lambda: startup.resource_contract('a'*64, 'b'*32))
    monkeypatch.setattr(startup, 'decrypt_password', lambda: 'SYNTHETIC_CANARY')
    monkeypatch.setattr(startup, 'read_api_key', lambda *a, **k: pytest.fail('component read API key'))
    env, report = startup.prepared_environment('components', {'DEEPSEEK_API_KEY': 'stale',
                                         'AGENTGUARD_CHECKPOINT_DSN': 'stale'})
    assert 'DEEPSEEK_API_KEY' not in env
    assert env['AGENTGUARD_REGRESSION_NO_PAID_API'] == '1'
    assert env['AGENTGUARD_MEMORY_DSN'] == env['AGENTGUARD_CHECKPOINT_DSN']
    assert 'port=55433' in env['AGENTGUARD_MEMORY_DSN']
    assert 'SYNTHETIC_CANARY' not in json.dumps(report)


def test_resume_job_contains_no_dsn_and_cannot_inject_a_second_target(tmp_path, monkeypatch):
    from tests import test_full_sdk_resume as resume
    seen = []
    monkeypatch.setattr(resume, 'checkpoint_dsn', lambda: 'SYNTHETIC_DSN')
    def launch(root, job, name, env=None):
        seen.append(job)
        (resource_path(root, 'result-%s.json' % name)).write_text('{}', encoding='utf-8')
        return SimpleNamespace(returncode=0, stderr='')
    monkeypatch.setattr(resume, '_launch', launch)
    resume.stop_a_run(tmp_path, checkpoint_dsn_val='SYNTHETIC_DSN')
    assert 'checkpoint_dsn' not in seen[0]
    with pytest.raises(ValueError):
        resume.stop_a_run(tmp_path, checkpoint_dsn_val='OTHER_SYNTHETIC_DSN')


def test_harness_refuses_job_credentials_before_connecting():
    from tests import resume_processes as harness
    with pytest.raises(ValueError, match='environment'):
        harness._load({'checkpointer': 'postgres', 'checkpoint_dsn': 'SYNTHETIC_DSN'})


@pytest.mark.parametrize('row', [
    ('agentguard_codex_test', 'agcodex'),
    {'current_database': 'agentguard_codex_test', 'current_user': 'agcodex'},
])
def test_owned_sql_identity_checks_the_actual_connection_before_writes(monkeypatch, row):
    from tests import full_test_support as support
    monkeypatch.setenv('AGENTGUARD_OWNED_TEST_ROUND', 'codex-20261016')
    class Cursor:
        def __enter__(self): return self
        def __exit__(self, *args): pass
        def execute(self, sql):
            assert sql == 'SELECT current_database(), current_user'
        def fetchone(self): return row
    support.require_database_identity(SimpleNamespace(cursor=Cursor))


def test_owned_round_never_falls_back_to_old_private_file(monkeypatch):
    from tests import full_test_support as support
    monkeypatch.setenv('AGENTGUARD_OWNED_TEST_ROUND', 'codex-20261016')
    monkeypatch.delenv('AGENTGUARD_CHECKPOINT_DSN', raising=False)
    monkeypatch.setattr(Path, 'read_text', lambda *a, **k: pytest.fail('legacy DSN read'))
    with pytest.raises(ValueError, match='no fallback'):
        support._private_dsn('AGENTGUARD_CHECKPOINT_DSN')


def test_postgres_harness_child_inherits_its_own_optin_without_job_credentials(tmp_path, monkeypatch):
    from tests import test_full_sdk_resume as resume
    monkeypatch.setattr(resume, 'checkpoint_dsn', lambda: 'SYNTHETIC_DSN')
    monkeypatch.setattr(resume.support, 'postgres_allowed', lambda: True)
    observed = []
    def run(command, **kwargs):
        observed.append((command, kwargs))
        return SimpleNamespace(returncode=0)
    monkeypatch.setattr(resume.subprocess, 'run', run)
    resume._launch(tmp_path, {'checkpointer': 'postgres'}, 'synthetic')
    command, kwargs = observed[0]
    assert '--agentguard-allow-postgres' in command
    assert 'SYNTHETIC_DSN' not in ' '.join(command)
    assert 'SYNTHETIC_DSN' not in (tmp_path / 'job-synthetic.json').read_text()
    assert kwargs['env']['AGENTGUARD_CHECKPOINT_DSN'] == 'SYNTHETIC_DSN'
def test_component_environment_contains_only_declared_runtime_inputs(monkeypatch):
    from scripts import codex_startup as startup
    monkeypatch.setattr(startup, 'verified_resources', lambda: {'synthetic': True})
    monkeypatch.setattr(startup, 'decrypt_password', lambda: 'SYNTHETIC_PASSWORD')
    env, _ = startup.prepared_environment('components', inherited={
        'SystemRoot': 'synthetic-system', 'UNRELATED_SECRET': 'SYNTHETIC_OTHER_KEY',
        'AGENTGUARD_AUDIT_RESERVED_DATA': '1', 'DEEPSEEK_API_KEY': 'SYNTHETIC_API_KEY'})
    assert env['SystemRoot'] == 'synthetic-system'
    assert 'UNRELATED_SECRET' not in env
    assert 'AGENTGUARD_AUDIT_RESERVED_DATA' not in env
    assert 'DEEPSEEK_API_KEY' not in env
    assert env['AGENTGUARD_REGRESSION_NO_PAID_API'] == '1'

