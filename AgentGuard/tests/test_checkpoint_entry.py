"""Explicit initial checkpoint choice and truthful resume routing; no real DB."""
import contextlib

import pytest

from agentguard.core import deepagents_sessions as sessions
from scripts import agent_framework as runner
from scripts import agent_session as cli
from tests.full_test_support import full_workspace


def test_checkpoint_backend_is_optional_and_validated(tmp_path):
    workspace = full_workspace(tmp_path)
    assert workspace.host()['checkpoint'].get('backend', 'memory') == 'memory'
    config = workspace.host(checkpoint=dict(dsn_env='SYNTHETIC_CHECKPOINT_DSN', backend='postgres'))
    assert config['checkpoint']['backend'] == 'postgres'
    with pytest.raises(ValueError):
        workspace.host(checkpoint=dict(dsn_env='SYNTHETIC_CHECKPOINT_DSN', backend='unsupported'))


def test_memory_run_does_not_select_postgres_because_environment_changed(monkeypatch):
    monkeypatch.setenv('SYNTHETIC_CHECKPOINT_DSN', 'synthetic-not-a-connection')
    def no_database(*args, **kwargs):
        raise AssertionError('memory run must not open a database on auto resume')
    monkeypatch.setattr(sessions, 'open_checkpoint_saver', no_database)
    document = dict(checkpoint_backend='memory', config=dict(checkpoint=dict(dsn_env='SYNTHETIC_CHECKPOINT_DSN')))
    with cli._checkpointer(document, 'auto') as (saver, mode):
        assert saver is None and mode == 'replay'


def test_persistent_run_without_dsn_refuses_instead_of_silent_replay(monkeypatch):
    monkeypatch.delenv('SYNTHETIC_CHECKPOINT_DSN', raising=False)
    document = dict(checkpoint_backend='postgres', config=dict(checkpoint=dict(dsn_env='SYNTHETIC_CHECKPOINT_DSN')))
    with pytest.raises(sessions.SessionStateError, match='checkpoint DSN'):
        with cli._checkpointer(document, 'auto'):
            pytest.fail('a persistent checkpoint cannot silently become replay')


def test_initial_saver_keeps_context_open_until_run_cleanup(monkeypatch):
    assert hasattr(runner, 'open_task_checkpointer'), 'initial CLI saver selection missing'
    order = []
    sentinel = object()
    @contextlib.contextmanager
    def opened(config):
        order.append('open')
        try:
            yield sentinel
        finally:
            order.append('closed')
    monkeypatch.setattr(sessions, 'open_checkpoint_saver', opened)
    with runner.open_task_checkpointer(dict(checkpoint=dict(backend='postgres'))) as (saver, mode):
        assert saver is sentinel and mode == 'postgres'
        assert order == ['open']
    assert order == ['open', 'closed']


def test_initial_default_saver_never_uses_a_dsn(monkeypatch):
    assert hasattr(runner, 'open_task_checkpointer'), 'initial CLI saver selection missing'
    def forbidden(config):
        raise AssertionError('a configured env name is not an opt-in to DB writes')
    monkeypatch.setattr(sessions, 'open_checkpoint_saver', forbidden)
    from langgraph.checkpoint.memory import InMemorySaver
    with runner.open_task_checkpointer(dict(checkpoint=dict(dsn_env='IGNORED_ENV'))) as (saver, mode):
        assert isinstance(saver, InMemorySaver) and mode == 'memory'


def test_durable_state_records_actual_host_saver_not_declared_backend(tmp_path):
    from langgraph.checkpoint.memory import InMemorySaver
    from tests.full_test_support import ScriptedRun
    # Programmatic Host callers supply a saver explicitly. Configuration alone
    # must not fabricate evidence that a PostgreSQL checkpoint was written.
    run = ScriptedRun(tmp_path, checkpointer=InMemorySaver(),
        host=dict(checkpoint=dict(dsn_env='SYNTHETIC_CHECKPOINT_DSN', backend='postgres')))
    try:
        document = sessions.session_state_document(run.guarded.runtime,
            session_id='actual-saver', config=run.session.host_config,
            directory=run.run_dir, workspace_root=str(run.root))
        assert document['config']['checkpoint']['backend'] == 'postgres'
        assert document['checkpoint_backend'] == 'memory'
    finally:
        run.close()


def test_unknown_saver_requires_explicit_replay_without_opening_database(monkeypatch):
    monkeypatch.setenv('SYNTHETIC_CHECKPOINT_DSN', 'synthetic-not-a-connection')
    def no_database(*args, **kwargs):
        raise AssertionError('unidentified saver must not select a database')
    monkeypatch.setattr(sessions, 'open_checkpoint_saver', no_database)
    document = dict(checkpoint_backend='unknown',
                    config=dict(checkpoint=dict(dsn_env='SYNTHETIC_CHECKPOINT_DSN')))
    with pytest.raises(sessions.SessionStateError, match='cannot be auto-resumed'):
        with cli._checkpointer(document, 'auto'):
            pytest.fail('unknown saver must not auto resume')
    with cli._checkpointer(document, 'replay') as (saver, mode):
        assert saver is None and mode == 'replay'


def test_postgres_state_uses_existing_context_without_replay(monkeypatch):
    monkeypatch.setenv('SYNTHETIC_CHECKPOINT_DSN', 'synthetic-not-a-connection')
    sentinel = object()
    @contextlib.contextmanager
    def opened(config):
        yield sentinel
    monkeypatch.setattr(sessions, 'open_checkpoint_saver', opened)
    document = dict(checkpoint_backend='postgres',
                    config=dict(checkpoint=dict(dsn_env='SYNTHETIC_CHECKPOINT_DSN')))
    with cli._checkpointer(document, 'auto') as (saver, mode):
        assert saver is sentinel and mode == 'checkpoint'
