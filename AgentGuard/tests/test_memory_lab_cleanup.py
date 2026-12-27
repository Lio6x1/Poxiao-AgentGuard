"""Cleanup faults must neither leak a second resource nor replace the cause."""
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from agentguard.core import deepagents_memory_lab as module

pytestmark = pytest.mark.agent_full


class Resource:
    def __init__(self, error=None):
        self.error, self.closes = error, 0
        self.identity = SimpleNamespace(resource_id='synthetic', dimensions=384)

    def start(self):
        pass

    def close(self):
        self.closes += 1
        if self.error:
            raise self.error
        return {'cleanup_confirmed': True}


@pytest.mark.parametrize('worker_fails,db_fails', [(True, False), (False, True), (True, True)])
def test_close_attempts_both_resources_and_preserves_first_failure(worker_fails, db_fails):
    worker_error, db_error = RuntimeError('synthetic worker cleanup'), ValueError('synthetic DB cleanup')
    worker, database = Resource(worker_error if worker_fails else None), Resource(db_error if db_fails else None)
    lab = module.ManagedMemoryLab(provider=worker, rows=None, store=None,
        namespace=('synthetic',), locator='memory-cap', connection=database)
    with pytest.raises(Exception) as caught:
        lab.close()
    assert caught.value is (worker_error if worker_fails else db_error)
    assert worker.closes == database.closes == 1
    assert lab.closed is False
    if worker_fails and db_fails:
        assert any('ValueError' in note for note in caught.value.__notes__)


def test_failed_open_preserves_assembly_cause_and_attempts_both_cleanup(tmp_path, monkeypatch):
    from langgraph.store.postgres import PostgresStore
    primary = LookupError('synthetic assembly failure')
    worker = Resource(RuntimeError('synthetic worker cleanup'))

    class FailedStack(Resource):
        def enter_context(self, context):
            raise primary

    database = FailedStack(ValueError('synthetic DB cleanup'))
    monkeypatch.delenv('AGENTGUARD_OWNED_TEST_ROUND', raising=False)
    monkeypatch.setenv('AG_TEST_SYNTHETIC_DSN', 'synthetic-not-a-real-DSN')
    config = {'memory': {'dsn_env': 'AG_TEST_SYNTHETIC_DSN',
        'embedding_resource_id': 'synthetic', 'namespace_prefix': 'synthetic'}}
    with patch.object(module, 'contextlib', SimpleNamespace(ExitStack=lambda: database)), \
            patch.object(PostgresStore, 'from_conn_string', return_value=object()):
        with pytest.raises(LookupError) as caught:
            module.ManagedMemoryLab.open(config=config, run_id='synthetic-run',
                control=tmp_path, locator='memory-cap', ledger=None, root=tmp_path,
                python='synthetic-python', provider=worker)
    assert caught.value is primary
    assert worker.closes == database.closes == 1
    assert {'RuntimeError', 'ValueError'} <= {note.rsplit(': ', 1)[-1] for note in primary.__notes__}


def test_failed_worker_start_still_attempts_both_cleanup(tmp_path, monkeypatch):
    primary = LookupError('synthetic start failure')
    worker, database = Resource(RuntimeError('synthetic worker cleanup')), Resource()
    worker.start = lambda: (_ for _ in ()).throw(primary)
    monkeypatch.delenv('AGENTGUARD_OWNED_TEST_ROUND', raising=False)
    monkeypatch.setenv('AG_TEST_SYNTHETIC_DSN', 'synthetic-not-a-real-DSN')
    config = {'memory': {'dsn_env': 'AG_TEST_SYNTHETIC_DSN',
        'embedding_resource_id': 'synthetic', 'namespace_prefix': 'synthetic'}}
    with patch.object(module, 'contextlib', SimpleNamespace(ExitStack=lambda: database)):
        with pytest.raises(LookupError) as caught:
            module.ManagedMemoryLab.open(config=config, run_id='synthetic-run',
                control=tmp_path, locator='memory-cap', ledger=None, root=tmp_path,
                python='synthetic-python', provider=worker)
    assert caught.value is primary
    assert worker.closes == database.closes == 1


def test_session_close_attempts_memory_after_runtime_cleanup_failure():
    from agentguard.core.deepagents_host import AgentSession
    primary = RuntimeError('synthetic runtime cleanup')
    guarded, memory = Resource(primary), Resource()
    session = AgentSession(graph=None, gateway=None, guarded=guarded, components=None, memory=memory)
    with pytest.raises(RuntimeError) as caught:
        session.close()
    assert caught.value is primary
    assert guarded.closes == memory.closes == 1
