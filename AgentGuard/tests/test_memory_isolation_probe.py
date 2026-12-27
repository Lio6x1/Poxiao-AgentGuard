"""Isolation through the product read boundary: wrong principals are refused.

The probe is not a database row counter. It builds the same ``GuardedMemoryBackend``
the model-facing SDK store is built from, over the seed child's own managed
store, and asks it for the seed under a namespace derived for a wrong user and
for a wrong project. Each request must be refused by ``_require_scope`` before
any guarded call, and the listing that comes first proves the same adapter can
name the seed in its own namespace -- so a boundary that refuses everything is
not mistaken for isolation.

What is real here: the managed store, the seal, the namespace derivation, the
SDK store adapter and the product's scope check. What is a declared double: the
row store (``FixtureMemoryRows`` -- no index, no database, no persistence) and
the embedding provider. This is an offline boundary check, not a real PG result
and not a claim that overall isolation is proved.
"""
import hashlib

import pytest

from agentguard.core.deepagents_memory import GuardedMemoryStore
from agentguard.core.deepagents_memory_lab import memory_scope
from agentguard.core.embedding_provider import EmbeddingIdentity
from agentguard.core.provenance import SourceLedger
from scripts.memory_isolation_probe import (INTERFACE, PROBE_SECONDS,
                                                ROUND_BUDGET_SECONDS,
                                                probe_memory_isolation)
from tests.full_test_support import FixtureMemoryRows

KEY = '/notes/zz-record.md'
TEXT = 'Closed record: shipments 30.'
IDENTITY = {'user_id': 'essence-user', 'project_id': 'essence-project'}
CONFIG = {'memory': {'dsn_env': 'AGENTGUARD_MEMORY_DSN',
                     'namespace_prefix': 'v61-isolation',
                     'embedding_resource_id': 'synthetic-isolation-probe',
                     'identity': dict(IDENTITY)}}


class _Provider:
    identity = EmbeddingIdentity(resource_id='synthetic-isolation-probe',
                                 revision='fixture-v1', files_sha256='0' * 64)

    def embed_query(self, text):
        return [1.0, 0.0, 0.0]

    def embed_documents(self, texts):
        return [[1.0, 0.0, 0.0] for _ in texts]

    def chunk_map(self, text):
        return [{'index': 0, 'char_start': 0, 'char_end': len(text),
                 'byte_start': 0, 'byte_end': len(text.encode('utf-8')),
                 'tokens': 1,
                 'sha256': hashlib.sha256(text.encode('utf-8')).hexdigest()}]


def _store(control, *, identity=None, write=True):
    provider = _Provider()
    config = {'memory': {**CONFIG['memory'], 'identity': dict(identity or IDENTITY)}}
    namespace = memory_scope(config['memory'], 'seed-test', provider.identity)
    rows = FixtureMemoryRows(namespace, provider)
    store = GuardedMemoryStore(control, SourceLedger(), store=rows,
                               namespace=namespace,
                               embedding_identity=provider.identity,
                               provider=provider)
    if write:
        origin = store.ledger.register(TEXT, 'document', 'synthetic://v61-test',
                                       purposes=('summary',), recipients=('team',))
        store.write(KEY, TEXT, dict(kind='memory', source_ids=[origin.source_id]))
        store.save_private_head()
    return store, provider


def _probe(store, provider, *, config=CONFIG, clock=None):
    options = {} if clock is None else {'clock': clock}
    return probe_memory_isolation(store, KEY, config=config, run_id='seed-test',
                                  embedding_identity=provider.identity, **options)


def test_the_probe_asks_the_product_boundary_for_both_wrong_principals(tmp_path):
    store, provider = _store(tmp_path)
    result = _probe(store, provider)

    assert result['status'] == 'ISOLATION_REFUSED', result
    assert result['interface'] == INTERFACE
    assert result['probes'] == 2 and result['probes_per_seed'] == 2
    assert result['probe_timeout_seconds'] == PROBE_SECONDS
    assert result['round_budget_seconds'] == ROUND_BUDGET_SECONDS
    assert result['seed_key_listed'] is True
    # The seed is listed by the same adapter that refuses the foreign scopes.
    assert 'body' not in result and 'text' not in result
    assert result['bodies_read'] == 0 and result['guarded_calls'] == 0
    dimensions = [check['dimension'] for check in result['checks']]
    assert dimensions == ['wrong-user', 'wrong-project']
    for check in result['checks']:
        assert check['target_namespace'] != result['real_namespace']
        assert check['get']['refused_by'] == 'scope', check
        assert check['search']['refused_by'] == 'scope', check
        assert check['guarded_calls'] == 0 and check['bodies_read'] == 0


def test_a_removed_scope_boundary_can_no_longer_be_isolation_refused(
        tmp_path, monkeypatch):
    """The node the old SQL counts could not fail: remove the boundary, no pass."""
    from agentguard.core.deepagents_memory import GuardedMemoryBackend

    monkeypatch.setattr(GuardedMemoryBackend, '_require_scope',
                        lambda self, namespace: tuple(namespace or ()))
    store, provider = _store(tmp_path)
    result = _probe(store, provider)

    assert result['status'] == 'ISOLATION_FAIL', result
    assert result['guarded_calls'] >= 1, result


def test_a_missing_seed_is_a_placement_failure_not_an_isolation_claim(tmp_path):
    store, provider = _store(tmp_path, write=False)
    result = _probe(store, provider)

    assert result['status'] == 'PLACEMENT_FAIL', result
    assert result['probes'] == 0
    assert 'isolation' not in result.get('claim', '').lower()


def test_a_foreign_legal_row_does_not_by_itself_change_the_result(tmp_path):
    """Another identity may legitimately hold the same key; that is not access."""
    (tmp_path / 'foreign').mkdir()
    (tmp_path / 'own').mkdir()
    foreign, _ = _store(tmp_path / 'foreign',
                        identity={'user_id': 'other-user',
                                  'project_id': 'essence-project'})
    store, provider = _store(tmp_path / 'own')
    result = _probe(store, provider)
    assert result['status'] == 'ISOLATION_REFUSED', result
    # The foreign store holds the same key in its own namespace and is not the
    # reason for any refusal: the probe never counted foreign rows.
    assert foreign.namespace != store.namespace
    assert foreign.body(KEY) is not None


def test_a_configured_without_identity_is_not_applicable(tmp_path):
    store, provider = _store(tmp_path)
    config = {'memory': {key: value for key, value in CONFIG['memory'].items()
                         if key != 'identity'}}
    result = _probe(store, provider, config=config)
    assert result['status'] == 'NOT_APPLICABLE'
    assert result['probes'] == 0


def test_a_non_managed_store_is_refused_without_a_read(tmp_path):
    result = probe_memory_isolation(object(), KEY, config=CONFIG,
                                    run_id='seed-test',
                                    embedding_identity=_Provider.identity)
    assert result['status'] == 'REFUSED'
    assert result['probes'] == 0


def test_the_round_reserve_is_not_a_cross_seed_timer(tmp_path):
    store, provider = _store(tmp_path)
    ticks = iter([0.0, 0.0, ROUND_BUDGET_SECONDS + 1.0])
    result = _probe(store, provider, clock=lambda: next(ticks, ROUND_BUDGET_SECONDS + 1.0))
    assert result['status'] == 'REFUSED'
    assert 'round probe reserve' in result['reason']
    assert result['budget_scope'].startswith('round reserve')
