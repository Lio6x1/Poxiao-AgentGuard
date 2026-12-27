"""Formal local managed rows: real SQLite bytes, no PG/model or test backend."""
import hashlib
import sqlite3

import pytest

from agentguard.core.deepagents_memory import (
    MANAGED_SCHEMA, GuardedMemoryStore, MemoryRows, _payload_digest, namespace_key,
)
from agentguard.core.local_memory import LexicalProvider, LocalMemoryRows
from agentguard.core.provenance import SourceLedger


NAMESPACE = ('agentguard', 'owner-a', 'project-a')


def payload(key, text, namespace=NAMESPACE):
    provider = LexicalProvider()
    value = dict(schema_version=MANAGED_SCHEMA, key=key, namespace=list(namespace),
        namespace_key=namespace_key(namespace), text=text,
        text_sha256=hashlib.sha256(text.encode('utf-8')).hexdigest(),
        chunks=provider.chunk_map(text), embedding=provider.identity.as_dict(),
        index_version=provider.identity.index_version, identity_key=provider.identity.key(),
        obligations=dict(kind='memory', labels=[], purposes=[], recipients=[]),
        source_id='src-fixture-original')
    value['row_sha256'] = _payload_digest(value)
    return value


def test_provider_truthfully_declares_local_lexical_identity_and_exact_utf8_coverage():
    provider = LexicalProvider()
    identity = provider.identity.as_dict()
    assert identity['method'] == 'unicode-bigram-featurehash'
    assert identity['dimensions'] == 256 and identity['neural'] is False
    assert provider.identity == LexicalProvider().identity
    assert provider.identity.key() and provider.identity.index_version
    text = '中文🙂\n Local memory'
    chunks = provider.chunk_map(text)
    assert len(chunks) == 1
    assert chunks[0] == dict(index=0, char_start=0, char_end=len(text), byte_start=0,
        byte_end=len(text.encode('utf-8')), tokens=0,
        sha256=hashlib.sha256(text.encode('utf-8')).hexdigest())


def test_real_sqlite_nominal_rows_reopen_and_delete_without_sidecars(tmp_path):
    rows = LocalMemoryRows(tmp_path, NAMESPACE)
    assert isinstance(rows, MemoryRows) and rows.namespace == NAMESPACE
    value = payload('note', '中文持久记忆')
    rows.put_row('note', value)
    assert rows.database_path.read_bytes().startswith(b'SQLite format 3\x00')
    reopened = LocalMemoryRows(tmp_path, NAMESPACE)
    assert reopened.get_row('note') == value and reopened.keys() == ('note',)
    reopened.delete_row('note')
    assert LocalMemoryRows(tmp_path, NAMESPACE).get_row('note') is None
    assert rows.search_rows('中文', 8) == [] and rows.keys() == ()
    assert not list(tmp_path.rglob('*-wal')) and not list(tmp_path.rglob('*-journal'))
    assert not list(tmp_path.rglob('*-shm'))


def test_live_replacement_and_delete_never_serve_old_search_text(tmp_path):
    rows = LocalMemoryRows(tmp_path, NAMESPACE)
    rows.put_row('z', payload('z', '北京 网络 安全'))
    rows.put_row('a', payload('a', '北京 网络 安全'))
    assert [key for key, _, _ in rows.search_rows('北京', 8)] == ['a', 'z']
    rows.put_row('a', payload('a', '成都 天气 记录'))
    assert rows.search_rows('北京', 1)[0][0] == 'z'
    rows.delete_row('z')
    hits = rows.search_rows('北京', 8)
    assert all('北京' not in value['text'] for _, value, _ in hits)


def test_exact_namespaces_are_separate_and_foreign_database_is_rejected(tmp_path):
    first = LocalMemoryRows(tmp_path, NAMESPACE)
    other_namespace = ('agentguard', 'owner-b', 'project-a')
    other = LocalMemoryRows(tmp_path, other_namespace)
    first.put_row('same', payload('same', 'Owner A only'))
    other.put_row('same', payload('same', 'Owner B only', other_namespace))
    assert first.database_path != other.database_path
    assert first.get_row('same')['text'] == 'Owner A only'
    other.database_path.write_bytes(first.database_path.read_bytes())
    with pytest.raises(ValueError):
        other.get_row('same')


def test_corrupt_database_is_never_rebuilt_or_overwritten(tmp_path):
    rows = LocalMemoryRows(tmp_path, NAMESPACE)
    rows.put_row('note', payload('note', 'Keep original evidence'))
    damaged = b'corrupt local memory evidence'
    rows.database_path.write_bytes(damaged)
    for operation in (lambda: rows.get_row('note'), rows.keys,
            lambda: rows.search_rows('Keep', 8),
            lambda: rows.put_row('new', payload('new', 'Must not repair')),
            lambda: rows.delete_row('note')):
        with pytest.raises(ValueError):
            operation()
        assert rows.database_path.read_bytes() == damaged


def test_missing_live_database_and_replaced_directory_are_refused(tmp_path):
    rows = LocalMemoryRows(tmp_path, NAMESPACE)
    rows.put_row('note', payload('note', 'Current memory'))
    original = rows.database_path.read_bytes()
    rows.database_path.unlink()
    with pytest.raises(ValueError):
        rows.keys()
    rows.database_path.write_bytes(original)
    directory = rows.database_path.parent
    directory.rename(directory.with_name(directory.name + '-original'))
    directory.mkdir()
    rows.database_path.write_bytes(original)
    with pytest.raises((ValueError, PermissionError)):
        rows.get_row('note')


def test_payload_digest_key_namespace_and_chunks_are_checked_before_mutation(tmp_path):
    rows = LocalMemoryRows(tmp_path, NAMESPACE)
    original = payload('note', 'Accepted original')
    rows.put_row('note', original)
    before = rows.database_path.read_bytes()
    for field, value in [('text', 'Unsealed replacement'), ('key', 'different'),
            ('namespace_key', 'another/scope'), ('chunks', []),
            ('embedding', {'method': 'pretend-dense'})]:
        changed = dict(original, **{field: value})
        changed['row_sha256'] = _payload_digest(changed)
        with pytest.raises(ValueError):
            rows.put_row('note', changed)
        assert rows.database_path.read_bytes() == before


def test_sqlite_schema_drift_and_changed_stored_payload_fail_closed(tmp_path):
    rows = LocalMemoryRows(tmp_path, NAMESPACE)
    rows.put_row('note', payload('note', 'Original'))
    original = rows.database_path.read_bytes()
    connection = sqlite3.connect(':memory:')
    try:
        connection.deserialize(original)
        connection.execute('CREATE TABLE unexpected (body TEXT)')
        connection.commit()
        rows.database_path.write_bytes(connection.serialize())
    finally:
        connection.close()
    with pytest.raises(ValueError):
        rows.keys()
    rows.database_path.write_bytes(original)


def test_bounds_reject_extra_row_and_oversized_utf8_value_without_changing_bytes(tmp_path):
    rows = LocalMemoryRows(tmp_path, NAMESPACE)
    for index in range(128):
        key = 'note-' + str(index)
        rows.put_row(key, payload(key, 'x' * 8192))
    assert len(rows.keys()) == 128
    before = rows.database_path.read_bytes()
    with pytest.raises(ValueError):
        rows.put_row('extra', payload('extra', 'Over row and total budget'))
    assert rows.database_path.read_bytes() == before
    with pytest.raises(ValueError):
        rows.put_row('note-0', payload('note-0', '中' * 2731))
    assert rows.database_path.read_bytes() == before
    rows.put_row('note-0', payload('note-0', 'Smaller current value'))
    assert rows.get_row('note-0')['text'] == 'Smaller current value'


def test_formal_rows_work_with_existing_managed_store_and_fresh_ledger(tmp_path):
    provider = LexicalProvider()
    seal = tmp_path / 'seal'
    seal.mkdir()
    ledger = SourceLedger()
    source = ledger.register('Remember the exact project preference.', 'user', 'fixture://user')
    rows = LocalMemoryRows(tmp_path / 'rows', NAMESPACE)
    store = GuardedMemoryStore.open_managed(seal, ledger, store=rows, namespace=NAMESPACE,
        embedding_identity=provider.identity, provider=provider)
    store.write('preference', '中文输出，保留原始来源。',
        dict(source_ids=[source.source_id], kind='memory'))
    store.save_private_head()
    fresh = GuardedMemoryStore.open_managed(seal, SourceLedger(),
        store=LocalMemoryRows(tmp_path / 'rows', NAMESPACE), namespace=NAMESPACE,
        embedding_identity=LexicalProvider().identity, provider=LexicalProvider())
    assert fresh.body('preference')['text'] == '中文输出，保留原始来源。'
    assert fresh.retrieve_hits('中文', limit=8)[0]['source'].kind == 'memory'


@pytest.mark.parametrize('namespace', [('agentguard', '*'), ('agentguard', '../private'),
    ('agentguard', ''), ('agentguard', ' dotted.token')])
def test_invalid_host_namespace_is_refused(tmp_path, namespace):
    with pytest.raises((ValueError, RuntimeError)):
        LocalMemoryRows(tmp_path, namespace)
