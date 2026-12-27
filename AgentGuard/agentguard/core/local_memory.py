"""Bounded production SQLite memory bodies and explicitly lexical retrieval.

Only the host constructs these rows in its private scope. They are bodies, not
authorization: GuardedMemoryStore's independent source seal must still agree.
SQLite operates on pinned bytes in memory; it never opens a disk database,
creates sidecars, or repairs missing/corrupt safety records.
"""
from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import secrets
import sqlite3

from agentguard.agent.storage import PrivateStore
from agentguard.core.safety import RunLimits, capture_capacity, require_capacity
from agentguard.workspaces.projects import (
    _read_bytes, _unique, check_path, pinned_directory, pinned_file,
)
from .deepagents_memory import (
    MANAGED_SCHEMA, MemoryRows, _canonical, _payload_digest,
    memory_namespace, namespace_key,
)
from .memory import _vector


MAX_ROWS = 128
MAX_CONTENT_BYTES = 1024 * 1024
MAX_VALUE_BYTES = 8192
MAX_ROW_BYTES = 64 * 1024
MAX_DATABASE_BYTES = 4 * 1024 * 1024
_SCHEMA = {
    'memory_scope': 'CREATE TABLE memory_scope (namespace TEXT NOT NULL)',
    'memory_rows': 'CREATE TABLE memory_rows (key TEXT PRIMARY KEY, payload TEXT NOT NULL, text_bytes INTEGER NOT NULL)',
}


def _digest(value):
    return hashlib.sha256(_canonical(value).encode('utf-8')).hexdigest()


@dataclass(frozen=True)
class LexicalIdentity:
    """Identity for local character features, never a dense-model fallback."""

    def as_dict(self):
        return dict(method='unicode-bigram-featurehash', dimensions=256,
            neural=False, normalized=True, revision=1,
            chunk_units='whole-unicode-value', chunk_max_bytes=MAX_VALUE_BYTES)

    @property
    def index_version(self):
        return _digest(self.as_dict())[:32]

    def key(self):
        return 'local-lexical-unicode-bigram@1#' + self.index_version


class LexicalProvider:
    """A fixed full-value chunk map; no tokenizer, weights or model requests."""

    identity = LexicalIdentity()

    def chunk_map(self, text):
        if type(text) is not str or not text or len(text.encode('utf-8')) > MAX_VALUE_BYTES:
            raise ValueError('Local memory needs 1 to 8192 original UTF-8 bytes.')
        raw = text.encode('utf-8')
        # Zero tokens explicitly means no tokenizer was used. Character/byte
        # spans retain the standard map shape and cover every original byte.
        return [dict(index=0, char_start=0, char_end=len(text), byte_start=0,
            byte_end=len(raw), tokens=0, sha256=hashlib.sha256(raw).hexdigest())]


def _key(value):
    if type(value) is not str or not 1 <= len(value) <= 128 or '\x00' in value:
        raise ValueError('A bounded exact memory key is required.')
    return value


class LocalMemoryRows(MemoryRows):
    """Exact-namespace managed rows with durable, non-rebuildable SQLite bytes.

    Each operation reopens and validates all bounded rows. The private binding
    distinguishes a new scope from a disappeared database, including on restart.
    A privileged actor able to replace every host anchor is outside this trust
    model, just as for the existing private memory responsibility seal.
    """

    def __init__(self, private_root, namespace):
        self.namespace = memory_namespace(*tuple(namespace))
        self._namespace = namespace_key(self.namespace)
        root = check_path(Path(private_root).absolute())
        self.storage = PrivateStore(root / ('memory-rows-' + _digest(list(self.namespace))))
        self.database_path = self.storage.directory / 'memory.sqlite'
        with self.storage.locked():
            binding_path = self.storage.path('binding.json')
            if binding_path.exists():
                self._binding()
                connection = self._load()
                connection.close()
            else:
                if self.database_path.exists():
                    raise ValueError('Local memory database has no original private scope binding.')
                connection = self._new()
                try:
                    self._save(connection)
                    self.storage.write('binding.json', self._binding_value())
                finally:
                    connection.close()

    def _binding_value(self):
        info = check_path(self.storage.directory).stat()
        return dict(schema='agentguard-local-memory-rows-v1',
            namespace=list(self.namespace), directory_identity=[info.st_dev, info.st_ino])

    def observation_binding(self):
        self._binding();info=self.storage.directory.stat()
        return dict(directory=dict(path=str(self.storage.directory),inode=[info.st_dev,info.st_ino]),namespace=list(self.namespace))

    @classmethod
    def open_observed(cls,binding):
        if type(binding) is not dict or set(binding)!={'directory','namespace'} or type(binding['directory']) is not dict:
            raise ValueError('Original local memory body binding required.')
        from .reconciliation import _directory
        directory,actual=_directory(binding['directory']['path'])
        namespace=memory_namespace(*tuple(binding['namespace']))
        if actual!=binding['directory'] or directory.name!='memory-rows-'+_digest(list(namespace)):
            raise ValueError('Original local memory body directory changed.')
        # Refuse missing evidence before construction; an observer never creates
        # a new scope to replace a missing database or namespace anchor.
        _read_bytes(directory/'binding.json',2*1024**2);_read_bytes(directory/'memory.sqlite',MAX_DATABASE_BYTES)
        return cls(directory.parent,namespace)

    def snapshot(self):
        with self._database() as connection:
            return {key:json.loads(value) for key,value in connection.execute('SELECT key,payload FROM memory_rows ORDER BY key')}

    def _binding(self):
        if self.storage.read('binding.json') != self._binding_value():
            raise ValueError('Original local memory namespace or private directory changed.')

    def _admit(self):
        require_capacity(capture_capacity(self.storage.directory), RunLimits(memory_mib=64))

    def _new(self):
        self._admit()
        connection = sqlite3.connect(':memory:')
        connection.execute('PRAGMA page_size=4096')
        connection.execute('PRAGMA trusted_schema=OFF')
        connection.execute('PRAGMA secure_delete=ON')
        connection.execute('PRAGMA max_page_count=' + str(MAX_DATABASE_BYTES // 4096))
        for statement in _SCHEMA.values():
            connection.execute(statement)
        connection.execute('INSERT INTO memory_scope VALUES (?)', (self._namespace,))
        connection.commit()
        return connection

    def _value(self, key, value):
        fields = {'schema_version', 'key', 'namespace', 'namespace_key', 'text',
            'text_sha256', 'chunks', 'embedding', 'index_version', 'identity_key',
            'obligations', 'source_id', 'row_sha256'}
        provider = LexicalProvider()
        if (type(value) is not dict or set(value) != fields
                or value['schema_version'] != MANAGED_SCHEMA or value['key'] != key
                or value['namespace'] != list(self.namespace)
                or value['namespace_key'] != self._namespace
                or type(value['text']) is not str or not value['text']
                or len(value['text'].encode('utf-8')) > MAX_VALUE_BYTES
                or value['text_sha256'] != hashlib.sha256(value['text'].encode('utf-8')).hexdigest()
                or value['embedding'] != provider.identity.as_dict()
                or value['index_version'] != provider.identity.index_version
                or value['identity_key'] != provider.identity.key()
                or value['chunks'] != provider.chunk_map(value['text'])
                or type(value['source_id']) is not str or not 1 <= len(value['source_id']) <= 128
                or '\x00' in value['source_id']):
            raise ValueError('An exact bounded local managed-memory body is required.')
        obligations = value['obligations']
        if (type(obligations) is not dict
                or set(obligations) != {'kind', 'labels', 'purposes', 'recipients'}
                or obligations['kind'] != 'memory'
                or any(type(obligations[field]) is not list or len(obligations[field]) > 128
                    or any(type(part) is not str or not 1 <= len(part) <= 256
                        for part in obligations[field])
                    for field in ('labels', 'purposes', 'recipients'))):
            raise ValueError('Original bounded memory obligation metadata is required.')
        raw = _canonical(value)
        if len(raw.encode('utf-8')) > MAX_ROW_BYTES or value['row_sha256'] != _payload_digest(value):
            raise ValueError('Local managed-memory payload digest or budget changed.')
        return json.loads(raw)

    def _load(self):
        self._admit()
        if not self.database_path.exists():
            raise ValueError('Bound local memory database is missing; evidence was not rebuilt.')
        connection = None
        try:
            raw = _read_bytes(self.database_path, MAX_DATABASE_BYTES)
            connection = sqlite3.connect(':memory:')
            connection.deserialize(raw)
            connection.execute('PRAGMA trusted_schema=OFF')
            connection.execute('PRAGMA secure_delete=ON')
            connection.execute('PRAGMA max_page_count=' + str(MAX_DATABASE_BYTES // 4096))
            if connection.execute('PRAGMA quick_check').fetchone() != ('ok',):
                raise ValueError('Local memory SQLite integrity changed.')
            schema = connection.execute('SELECT name,type,sql FROM sqlite_master ORDER BY name').fetchall()
            expected = sorted([(name, 'table', sql) for name, sql in _SCHEMA.items()]
                + [('sqlite_autoindex_memory_rows_1', 'index', None)])
            if schema != expected:
                raise ValueError('Local memory SQLite schema changed.')
            if connection.execute('SELECT namespace FROM memory_scope').fetchall() != [(self._namespace,)]:
                raise ValueError('Local memory database belongs to another exact namespace.')
            records = connection.execute('SELECT key,payload,text_bytes FROM memory_rows ORDER BY key LIMIT ?',
                (MAX_ROWS + 1,)).fetchall()
            if len(records) > MAX_ROWS:
                raise ValueError('Local memory row budget changed.')
            total = 0
            for key, payload, text_bytes in records:
                _key(key)
                if type(payload) is not str or len(payload.encode('utf-8')) > MAX_ROW_BYTES:
                    raise ValueError('Local memory payload budget changed.')
                value = self._value(key, json.loads(payload, object_pairs_hook=_unique,
                    parse_constant=lambda _: (_ for _ in ()).throw(ValueError('Invalid memory number.'))))
                if type(text_bytes) is not int or text_bytes != len(value['text'].encode('utf-8')):
                    raise ValueError('Local memory UTF-8 count changed.')
                total += text_bytes
            if total > MAX_CONTENT_BYTES:
                raise ValueError('Local memory scope content budget changed.')
            return connection
        except (sqlite3.Error, UnicodeError, ValueError, TypeError, OverflowError) as error:
            if connection is not None:
                connection.close()
            raise ValueError('Local memory evidence cannot be read independently; original bytes retained.') from error

    def _save(self, connection):
        self._admit()
        connection.commit()
        raw = connection.serialize()
        if len(raw) > MAX_DATABASE_BYTES:
            raise ValueError('Local memory SQLite byte budget exceeded.')
        temporary = self.storage.directory / ('.memory-' + secrets.token_hex(12) + '.tmp')
        with pinned_directory(self.storage.directory, mutable=True) as parent:
            try:
                with pinned_file(temporary, create=True) as descriptor:
                    offset = 0
                    while offset < len(raw):
                        written = os.write(descriptor, memoryview(raw)[offset:])
                        if written <= 0:
                            raise OSError('Local memory byte write made no progress.')
                        offset += written
                    os.fsync(descriptor)
                if self.database_path.exists():
                    with pinned_file(self.database_path):
                        pass
                if os.name == 'nt':
                    os.replace(temporary, self.database_path)
                else:
                    os.replace(temporary.name, self.database_path.name, src_dir_fd=parent, dst_dir_fd=parent)
                    os.fsync(parent)
            finally:
                if temporary.exists():
                    check_path(temporary).unlink()

    @contextmanager
    def _database(self):
        with self.storage.locked():
            self._binding()
            connection = self._load()
            try:
                yield connection
            finally:
                connection.close()

    def put_row(self, key, value):
        key = _key(key)
        value = self._value(key, value)
        text_bytes = len(value['text'].encode('utf-8'))
        with self._database() as connection:
            count, total = connection.execute('SELECT COUNT(*),COALESCE(SUM(text_bytes),0) FROM memory_rows').fetchone()
            previous = connection.execute('SELECT text_bytes FROM memory_rows WHERE key=?', (key,)).fetchone()
            if ((previous is None and count >= MAX_ROWS)
                    or total - (previous[0] if previous else 0) + text_bytes > MAX_CONTENT_BYTES):
                raise ValueError('Local memory scope row or current-content quota exceeded.')
            connection.execute('INSERT OR REPLACE INTO memory_rows VALUES (?,?,?)',
                (key, _canonical(value), text_bytes))
            self._save(connection)

    def get_row(self, key):
        key = _key(key)
        with self._database() as connection:
            row = connection.execute('SELECT payload FROM memory_rows WHERE key=?', (key,)).fetchone()
            return None if row is None else json.loads(row[0])

    def keys(self):
        with self._database() as connection:
            return tuple(row[0] for row in connection.execute('SELECT key FROM memory_rows ORDER BY key'))

    def search_rows(self, query, limit):
        if type(query) is not str or len(query.encode('utf-8')) > MAX_VALUE_BYTES:
            raise ValueError('A bounded local memory query is required.')
        if type(limit) is not int or not 1 <= limit <= 64:
            raise ValueError('A local memory result limit from 1 to 64 is required.')
        with self._database() as connection:
            query_vector = _vector(query)
            hits = []
            for key, raw in connection.execute('SELECT key,payload FROM memory_rows ORDER BY key'):
                value = json.loads(raw)
                vector = _vector(value['text'])
                score = sum(weight * vector.get(index, 0) for index, weight in query_vector.items())
                hits.append((key, value, score))
            hits.sort(key=lambda hit: (-hit[2], hit[0]))
            return hits[:limit]

    def delete_row(self, key):
        key = _key(key)
        with self._database() as connection:
            connection.execute('DELETE FROM memory_rows WHERE key=?', (key,))
            self._save(connection)
