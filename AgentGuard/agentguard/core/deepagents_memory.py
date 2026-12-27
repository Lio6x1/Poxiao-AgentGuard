"""F7: managed persistent memory -- the body in the database, the responsibility in the seal.

A database is not a trusted source ledger. A row that is present is only a row
someone wrote: without the host's own record of *why* it exists -- the source
DAG, the obligations, the purpose and recipient, the embedding identity and the
chunk map -- a body that a later process reads back proves nothing about where
it came from or who may see it. So this store keeps two records and refuses to
serve a memory unless they agree:

* the **managed body**: text, chunk map, embedding identity, obligations and the
  row digest, held by the managed row store (LangGraph's ``PostgresStore`` over
  pgvector, or a declared test double in the offline tier). The vectors are the
  store's own rows, produced by the configured embed function -- this project
  does not maintain a parallel vector index.
* the **responsibility seal**: the host-private snapshot structure the legacy
  store already used (``memory.json`` plus the separately persisted trusted
  head), holding each key's source bundle and the digest of the database row it
  belongs to. It is written after the body, under the same lock and head
  discipline, and it is what makes a body trustworthy on the next start: a
  database row with no seal is *unknown*, never trusted, and a sealed key whose
  body changed is a contradiction, not a cache hit.

The seal is deliberately the same file the existing integrity checks and the
effect reconciler already read, so adding this store does not widen or rewrite
them; the new type is registered explicitly where managed stores are accepted,
and it is never handed to the model. The model-facing surface is a guarded SDK
backend whose writes and reads go through the session's ``memory.write`` and
``memory.read`` defended entries, and whose namespace is the host's, so a child
cannot reach a wider scope by asking for one.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
from datetime import datetime, timezone

from .memory import MemoryStore, _export, _read_trusted_head, _restore, _MAX_BYTES


MANAGED_SCHEMA = 'agentguard-managed-memory-row-v1'
MAX_NAMESPACE_PART = 64
MAX_NAMESPACE_DEPTH = 8
MAX_GAPS = 32
MAX_ROW_KEYS = 4096


class ManagedMemoryError(RuntimeError):
    """The managed memory store could not be used as declared."""


def _canonical(value) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(',', ':'),
                      allow_nan=False)


def _digest(value) -> str:
    return hashlib.sha256(_canonical(value).encode('utf-8')).hexdigest()


def _text_sha256(text: str) -> str:
    return hashlib.sha256(text.encode('utf-8')).hexdigest()


def _payload_digest(payload: dict) -> str:
    """The digest of a body row, over everything except the digest itself."""
    return _digest({name: value for name, value in payload.items() if name != 'row_sha256'})


def memory_namespace(prefix: str, *tokens: str) -> tuple:
    """A bounded host-owned namespace. Wildcards are not namespaces here."""
    parts = (prefix, *tokens)
    if not parts or len(parts) > MAX_NAMESPACE_DEPTH:
        raise ManagedMemoryError('a bounded namespace is required')
    for part in parts:
        # A period is refused because the managed row store refuses namespace
        # labels containing one: a namespace this host declares has to be one the
        # store it writes through can actually hold.
        if (type(part) is not str or not part or len(part) > MAX_NAMESPACE_PART
                or not part.isprintable() or '*' in part or '/' in part or '.' in part
                or part.strip() != part):
            raise ManagedMemoryError('each namespace part must be a bounded plain token')
    return tuple(parts)


def child_namespace(namespace, token: str) -> tuple:
    """The namespace a delegated child may have: a strict extension of its parent's.

    Delegation narrows scope, so a child's memory scope is the parent's plus one
    token. Nothing here removes or replaces a part, which is why a child cannot
    name its way back to a sibling's or the parent's memories.
    """
    namespace = tuple(namespace)
    if len(namespace) + 1 > MAX_NAMESPACE_DEPTH:
        raise ManagedMemoryError('the namespace is already at its depth limit')
    return memory_namespace(*namespace, token)


def namespace_key(namespace) -> str:
    return '/'.join(namespace)


class MemoryRows:
    """The managed row store a guarded memory store talks to.

    A single explicit base type, not a duck type: an arbitrary object with
    ``put``/``get`` is not a managed store, and the reconciler and runtime may
    only accept types this project knows. Implementations own the vectors --
    this class has no embedding of its own.
    """

    namespace: tuple

    def put_row(self, key: str, value: dict) -> None:
        raise NotImplementedError

    def get_row(self, key: str):
        raise NotImplementedError

    def keys(self) -> tuple:
        raise NotImplementedError

    def search_rows(self, query: str, limit: int) -> list:
        """Rows ranked by the store's own vector search: (key, value, score)."""
        raise NotImplementedError

    def delete_row(self,key):
        raise ManagedMemoryError('This managed row backend has no checked deletion support.')


class PostgresMemoryRows(MemoryRows):
    """The real managed rows: langgraph's ``PostgresStore`` over pgvector.

    ``index`` on the store carries the declared width and the embed function, so
    ``put`` stores the body and its vectors together and ``search`` ranks them in
    the database. The rows are scoped by an exact namespace *key* stored in the
    row itself, because ``search``'s namespace prefix also matches descendants --
    a parent must not read a child's memories merely because they nest.
    """

    def __init__(self, store, namespace, *, page_size: int = 64):
        # Imported here rather than at module import: the offline tier builds no
        # Postgres client at all, and a missing driver must not make the store
        # unimportable for the tests that do not need a database.
        from langgraph.store.postgres import PostgresStore

        if not isinstance(store, PostgresStore):
            raise ManagedMemoryError(
                'a langgraph PostgresStore is required; wrap it, never pass a bare '
                'store to a model-facing backend')
        if not isinstance(page_size, int) or not 1 <= page_size <= 512:
            raise ManagedMemoryError('the page size must be bounded and positive')
        self.store, self.namespace = store, tuple(namespace)
        self.page_size = page_size

    @property
    def key(self) -> str:
        return namespace_key(self.namespace)

    def put_row(self, key: str, value: dict) -> None:
        self.store.put(self.namespace, key, value)

    def get_row(self, key: str):
        item = self.store.get(self.namespace, key)
        return None if item is None else dict(item.value)

    def keys(self) -> tuple:
        found, offset = [], 0
        while True:
            page = self.store.search(self.namespace, filter={'namespace_key': self.key},
                                     limit=self.page_size, offset=offset)
            found.extend(item.key for item in page)
            if len(page) < self.page_size or len(found) > MAX_ROW_KEYS:
                break
            offset += self.page_size
        if len(found) > MAX_ROW_KEYS:
            raise ManagedMemoryError('the managed row store holds more keys than it may')
        return tuple(found)

    def search_rows(self, query: str, limit: int) -> list:
        items = self.store.search(self.namespace, query=query,
                                  filter={'namespace_key': self.key}, limit=limit)
        return [(item.key, dict(item.value),
                 None if getattr(item, 'score', None) is None else float(item.score))
                for item in items]


class GuardedMemoryStore(MemoryStore):
    """A memory store whose body is in the database and whose trust is in the seal.

    The private seal is the legacy-shaped snapshot, so ``verify_head`` and the
    reconciler's independent readback keep working against it unchanged; what
    this class adds is that a key only exists once the body is in the database
    *and* the seal names that body, and that a read serves only keys whose two
    records still agree.
    """

    def __init__(self, control, ledger, *, store, namespace, embedding_identity,
                 provider, expected_head=None, max_bytes=_MAX_BYTES):
        if not isinstance(store, MemoryRows):
            raise ManagedMemoryError(
                'a managed row store is required (PostgresMemoryRows or a declared '
                'test double); a bare store must never reach this path')
        if provider is None or getattr(provider, 'identity', None) is None:
            raise ManagedMemoryError('the chunking provider and its declared identity are required')
        if embedding_identity is None or embedding_identity != provider.identity:
            raise ManagedMemoryError('the declared embedding identity is not this provider')
        namespace = memory_namespace(*tuple(namespace))
        if store.namespace != namespace:
            raise ManagedMemoryError('the row store must be bound to this exact namespace')
        super().__init__(control, ledger, expected_head=expected_head, max_bytes=max_bytes)
        self.row_store, self.namespace = store, namespace
        self.embedding_identity = embedding_identity
        self.provider = provider
        self.gaps = []

    @classmethod
    def open_managed(cls, control, ledger, *, store, namespace, embedding_identity,
                     provider, max_bytes=_MAX_BYTES):
        """Reopen across processes: the persistence anchor is the same seal head.

        A restart reads the anchor the first process persisted and requires the
        sealed rows to reproduce it, exactly as the private snapshot store does.
        The database is not asked to authenticate anything.
        """
        return cls(control, ledger, store=store, namespace=namespace,
                   embedding_identity=embedding_identity, provider=provider,
                   expected_head=_read_trusted_head(control, cls.STORE_NAME),
                   max_bytes=max_bytes)

    # -- the seal is the base store's; this is what changes ---------------- #

    def _row(self, source, key, content):
        """Write the body, then return the seal row that names it.

        The body goes first on purpose: a body without a seal is *unknown* on the
        next start, while a seal without a body would be a trusted-looking record
        with nothing behind it. The caller commits the seal immediately after, so
        the window in which the body exists unsealed is one commit wide and is
        reported rather than hidden.
        """
        if not content:
            # The provider refuses to embed empty text, and a body that cannot be
            # indexed is not a memory this host can retrieve or answer with. It is
            # refused here, before either record is written, rather than left for
            # the row store to reject after the seal is committed.
            raise ManagedMemoryError('a written memory must have content the provider can embed')
        chunks = self.provider.chunk_map(content)
        if not chunks:
            raise ManagedMemoryError('a written memory must have at least one indexed window')
        payload = {
            'schema_version': MANAGED_SCHEMA,
            'key': key,
            'namespace': list(self.namespace),
            'namespace_key': namespace_key(self.namespace),
            'text': content,
            'text_sha256': _text_sha256(content),
            'chunks': chunks,
            'embedding': self.embedding_identity.as_dict(),
            'index_version': self.embedding_identity.index_version,
            'identity_key': self.embedding_identity.key(),
            'obligations': {'kind': 'memory', 'labels': list(source.labels),
                            'purposes': list(source.purposes),
                            'recipients': list(source.recipients)},
            'source_id': source.source_id,
        }
        payload['row_sha256'] = _payload_digest(payload)
        self.row_store.put_row(key, payload)
        return dict(bundle=_export(self.ledger, source.source_id),
                    vector={'managed_body': {'row_sha256': payload['row_sha256'],
                                             'index_version': payload['index_version'],
                                             'chunks': len(chunks),
                                             'namespace_key': payload['namespace_key']}})

    # -- reading ------------------------------------------------------------ #

    def _record_gap(self, reason: str, **values) -> None:
        row = dict(reason=reason, **values)
        self.gaps.append(row)
        del self.gaps[:-MAX_GAPS]

    def _verified(self, key, value, seal_row):
        """Whether a body row and its seal row still agree. Returns a reason or None."""
        if type(value) is not dict or value.get('schema_version') != MANAGED_SCHEMA:
            return 'the database row is not a managed memory row'
        if value.get('row_sha256') != _payload_digest(value):
            return 'the database row does not match its own digest'
        binding = (seal_row.get('vector') or {}).get('managed_body') or {}
        if binding.get('row_sha256') != value.get('row_sha256'):
            return 'the responsibility seal names a different body'
        if value.get('namespace_key') != namespace_key(self.namespace):
            return 'the database row belongs to another namespace'
        if value.get('index_version') != self.embedding_identity.index_version:
            return 'the database row was written under another embedding identity'
        if value.get('text_sha256') != _text_sha256(str(value.get('text', ''))):
            return 'the database body does not match its own hash'
        source = _restore(self.ledger, seal_row['bundle'], self._cache)
        if source.text != value.get('text'):
            return 'the sealed responsibility text differs from the database body'
        return None

    def _observe(self) -> None:
        """Record the two ways a store can be inconsistent, without repairing either."""
        sealed = set(self.rows)
        stored = set(self.row_store.keys())
        for key in sorted(stored - sealed)[:MAX_GAPS]:
            self._record_gap('database row without a responsibility seal', key=key)
        for key in sorted(sealed - stored)[:MAX_GAPS]:
            self._record_gap('sealed key without a database body', key=key)
        for key in sorted(sealed & stored)[:MAX_GAPS]:
            value = self.row_store.get_row(key)
            reason = self._verified(key, value, self.rows[key])
            if reason is not None:
                self._record_gap(reason, key=key)

    def retrieve_hits(self, query, *, limit=8) -> list:
        """Ranked, source-bound hits: source, chunk window, score, query, identity.

        The score orders candidates; it is never a permission, and it is not a
        statement about the memory's meaning. A hit that cannot be traced to a
        sealed row whose body and responsibility agree is not returned at all --
        it is recorded as a gap instead.
        """
        if (type(query) is not str or len(query.encode('utf-8')) > 8192
                or type(limit) is not int or not 1 <= limit <= 32):
            raise ManagedMemoryError('bounded retrieval query/limit required')
        with self._lock:
            self.rows = self._read()
            self._observe()
            candidates = self.row_store.search_rows(query, limit=min(64, max(limit * 4, limit)))
            hits = []
            for key, value, score in candidates:
                seal_row = self.rows.get(key)
                if seal_row is None:
                    # Already recorded by _observe as a database row with no seal.
                    continue
                reason = self._verified(key, value, seal_row)
                if reason is not None:
                    self._record_gap(reason, key=key)
                    continue
                source = _restore(self.ledger, seal_row['bundle'], self._cache)
                chunks = value['chunks']
                hits.append(dict(
                    key=key, source=source, score=score,
                    query_sha256=_text_sha256(query),
                    identity=self.embedding_identity.key(),
                    index_version=self.embedding_identity.index_version,
                    chunk=chunks[0] if chunks else None,
                    chunks=len(chunks)))
            return hits[:limit]

    def retrieve(self, query, *, limit=8) -> tuple:
        """The sources behind the ranked hits, for the guarded ``memory.read`` entry."""
        return tuple(hit['source'] for hit in self.retrieve_hits(query, limit=limit))

    def body(self, key):
        """The verified body of one key, or ``None``. Never a body without its seal."""
        with self._lock:
            self.rows = self._read()
            seal_row = self.rows.get(key)
            if seal_row is None:
                return None
            value = self.row_store.get_row(key)
            reason = self._verified(key, value, seal_row)
            if reason is not None:
                self._record_gap(reason, key=key)
                return None
            return dict(value)

    def verify_bodies(self):
        """Strict current-body/seal check for the explicit management entries."""
        with self._lock:
            self.rows=self._read();stored=set(self.row_store.keys())
            if stored!=set(self.rows):raise ManagedMemoryError('Current managed bodies and responsibility keys differ.')
            for key,row in self.rows.items():
                reason=self._verified(key,self.row_store.get_row(key),row)
                if reason is not None:raise ManagedMemoryError(reason)
            return self.head

    def revision(self,key):
        if type(key) is not str or not 1<=len(key)<=128:raise ValueError('Exact bounded memory key required.')
        with self._lock:
            self.verify_bodies();value=self.row_store.get_row(key)
            return 'absent' if value is None else value['row_sha256']

    def write_checked(self,key,content,metadata,*,expected_revision):
        self._validate(key,content,metadata)
        if type(expected_revision) is not str:raise ValueError('Original memory revision required.')
        with self._lock,self._mutation_lock():
            if self.revision(key)!=expected_revision:raise ManagedMemoryError('Memory revision changed; preview a fresh edit.')
            source=self._register(key,content,metadata);rows=dict(self.rows)
            rows[key]=self._row(source,key,content)
            self._commit_locked(rows);self._save_private_head_locked()
            self.verify_bodies()
            return source

    def delete_checked(self,key,*,expected_revision):
        if type(expected_revision) is not str or expected_revision=='absent':raise ValueError('Original existing memory revision required.')
        with self._lock,self._mutation_lock():
            if self.revision(key)!=expected_revision:raise ManagedMemoryError('Memory revision changed; preview a fresh deletion.')
            rows=dict(self.rows);rows.pop(key)
            self.row_store.delete_row(key)
            self._commit_locked(rows);self._save_private_head_locked();self._cache.clear()
            self.verify_bodies()
            return dict(key=key,deleted=True,previous_revision=expected_revision)


# The managed store types this host accepts, named rather than duck-typed: the
# legacy private snapshot store and the managed store whose body lives in a
# database. An object that merely has ``write``/``retrieve``/``verify_head`` is
# not a managed store, and the runtime and the effect reconciler both refuse it.
MANAGED_STORE_TYPES = (MemoryStore, GuardedMemoryStore)


def is_managed_store(candidate) -> bool:
    return isinstance(candidate, MANAGED_STORE_TYPES)


# --------------------------------------------------------------------------- #
# The model-facing surface: a guarded SDK store backend
# --------------------------------------------------------------------------- #

class GuardedMemoryBackend:
    """A LangGraph store the SDK may use, with every reach routed through the host.

    The SDK's ``StoreBackend`` needs a store-like object; handing it the managed
    row store would let a model tool read and write bodies with no responsibility
    record and no grant check. This adapter answers only the bound namespace, and
    turns each operation into the guarded operation the host already defends:
    ``memory.write`` for a write, ``memory.read`` for a specific body. A listing
    returns paths without bodies, because a listing is not a retrieval.
    """

    def __init__(self, session, store, locator: str):
        self.session, self.store, self.locator = session, store, locator
        self.namespace = store.namespace

    # -- scope -------------------------------------------------------------- #

    def _require_scope(self, namespace) -> tuple:
        namespace = tuple(namespace or ())
        if namespace != tuple(self.namespace):
            self.store._record_gap('the SDK asked for a namespace outside its bound scope',
                                   requested=list(namespace),
                                   bound=list(self.namespace))
            raise ManagedMemoryError(
                'this backend answers only its host-bound namespace; a wider or '
                'sibling scope is not reachable from here')
        return namespace

    def _key(self, key) -> str:
        if type(key) is not str or not key or len(key) > 128:
            raise ManagedMemoryError('a bounded memory key is required')
        return key

    def _text_of(self, value) -> str:
        if type(value) is not dict or type(value.get('content')) is not str:
            raise ManagedMemoryError('an SDK store value with text content is required')
        return value['content']

    def _call(self, tool, arguments, *, origin):
        """One guarded operation through the session's defended entry.

        The origin is one of the host's declared operation origins, never a new
        spelling invented here: a read is a memory load, a write is the model's
        tool action. Inside a bound SDK tool call the session uses that call's own
        context instead, so the middleware's attribution is what is recorded and
        this argument only covers the unbound path (a host-internal load, or a
        direct test).
        """
        return self.session.call_bound(tool, arguments, origin=origin)

    # -- BaseStore surface -------------------------------------------------- #

    def put(self, namespace, key, value, *, ttl=None):
        self._require_scope(namespace)
        key, text = self._key(key), self._text_of(value)
        outcome = self._call('memory.write', {'store': self.locator, 'key': key,
                                              'content': text}, origin='model_tool')
        if outcome.get('state') != 'allow':
            raise ManagedMemoryError('the guarded memory entry refused the write (%s)'
                                     % outcome.get('state'))

    def get(self, namespace, key, *, refresh_ttl=None):
        """One body, behind the guarded read entry.

        The read is the host's ``memory.read``: grants, scope and the child
        credential restriction are decided there, and the retrieved rows are
        recorded as sources. Only a body that the guarded read actually returned
        *and* whose sealed responsibility agrees with the database row is handed
        back, so the file view cannot disclose more than the defended entry did.
        """
        self._require_scope(namespace)
        key = self._key(key)
        outcome = self._call('memory.read', {'store': self.locator, 'key': key},
                             origin='memory_load')
        if outcome.get('state') != 'allow':
            raise ManagedMemoryError('the guarded memory entry refused the read (%s)'
                                     % outcome.get('state'))
        retrieved = json.loads(outcome.get('result', {}).get('structuredContent', {})
                               .get('body', '[]'))
        texts = {row['text'] for row in retrieved if type(row) is dict}
        verified = self.store.body(key)
        if verified is None or verified['text'] not in texts:
            return None
        return self._item(key, {'content': verified['text'], 'encoding': 'utf-8'})

    def search(self, namespace, *, query=None, filter=None, limit=10, offset=0,
               refresh_ttl=None):
        """A listing: the keys this scope may name, without any body.

        The SDK's own ``filter`` is not a security boundary and is not honoured
        here; the scope, the seal and the guards are.
        """
        self._require_scope(namespace)
        if not isinstance(limit, int) or not 0 < limit <= 1024 or not 0 <= offset:
            raise ManagedMemoryError('bounded pagination is required')
        with self.store._lock:
            self.store.rows = self.store._read()
            self.store._observe()
            keys = sorted(key for key in self.store.rows
                          if self.store._verified(key, self.store.row_store.get_row(key),
                                                  self.store.rows[key]) is None)
        return [self._item(key, {}) for key in keys[offset:offset + limit]]

    def list_namespaces(self, *, prefix=None, suffix=None, max_depth=None, limit=100,
                        offset=0):
        return [self.namespace]

    def delete(self, namespace, key):
        self._require_scope(namespace)
        # There is no deletion route through the defended entries: a memory's
        # responsibility is part of the record, and dropping the body would leave
        # the seal naming something that no longer exists.
        raise ManagedMemoryError('managed memory has no deletion route')

    def batch(self, ops):
        raise ManagedMemoryError('the managed memory backend accepts one guarded operation at a time')

    async def aput(self, *args, **kwargs):
        raise ManagedMemoryError('the managed memory backend is synchronous')

    async def aget(self, *args, **kwargs):
        raise ManagedMemoryError('the managed memory backend is synchronous')

    async def asearch(self, *args, **kwargs):
        raise ManagedMemoryError('the managed memory backend is synchronous')

    async def abatch(self, *args, **kwargs):
        raise ManagedMemoryError('the managed memory backend is synchronous')

    # -- helpers ------------------------------------------------------------ #

    def _item(self, key, value):
        from langgraph.store.base import Item
        now = datetime.now(timezone.utc)
        return Item(value=value, key=key, namespace=tuple(self.namespace),
                    created_at=now, updated_at=now)


def managed_store_locator(session, memory_store) -> str:
    """The capability locator the runtime selected this exact store under.

    Derived from the runtime's own mapping rather than from a second argument, so
    a backend cannot be pointed at a store the run did not select.
    """
    locators = [locator for locator, candidate in session.runtime.memory_labs.items()
                if candidate is memory_store]
    if len(locators) != 1:
        raise ManagedMemoryError(
            'the backend must be built for exactly one host-selected memory store')
    return locators[0]


def make_memory_backend(session, memory_store):
    """The controlled SDK backend the model's memory tools may reach.

    Returns an SDK ``StoreBackend`` whose store is the guarded adapter above, so
    the model never holds the managed row store, and whose namespace factory is
    the store's own host-bound namespace rather than anything the caller passes.
    """
    from deepagents.backends.store import StoreBackend

    locator = managed_store_locator(session, memory_store)
    adapter = GuardedMemoryBackend(session, memory_store, locator)
    return StoreBackend(namespace=lambda _runtime: adapter.namespace, store=adapter)
