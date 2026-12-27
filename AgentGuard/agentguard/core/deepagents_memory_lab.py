"""F7: the host's managed memory, assembled from the frozen configuration.

The store a model may reach is built from four things that have to agree: the
pinned embedding resource, the database the prepare stage verified, the private
control area this run owns, and a namespace derived from the run's own identity.
Assembled by hand in each entry point, those four drift -- a run ends up
retrieving vectors under one embedding identity while sealing rows under another,
or reopening a seal the database no longer matches. So the assembly lives here
and the composition root calls it.

Two things this class deliberately does *not* decide:

* **whether the model may use memory.** That is the task's grants and the object
  registry's business. This class only makes a store reachable; a run whose task
  grants nothing on the memory object gets ``block`` from the runtime, exactly as
  it would get from any other ungranted object.
* **where the password is.** The DSN is read from the environment variable the
  run's configuration names. A run whose environment was not prepared cannot have
  memory: it fails here rather than proceeding with a store that silently is not
  the declared one.

The worker is started from the interpreter this host is running, with the model
directory the host verified, and it is closed with the lab.
"""
from __future__ import annotations

import contextlib
import hashlib
import json
import os
import time
from pathlib import Path

from .deepagents_memory import (GuardedMemoryStore, PostgresMemoryRows,
                                memory_namespace, namespace_key)
from .embedding_worker import EmbeddingWorker

MODEL_DIRECTORY_ENV = 'AGENTGUARD_EMBEDDING_MODEL_DIR'
MODEL_DIRECTORY = Path('.agentguard-models') / 'paraphrase-multilingual-MiniLM-L12-v2'


class MemoryLabError(RuntimeError):
    """The run's managed memory could not be assembled as its configuration says."""


def _close_resources(worker, stack, *, primary=None):
    """Attempt both owned closes; never mask the original assembly failure."""
    receipt, failures = None, []
    try:
        receipt = worker.close()
    except BaseException as error:
        failures.append(error)
    try:
        stack.close()
    except BaseException as error:
        failures.append(error)
    if failures:
        cause = primary if primary is not None else failures[0]
        for error in failures:
            cause.add_note('managed memory cleanup unconfirmed: ' + type(error).__name__)
        if primary is None:
            raise cause
    return receipt


def memory_scope(memory, run_id, identity):
    """Stable scope only when the trusted host supplies both principal keys.

    These are deployment identity assertions, not authentication inferred from
    prompts. Full digests preserve exact identities without path delimiters.
    Legacy configurations remain per-run and never gain shared memory silently.
    """
    principal = memory.get('identity')
    if principal is None:
        return memory_namespace(memory['namespace_prefix'], run_id)
    if (type(principal) is not dict or set(principal) != {'user_id', 'project_id'}
            or any(type(value) is not str or not value or len(value) > 128
                   or not value.isprintable() or value.strip() != value for value in principal.values())):
        raise MemoryLabError('explicit trusted user and project memory identity required')
    tokens = [hashlib.sha256(principal[name].encode('utf-8')).hexdigest()
              for name in ('user_id', 'project_id')]
    return memory_namespace(memory['namespace_prefix'], 'identity-v1', *tokens, identity.index_version)


def memory_seal(control, namespace, *, legacy=False):
    if legacy:
        return Path(control) / ('memory-' + namespace_key(namespace).replace('/', '-'))
    encoded = json.dumps(list(namespace), ensure_ascii=False, separators=(',', ':')).encode('utf-8')
    return Path(control) / ('memory-identity-' + hashlib.sha256(encoded).hexdigest())


def _require_isolated_probe_target(opened) -> None:
    """No-op unless this run declared itself an isolated probe.

    The same rule as the checkpoint host applies to the store, and for the same
    reason: ``setup()`` creates tables and the vector extension, so the identity
    of the connection it runs on has to be established *before* it runs, on that
    connection rather than on a separate one. Ordinary runs return immediately
    and never import the test tree.

    ``.conn`` is read here rather than at the call site for the same reason as in
    the checkpoint host: an argument is evaluated before the switch is read, so
    ``_require_isolated_probe_target(handle.conn)`` would touch the attribute on
    every ordinary run too.
    """
    if os.environ.get('AGENTGUARD_OWNED_TEST_ROUND') == 'codex-20261016':
        from scripts.codex_startup import require_database_identity
        require_database_identity(opened.conn)
        return
    if os.environ.get('AGENTGUARD_PROBE_ISOLATION', '').strip() != '1':
        return
    from agentguard.infrastructure.probe_isolation import require_session_identity
    require_session_identity(opened.conn)


def _setup_memory_store(handle):
    """Only shared migrations serialize; independent case traffic stays parallel.

    The session advisory lock belongs to this exact, already verified connection.
    A crash releases it through connection close. Waiting never exceeds 30 seconds.
    """
    if os.environ.get('AGENTGUARD_MEMORY_SETUP_SERIALIZED') != '1':
        handle.setup()
        return
    connection = handle.conn
    deadline = time.monotonic() + 30
    locked = False
    primary = None
    try:
        while not locked:
            row = connection.execute(
                'SELECT pg_try_advisory_lock(1095191893, 1297302868) AS acquired').fetchone()
            locked = row.get('acquired') is True
            if not locked:
                if time.monotonic() >= deadline:
                    raise MemoryLabError('memory setup coordination timed out')
                time.sleep(.05)
        handle.setup()
    except BaseException as error:
        primary = error
        raise
    finally:
        if locked:
            try:
                row = connection.execute(
                    'SELECT pg_advisory_unlock(1095191893, 1297302868) AS released').fetchone()
                if row.get('released') is not True:
                    raise MemoryLabError('memory setup coordination release unconfirmed')
            except Exception as error:
                if primary is None:
                    raise
                primary.add_note('memory setup release unconfirmed: ' + type(error).__name__)


class ManagedMemoryLab:
    """One run's managed memory: the worker, the database rows, the sealed store.

    ``labs`` is what the runtime takes: the locator the model addresses memory by
    mapped to the store behind it. The locator is resolved against the run's own
    object registry, so a lab can only be reached through an object the run
    registered.
    """

    def __init__(self, *, provider, rows, store, namespace, locator, connection):
        self.provider, self.rows, self.store = provider, rows, store
        self.namespace, self.locator = tuple(namespace), str(locator)
        self._stack, self.closed, self.receipt = connection, False, None

    @classmethod
    def open(cls, *, config, run_id, control, locator, ledger, root, python,
             model_directory=None, provider=None):
        """Build one run's managed memory from its validated configuration.

        Every value that decides what a vector means comes from a document the
        host already validated, or from the environment: the resource id from the
        run's configuration, the DSN from the environment variable it names, the
        namespace from the run's own identity.
        """
        memory = (config or {}).get('memory')
        if type(memory) is not dict:
            raise MemoryLabError('the run declares no memory configuration')
        name = memory.get('dsn_env')
        dsn = os.environ.get(name) if type(name) is str and name else None
        if not dsn:
            raise MemoryLabError(
                'the memory DSN is not in this host environment (env: %r)' % (name,))
        if os.environ.get('AGENTGUARD_OWNED_TEST_ROUND') == 'codex-20261016':
            from scripts.codex_startup import validate_owned_dsn
            validate_owned_dsn(dsn)
        directory = Path(model_directory or os.environ.get(MODEL_DIRECTORY_ENV)
                         or Path(root) / MODEL_DIRECTORY)
        worker = provider or EmbeddingWorker(directory, python=python,
                                             workdir=Path(control) / 'embedding-worker')
        if worker.identity.resource_id != memory.get('embedding_resource_id'):
            raise MemoryLabError('the pinned embedding resource is not the one this '
                                 'run declares (%r)' % (memory.get('embedding_resource_id'),))
        namespace = memory_scope(memory, run_id, worker.identity)
        seal = memory_seal(control, namespace, legacy=memory.get('identity') is None)
        seal.mkdir(parents=True, exist_ok=True)
        stack = contextlib.ExitStack()
        try:
            worker.start()
            from langgraph.store.postgres import PostgresStore
            # The database holds the vectors and the body; the seal under this
            # run's private control area is what makes a row trustworthy, so the
            # index is built over the provider the host verified rather than over
            # whichever embedder the store happens to be handed later.
            handle = stack.enter_context(PostgresStore.from_conn_string(
                dsn, index={'dims': worker.identity.dimensions,
                            'embed': lambda texts: worker.embed_documents(list(texts)),
                            'fields': ['text']}))
            _require_isolated_probe_target(handle)
            _setup_memory_store(handle)
            rows = PostgresMemoryRows(handle, namespace)
            # ``open_managed`` is the one open path: on a fresh seal it starts
            # fresh, and where an anchor exists it requires the sealed rows to
            # reproduce that anchor. There is no second way in that could skip it.
            store = GuardedMemoryStore.open_managed(
                seal, ledger, store=rows, namespace=namespace,
                embedding_identity=worker.identity, provider=worker)
        except BaseException as error:
            _close_resources(worker, stack, primary=error)
            raise
        return cls(provider=worker, rows=rows, store=store, namespace=namespace,
                   locator=locator, connection=stack)

    def labs(self) -> dict:
        """The runtime's memory mapping: this one locator, this one store."""
        return {self.locator: self.store}

    def close(self) -> dict:
        """Close the worker, then the database connection. Nothing outlives the lab."""
        if self.closed:
            return dict(self.receipt or {})
        self.receipt = _close_resources(self.provider, self._stack)
        self.closed = True
        return dict(self.receipt)
