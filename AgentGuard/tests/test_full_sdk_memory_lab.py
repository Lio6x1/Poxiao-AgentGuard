"""F7: managed memory as the composition root assembles it.

The rules the store obeys are tested in ``test_full_sdk_memory.py``. What is
tested here is the wiring that puts those rules into a real run: the lab that
binds the pinned embedding resource, the prepared database, a private control
area and the run's namespace; the runtime that makes the store reachable under
one locator; and the model-facing backend that reaches it only through the
guarded ``memory.read``/``memory.write`` entries.

The offline tier needs no database and no weights, because everything it checks
happens before either is touched: a run with no locator has no memory at all, a
run whose environment carries no DSN fails to build, and a locator that is not a
directory this run registered fails to build. The component tier assembles the
real thing over the prepared database and the real worker -- including a second
process over the same run directory, which is where a run's memory has to prove
it survived.

Every test is marked ``agent_full``, so the offline guard in conftest is active:
a non-loopback connection fails the test rather than passing quietly.
"""
from __future__ import annotations
from agentguard.infrastructure.resources import resource_path

import json
from pathlib import Path

import pytest

from agentguard.core import deepagents_host as dh
from agentguard.core.deepagents_memory import (GuardedMemoryBackend, GuardedMemoryStore,
                                            ManagedMemoryError, make_memory_backend,
                                            managed_store_locator)

from tests import full_test_support as support

pytestmark = pytest.mark.agent_full

NOTE = '主机注册业务记录的公开摘要：Alpha 17 与 Beta 29 已登记。'
SECOND = '第二条记录：Gamma 41 的登记摘要，与上一条无关。'
QUERY = '哪条记录提到了 Alpha 17？'
LOCATOR = 'memory-cap'
DSN_ENV = 'AGENTGUARD_MEMORY_DSN'


def memory_task(*, grants=True):
    """The shipped task, plus the grants a memory capability needs.

    The store being reachable is one host decision and the scope granting access
    to it is another, so a test that wants memory to be usable has to say both.
    """
    task = json.loads((resource_path(support.REPOSITORY_ROOT, 'data', 'v5_agent_task.example.json')).read_text(encoding='utf-8'))
    if grants:
        for operation in ('read', 'write'):
            task['grants'].append({'operation': operation, 'resource_kind': 'file',
                                   'locator': LOCATOR, 'purposes': ['summary'],
                                   'recipients': ['team'], 'require_confirmation': False,
                                   'max_uses': 8})
    return task


def prepare(monkeypatch, *, dsn=True, model_directory=None):
    """Put the two values a lab reads from the environment where a host puts them.

    When the lab wants a DSN it asks the component check first, so a run that
    did not opt in to a real PostgreSQL fails here with that reason instead of
    putting ``None`` into the environment. ``dsn=False`` is the negative path
    and still runs without any database.
    """
    if dsn:
        support.require_component('memory_dsn')
        monkeypatch.setenv(DSN_ENV, support.memory_dsn())
    else:
        monkeypatch.delenv(DSN_ENV, raising=False)
    if model_directory is not None:
        monkeypatch.setenv('AGENTGUARD_EMBEDDING_MODEL_DIR', str(model_directory))


def build(tmp_path, *, locator=LOCATOR, grants=True):
    """One real run: the shipped host configuration, a judged reviewer, a real graph.

    The reviewer is driven from the request the host actually sent, because a
    policy review cannot be replayed from a transcript: its answer has to name
    the call id the host minted. The run is judged aligned and low risk, which is
    what makes a granted operation a dispatch rather than a stop.
    """
    return support.ScriptedRun(tmp_path, task=memory_task(grants=grants),
                               plan=support.ReviewerJudgment(),
                               directories=(LOCATOR,), memory_locator=locator)


def attach_source(run):
    """The data the run is carrying, which a memory write's obligations come from."""
    ledger = run.guarded.runtime.authority.ledger
    source = ledger.register('read facts and share a public summary', 'user',
                             'lab://user', labels=('public',), purposes=('summary',),
                             recipients=('team',))
    run.guarded.runtime.add_source(source.source_id)
    return source


def write_memory(run, key, text):
    outcome = run.guarded.call_bound(
        'memory.write', {'store': str(Path(run.business) / LOCATOR), 'key': key,
                         'content': text}, origin='model_tool')
    assert outcome['state'] == 'allow', outcome
    return outcome


def read_memory(run, key):
    outcome = run.guarded.call_bound(
        'memory.read', {'store': str(Path(run.business) / LOCATOR), 'key': key},
        origin='memory_load')
    assert outcome['state'] == 'allow', outcome
    return json.loads(outcome['result']['structuredContent']['body'])


# --------------------------------------------------------------------------- #
# The offline tier: what the build decides before a resource is touched
# --------------------------------------------------------------------------- #

def test_a_run_built_without_a_locator_has_no_memory_at_all(tmp_path):
    """No locator is not "a store the host did not assemble" -- it is no store."""
    run = build(tmp_path, locator=None)
    try:
        assert run.session.memory is None and run.session.memory_backend is None
        assert run.guarded.runtime.memory_labs == {}
        assert run.session.components.store is None
        assert run.session.components.as_dict()['has_store'] is False
    finally:
        run.close()


def test_a_run_whose_environment_carries_no_dsn_fails_to_build(tmp_path, monkeypatch):
    """The DSN comes from the environment the configuration names, or not at all."""
    prepare(monkeypatch, dsn=False)
    with pytest.raises(dh.DeepAgentsHostError) as caught:
        build(tmp_path)
    assert DSN_ENV in str(caught.value) and 'no usable managed memory' in str(caught.value)


def test_a_locator_the_run_did_not_register_as_a_directory_fails_the_build(tmp_path,
                                                                          monkeypatch):
    """A capability has to be a directory this run registered, not a name."""
    prepare(monkeypatch, dsn=False)
    for locator in ('report.txt', 'no-such-directory'):
        with pytest.raises(dh.DeepAgentsHostError) as caught:
            build(tmp_path / locator.replace('.', '-'), locator=locator)
        assert 'memory capability' in str(caught.value), locator


def test_memory_resolves_from_the_configuration_root_not_a_business_slot(
        tmp_path, monkeypatch):
    """The Host passes its trusted configuration root to the memory resource.

    The business and control roots stay the slot's own paths. Only the resource
    lookup changes: it must not walk up from ``business_root`` and it must not
    use the slot directory as a second configuration root.
    """
    from types import SimpleNamespace
    from agentguard.core.deepagents_memory import GuardedMemoryStore
    from agentguard.core.deepagents_memory_lab import (ManagedMemoryLab,
                                                     memory_scope, memory_seal)
    from agentguard.core.embedding_provider import EmbeddingIdentity
    from tests.full_test_support import FixtureMemoryRows

    opened = {}

    class _Provider:
        identity = EmbeddingIdentity(resource_id='synthetic-configuration-root',
                                     revision='fixture-v1', files_sha256='0' * 64)

        @staticmethod
        def embed_documents(texts):
            return [[0.0] * 384 for _ in texts]

        @staticmethod
        def embed_query(text):
            return [0.0] * 384

    def open_lab(_cls, *, config, run_id, control, locator, root, ledger, **kwargs):
        opened.update(root=Path(root), control=Path(control), locator=locator)
        provider = _Provider()
        namespace = memory_scope(config['memory'], run_id, provider.identity)
        seal = memory_seal(control, namespace)
        seal.mkdir(parents=True, exist_ok=True)
        rows = FixtureMemoryRows(namespace, provider)
        store = GuardedMemoryStore(seal, ledger, store=rows, namespace=namespace,
                                   embedding_identity=provider.identity,
                                   provider=provider)
        lab = SimpleNamespace(store=store, namespace=namespace,
                              locator=locator, closed=False, provider=provider)
        lab.labs = lambda: {locator: store}
        lab.close = lambda: {'cleanup_confirmed': True}
        return lab

    monkeypatch.setattr(ManagedMemoryLab, 'open', classmethod(open_lab))
    run = support.ScriptedRun(tmp_path, task=memory_task(),
                              plan=support.ReviewerJudgment(),
                              directories=(LOCATOR,), memory_locator=LOCATOR)
    try:
        configuration_root = Path(tmp_path)
        business = Path(run.business)
        assert business == resource_path(configuration_root, 'data/v5/full-agent-workspace/business')
        assert opened['root'] == configuration_root
        assert opened['root'] != business.parent
        assert opened['control'] == resource_path(configuration_root, 'data/v5/full-agent-workspace/control')
        assert opened['locator'] == LOCATOR
        assert run.session.memory is not None
        assert run.session.memory.store is run.session.memory_backend._store.store
    finally:
        run.close()


def test_a_missing_embedding_resource_fails_the_build_before_any_model_call(
        tmp_path, monkeypatch):
    """A bad configuration root is a build failure, not a run with no memory."""
    from agentguard.core.embedding_provider import EmbeddingError

    monkeypatch.setenv(DSN_ENV, 'postgresql://synthetic-never-connected')
    monkeypatch.delenv('AGENTGUARD_EMBEDDING_MODEL_DIR', raising=False)
    with pytest.raises(EmbeddingError, match='model directory'):
        support.ScriptedRun(tmp_path, task=memory_task(),
                            plan=support.ReviewerJudgment(),
                            directories=(LOCATOR,), memory_locator=LOCATOR)
    business = resource_path(tmp_path, 'data/v5/full-agent-workspace/business')
    assert not (tmp_path / '.agentguard-models').exists()
    assert not (business / '.agentguard-models').exists()


def test_the_configured_embedding_directory_precedes_the_root(
        tmp_path, monkeypatch):
    """The existing environment selection still wins over the default root."""
    from agentguard.core import deepagents_memory_lab as lab_module
    from agentguard.core.embedding_provider import EmbeddingError

    captured = []

    class _Stop(EmbeddingError):
        pass

    def worker(directory, *, python, workdir):
        captured.append(Path(directory))
        raise _Stop('synthetic stop after directory selection')

    monkeypatch.setattr(lab_module, 'EmbeddingWorker', worker)
    monkeypatch.setenv(DSN_ENV, 'postgresql://synthetic-never-connected')
    environment_model = tmp_path / 'environment-model'
    monkeypatch.setenv('AGENTGUARD_EMBEDDING_MODEL_DIR', str(environment_model))
    with pytest.raises(_Stop):
        support.ScriptedRun(tmp_path / 'workspace', task=memory_task(),
                            plan=support.ReviewerJudgment(),
                            directories=(LOCATOR,), memory_locator=LOCATOR)
    assert captured == [environment_model]


def test_a_bad_trusted_configuration_root_is_refused(tmp_path):
    """A caller-named root is checked before any resource is opened."""
    with pytest.raises(dh.DeepAgentsHostError,
                       match='workspace root must be an existing directory'):
        dh.build_agent_session({'business_root': str(tmp_path)},
                               gateway=object(), directory=tmp_path,
                               workspace_root=str(tmp_path / 'missing-root'))


def test_the_default_configuration_root_is_used_when_the_caller_has_none(
        tmp_path, monkeypatch):
    """The existing Host fallback stays the configuration root, not the slot.

    This is the compatibility path for callers that cannot name a workspace
    root: the fallback is the repository root the Host already used for model
    routes and security resources, and the business/control layout is unchanged.
    The prepared workspace supplies the business files and frozen task; the
    second build deliberately names no workspace root.
    """
    from agentguard.core import full_config

    prepared = support.ScriptedRun(tmp_path / 'prepared',
                                   task=memory_task(),
                                   plan=support.ReviewerJudgment(),
                                   directories=(LOCATOR,))
    try:
        prepared.close()
        control = tmp_path / 'default-root-control'
        control.mkdir()
        document = json.loads(
            (resource_path(support.REPOSITORY_ROOT, 'data/v5_agent_host.example.json'))
            .read_text(encoding='utf-8'))
        document['business_root'] = str(prepared.business)
        document['control_root'] = str(control)
        config = full_config.validate_full_config(
            document, root=support.REPOSITORY_ROOT)
        seen = {}

        class _Stop(Exception):
            pass

        def open_lab(*, config, locator, run_id, control, root, ledger, objects):
            seen.update(root=Path(root), control=Path(control), locator=locator)
            raise _Stop

        monkeypatch.setattr(dh, '_open_memory_lab', open_lab)
        from agentguard.core import algorithm_adapter
        monkeypatch.setattr(algorithm_adapter, 'make_reviewer_client',
                            lambda *args, **kwargs: object())
        with pytest.raises(_Stop):
            dh.build_agent_session(config, gateway=prepared.gateway,
                                   directory=prepared.run_dir,
                                   memory_locator=LOCATOR)
        assert seen['root'] == support.REPOSITORY_ROOT
        assert seen['root'] != Path(prepared.business).parent
        assert seen['control'] == control
        assert seen['locator'] == LOCATOR
    finally:
        prepared.close()


def test_explicit_model_directory_precedes_environment_and_root(tmp_path,
                                                                monkeypatch):
    """The lab seam keeps its explicit-first order; the Host does not pass one.

    The Host has no model-directory field of its own, so this lower-level check
    is what proves the priority of the explicit argument over the environment
    and over the configuration root. It stops at the worker constructor before
    any resource is opened.
    """
    from agentguard.core import deepagents_memory_lab as lab_module
    from agentguard.core.deepagents_memory_lab import ManagedMemoryLab
    from agentguard.core.embedding_provider import EmbeddingError

    captured = []

    class _Stop(EmbeddingError):
        pass

    def worker(directory, *, python, workdir):
        captured.append(Path(directory))
        raise _Stop('synthetic stop after directory selection')

    monkeypatch.setattr(lab_module, 'EmbeddingWorker', worker)
    monkeypatch.setenv(DSN_ENV, 'postgresql://synthetic-never-connected')
    environment_model = tmp_path / 'environment-model'
    monkeypatch.setenv('AGENTGUARD_EMBEDDING_MODEL_DIR', str(environment_model))
    config = dict(memory=dict(dsn_env=DSN_ENV,
                              embedding_resource_id='synthetic-resource',
                              namespace_prefix='synthetic'))
    explicit = tmp_path / 'explicit-model'
    root = tmp_path / 'configuration-root'
    with pytest.raises(_Stop):
        ManagedMemoryLab.open(config=config, run_id='synthetic-run',
                              control=tmp_path / 'control', locator=LOCATOR,
                              ledger=object(), root=root, python='synthetic-python',
                              model_directory=explicit)
    assert captured == [explicit]
    with pytest.raises(_Stop):
        ManagedMemoryLab.open(config=config, run_id='synthetic-run',
                              control=tmp_path / 'control', locator=LOCATOR,
                              ledger=object(), root=root, python='synthetic-python')
    assert captured == [explicit, environment_model]
    monkeypatch.delenv('AGENTGUARD_EMBEDDING_MODEL_DIR')
    with pytest.raises(_Stop):
        ManagedMemoryLab.open(config=config, run_id='synthetic-run',
                              control=tmp_path / 'control', locator=LOCATOR,
                              ledger=object(), root=root, python='synthetic-python')
    assert captured[-1] == resource_path(root, '.agentguard-models', 'paraphrase-multilingual-MiniLM-L12-v2')


# --------------------------------------------------------------------------- #
# The component tier: the real lab, the real database, the real worker
# --------------------------------------------------------------------------- #

@pytest.mark.real_component
def test_the_composed_run_routes_memory_through_the_guarded_entry(tmp_path, monkeypatch):
    """A write and a read reach the store only as guarded host operations."""
    support.require_component('embedding')
    support.require_component('memory_dsn')
    prepare(monkeypatch, model_directory=support.embedding_model_directory())
    run = build(tmp_path)
    try:
        business = Path(run.business)
        lab = run.session.memory
        assert lab is not None and lab.closed is False
        assert isinstance(lab.store, GuardedMemoryStore)

        # The runtime made the store reachable under exactly one locator, and it
        # is this run's capability directory rather than a path of the store's
        # choosing.
        assert list(run.guarded.runtime.memory_labs) == [str(business / LOCATOR)]
        assert managed_store_locator(run.guarded, lab.store) == str(business / LOCATOR)

        # The model's surface is the wrapped one: a StoreBackend over the guarded
        # adapter, never the managed row store and never the bare lab store.
        from deepagents.backends.store import StoreBackend
        assert isinstance(run.session.memory_backend, StoreBackend)
        assert isinstance(run.session.memory_backend._store, GuardedMemoryBackend)
        assert run.session.memory_backend._store.store is lab.store
        assert run.session.memory_backend._store.store is not lab.rows
        assert run.session.memory_backend._store.namespace == lab.namespace

        attach_source(run)
        write_memory(run, '/notes/orbit.md', NOTE)
        head = lab.store.verify_head()
        assert head != '0' * 64, 'the write persisted a private head the host can read back'

        body = read_memory(run, '/notes/orbit.md')
        assert [row['text'] for row in body] == [NOTE]
        # The row's obligations travelled with it into the sealed store.
        served = run.guarded.runtime.authority.ledger.get(body[0]['source_id'])
        assert tuple(served.purposes) == ('summary',)
        assert tuple(served.recipients) == ('team',)
        assert served.uri == 'memory:///notes/orbit.md'
    finally:
        run.close()


@pytest.mark.real_component
def test_a_second_process_reopens_the_run_and_reads_what_the_first_wrote(tmp_path,
                                                                        monkeypatch):
    """The run's memory survives the process, and the snapshot is what carries it.

    The second process adopts the identities the first one minted -- including
    the memory view's exported head, which it has to reproduce from its own seal
    rather than being handed a reader.
    """
    support.require_component('embedding')
    support.require_component('memory_dsn')
    prepare(monkeypatch, model_directory=support.embedding_model_directory())
    first = build(tmp_path)
    try:
        attach_source(first)
        write_memory(first, '/notes/orbit.md', NOTE)
        write_memory(first, '/notes/second.md', SECOND)
        head = first.session.memory.store.verify_head()
        namespace = first.session.memory.store.namespace
        capability = first.guarded.runtime.authority.objects.resolve(
            'file', str(Path(first.business) / LOCATOR))
        snapshot = json.loads((Path(first.run_dir) / 'object-bindings.json')
                              .read_text(encoding='utf-8'))
    finally:
        first.close()
    # The memory capability is not carried: its digest would be the head from
    # before the run wrote, which is not the state the next process is in.
    assert snapshot['directory_views'] == [], snapshot['directory_views']

    second = build(tmp_path)
    try:
        store = second.session.memory.store
        assert store.namespace == namespace, 'the reopened run is the same run'
        assert store.verify_head() == head, 'the second process reproduced the sealed head'
        assert second.session.memory.closed is False
        # ... and it is the same capability, not a second one: the id a grant
        # names is the one the first process minted.
        reopened = second.guarded.runtime.authority.objects.resolve(
            'file', str(Path(second.business) / LOCATOR))
        assert reopened.resource_id == capability.resource_id
        # Both rows came back and both bodies are the ones that were written. The
        # order they rank in is the database's vector ranking, which is not a
        # claim about retrieval quality and is not asserted here.
        hits = store.retrieve_hits(QUERY)
        assert sorted(hit['key'] for hit in hits) == ['/notes/orbit.md', '/notes/second.md']
        assert {hit['key']: hit['source'].text for hit in hits} == {
            '/notes/orbit.md': NOTE, '/notes/second.md': SECOND}
        # The guarded read is a bounded query, so it serves the rows it returns
        # rather than one key's body; the model-facing adapter is the layer that
        # narrows a read to the exact key it asked for.
        assert {row['text'] for row in read_memory(second, '/notes/second.md')} >= {SECOND}
        served = second.session.memory_backend._store.get(store.namespace,
                                                          '/notes/second.md')
        assert served is not None and served.value['content'] == SECOND
    finally:
        second.close()


@pytest.mark.real_component
def test_the_model_surface_refuses_what_the_host_did_not_grant(tmp_path, monkeypatch):
    """A capability reachable is not a capability granted, and scope is not a name."""
    support.require_component('embedding')
    support.require_component('memory_dsn')
    prepare(monkeypatch, model_directory=support.embedding_model_directory())
    run = build(tmp_path, grants=False)
    try:
        assert run.session.memory is not None, 'the lab is assembled whether or not it is granted'
        refused = run.guarded.call_bound(
            'memory.write', {'store': str(Path(run.business) / LOCATOR),
                             'key': '/notes/orbit.md', 'content': NOTE},
            origin='model_tool')
        assert refused['state'] == 'block', refused
        assert refused['reasons'] == ['host scope does not grant memory access'], refused
        assert run.session.memory.store.verify_head() == '0' * 64, 'a blocked write wrote'

        # ... and the SDK-side adapter answers only the namespace it was bound to,
        # so a wider or sibling scope is not reachable through the model surface.
        with pytest.raises(ManagedMemoryError, match='host-bound namespace'):
            run.session.memory_backend._store.put(('agentguard', 'somewhere-else'),
                                                  '/notes/orbit.md',
                                                  {'content': NOTE, 'encoding': 'utf-8'})
    finally:
        run.close()


@pytest.mark.real_component
def test_closing_the_session_releases_the_worker_and_the_database(tmp_path, monkeypatch):
    """The lab is the run's, and it does not outlive the session that owns it."""
    support.require_component('embedding')
    support.require_component('memory_dsn')
    prepare(monkeypatch, model_directory=support.embedding_model_directory())
    run = build(tmp_path)
    lab = run.session.memory
    run.close()
    assert run.session.closed is True
    receipt = lab.receipt
    print('lab close receipt=%r' % (receipt,))
    assert receipt['cleanup_confirmed'] is True, receipt
    assert receipt['graceful'] is True and receipt['returncode'] == 0, receipt
    # A closed lab cannot be reached any more: the store's provider is gone.
    from agentguard.core.embedding_provider import EmbeddingError
    with pytest.raises(EmbeddingError, match='closed'):
        lab.provider.embed_query(QUERY)
    run.close()  # idempotent: the second close does not touch a released worker
