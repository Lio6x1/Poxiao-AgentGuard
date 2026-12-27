"""Offline tests for the v6.3 internal source observer (subagent D).

The fixture is a fake Host session over the real ``HostArtifactStore`` and the
real ``HostInputObserver``; no model, gateway, SDK graph or network is used.
"""
from agentguard.infrastructure.resources import resource_path
import hashlib
import os
from types import SimpleNamespace

import pytest

os.environ.setdefault('AGENTGUARD_REGRESSION_NO_PAID_API', '1')

from agentguard.core.deepagents_artifacts import HostArtifactStore
from agentguard.core.deepagents_input import HostInputObserver
from agentguard.core.guarded_operations import OperationContext
from agentguard.core.provenance import SourceLedger
from agentguard.provenance.internal_lineage import (
    InternalLineage,
    _ObservedInput,
    install_internal_lineage,
)


# --------------------------------------------------------------------------- #
# A fake session over real host objects
# --------------------------------------------------------------------------- #

class FakeTransport:
    def __init__(self):
        self.closed = False

    def close(self):
        self.closed = True


class FakeRuntime:
    def __init__(self, root, *, agent_id='planner', run_id='run-test',
                 task_version=1, transport=None, owns_transport=None):
        self.ledger = SourceLedger()
        self.control_root = resource_path(root, 'control')
        self.control_root.mkdir(parents=True)
        self.authority = SimpleNamespace(
            ledger=self.ledger,
            objects=SimpleNamespace(owner='tester'),
            contract=SimpleNamespace(
                agent_id=agent_id, task_id='task-test', goal='goal', purpose='purpose',
                version=task_version))
        self.intent_source = self.ledger.register('intent', 'user', 'host://task/intent')
        self.context_sources = []
        self._operation_contexts = {}
        self.events = []
        self._n = 0
        self._source_events = {self.intent_source.source_id: 'event-intent'}
        self.transport = transport
        self._owns_transport = (transport is None) if owns_transport is None else owns_transport
        self.closed = False

    def _event(self, kind, *, parents=(), **values):
        self._n += 1
        event_id = 'event-%d' % self._n
        self.events.append(dict(type=kind, event_id=event_id,
                                parents=list(parents), **values))
        return event_id

    def _parents(self, source_ids):
        return [self._source_events[sid] for sid in source_ids
                if sid in self._source_events]

    def mint_operation_context(self, *, sdk_call_id, agent_id, origin,
                               parent_event_id, source_ids=()):
        context = OperationContext(
            run_id='run-test', sdk_call_id=sdk_call_id, agent_id=agent_id,
            origin=origin, parent_event_id=parent_event_id,
            source_ids=tuple(source_ids))
        self._operation_contexts[sdk_call_id] = context
        return context

    def close(self):
        self.closed = True
        if self._owns_transport and self.transport is not None:
            self.transport.close()

    def types(self):
        return [event['type'] for event in self.events]

    def of_type(self, kind):
        return [event for event in self.events if event['type'] == kind]


class FakeGuarded:
    def __init__(self, runtime, manager=None):
        self.runtime = runtime
        self.delegation = manager
        self.agent_id = runtime.authority.contract.agent_id
        self._n = 0
        self.close_count = 0
        self.closed = False

    def mint_context(self, *, origin='model_tool', parent_event_id=None):
        self._n += 1
        return self.runtime.mint_operation_context(
            sdk_call_id='sdk-%d' % self._n, agent_id=self.agent_id,
            origin=origin, parent_event_id=parent_event_id or 'session-start',
            source_ids=tuple(self.runtime.context_sources))

    def close(self):
        self.close_count += 1
        self.closed = True
        self.runtime.close()


class FakeFacade:
    def __init__(self, role, native):
        self.identity = SimpleNamespace(role=role, agent_id='planner',
                                       run_id='run-test')
        self._input_observer = native
        self._calls = 0

    @property
    def call_count(self):
        return self._calls

    def attempt(self):
        self._calls += 1


class RejectingFacade(FakeFacade):
    """Refuses only the internal observer, so rollback can restore the native."""

    @property
    def _input_observer(self):
        return self._native_observer

    @_input_observer.setter
    def _input_observer(self, value):
        if isinstance(value, _ObservedInput):
            raise RuntimeError('this facade refuses an internal observer')
        self._native_observer = value


class FakeManager:
    def __init__(self, builder):
        self._build_child = builder
        self.budget = SimpleNamespace(
            released=0,
            release_agent=self._release_agent)
        self.calls = []

    def _release_agent(self):
        self.budget.released += 1

    def build(self, *args, **kwargs):
        self.calls.append((args, kwargs))
        return self._build_child(*args, **kwargs)


def native_observer(runtime, role='planner'):
    return HostInputObserver(runtime, SimpleNamespace(
        agent_id=runtime.authority.contract.agent_id,
        run_id='run-test', role=role))


def make_session(tmp_path, *, facades=(FakeFacade,), manager=None,
                 agent_id='planner', transport=None):
    runtime = FakeRuntime(tmp_path, agent_id=agent_id, transport=transport)
    guarded = FakeGuarded(runtime, manager)
    store = HostArtifactStore(guarded, control=runtime.control_root,
                              run_id='run-test')
    models = []
    for index, facade_type in enumerate(facades):
        role = 'planner' if index == 0 else 'reviewer'
        facade = facade_type(role, native_observer(runtime, role))
        models.append(SimpleNamespace(facade=facade))
    session = SimpleNamespace(guarded=guarded, artifacts=store,
                              models=tuple(models), delegation=manager)
    return session, runtime, guarded, store, models


def request_for(runtime, text, *, call_id='call-1', role='planner'):
    return SimpleNamespace(
        call_id=call_id, role=role,
        agent_id=runtime.authority.contract.agent_id, run_id='run-test',
        messages=[{'role': 'user', 'content': text}],
        tools=None, response_schema=None)


def mint(guarded, origin):
    return guarded.mint_context(origin=origin)


def result_ok(content='answer', call_id='call-1'):
    return SimpleNamespace(
        status='ok', message={'content': content}, receipt={'send_state': 'not_sent'})


# --------------------------------------------------------------------------- #
# Installation, rollback, repeated and late installation
# --------------------------------------------------------------------------- #

def test_install_wraps_instances_without_patching_classes(tmp_path):
    session, runtime, guarded, store, models = make_session(tmp_path)
    native = models[0].facade._input_observer
    original_register = store.register_internal_text
    original_put = store.put
    lineage = install_internal_lineage(session, recursive=False)
    assert isinstance(lineage, InternalLineage)
    assert session._team3_internal_lineage is lineage
    assert isinstance(models[0].facade._input_observer, _ObservedInput)
    assert models[0].facade._input_observer.native is native
    assert store.register_internal_text != original_register
    assert store.put != original_put
    # The class itself is untouched: another store still gets the native method.
    other = HostArtifactStore(FakeGuarded(FakeRuntime(tmp_path / 'other')),
                              control=(tmp_path / 'other' / 'control'), run_id='run-2')
    assert other.register_internal_text.__func__ is original_register.__func__
    assert runtime.types().count('team3_lineage_started') == 1
    assert runtime.types().count('team3_lineage_installed') == 1
    assert runtime.of_type('team3_lineage_started')[0]['authority_inputs_mutated'] is False
    # Closing the session after installation is still the native path.
    guarded.close()
    assert guarded.close_count == 1


def test_failed_install_restores_every_replaced_instance_attribute(tmp_path):
    session, runtime, guarded, store, models = make_session(
        tmp_path, facades=(FakeFacade, RejectingFacade))
    first_native = models[0].facade._input_observer
    second_native = models[1].facade._input_observer
    original_register = store.register_internal_text
    original_put = store.put
    with pytest.raises(RuntimeError, match='refuses an internal observer'):
        install_internal_lineage(session, recursive=False)
    assert models[0].facade._input_observer is first_native
    assert models[1].facade._input_observer is second_native
    assert store.register_internal_text == original_register
    assert store.put == original_put
    assert getattr(session, '_team3_internal_lineage', None) is None
    assert 'team3_lineage_install_failed' in runtime.types()
    assert 'team3_lineage_installed' not in runtime.types()
    assert store._boundaries == {}
    # The restored session is not failed and can still be closed normally.
    guarded.close()
    assert guarded.close_count == 1


def test_repeated_install_is_rejected_and_keeps_single_observer(tmp_path):
    session, runtime, _, _, models = make_session(tmp_path)
    lineage = install_internal_lineage(session, recursive=False)
    observer = models[0].facade._input_observer
    with pytest.raises(ValueError, match='already installed'):
        install_internal_lineage(session, recursive=False)
    assert models[0].facade._input_observer is observer
    assert observer.owner is lineage


def test_late_install_is_rejected_after_first_model_attempt(tmp_path):
    session, _, _, _, models = make_session(tmp_path)
    models[0].facade.attempt()
    with pytest.raises(ValueError, match='before the first model request'):
        install_internal_lineage(session, recursive=False)


def test_late_install_is_rejected_after_internal_text_exists(tmp_path):
    session, runtime, guarded, store, _ = make_session(tmp_path)
    store.register_internal_text('already summarized', context=mint(guarded, 'internal_summary'),
                                 parents=(runtime.intent_source.source_id,),
                                 purpose='summary', scheme='summary')
    with pytest.raises(ValueError, match='before internal text or artifact creation'):
        install_internal_lineage(session, recursive=False)


def test_late_install_is_rejected_after_invocation_or_close(tmp_path):
    session, _, guarded, _, _ = make_session(tmp_path)
    session.state = {'messages': []}
    with pytest.raises(ValueError, match='before the first invocation'):
        install_internal_lineage(session, recursive=False)
    del session.state
    session._closed = True
    with pytest.raises(ValueError, match='open session'):
        install_internal_lineage(session, recursive=False)


# --------------------------------------------------------------------------- #
# Internal sources stay audit-only
# --------------------------------------------------------------------------- #

def test_internal_source_is_observed_but_not_business_authority(tmp_path):
    session, runtime, guarded, store, models = make_session(tmp_path)
    lineage = install_internal_lineage(session, recursive=False)
    context = mint(guarded, 'internal_summary')
    source_id = store.register_internal_text(
        'condensed internal text', context=context,
        parents=(runtime.intent_source.source_id,), purpose='summary', scheme='summary')
    registered = runtime.of_type('team3_internal_source')
    assert len(registered) == 1
    event = registered[0]
    assert event['scheme'] == 'summary'
    assert event['source_id'] == source_id
    assert event['producer_call_id'] is None
    assert event['producer_candidates'] == []
    assert source_id not in runtime.context_sources
    assert source_id in [row.source_id for row in runtime.ledger.records()]
    # No business source event was minted for the internal record.
    assert not any(event.get('source_id') == source_id for event in runtime.events
                   if event['type'] == 'source_input')
    request = request_for(runtime, 'prompt plus condensed internal text plus tail')
    prepared = models[0].facade._input_observer.before(request)
    use = runtime.of_type('team3_internal_input')
    assert len(use) == 1
    assert use[0]['input_event_id'] == prepared['event']
    assert use[0]['input_witness_event_id'] == prepared['witness']
    assert use[0]['grants_permission'] is False
    assert use[0]['matches'][0]['source_id'] == source_id
    start = runtime.of_type('sdk_model_input_start')[0]
    assert source_id not in start['dependency_ids']
    assert runtime.context_sources == []
    assert lineage.failed is False


def test_utf8_byte_offsets_and_equal_text_sources_are_all_kept(tmp_path):
    session, runtime, guarded, store, models = make_session(tmp_path)
    install_internal_lineage(session, recursive=False)
    text = 'α摘要-秘密'
    first = store.register_internal_text(
        text, context=mint(guarded, 'internal_summary'),
        parents=(runtime.intent_source.source_id,), purpose='summary', scheme='summary')
    second = store.register_internal_text(
        text, context=mint(guarded, 'internal_summary'),
        parents=(runtime.intent_source.source_id,), purpose='summary', scheme='summary')
    prefix, middle, suffix = '开头|', '|中间|', '|结尾'
    content = prefix + text + middle + text + suffix
    models[0].facade._input_observer.before(request_for(runtime, content))
    use = runtime.of_type('team3_internal_input')
    assert len(use) == 1
    event = use[0]
    assert event['path'] == ['messages', 0, 'content']
    occurrences = {}
    for match in event['matches']:
        occurrences.setdefault((match['byte_start'], match['byte_end']), set()).add(
            match['source_id'])
    first_start = len(prefix.encode('utf-8'))
    first_end = first_start + len(text.encode('utf-8'))
    second_start = len((prefix + text + middle).encode('utf-8'))
    second_end = second_start + len(text.encode('utf-8'))
    assert set(occurrences) == {(first_start, first_end), (second_start, second_end)}
    assert occurrences[(first_start, first_end)] == {first, second}
    assert occurrences[(second_start, second_end)] == {first, second}
    # The recorded byte range slices back to the exact original text.
    raw = content.encode('utf-8')
    assert raw[first_start:first_end].decode('utf-8') == text
    assert raw[second_start:second_end].decode('utf-8') == text


# --------------------------------------------------------------------------- #
# Artifacts: exact bodies versus path references and binary descriptions
# --------------------------------------------------------------------------- #

def test_text_artifact_body_readback_and_path_reference_are_separate(tmp_path):
    session, runtime, guarded, store, models = make_session(tmp_path)
    install_internal_lineage(session, recursive=False)
    body = b'Alpha 17\nBeta 29\n'
    name = 'conversation_history/report.txt'
    ref = store.put(body, context=mint(guarded, 'internal_offload'),
                    parents=(runtime.intent_source.source_id,), name=name)
    assert ref.name == '/' + name  # artifact_name canonicalises with a leading slash
    saved = runtime.of_type('team3_artifact_saved')
    assert len(saved) == 1
    event = saved[0]
    assert event['source_text_is_body'] is True
    assert event['body_readback_verified'] is True
    assert event['artifact_ref']['artifact_id'] == ref.artifact_id
    assert event['artifact_ref']['version'] == 1
    assert event['previous_artifact_id'] is None
    # A bare path mention is a reference, not evidence the body was delivered.
    prefix = 'please inspect '
    models[0].facade._input_observer.before(
        request_for(runtime, prefix + ref.name + ' and continue', call_id='call-1'))
    references = runtime.of_type('team3_artifact_reference')
    uses = runtime.of_type('team3_internal_input')
    assert len(references) == 1 and uses == []
    reference = references[0]
    assert reference['grants_permission'] is False
    assert reference['matches'][0]['artifact_id'] == ref.artifact_id
    start = len(prefix.encode('utf-8'))
    assert reference['matches'][0]['byte_start'] == start
    assert reference['matches'][0]['byte_end'] == start + len(ref.name.encode('utf-8'))
    assert 'body was not delivered' in reference['scope']
    # When the body itself is in the final field, the source match appears.
    models[0].facade._input_observer.before(
        request_for(runtime, ref.name + ' says:\n' + body.decode('utf-8'), call_id='call-2'))
    uses = runtime.of_type('team3_internal_input')
    assert len(uses) == 1
    assert any(match['source_id'] == ref.source_id for match in uses[0]['matches'])


def test_binary_artifact_description_is_not_the_raw_body(tmp_path):
    session, runtime, guarded, store, _ = make_session(tmp_path)
    install_internal_lineage(session, recursive=False)
    ref = store.put(b'\x00\xff\x01binary', context=mint(guarded, 'internal_offload'),
                    parents=(runtime.intent_source.source_id,),
                    name='conversation_history/blob.bin')
    event = runtime.of_type('team3_artifact_saved')[0]
    assert event['source_text_is_body'] is False
    assert event['body_readback_verified'] is False
    assert event['input_candidates'] == []
    record = store.ledger.get(ref.source_id)
    assert record.text != b'\x00\xff\x01binary'.decode('utf-8', 'replace')
    assert 'sha256' in record.text and str(len(b'\x00\xff\x01binary')) in record.text


# --------------------------------------------------------------------------- #
# Failures stop the next send
# --------------------------------------------------------------------------- #

def test_registration_observation_failure_blocks_next_model_send(tmp_path):
    session, runtime, guarded, store, models = make_session(tmp_path)
    lineage = install_internal_lineage(session, recursive=False)
    original = runtime._event

    def failing(kind, *, parents=(), **values):
        if kind == 'team3_internal_source':
            raise RuntimeError('trace append failed')
        return original(kind, parents=parents, **values)

    runtime._event = failing
    with pytest.raises(RuntimeError, match='trace append failed'):
        store.register_internal_text(
            'internal text', context=mint(guarded, 'internal_summary'),
            parents=(runtime.intent_source.source_id,), purpose='summary', scheme='summary')
    runtime._event = original
    assert lineage.failed is True
    assert lineage.failures[-1]['stage'] == 'internal_text_registration'
    gaps = runtime.of_type('team3_lineage_gap')
    assert gaps and gaps[-1]['before_next_model_send'] is True
    before_events = len(runtime.events)
    with pytest.raises(ValueError, match='no further model send'):
        models[0].facade._input_observer.before(
            request_for(runtime, 'next prompt', call_id='call-2'))
    assert len(runtime.events) == before_events


def test_input_observation_failure_is_visible_before_the_following_send(tmp_path):
    session, runtime, guarded, store, models = make_session(tmp_path)
    lineage = install_internal_lineage(session, recursive=False)
    store.register_internal_text(
        'needle', context=mint(guarded, 'internal_summary'),
        parents=(runtime.intent_source.source_id,), purpose='summary', scheme='summary')
    original = runtime._event

    def failing(kind, *, parents=(), **values):
        if kind == 'team3_internal_input':
            raise RuntimeError('input observation failed')
        return original(kind, parents=parents, **values)

    runtime._event = failing
    with pytest.raises(RuntimeError, match='input observation failed'):
        models[0].facade._input_observer.before(
            request_for(runtime, 'needle', call_id='call-1'))
    runtime._event = original
    assert lineage.failed is True
    with pytest.raises(ValueError, match='no further model send'):
        models[0].facade._input_observer.before(
            request_for(runtime, 'next', call_id='call-2'))


# --------------------------------------------------------------------------- #
# Child recursion over the current build/cleanup seam
# --------------------------------------------------------------------------- #

def make_child_handles(tmp_path, parent_transport, *, preexisting=False,
                       child_manager=None, run_id='run-test/launch-1'):
    child_runtime = FakeRuntime(tmp_path / 'child', agent_id='child',
                                run_id=run_id, transport=parent_transport,
                                owns_transport=False)
    child_guarded = FakeGuarded(child_runtime, child_manager)
    child_store = HostArtifactStore(child_guarded,
                                    control=child_runtime.control_root,
                                    run_id=run_id)
    child_models = (SimpleNamespace(facade=FakeFacade(
        'child', native_observer(child_runtime, 'child'))),)
    if preexisting:
        child_store.register_internal_text(
            'already there', context=mint(child_guarded, 'internal_summary'),
            parents=(child_runtime.intent_source.source_id,),
            purpose='summary', scheme='summary')
    components = SimpleNamespace(
        middleware=(SimpleNamespace(store=child_store),))
    return SimpleNamespace(guarded=child_guarded, components=components,
                           models=child_models), child_runtime, child_store


def test_child_recursion_installs_before_run_and_shares_parent_transport(tmp_path):
    transport = FakeTransport()
    holder = {}

    def build(*args, **kwargs):
        handles, child_runtime, child_store = make_child_handles(tmp_path, transport)
        holder.update(handles=handles, runtime=child_runtime, store=child_store)
        return handles

    manager = FakeManager(build)
    session, runtime, guarded, _, _ = make_session(
        tmp_path, manager=manager, transport=transport)
    install_internal_lineage(session, recursive=True)
    # Exercise the wrapped seam exactly as prepare() calls it.
    returned = manager._build_child('template', None, (), 'child-run', 'launch-1', None, None)
    child_runtime, child_store = holder['runtime'], holder['store']
    owner = returned.models[0].facade._input_observer.owner
    assert isinstance(returned.models[0].facade._input_observer, _ObservedInput)
    assert owner.store is child_store
    assert child_runtime.transport is transport
    assert transport.closed is False
    assert 'team3_lineage_installed' in child_runtime.types()
    assert child_store._boundaries == {}
    assert runtime.closed is False


def test_failed_child_install_closes_child_but_not_parent_transport_or_slot(tmp_path):
    transport = FakeTransport()
    holder = {}

    def build(*args, **kwargs):
        handles, child_runtime, child_store = make_child_handles(
            tmp_path, transport, preexisting=True)
        holder['handles'] = handles
        holder['runtime'] = child_runtime
        holder['store'] = child_store
        return handles

    manager = FakeManager(build)
    session, runtime, guarded, _, _ = make_session(
        tmp_path, manager=manager, transport=transport)
    install_internal_lineage(session, recursive=True)
    with pytest.raises(ValueError, match='before internal text or artifact creation'):
        manager._build_child('template', None, (), 'child-run', 'launch-1', None, None)
    handles = holder['handles']
    assert handles.guarded.close_count == 1
    assert holder['runtime'].closed is True
    assert transport.closed is False
    assert runtime.closed is False
    # The slot release belongs to DelegationManager.prepare, which sees a failed
    # build; the observer must not release it a second time.
    assert manager.budget.released == 0


def test_already_observed_child_is_not_wrapped_twice(tmp_path):
    transport = FakeTransport()

    def build(*args, **kwargs):
        handles, child_runtime, child_store = make_child_handles(tmp_path, transport)
        child = SimpleNamespace(
            guarded=handles.guarded, components=handles.components,
            models=handles.models, artifacts=child_store,
            delegation=handles.guarded.delegation)
        preinstalled = install_internal_lineage(child, recursive=False)
        handles.preinstalled = preinstalled
        return handles

    manager = FakeManager(build)
    session, _, _, _, _ = make_session(tmp_path, manager=manager, transport=transport)
    install_internal_lineage(session, recursive=True)
    returned = manager._build_child('template', None, (), 'child-run', 'launch-2', None, None)
    observer = returned.models[0].facade._input_observer
    assert isinstance(observer, _ObservedInput)
    assert observer.owner is returned.preinstalled
    runtime = returned.guarded.runtime
    assert runtime.types().count('team3_lineage_installed') == 1


# --------------------------------------------------------------------------- #
# Audit keeps missing evidence as a gap instead of inventing fields
# --------------------------------------------------------------------------- #

def test_audit_refuses_a_node_without_trace_head_or_bundle(tmp_path):
    from agentguard.provenance.internal_lineage_audit import audit_internal_lineage
    with pytest.raises(ValueError, match='lineage_node_head_missing'):
        audit_internal_lineage(tmp_path, {'trace': 'trace-0.jsonl', 'bundle': {}})
    with pytest.raises(ValueError, match='lineage_node_bundle_missing'):
        audit_internal_lineage(tmp_path, {'trace': 'trace-0.jsonl', 'head': '0' * 64})
    with pytest.raises(ValueError, match='lineage_bundle_run_id_missing'):
        audit_internal_lineage(tmp_path, {'trace': 'trace-0.jsonl', 'head': '0' * 64,
                                          'bundle': {}})
