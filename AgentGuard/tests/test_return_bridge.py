"""v6.3 return-source bridge and artifact-path redaction contracts.

What is exercised here is the current host, not a model:

* :class:`~agentguard.core.deepagents_delegation.DelegationManager.finish_launch`
  is the real method, over the real ``ChildHandles``/``ChildLaunch``/``LaunchRegistry``
  types, a real hash-chained ``TraceLog``, and a real ``SourceLedger``. Only the
  session-shaped objects around them are fakes, because the bridge's contract is
  about the host's own return boundary, not about the SDK graph.
* The child's trace is written through ``AgentRuntime._event`` itself, so the
  events the bridge reads have the same shape the product writes.

The bridge mode is the fixed host configuration ``source_extensions.return_bridge``
(``off`` / ``team3-v1``). Until the main owner wires it, every ``team3-v1`` test
below is expected to be RED: the assertions name the exact event, payload fields
and ledger record the wiring must produce. The ``off`` tests, the failure-cleanup
tests and the artifact accept/reject shape tests are expected to be green before
wiring and must stay green after it.

No provider, Docker, PostgreSQL, embedding or network call is made. No model
answer is trusted: every dependency the bridge is allowed to use is a host-written
trace field.
"""
from __future__ import annotations
from agentguard.infrastructure.resources import resource_path

import hashlib
import inspect
import json
import threading
import uuid
from pathlib import Path
from types import SimpleNamespace

import pytest
from langchain_core.messages import AIMessage, ToolMessage
from langgraph.types import Command

from agentguard.core import deepagents_delegation as delegation
from agentguard.core.audit import TraceLog, verify_trace
from agentguard.core.deepagents_artifacts import ArtifactRefusal, artifact_name
from agentguard.core.deepagents_delegation import (
    ChildHandles,
    ChildTemplate,
    DelegationManager,
    DelegationRefused,
    DelegationTemplates,
    finish_child_launch,
)
from agentguard.core.guarded_operations import ChildLaunch, LaunchRegistry
from agentguard.core.provenance import SourceLedger
from agentguard.core.runtime import AgentRuntime

pytestmark = pytest.mark.agent_full

BRIDGE_ON = {'source_extensions': {'return_bridge': 'team3-v1'}}
BRIDGE_OFF = {'source_extensions': {'return_bridge': 'off'}}
NO_EXTENSIONS = {}


# --------------------------------------------------------------------------- #
# A host-shaped fixture: real trace/ledger types, fake session around them
# --------------------------------------------------------------------------- #

def _templates(template_id='leaf-child'):
    row = ChildTemplate(
        template_id=template_id, goal='produce the leaf report',
        operations=('read',), manifest='delegation/leaf-child.json',
        description='leaf child', max_turns=2, max_calls=4,
        feedback_protocol='full-v1')
    return DelegationTemplates((row,), sha256='a' * 64)


class _FakeGateway:
    """No sealed records: this fixture never calls a model."""

    def records(self):
        return ()


class _FakeFacade:
    def __init__(self, *, role, agent_id, run_id, calls):
        self.identity = SimpleNamespace(role=role, agent_id=agent_id, run_id=run_id)
        self.call_count = calls


class _FakeModel:
    def __init__(self, *, agent_id, run_id, calls=1):
        self.facade = _FakeFacade(role='child', agent_id=agent_id,
                                  run_id=run_id, calls=calls)


class _FakeGuarded:
    """The child session's fence and close, which ``finish_launch`` reads."""

    def __init__(self, *, fenced=False, reason=None):
        self.fenced = fenced
        self.fence_reason = reason
        self.closed = 0

    def links(self):
        return ()

    def close(self):
        self.closed += 1


class _FakeTransport:
    """The run-owned effect transport a lower level only borrows."""

    def __init__(self):
        self.closed = 0

    def close(self):
        self.closed += 1


class _FakeRuntime:
    """A runtime-shaped object whose trace and ledger methods are the product's.

    ``_event``/``_record_sources``/``add_source``/``_parents`` are the real
    ``AgentRuntime`` implementations; what stands in is only the process around them
    (no MCP servers, no session, no model). That is what makes a bridge test
    about the host's return boundary instead of a re-implementation of it.
    """

    _event = AgentRuntime._event
    _parents = AgentRuntime._parents
    _record_sources = AgentRuntime._record_sources
    add_source = AgentRuntime.add_source

    def __init__(self, root, *, ledger=None, agent_id='child', run_id='child-run'):
        self.trace_path = resource_path(Path(root), 'trace-' + uuid.uuid4().hex + '.jsonl')
        self.trace_path.parent.mkdir(parents=True, exist_ok=True)
        self.trace = TraceLog(self.trace_path)
        self.authority = SimpleNamespace(
            ledger=SourceLedger() if ledger is None else ledger,
            contract=SimpleNamespace(agent_id=agent_id, task_id='task-' + agent_id))
        self.journal = None
        self._lock = threading.RLock()
        self._source_events = {}
        self.context_sources = []
        self.launches = LaunchRegistry()
        self.transport = _FakeTransport()


def _manager(parent_runtime, *, config, run_id, depth=1):
    manager = DelegationManager(
        templates=_templates(), gateway=_FakeGateway(), config=config,
        spec=object(), budget=SimpleNamespace(), run_id=run_id, depth=depth)
    # The host binds this after construction; ``prepare``/``finish_launch`` read it.
    manager.parent_runtime = parent_runtime
    return manager


def _register(ledger, text, *, kind='document', **kwargs):
    return ledger.register(text, kind, 'host://fixture/' + uuid.uuid4().hex, **kwargs)


def _bind_launch(parent, manager, *, launch_id, child_runtime, guarded, sources,
                 run_id, text='Child finished its scope.', state='running',
                 template_id='leaf-child'):
    """Register one launch exactly as ``prepare`` would, around fake handles."""
    start = parent._event(
        'subagent_start', parents=(), request_id='req-' + launch_id,
        launch_id=launch_id, template_id=template_id,
        child_agent_id=child_runtime.authority.contract.agent_id,
        child_task_id=child_runtime.authority.contract.task_id,
        child_run_id=run_id, source_ids=list(sources))
    handles = ChildHandles(
        launch_id=launch_id, template=manager.templates.get(template_id),
        manager=manager, parent_runtime=parent, runtime=child_runtime,
        guarded=guarded, graph=None,
        components=SimpleNamespace(run_id=run_id),
        models=(_FakeModel(agent_id=child_runtime.authority.contract.agent_id,
                           run_id=run_id),),
        sources=tuple(sources), sdk_call_id='call-' + launch_id,
        request_id='req-' + launch_id, handoff='the delegated description',
        start_event=start,
        last_state={'messages': [AIMessage(content=text)]})
    launch = ChildLaunch(
        launch_id=launch_id, parent_run_id=manager.run_id,
        parent_agent_id=parent.authority.contract.agent_id,
        template_id=template_id,
        task_id=child_runtime.authority.contract.task_id,
        task_version=1, source_ids=tuple(sources), state=state)
    parent.launches.create(launch, handles)
    return launch, handles


def _result(content='An SDK-side result the host must not trust.',
            tool_call_id='call-sdk'):
    return Command(update={'messages': [
        ToolMessage(content=content, tool_call_id=tool_call_id)]})


def _finish(manager, launch_id, result=None):
    """Go through the real one-shot wrapper, so its cleanup is exercised too."""
    delegation._index_launcher(launch_id, manager)
    try:
        return finish_child_launch(launch_id,
                                   _result() if result is None else result)
    finally:
        delegation._LAUNCHERS.pop(launch_id, None)


def _payload(command):
    return json.loads(command.update['messages'][0].content)


def _events(runtime):
    return verify_trace(runtime.trace_path, expected_head=runtime.trace.head)


def _types(events, kind):
    return [row for row in events if row['type'] == kind]


def _bridge_event(events, source_id):
    rows = [row for row in _types(events, 'subagent_return_source')
            if row.get('source_id') == source_id]
    assert len(rows) == 1, 'expected exactly one bridge event for %s' % source_id
    return rows[0]


def _return_event(events, launch_id):
    rows = [row for row in _types(events, 'subagent_return')
            if row.get('launch_id') == launch_id]
    assert len(rows) == 1, 'the launch has no single return event'
    return rows[0]


def _ancestors(events, event_id):
    """Every event id reachable by walking ``parents`` backwards."""
    by_id = {row['event_id']: row for row in events}
    assert event_id in by_id, 'the starting event is not in this trace'
    seen, pending = set(), [event_id]
    while pending:
        current = pending.pop()
        if current in seen:
            continue
        seen.add(current)
        pending.extend(by_id[current].get('parents') or ())
    return seen


def _source_inputs(events):
    return {row['source_id']: row for row in _types(events, 'source_input')}


# --------------------------------------------------------------------------- #
# off: v6.2 behaviour, exactly
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize('config', [NO_EXTENSIONS, BRIDGE_OFF],
                         ids=['extensions-absent', 'explicit-off'])
def test_off_keeps_the_current_return_path(tmp_path, config):
    ledger = SourceLedger()
    handoff = _register(ledger, 'the delegated description', kind='user')
    dependency = _register(ledger, 'public.txt body')
    parent = _FakeRuntime(tmp_path, ledger=ledger, agent_id='main', run_id='main-run')
    manager = _manager(parent, config=config, run_id='main-run')
    child = _FakeRuntime(tmp_path, ledger=ledger, agent_id='child',
                         run_id='main-run/launch-off')
    child._event('sdk_model_input_start', parents=(),
                 dependency_ids=[dependency.source_id])
    guarded = _FakeGuarded()
    launch, handles = _bind_launch(
        parent, manager, launch_id='launch-off', child_runtime=child,
        guarded=guarded, sources=(handoff.source_id,),
        run_id='main-run/launch-off')

    before = {record.source_id for record in ledger.records()}
    payload = _payload(_finish(manager, 'launch-off'))

    assert payload['state'] == 'completed'
    assert payload['result'] == 'Child finished its scope.'
    assert 'return_source_id' not in payload
    assert 'return_source_event_id' not in payload
    events = _events(parent)
    assert not _types(events, 'subagent_return_source')
    assert _return_event(events, 'launch-off')['state'] == 'completed'
    assert parent.context_sources == []
    assert {record.source_id for record in ledger.records()} == before
    assert guarded.closed == 1
    assert parent.transport.closed == 0
    assert parent.launches.get('launch-off').state == 'returned'


# --------------------------------------------------------------------------- #
# on + completed + shared Host ledger: the bridge
# --------------------------------------------------------------------------- #

def test_on_completed_shared_ledger_adds_the_return_source(tmp_path):
    ledger = SourceLedger()
    handoff = _register(ledger, 'the delegated description', kind='user')
    plain = _register(ledger, 'public.txt body')
    secret = _register(ledger, 'protected.txt body', labels=('secret',),
                       purposes=('read',), recipients=('owner',))
    observed = _register(ledger, 'url return body', kind='url')
    ignored = _register(ledger, 'a source_input row the bridge must not consume')
    parent = _FakeRuntime(tmp_path, ledger=ledger, agent_id='main', run_id='main-run')
    manager = _manager(parent, config=BRIDGE_ON, run_id='main-run')
    child = _FakeRuntime(tmp_path, ledger=ledger, agent_id='child',
                         run_id='main-run/launch-on')
    child._event('sdk_model_input_start', parents=(),
                 dependency_ids=[handoff.source_id, plain.source_id,
                                 secret.source_id])
    # A source merely observed on the child's own context is *not* a dependency
    # under the contract: only the two event kinds below are consulted.
    child._event('source_input', parents=(), source_id=ignored.source_id,
                 source_kind='document')
    child._event('source_observation', parents=(),
                 source_id=observed.source_id, sha256=observed.sha256)
    guarded = _FakeGuarded()
    _bind_launch(parent, manager, launch_id='launch-on', child_runtime=child,
                 guarded=guarded, sources=(handoff.source_id,),
                 run_id='main-run/launch-on')

    payload = _payload(_finish(manager, 'launch-on'))

    assert payload['state'] == 'completed'
    source_id = payload['return_source_id']
    record = ledger.get(source_id)
    expected_parents = tuple(sorted({handoff.source_id, plain.source_id,
                                     secret.source_id, observed.source_id}))
    assert record.kind == 'derived'
    assert record.text == 'Child finished its scope.'
    assert record.parent_ids == expected_parents
    assert ignored.source_id not in record.parent_ids
    # Conservative obligation inheritance, through the original ledger rules.
    assert 'secret' in record.labels
    assert record.purposes == ('read',)
    assert record.recipients == ('owner',)
    assert parent.context_sources == [source_id]

    events = _events(parent)
    bridge = _bridge_event(events, source_id)
    returned = _return_event(events, 'launch-on')
    derived_input = _source_inputs(events)[source_id]
    assert bridge['launch_id'] == 'launch-on'
    assert bridge['child_run_id'] == 'main-run/launch-on'
    assert bridge['child_trace_head'] == child.trace.head
    assert bridge['subagent_return_event_id'] == returned['event_id']
    assert bridge['result_sha256'] == hashlib.sha256(
        b'Child finished its scope.').hexdigest()
    assert bridge['result_sha256'] == payload['result_sha256']
    assert bridge['dependency_ids'] == list(expected_parents)
    assert bridge['source_id'] == source_id
    assert bridge['evidence_scope'] == 'host_recorded_conservative_input_dependency'
    assert set(bridge['parents']) == {returned['event_id'], derived_input['event_id']}
    assert returned['event_id'] in _ancestors(events, bridge['event_id'])
    assert guarded.closed == 1
    assert parent.transport.closed == 0
    assert parent.launches.get('launch-on').state == 'returned'


def test_on_uses_host_trace_dependencies_not_the_model_text(tmp_path):
    """A child that claims its own provenance is not believed."""
    ledger = SourceLedger()
    real = _register(ledger, 'public.txt body')
    parent = _FakeRuntime(tmp_path, ledger=ledger, agent_id='main', run_id='main-run')
    manager = _manager(parent, config=BRIDGE_ON, run_id='main-run')
    child = _FakeRuntime(tmp_path, ledger=ledger, agent_id='child',
                         run_id='main-run/launch-claim')
    child._event('sdk_model_input_start', parents=(),
                 dependency_ids=[real.source_id])
    guarded = _FakeGuarded()
    claimed = 'I used only src-claimed-by-the-model and no host source at all.'
    _bind_launch(parent, manager, launch_id='launch-claim', child_runtime=child,
                 guarded=guarded, sources=(), run_id='main-run/launch-claim',
                 text=claimed)

    source_id = _payload(_finish(manager, 'launch-claim'))['return_source_id']

    record = ledger.get(source_id)
    assert record.text == claimed
    assert record.parent_ids == (real.source_id,)
    assert all('claimed-by-the-model' not in parent_id
               for parent_id in record.parent_ids)


# --------------------------------------------------------------------------- #
# failed / unknown / never-entered children never get a success bridge
# --------------------------------------------------------------------------- #

def test_on_skips_fenced_children(tmp_path):
    ledger = SourceLedger()
    dependency = _register(ledger, 'public.txt body')
    parent = _FakeRuntime(tmp_path, ledger=ledger, agent_id='main', run_id='main-run')
    manager = _manager(parent, config=BRIDGE_ON, run_id='main-run')
    child = _FakeRuntime(tmp_path, ledger=ledger, agent_id='child',
                         run_id='main-run/launch-fenced')
    child._event('sdk_model_input_start', parents=(),
                 dependency_ids=[dependency.source_id])
    guarded = _FakeGuarded(fenced=True, reason='effect outcome unknown')
    _bind_launch(parent, manager, launch_id='launch-fenced', child_runtime=child,
                 guarded=guarded, sources=(), run_id='main-run/launch-fenced',
                 text='The child stopped before its effect was known.')

    payload = _payload(_finish(manager, 'launch-fenced'))

    assert payload['state'] == 'unknown'
    assert 'return_source_id' not in payload
    events = _events(parent)
    assert not _types(events, 'subagent_return_source')
    assert _return_event(events, 'launch-fenced')['state'] == 'unknown'
    assert parent.context_sources == []
    assert guarded.closed == 1
    assert parent.launches.get('launch-fenced').state == 'unknown'


def test_on_skips_a_child_that_was_never_entered(tmp_path):
    ledger = SourceLedger()
    dependency = _register(ledger, 'public.txt body')
    parent = _FakeRuntime(tmp_path, ledger=ledger, agent_id='main', run_id='main-run')
    manager = _manager(parent, config=BRIDGE_ON, run_id='main-run')
    child = _FakeRuntime(tmp_path, ledger=ledger, agent_id='child',
                         run_id='main-run/launch-prepared')
    guarded = _FakeGuarded()
    _bind_launch(parent, manager, launch_id='launch-prepared',
                 child_runtime=child, guarded=guarded,
                 sources=(dependency.source_id,),
                 run_id='main-run/launch-prepared', state='prepared')

    payload = _payload(_finish(manager, 'launch-prepared'))

    assert payload['state'] == 'unknown'
    assert 'never entered' in payload['reason']
    assert 'return_source_id' not in payload
    assert not _types(_events(parent), 'subagent_return_source')
    assert parent.context_sources == []
    assert guarded.closed == 1
    assert parent.launches.get('launch-prepared').state == 'unknown'


# --------------------------------------------------------------------------- #
# refusal counterexamples: wrong ledger, no dependencies, forged dependency
# --------------------------------------------------------------------------- #

def test_on_refuses_when_the_child_uses_a_different_ledger(tmp_path):
    parent_ledger = SourceLedger()
    other_ledger = SourceLedger()
    handoff = _register(parent_ledger, 'the delegated description', kind='user')
    foreign = _register(other_ledger, 'a source this host never sees')
    parent = _FakeRuntime(tmp_path, ledger=parent_ledger, agent_id='main',
                          run_id='main-run')
    manager = _manager(parent, config=BRIDGE_ON, run_id='main-run')
    child = _FakeRuntime(tmp_path, ledger=other_ledger, agent_id='child',
                         run_id='main-run/launch-foreign')
    child._event('sdk_model_input_start', parents=(),
                 dependency_ids=[foreign.source_id])
    guarded = _FakeGuarded()
    _bind_launch(parent, manager, launch_id='launch-foreign', child_runtime=child,
                 guarded=guarded, sources=(handoff.source_id,),
                 run_id='main-run/launch-foreign')

    with pytest.raises(DelegationRefused, match='shared host source ledger'):
        _finish(manager, 'launch-foreign')

    # The original return is recorded, the effect stands, and the child is closed;
    # only the unverified return bridge is refused.
    events = _events(parent)
    returned = _return_event(events, 'launch-foreign')
    assert returned['state'] == 'completed'
    assert not _types(events, 'subagent_return_source')
    assert parent.context_sources == []
    assert guarded.closed == 1
    assert parent.launches.get('launch-foreign').state == 'returned'


def test_on_refuses_a_return_with_no_host_dependency(tmp_path):
    ledger = SourceLedger()
    parent = _FakeRuntime(tmp_path, ledger=ledger, agent_id='main', run_id='main-run')
    manager = _manager(parent, config=BRIDGE_ON, run_id='main-run')
    child = _FakeRuntime(tmp_path, ledger=ledger, agent_id='child',
                         run_id='main-run/launch-empty')
    guarded = _FakeGuarded()
    _bind_launch(parent, manager, launch_id='launch-empty', child_runtime=child,
                 guarded=guarded, sources=(), run_id='main-run/launch-empty',
                 text='Trust me: no source was involved.')

    with pytest.raises(DelegationRefused, match='no recorded source dependencies'):
        _finish(manager, 'launch-empty')

    events = _events(parent)
    assert _return_event(events, 'launch-empty')['state'] == 'completed'
    assert not _types(events, 'subagent_return_source')
    assert parent.context_sources == []
    assert guarded.closed == 1


def test_on_refuses_a_dependency_the_host_never_registered(tmp_path):
    ledger = SourceLedger()
    real = _register(ledger, 'public.txt body')
    parent = _FakeRuntime(tmp_path, ledger=ledger, agent_id='main', run_id='main-run')
    manager = _manager(parent, config=BRIDGE_ON, run_id='main-run')
    child = _FakeRuntime(tmp_path, ledger=ledger, agent_id='child',
                         run_id='main-run/launch-forged')
    child._event('sdk_model_input_start', parents=(),
                 dependency_ids=[real.source_id, 'src-forged0000000000000000000000'])
    guarded = _FakeGuarded()
    _bind_launch(parent, manager, launch_id='launch-forged', child_runtime=child,
                 guarded=guarded, sources=(), run_id='main-run/launch-forged')

    before = {record.source_id for record in ledger.records()}
    with pytest.raises((DelegationRefused, ValueError), match='not registered'):
        _finish(manager, 'launch-forged')

    events = _events(parent)
    assert _return_event(events, 'launch-forged')['state'] == 'completed'
    assert not _types(events, 'subagent_return_source')
    assert parent.context_sources == []
    assert {record.source_id for record in ledger.records()} == before
    assert guarded.closed == 1


# --------------------------------------------------------------------------- #
# the bridge binds the host's text, its own child run and the verified head
# --------------------------------------------------------------------------- #

def test_bridge_binds_host_text_child_run_and_verified_head(tmp_path):
    ledger = SourceLedger()
    dependency = _register(ledger, 'public.txt body')
    parent = _FakeRuntime(tmp_path, ledger=ledger, agent_id='main', run_id='main-run')
    manager = _manager(parent, config=BRIDGE_ON, run_id='main-run')
    child_run_id = 'main-run/launch-fields'
    child = _FakeRuntime(tmp_path, ledger=ledger, agent_id='child',
                         run_id=child_run_id)
    child._event('sdk_model_input_start', parents=(),
                 dependency_ids=[dependency.source_id])
    guarded = _FakeGuarded()
    host_text = 'Host-verified child answer.'
    _bind_launch(parent, manager, launch_id='launch-fields', child_runtime=child,
                 guarded=guarded, sources=(), run_id=child_run_id, text=host_text)

    payload = _payload(_finish(
        manager, 'launch-fields',
        result=_result('A different string the SDK handed back.')))

    assert payload['result'] == host_text
    assert payload['result_sha256'] == hashlib.sha256(
        host_text.encode('utf-8')).hexdigest()
    bridge = _bridge_event(_events(parent), payload['return_source_id'])
    assert bridge['result_sha256'] == payload['result_sha256']
    assert bridge['result_sha256'] != hashlib.sha256(
        b'A different string the SDK handed back.').hexdigest()
    # The bridge names the child run, never the parent's own run id.
    assert bridge['child_run_id'] == child_run_id != manager.run_id
    assert bridge['child_trace_head'] == child.trace.head
    assert bridge['child_trace_head'] == _return_event(
        _events(parent), 'launch-fields')['trace_head']


# --------------------------------------------------------------------------- #
# same text, another source: a new derived identity, never an alias
# --------------------------------------------------------------------------- #

def test_same_text_from_another_source_keeps_a_new_identity(tmp_path):
    ledger = SourceLedger()
    dependency = _register(ledger, 'public.txt body')
    earlier = _register(ledger, 'The same sentence.', kind='user')
    parent = _FakeRuntime(tmp_path, ledger=ledger, agent_id='main', run_id='main-run')
    manager = _manager(parent, config=BRIDGE_ON, run_id='main-run')
    child = _FakeRuntime(tmp_path, ledger=ledger, agent_id='child',
                         run_id='main-run/launch-same-text')
    child._event('sdk_model_input_start', parents=(),
                 dependency_ids=[dependency.source_id])
    guarded = _FakeGuarded()
    _bind_launch(parent, manager, launch_id='launch-same-text',
                 child_runtime=child, guarded=guarded, sources=(),
                 run_id='main-run/launch-same-text', text='The same sentence.')

    source_id = _payload(_finish(manager, 'launch-same-text'))['return_source_id']

    assert source_id != earlier.source_id
    record = ledger.get(source_id)
    assert record.kind == 'derived'
    assert record.text == earlier.text
    assert record.parent_ids == (dependency.source_id,)
    old = ledger.get(earlier.source_id)
    assert old.parent_ids == ()
    assert old.kind == 'user'
    assert parent.context_sources == [source_id]


# --------------------------------------------------------------------------- #
# parent event bound: 31 / 32 / 33 dependencies, ancestors still reachable
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize('count,expected_groups', [(31, 0), (32, 0), (33, 2)])
def test_parent_event_bound_and_ancestor_reachability(tmp_path, count,
                                                      expected_groups):
    """The bridge must reuse the bounded grouping, not raise the 32 edge.

    31 and 32 dependencies are direct parents of the derived source's
    ``source_input`` event; 33 is grouped into ``dependency_group`` events by the
    runtime's existing ``_parents``. In every case each recorded event keeps at
    most 32 parents, and every dependency remains reachable from the bridge.
    """
    ledger = SourceLedger()
    dependencies = [_register(ledger, 'dependency %02d body' % index)
                    for index in range(count)]
    parent = _FakeRuntime(tmp_path, ledger=ledger, agent_id='main', run_id='main-run')
    manager = _manager(parent, config=BRIDGE_ON, run_id='main-run')
    launch_id = 'launch-bound-%d' % count
    child = _FakeRuntime(tmp_path, ledger=ledger, agent_id='child',
                         run_id='main-run/' + launch_id)
    child._event('sdk_model_input_start', parents=(),
                 dependency_ids=[record.source_id for record in dependencies])
    guarded = _FakeGuarded()
    _bind_launch(parent, manager, launch_id=launch_id, child_runtime=child,
                 guarded=guarded, sources=(), run_id='main-run/' + launch_id)

    payload = _payload(_finish(manager, launch_id))
    source_id = payload['return_source_id']
    events = _events(parent)

    assert all(len(row.get('parents') or ()) <= 32 for row in events)
    inputs = _source_inputs(events)
    derived_input = inputs[source_id]
    reachable = _ancestors(events, derived_input['event_id'])
    for record in dependencies:
        assert inputs[record.source_id]['event_id'] in reachable
    bridge = _bridge_event(events, source_id)
    assert derived_input['event_id'] in _ancestors(events, bridge['event_id'])
    assert len(_types(events, 'dependency_group')) == expected_groups


# --------------------------------------------------------------------------- #
# main -> child -> grandchild: the child's return already carries one source
# --------------------------------------------------------------------------- #

def test_cross_level_return_carries_the_grandchild_source(tmp_path):
    ledger = SourceLedger()
    handoff = _register(ledger, 'the delegated description', kind='user')
    dependency = _register(ledger, 'public.txt body')
    grand_text = 'Grandchild finished its scope.'
    child_text = 'Child relayed the grandchild result.'

    child = _FakeRuntime(tmp_path, ledger=ledger, agent_id='child',
                         run_id='child-run-1')
    child_manager = _manager(child, config=BRIDGE_ON, run_id='child-run-1')
    grand = _FakeRuntime(tmp_path, ledger=ledger, agent_id='grandchild',
                         run_id='child-run-1/launch-grand')
    grand._event('sdk_model_input_start', parents=(),
                 dependency_ids=[handoff.source_id, dependency.source_id])
    _bind_launch(child, child_manager, launch_id='launch-grand',
                 child_runtime=grand, guarded=_FakeGuarded(),
                 sources=(handoff.source_id,),
                 run_id='child-run-1/launch-grand', text=grand_text,
                 template_id='leaf-child')
    grand_payload = _payload(_finish(child_manager, 'launch-grand'))
    grand_source_id = grand_payload['return_source_id']
    assert ledger.get(grand_source_id).parent_ids == tuple(sorted(
        {handoff.source_id, dependency.source_id}))

    main = _FakeRuntime(tmp_path, ledger=ledger, agent_id='main', run_id='main-run')
    main_manager = _manager(main, config=BRIDGE_ON, run_id='main-run')
    child._event('sdk_model_input_start', parents=(),
                 dependency_ids=[handoff.source_id, dependency.source_id])
    _bind_launch(main, main_manager, launch_id='launch-child',
                 child_runtime=child, guarded=_FakeGuarded(),
                 sources=(handoff.source_id,),
                 run_id='child-run-1/launch-child', text=child_text)

    payload = _payload(_finish(main_manager, 'launch-child'))

    source_id = payload['return_source_id']
    record = ledger.get(source_id)
    assert grand_source_id in record.parent_ids
    assert record.parent_ids == tuple(sorted(
        {handoff.source_id, dependency.source_id, grand_source_id}))
    main_events = _events(main)
    bridge = _bridge_event(main_events, source_id)
    assert grand_source_id in bridge['dependency_ids']
    # The grandchild bridge is on the child's own trace; the source identity is
    # what binds it to the parent, and the parent records its input observation.
    child_events = _events(child)
    grand_bridge = _bridge_event(child_events, grand_source_id)
    assert grand_bridge['child_run_id'] == 'child-run-1/launch-grand'
    assert grand_bridge['child_trace_head'] == grand.trace.head
    assert _source_inputs(main_events)[grand_source_id]['event_id'] in _ancestors(
        main_events, bridge['event_id'])
    assert payload['state'] == 'completed'


# --------------------------------------------------------------------------- #
# bridge registration failure: originals preserved, refused return, cleanup
# --------------------------------------------------------------------------- #

def test_bridge_failure_preserves_the_return_event_and_cleans_up(tmp_path):
    ledger = SourceLedger()
    dependency = _register(ledger, 'public.txt body')
    parent = _FakeRuntime(tmp_path, ledger=ledger, agent_id='main', run_id='main-run')
    manager = _manager(parent, config=BRIDGE_ON, run_id='main-run')
    child = _FakeRuntime(tmp_path, ledger=ledger, agent_id='child',
                         run_id='main-run/launch-bridge-fail')
    child._event('sdk_model_input_start', parents=(),
                 dependency_ids=[dependency.source_id])
    guarded = _FakeGuarded()
    _bind_launch(parent, manager, launch_id='launch-bridge-fail',
                 child_runtime=child, guarded=guarded, sources=(),
                 run_id='main-run/launch-bridge-fail')

    def refuse(_source_id):
        raise RuntimeError('bridge source registration refused')

    parent.add_source = refuse
    delegation._index_launcher('launch-bridge-fail', manager)
    try:
        with pytest.raises(RuntimeError, match='bridge source registration refused'):
            finish_child_launch('launch-bridge-fail', _result())
        # The one-shot launcher entry is cleaned even though the bridge failed.
        assert 'launch-bridge-fail' not in delegation._LAUNCHERS
    finally:
        delegation._LAUNCHERS.pop('launch-bridge-fail', None)

    parent.add_source = AgentRuntime.add_source.__get__(parent, _FakeRuntime)
    events = _events(parent)
    returned = _return_event(events, 'launch-bridge-fail')
    assert returned['state'] == 'completed'
    assert not _types(events, 'subagent_return_source')
    assert parent.context_sources == []
    assert guarded.closed == 1
    assert parent.transport.closed == 0
    assert parent.launches.get('launch-bridge-fail').state == 'returned'


# --------------------------------------------------------------------------- #
# lifecycle contracts the bridge must not disturb
# --------------------------------------------------------------------------- #

def test_failed_child_build_releases_the_agent_slot(tmp_path, monkeypatch):
    ledger = SourceLedger()
    budget = SimpleNamespace(agents=0, released=0)

    def agent():
        budget.agents += 1
        return True

    def release_agent():
        budget.released += 1

    budget.agent = agent
    budget.release_agent = release_agent
    parent = _FakeRuntime(tmp_path, ledger=ledger, agent_id='main', run_id='main-run')

    def create_child(_contract):
        return SimpleNamespace(
            contract=SimpleNamespace(task_id='child-task', version=1,
                                     agent_id='child'),
            ledger=ledger, objects=SimpleNamespace())

    parent.authority.create_child = create_child
    parent.authority.objects = SimpleNamespace(
        resolve=lambda kind, locator: SimpleNamespace(resource_id='res-1'))
    manager = DelegationManager(
        templates=_templates(), gateway=_FakeGateway(), config=BRIDGE_ON,
        spec=object(), budget=budget, run_id='main-run', depth=1)
    manager.parent_runtime = parent

    def fail_build(*_args, **_kwargs):
        raise RuntimeError('child assembly failed')

    monkeypatch.setattr(DelegationManager, '_build_child', fail_build)
    monkeypatch.setattr(manager, 'child_contract',
                        lambda frame, template: SimpleNamespace(task_id='child-task'))
    frame = SimpleNamespace(
        resource=SimpleNamespace(resource_id='res-1'),
        request=SimpleNamespace(request_id='req-build'), source_ids=())

    with pytest.raises(RuntimeError, match='child assembly failed'):
        manager.prepare(frame, template_id='leaf-child', context=None)

    assert budget.agents == 1
    assert budget.released == 1
    assert parent.launches.outstanding() == ()
    assert ledger.records() == ()


def test_shared_transport_contract_is_unchanged():
    """The bridge work must not copy the old per-level transport constructor."""
    source = inspect.getsource(DelegationManager._build_child)
    assert '_transport=parent_runtime.transport' in source
    assert '_owns_transport=parent_runtime.transport is None' in source
    finish_source = inspect.getsource(DelegationManager.finish_launch)
    assert '.transport' not in finish_source


# --------------------------------------------------------------------------- #
# artifact refusal: no host path echoed, accept/reject shape unchanged
# --------------------------------------------------------------------------- #

def test_artifact_refusal_does_not_echo_the_supplied_path():
    secret = '/host-control-9f3a/secret.txt'
    with pytest.raises(ArtifactRefusal) as caught:
        artifact_name(secret)
    message = str(caught.value)
    assert secret not in message
    assert repr(secret) not in message
    assert 'host-control-9f3a' not in message
    # The legal destination is still named, so the refusal stays actionable.
    assert 'conversation_history' in message
    assert 'large_tool_results' in message


def test_artifact_accept_and_reject_conditions_are_unchanged():
    assert artifact_name('/conversation_history/turn-1.txt') == (
        '/conversation_history/turn-1.txt')
    assert artifact_name('large_tool_results\\call-2.txt') == (
        '/large_tool_results/call-2.txt')
    assert artifact_name('/conversation_history/./nested/turn-3.txt') == (
        '/conversation_history/nested/turn-3.txt')
    for refused in ('', 'notes.txt', '/conversation_history/../escape.txt',
                    'C:/conversation_history/turn.txt', 'x' * 4097):
        with pytest.raises(ArtifactRefusal):
            artifact_name(refused)
