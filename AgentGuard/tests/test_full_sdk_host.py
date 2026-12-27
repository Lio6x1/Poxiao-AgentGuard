"""F2: assembling the SDK host without leaving an escape hatch open.

``create_deep_agent`` has a default for almost every argument, and each default
is a route the host does not control: a provider it did not authorise, a
filesystem it does not guard, a tool set it did not register. This module's job
is to make "every argument is explicit" checkable *before* the graph exists.

The refusal tests here run without the SDK installed, because that is the point
of assembling :class:`HostComponents` first. The one test that builds a real
graph skips when ``deepagents`` is absent rather than pretending to pass.

No model is consulted and no socket is opened.
"""
from __future__ import annotations

import pytest

from agentguard.core import deepagents_host as dh
from agentguard.core import deepagents_model as dm
from agentguard.core.deepagents_backend import GuardedBackend
from agentguard.core.guarded_session import GuardedSession
from agentguard.core.model_gateway import GatewayError
from agentguard.core.runtime import AgentRuntime
from tests.full_test_support import (WireFixture, full_workspace, gateway_over,
                                        make_lab, reply)

pytestmark = pytest.mark.agent_full


def _model(tmp_path, role='planner'):
    wire = WireFixture(body=reply({'role': 'assistant', 'content': 'ok'}))
    gateway = gateway_over(full_workspace(tmp_path), wire=wire)
    return dm.model_for_role(gateway, role, agent_id='agent-1', run_id='run-1'), gateway


def _backend(tmp_path):
    """A real guarded backend, built over a real lab.

    Assembling components is not where the guarded route is proved -- F5 owns
    that -- but the assembly still checks *which* backend it was handed, so the
    check is exercised against the only class that may pass it.
    """
    lab = make_lab(tmp_path / 'lab')
    runtime = AgentRuntime(lab.authority, lab.control)
    session = GuardedSession(runtime)
    return GuardedBackend(session)


def _components(tmp_path, model, **overrides):
    kwargs = {'model': model, 'backend': _backend(tmp_path),
              'system_prompt': 'you are guarded', 'run_id': 'run-1'}
    kwargs.update(overrides)
    return dh.host_components(**kwargs)


@pytest.fixture(autouse=True)
def close_owned_test_backends(monkeypatch):
    # Assembly failures still own the backend constructed before validation.
    # Do not wait for interpreter exit to release its real MCP processes.
    import sys
    original, created = _backend, []

    def owned_backend(path):
        backend = original(path)
        created.append(backend)
        return backend

    monkeypatch.setattr(sys.modules[__name__], '_backend', owned_backend)
    yield
    failures = []
    for backend in reversed(created):
        peers = tuple(backend.session.runtime.transport.clients.values())
        try:
            backend.session.close()
            assert all(peer._process_tree.cleanup_confirmed for peer in peers)
        except BaseException as error:
            failures.append(error)
    if failures:
        raise failures[0]


# --------------------------------------------------------------------------- #
# The arguments that must never be left to a default
# --------------------------------------------------------------------------- #

def test_a_run_id_is_required(tmp_path):
    model, _ = _model(tmp_path)
    with pytest.raises(dh.DeepAgentsHostError):
        _components(tmp_path, model, run_id='')


def test_a_backend_is_required(tmp_path):
    """The SDK default backend writes to the local disk, unguarded."""
    model, _ = _model(tmp_path)
    with pytest.raises(dh.DeepAgentsHostError) as caught:
        _components(tmp_path, model, backend=None)
    assert 'without a guarded operation' in str(caught.value)


def test_a_system_prompt_is_required(tmp_path):
    model, _ = _model(tmp_path)
    with pytest.raises(dh.DeepAgentsHostError):
        _components(tmp_path, model, system_prompt='')


def test_a_model_that_is_not_the_hosts_is_refused(tmp_path):
    """The one argument whose SDK default is a provider connection."""

    class Impostor:
        _llm_type = 'openai'

    with pytest.raises(GatewayError):
        _components(tmp_path, Impostor())


def test_an_unknown_subagent_role_is_refused(tmp_path):
    model, _ = _model(tmp_path)
    with pytest.raises(dh.DeepAgentsHostError):
        _components(tmp_path, model, subagents=[{'role': 'orchestrator'}])


def test_a_declared_subagent_role_is_accepted(tmp_path):
    model, _ = _model(tmp_path)
    components = _components(tmp_path, model, subagents=[{'role': 'child', 'name': 'child'}])
    assert dh._roles_of(subagents=components.subagents) == ('child',)


def test_roles_are_read_from_a_name_when_no_role_field_is_given(tmp_path):
    model, _ = _model(tmp_path)
    components = _components(tmp_path, model, subagents=[{'name': 'reviewer'}])
    assert dh._roles_of(subagents=components.subagents) == ('reviewer',)


# --------------------------------------------------------------------------- #
# The wiring description
# --------------------------------------------------------------------------- #

def test_the_description_is_credential_free_and_reports_the_counts(tmp_path):
    model, _ = _model(tmp_path)
    described = _components(tmp_path, model, tools=[{'name': 'fs.read'}],
                            middleware=[object()]).as_dict()
    assert described['model_role'] == 'planner'
    assert described['model_type'] == 'GatewayChatModel'
    assert described['tool_count'] == 1
    assert described['middleware_count'] == 1
    assert described['subagent_count'] == 0
    assert described['has_store'] is False
    assert described['has_checkpointer'] is False
    # A description of the wiring must not carry the credential or the prompt.
    text = repr(described).lower()
    for needle in ('api_key', 'authorization', 'bearer', 'password', 'secret',
                   'you are guarded'):
        assert needle not in text


# --------------------------------------------------------------------------- #
# The assembled graph
# --------------------------------------------------------------------------- #

def test_a_graph_holding_a_foreign_model_is_refused(tmp_path):
    model, _ = _model(tmp_path)

    class Graph:
        model = 'gpt-4'

    with pytest.raises(GatewayError):
        dh._assert_model_is_ours(Graph(), model)


def test_a_graph_holding_a_different_facade_is_refused(tmp_path):
    model, gateway = _model(tmp_path)
    stranger = dm.model_for_role(gateway, 'planner', agent_id='agent-1', run_id='run-1')

    class Graph:
        pass

    Graph.model = stranger
    with pytest.raises(GatewayError):
        dh._assert_model_is_ours(Graph(), model)


def test_a_graph_holding_the_injected_model_is_accepted(tmp_path):
    model, _ = _model(tmp_path)

    class Graph:
        pass

    Graph.model = model
    assert dh._assert_model_is_ours(Graph(), model) is None


def test_a_graph_without_a_model_attribute_is_not_second_guessed(tmp_path):
    """An SDK that exposes no model has nothing to check, and no claim is made."""

    class Graph:
        pass

    model, _ = _model(tmp_path)
    assert dh._assert_model_is_ours(Graph(), model) is None


# --------------------------------------------------------------------------- #
# The run wrapper
# --------------------------------------------------------------------------- #

def test_reconciling_before_any_invocation_is_refused(tmp_path):
    from agentguard.core.deepagents_evidence import SdkEvidenceError
    model, gateway = _model(tmp_path)
    run = dh.HostRun(graph=None, gateway=gateway,
                     components=_components(tmp_path, model))
    with pytest.raises(SdkEvidenceError):
        run.reconcile()


def test_the_real_graph_is_built_from_the_injected_components(tmp_path):
    """Skipped rather than faked when the SDK is absent."""
    pytest.importorskip('deepagents', reason='deepagents is not installed')
    model, gateway = _model(tmp_path)
    components = _components(tmp_path, model, tools=[], name='agentguard-f2')
    graph = dh.build_host(components)
    assert graph is not None
    # The one thing that must be true of whatever the SDK returned.
    dh._assert_model_is_ours(graph, model)


def test_the_sdk_applies_no_harness_profile_the_host_did_not_register(tmp_path):
    """The profile the SDK resolves is exactly the host's own declaration.

    The plan forbids inheriting a process-global ``excluded_middleware`` set. A
    probed resolution is what makes that checkable; the host's own profile --
    the one that keeps the SDK's default ``general-purpose`` subagent out, a
    delegate path no host template authorises -- is the only thing it may equal.
    """
    pytest.importorskip('deepagents', reason='deepagents is not installed')
    model, _ = _model(tmp_path)
    assert dh.ensure_host_harness_profile(model) == 'gatewaychatmodel'
    resolved = dh.assert_no_inherited_harness_profile(model)
    assert resolved['excluded_middleware'] == []
    assert resolved['excluded_tools'] == []
    assert resolved['extra_middleware'] == 0
    assert resolved['base_system_prompt'] is None
    assert resolved['general_purpose_subagent'] is False


def test_a_registered_profile_for_our_model_is_refused(tmp_path):
    """A profile layered under our key is refused, not silently applied."""
    pytest.importorskip('deepagents', reason='deepagents is not installed')
    from deepagents import HarnessProfile, register_harness_profile
    from deepagents.profiles.harness.harness_profiles import _HARNESS_PROFILES

    model, _ = _model(tmp_path)
    key = dh.ensure_host_harness_profile(model)
    previous = _HARNESS_PROFILES.get(key)
    register_harness_profile(key, HarnessProfile(excluded_tools=frozenset({'fs_read'})))
    try:
        with pytest.raises(dh.DeepAgentsHostError) as caught:
            dh.assert_no_inherited_harness_profile(model)
        assert 'did not register' in str(caught.value)
    finally:
        # A process-global registry must not be left altered for later tests.
        _HARNESS_PROFILES.pop(key, None)
        if previous is not None:
            register_harness_profile(key, previous)


def test_the_sdks_own_general_purpose_subagent_is_not_reachable(tmp_path):
    """The SDK's default delegate is off, and the assembled tool set says so.

    ``create_deep_agent`` adds a ``general-purpose`` subagent -- and with it a
    ``task`` tool -- unless a harness profile disables it. That subagent is a
    delegate the host registered no template for, so it is the one child no
    attenuation could bound. The check is on the *built* graph's tools: with no
    host subagents there must be no way to reach anything at all.
    """
    pytest.importorskip('deepagents', reason='deepagents is not installed')
    model, _ = _model(tmp_path)
    graph = dh.build_host(_components(tmp_path, model, tools=[],
                                     name='agentguard-f2-gp'))
    assert 'task' not in graph.nodes['tools'].bound.tools_by_name


# --------------------------------------------------------------------------- #
# The entry prompt is the frozen task's own wording
#
# The Reviewer judges ``goal`` and the output contract; the graph is driven by
# whatever entry text the run hands it. If those two can be chosen
# independently, a run can be scored against one task while performing another.
# ``canonical_entry_prompt`` is the single rule that keeps them the same task,
# and it lives in the host module rather than in the runner so that the session
# side and the receipt side cannot disagree about it.
# --------------------------------------------------------------------------- #

def test_the_declared_initial_message_is_the_entry_prompt():
    text, source = dh.canonical_entry_prompt(
        {'goal': 'summarise the record', 'initial_message': 'read it and write report.txt'})
    assert (text, source) == ('read it and write report.txt', 'initial_message')


def test_an_empty_initial_message_falls_back_to_the_goal():
    """An empty entry is the absence of an entry, not a second task statement.

    A task file that declares ``initial_message: ""`` has said nothing about how
    the run starts, so the goal -- the text the Reviewer will judge -- is what
    the run must be driven by. Treating the empty string as an entry would let a
    run be started from no instruction at all while still carrying a goal.
    """
    for declared in ('', '   ', '\n\t'):
        text, source = dh.canonical_entry_prompt(
            {'goal': 'summarise the record', 'initial_message': declared})
        assert (text, source) == ('summarise the record', 'goal')


def test_a_task_declaring_neither_is_refused_rather_than_started_blank():
    with pytest.raises(dh.DeepAgentsHostError) as caught:
        dh.canonical_entry_prompt({'task_id': 't', 'initial_message': ''})
    assert 'goal' in str(caught.value)


def test_something_that_is_not_a_task_specification_is_refused():
    for value in (None, 'a goal', ['goal'], 7):
        with pytest.raises(dh.DeepAgentsHostError) as caught:
            dh.canonical_entry_prompt(value)
        assert 'task specification' in str(caught.value)
