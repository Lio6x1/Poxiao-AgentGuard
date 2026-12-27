"""Trusted capacity selection survives SDK worker threads; no real transport."""
from concurrent.futures import ThreadPoolExecutor

import pytest

from agentguard.core import api_capacity, model_gateway
from tests.full_test_support import FullWorkspace, WireFixture, gateway_over


@pytest.mark.parametrize('role', ['planner', 'reviewer', 'summarizer', 'child'])
def test_host_capacity_reaches_a_fresh_role_worker_without_ambient_context(tmp_path, role):
    workspace = FullWorkspace(tmp_path)
    wire = WireFixture()
    gateway = gateway_over(workspace, wire=wire, capacity_profile='provider-v1')
    assert gateway.capabilities(role)['context_tokens'] == 1048576
    facade = gateway.facade(role, agent_id='bounded-role', run_id='capacity-test')
    text = 'Ordinary synthetic project facts. ' * 6000
    assert 96 * 1024 < len(text.encode()) < 16 * 1024 * 1024
    with ThreadPoolExecutor(max_workers=1) as pool:
        answer = pool.submit(facade.chat, [{'role': 'user', 'content': text}]).result(timeout=15)
    assert answer['content'] and wire.call_count == 1
    assert gateway.records()[0].status == 'ok'
    assert api_capacity.limit('request_bytes', 96 * 1024) == 96 * 1024


def test_legacy_capacity_cannot_inherit_a_larger_ambient_profile(tmp_path):
    workspace = FullWorkspace(tmp_path)
    wire = WireFixture()
    with api_capacity.provider_capacity():
        gateway = gateway_over(workspace, wire=wire, capacity_profile='legacy-v1')
        assert gateway.capabilities('planner')['context_tokens'] is None
        facade = gateway.facade('planner', agent_id='a', run_id='legacy')
        with pytest.raises(model_gateway.GatewayError):
            facade.chat([{'role': 'user', 'content': 'x' * (110 * 1024)}])
    assert wire.call_count == 0
    assert gateway.records()[0].receipt['send_state'] == 'not_sent'
    assert api_capacity.limit('request_bytes', 96 * 1024) == 96 * 1024


def test_capacity_selection_changes_effective_configuration_identity(tmp_path):
    workspace = FullWorkspace(tmp_path)
    provider = gateway_over(workspace, wire=WireFixture(), capacity_profile='provider-v1')
    legacy = gateway_over(workspace, wire=WireFixture(), capacity_profile='legacy-v1')
    assert provider._config_digest(provider.profile_for('planner'), provider.adapter_for('planner')) != (
        legacy._config_digest(legacy.profile_for('planner'), legacy.adapter_for('planner')))


def test_provider_scope_resets_after_a_transport_failure_without_retry(tmp_path):
    wire = WireFixture()
    wire.error = TimeoutError('synthetic transport timeout')
    gateway = gateway_over(FullWorkspace(tmp_path), wire=wire, capacity_profile='provider-v1')
    facade = gateway.facade('planner', agent_id='a', run_id='failure')
    with ThreadPoolExecutor(max_workers=1) as pool:
        def invoke():
            with pytest.raises(model_gateway.GatewayError):
                facade.chat([{'role': 'user', 'content': 'x' * (110 * 1024)}])
            return api_capacity.limit('request_bytes', 96 * 1024)
        assert pool.submit(invoke).result(timeout=15) == 96 * 1024
    assert wire.call_count == 1
    assert gateway.records()[0].receipt['send_state'] == 'unknown'
