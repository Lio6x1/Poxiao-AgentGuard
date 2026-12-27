"""F1: model profiles, routes and declared capabilities (plan 2.1, B1/B2).

These are contract tests over configuration and declarations. They assert what
a profile promises about a model, and that switching the deployment behind a
route is a configuration change that callers cannot observe.
"""
from __future__ import annotations
from agentguard.infrastructure.resources import resource_path

import json

import pytest

from agentguard.core import full_config
from agentguard.core import model_contract as mc
from agentguard.core import model_gateway as mg
from agentguard.core import model_providers as mp
from tests.full_test_support import WireFixture, full_workspace, gateway_over

pytestmark = pytest.mark.agent_full

FAKE_KEY = 'FAKE_TEST_KEY_DO_NOT_USE'
ROLES = ('planner', 'reviewer', 'summarizer', 'child')


# --------------------------------------------------------------------------- #
# Routes and profiles
# --------------------------------------------------------------------------- #

def test_every_published_role_resolves_to_one_complete_profile(tmp_path):
    workspace = full_workspace(tmp_path)
    routes = workspace.load_routes()
    assert set(routes['routes']) == set(ROLES)
    assert set(routes['profiles']) == {'current-api'}
    for role, profile_id in routes['routes'].items():
        profile = routes['profiles'][profile_id]
        assert profile['adapter'] in mp.ADAPTERS
        assert profile['deployment'] in full_config.DEPLOYMENTS
        assert profile['alignment_variant'] in full_config.ALIGNMENT_VARIANTS
        assert len(profile['config_sha256']) == 64


def test_the_gateway_builds_one_adapter_per_routed_role(tmp_path):
    workspace = full_workspace(tmp_path)
    gateway = gateway_over(workspace, wire=WireFixture())
    assert set(gateway._profiles) <= set(ROLES)
    for role in gateway._profiles:
        assert gateway.adapter_for(role).adapter_id == mp.ADAPTER_EXISTING_API
        assert gateway.profile_for(role).deployment == 'remote-api'


def test_a_role_without_a_route_is_refused(tmp_path):
    workspace = full_workspace(tmp_path)
    gateway = gateway_over(workspace, wire=WireFixture())
    with pytest.raises(mg.GatewayError):
        gateway.facade('not-a-role', agent_id='a', run_id='r')


def test_conflicting_cli_routes_are_a_configuration_error(tmp_path):
    """A --models argument that disagrees with the host must be refused."""
    workspace = full_workspace(tmp_path)
    host = workspace.host()
    same = full_config.assert_same_model_routes(
        host, workspace.routes(), root=workspace.root)
    assert same['routes'] == workspace.load_routes()['routes']

    with pytest.raises(full_config.FullConfigError):
        full_config.assert_same_model_routes(
            host, workspace.routes('v5_agent_models.scripted.example.json'),
            root=workspace.root)


def test_a_live_plan_refuses_a_scripted_route_table(tmp_path):
    workspace = full_workspace(tmp_path)
    live_routes = workspace.load_routes()
    scripted_routes = workspace.load_routes('v5_agent_models.scripted.example.json')
    full_config.assert_execution_kind_matches(live_routes, 'live-api')
    full_config.assert_execution_kind_matches(scripted_routes, 'scripted')
    with pytest.raises(full_config.FullConfigError):
        full_config.assert_execution_kind_matches(scripted_routes, 'live-api')
    with pytest.raises(full_config.FullConfigError):
        full_config.assert_execution_kind_matches(live_routes, 'scripted')


def test_config_digest_binds_a_receipt_to_the_adapter_configuration(tmp_path):
    """Two profiles that differ only in adapter must not share a config digest."""
    workspace = full_workspace(tmp_path)
    live = gateway_over(workspace, wire=WireFixture())
    rehearsal = gateway_over(
        workspace, routes=workspace.routes('v5_agent_models.scripted.example.json'))
    live_digest = live._config_digest(live.profile_for('planner'),
                                      live.adapter_for('planner'))
    scripted_digest = rehearsal._config_digest(rehearsal.profile_for('planner'),
                                               rehearsal.adapter_for('planner'))
    assert live_digest != scripted_digest
    assert len(live_digest) == 64


def test_the_example_transcript_declares_itself_a_fixture(tmp_path):
    workspace = full_workspace(tmp_path)
    transcript = json.loads(
        (workspace.data / 'v5_agent_scripted_transcript.example.json')
        .read_text(encoding='utf-8'))
    assert transcript['schema_version'] == 'agentguard-scripted-transcript-v1'
    assert set(transcript['transcripts']) == set(ROLES)
    assert 'fixture' in transcript['note'].lower()

    # A transcript that does not declare the schema is refused.
    workspace.write('bad-transcript.json', {'transcripts': {'planner': []}})
    profile = mp.ModelProfile(
        profile_id='bad', adapter=mp.ADAPTER_SCRIPTED, deployment='scripted',
        alignment_variant='unknown', config_path=workspace.data / 'bad-transcript.json',
        config_sha256='0' * 64, declared_capabilities={},
        config=json.loads((workspace.data / 'bad-transcript.json').read_text(encoding='utf-8')))
    with pytest.raises(mp.ProviderError):
        mp.build_adapter(profile, root=workspace.root, credentials={})


# --------------------------------------------------------------------------- #
# Declared capabilities
# --------------------------------------------------------------------------- #

def test_every_routed_role_declares_a_complete_capability_set(tmp_path):
    workspace = full_workspace(tmp_path)
    gateway = gateway_over(workspace, wire=WireFixture())
    for role in ROLES:
        declared = gateway.capabilities(role)
        assert set(mc.CAPABILITY_KEYS) <= set(declared)
        assert declared['schema_version'] == mc.CAPABILITIES_VERSION
        assert declared['verification'] in mc.VERIFICATIONS
        assert declared['token_evidence'] in mc.TOKEN_EVIDENCE
        assert declared['structured_output'] in mc.STRUCTURED_OUTPUTS


def test_a_capability_may_not_be_omitted_to_imply_support(tmp_path):
    complete = {key: False for key in mc.CAPABILITY_KEYS}
    with pytest.raises(mc.ModelContractError):
        mc.normalize_capabilities({key: value for key, value in complete.items()
                                   if key != 'tools'}, profile_id='p')
    with pytest.raises(mc.ModelContractError):
        mc.normalize_capabilities(dict(complete, image_input=True), profile_id='p')
    with pytest.raises(mc.ModelContractError):
        mc.normalize_capabilities(dict(complete, structured_output='freeform'),
                                  profile_id='p')


def test_deployment_identity_is_recorded_and_is_not_a_verdict(tmp_path):
    workspace = full_workspace(tmp_path)
    gateway = gateway_over(workspace, wire=WireFixture())
    identity = gateway.adapter_for('planner').info.identity()
    assert identity['deployment'] == 'remote-api'
    assert identity['engine'] == 'deepseek'
    assert identity['base_model'] == 'deepseek-flash'
    assert identity['alignment_variant'] == 'unknown'
    # The identity carries no verdict field, and no Guard module consumes one.
    for verdict_key in ('safe', 'compliant', 'trusted', 'aligned', 'risk'):
        assert verdict_key not in identity


def test_building_a_gateway_imports_no_chat_provider_sdk(tmp_path):
    """Model traffic goes through the existing client; no provider SDK is added."""
    import sys
    before = set(sys.modules)
    gateway_over(full_workspace(tmp_path), wire=WireFixture())
    added = {name.split('.')[0] for name in set(sys.modules) - before}
    assert not added & {'openai', 'anthropic', 'mistralai', 'cohere', 'google'}, (
        'constructing the gateway pulled in a chat provider SDK')


def test_the_local_chat_backend_remains_not_requested(tmp_path):
    """The registered adapters do not include a local chat backend."""
    from tests.full_test_support import REPOSITORY_ROOT
    assert set(mp.registered_adapters()) == {
        mp.ADAPTER_EXISTING_API, mp.ADAPTER_SCRIPTED, 'jev-system-one-v1'}
    capabilities = json.loads(
        (resource_path(REPOSITORY_ROOT, 'data', 'v5_agent_capabilities.json')).read_text(encoding='utf-8'))
    local = capabilities['capabilities']['local_model_live']
    assert local['evidence_scope'] == 'not_requested'
    assert local['implemented'] is False
