"""F1: the in-process model boundary (plan 2.1, B1/B2).

Each test here corresponds to one property the complete plan names as a
required anti-example. They are contract tests: they drive the real gateway and
the real ``ApiModelClient`` over an injected transport, and they open no socket.
"""
from __future__ import annotations
from agentguard.infrastructure.resources import resource_path

import hashlib
import json
from pathlib import Path
from urllib.error import URLError

import pytest

from agentguard.core import full_config
from agentguard.core import model_contract as mc
from agentguard.core import model_gateway as mg
from agentguard.core import model_providers as mp
from agentguard.core.semantic import SemanticReviewer
from tests.full_test_support import (
    WireFixture, full_workspace, gateway_over, reply,
)

pytestmark = pytest.mark.agent_full

FAKE_KEY = 'FAKE_TEST_KEY_DO_NOT_USE'


def ask(gateway, content='hello', *, role='planner', agent_id='agent-1', run_id='run-1',
        controls=None):
    """The caller code path. It names no adapter, provider or deployment."""
    facade = gateway.facade(role, agent_id=agent_id, run_id=run_id)
    return facade.chat([{'role': 'user', 'content': content}], controls=controls)


# --------------------------------------------------------------------------- #
# 1. Switching adapter is a configuration change only
# --------------------------------------------------------------------------- #

def test_switch_adapter_requires_only_profile_change(tmp_path):
    workspace = full_workspace(tmp_path)
    live_wire = WireFixture(body=reply(dict(role='assistant', content='provider answer')))
    live = gateway_over(workspace, wire=live_wire)
    rehearsal = gateway_over(
        workspace, routes=workspace.routes('v5_agent_models.scripted.example.json'))

    # The identical caller function drives both.
    live_answer = ask(live)
    rehearsal_answer = ask(rehearsal)

    assert live_answer['content'] == 'provider answer'
    assert isinstance(rehearsal_answer['content'], str) and rehearsal_answer['content']
    assert live.adapter_for('planner').adapter_id == mp.ADAPTER_EXISTING_API
    assert rehearsal.adapter_for('planner').adapter_id == mp.ADAPTER_SCRIPTED
    # The caller has no branch on the adapter, the provider or the deployment.
    for forbidden in ('adapter', 'provider', 'deployment', 'scripted', 'deepseek'):
        assert forbidden not in ask.__code__.co_names


def test_a_scripted_run_is_marked_as_a_rehearsal_not_a_model_call(tmp_path):
    """A rehearsal and a real run must be separable by machine, not by reading."""
    workspace = full_workspace(tmp_path)
    live = gateway_over(workspace, wire=WireFixture(body=reply(
        dict(role='assistant', content='provider answer'))))
    ask(live)
    live_receipt = live.records()[0].receipt

    rehearsal = gateway_over(
        workspace, routes=workspace.routes('v5_agent_models.scripted.example.json'))
    ask(rehearsal)
    rehearsal_receipt = rehearsal.records()[0].receipt

    assert live_receipt['send_state'] == 'sent'
    assert live_receipt['response_origin'] == 'provider'
    assert rehearsal_receipt['send_state'] == 'not_sent'
    assert rehearsal_receipt['response_origin'] == 'fixture'
    assert live_receipt['adapter_id'] != rehearsal_receipt['adapter_id']


# --------------------------------------------------------------------------- #
# 2. A failing adapter never falls back to another
# --------------------------------------------------------------------------- #

def test_adapter_failure_never_falls_back_to_another(tmp_path):
    workspace = full_workspace(tmp_path)
    wire = WireFixture()
    wire.error = URLError('offline transport failure')
    gateway = gateway_over(workspace, wire=wire)

    with pytest.raises(mg.GatewayError):
        ask(gateway)

    assert wire.call_count == 1, 'the transport is driven exactly once; no retry, no fallback'
    records = gateway.records()
    assert len(records) == 1, 'no substitute call was attempted'
    receipt = records[0].receipt
    assert records[0].status == 'error'
    assert receipt['adapter_id'] == mp.ADAPTER_EXISTING_API, (
        'the receipt names the adapter that was actually tried')
    assert receipt['response_sha256'] is None


def test_an_unregistered_adapter_is_refused_rather_than_defaulted(tmp_path):
    workspace = full_workspace(tmp_path)
    profile = mp.ModelProfile(
        profile_id='ghost', adapter='not-a-registered-adapter', deployment='remote-api',
        alignment_variant='unknown', config_path=workspace.data / 'v5_api_model_profile.json',
        config_sha256='0' * 64, declared_capabilities={}, config={})
    with pytest.raises(mp.ProviderError):
        mp.build_adapter(profile, root=workspace.root, credentials={'api_key': FAKE_KEY})


def test_model_routes_must_come_from_the_trusted_loader(tmp_path):
    """A hand-built profile dict cannot be smuggled in as a route target."""
    workspace = full_workspace(tmp_path)
    routes = workspace.load_routes()
    with pytest.raises(mg.GatewayError):
        mg._resolve_profile({'adapter': mp.ADAPTER_EXISTING_API},
                            'current-api', root=workspace.root)
    assert routes['profiles']['current-api']['config_sha256']


# --------------------------------------------------------------------------- #
# 3. Provider specific options do not leak
# --------------------------------------------------------------------------- #

def test_provider_specific_options_do_not_leak(tmp_path):
    workspace = full_workspace(tmp_path)

    # A control written for the API adapter is refused by the scripted adapter.
    rehearsal = gateway_over(
        workspace, routes=workspace.routes('v5_agent_models.scripted.example.json'))
    with pytest.raises(mg.GatewayError):
        ask(rehearsal, controls={'temperature': 0.2})
    refused = rehearsal.records()[-1].receipt
    assert refused['error_type'] == 'ProviderError'
    assert refused['send_state'] == 'not_sent', 'a refused control is decided before any send'

    # An unknown control is refused rather than silently dropped.
    wire = WireFixture()
    live = gateway_over(workspace, wire=wire)
    with pytest.raises(mg.GatewayError):
        ask(live, controls={'top_p': 0.9})
    assert wire.call_count == 0, 'a refused control never reaches the wire'

    # An accepted control is honoured.
    accepted_wire = WireFixture()
    accepted = gateway_over(workspace, wire=accepted_wire)
    ask(accepted, controls={'max_tokens': 64})
    assert accepted.records()[0].status == 'ok'
    assert accepted.adapter_for('planner')._client.config.max_tokens == 64


def test_the_api_adapter_rejects_unknown_profile_fields(tmp_path):
    workspace = full_workspace(tmp_path)
    document = {'provider': 'deepseek', 'base_url': 'https://api.deepseek.com',
                'model': 'deepseek-flash', 'api_key_env': 'DEEPSEEK_API_KEY',
                'structured_output': 'json_object', 'thinking': False,
                'max_tokens': 1024, 'timeout': 90, 'top_p': 0.9}
    path = workspace.write('bad-profile.json', document)
    profile = mp.ModelProfile(
        profile_id='bad', adapter=mp.ADAPTER_EXISTING_API, deployment='remote-api',
        alignment_variant='unknown', config_path=path,
        config_sha256='0' * 64, declared_capabilities={}, config=document)
    with pytest.raises(mp.ProviderError):
        mp.build_adapter(profile, root=workspace.root, credentials={'api_key': FAKE_KEY})


# --------------------------------------------------------------------------- #
# 4. A timeout does not retry and a late response cannot overwrite
# --------------------------------------------------------------------------- #

def test_timeout_and_late_response_do_not_retry_or_overwrite(tmp_path):
    workspace = full_workspace(tmp_path)
    wire = WireFixture()
    wire.error = TimeoutError('provider did not answer in time')
    gateway = gateway_over(workspace, wire=wire)

    with pytest.raises(mg.GatewayError):
        ask(gateway, run_id='slow-run')

    assert wire.call_count == 1, 'a timed-out call is never retried'
    sealed = gateway.records()[0]
    receipt = sealed.receipt
    assert receipt['send_state'] == 'unknown', (
        'a transport-level failure leaves delivery undetermined')
    assert receipt['response_origin'] is None
    assert receipt['response_sha256'] is None

    # A late outcome for the same call id must be refused, not applied.
    late = mc.ModelRequest(
        call_id=receipt['call_id'], profile_id=receipt['profile_id'], role='planner',
        agent_id='agent-1', run_id='slow-run',
        messages_json=json.dumps([{'role': 'user', 'content': 'hello'}]),
        tools_json='null', response_schema_json='null', controls_json='{}',
        source_bindings_json='{}')
    with pytest.raises(mg.GatewayError):
        gateway.call(late)
    assert gateway.records()[0].receipt == receipt, (
        'the sealed receipt is unchanged after the late attempt')
    assert len(gateway.records()) == 1


# --------------------------------------------------------------------------- #
# 5. Duplicate ids, truncation, schema and missing usage
# --------------------------------------------------------------------------- #

def test_duplicate_ids_truncation_schema_and_missing_usage(tmp_path):
    workspace = full_workspace(tmp_path)

    # A truncated completion is a failure, never a shortened answer.
    truncated = gateway_over(workspace, wire=WireFixture(
        body=reply(dict(role='assistant', content='partial'), finish='length')))
    with pytest.raises(mg.GatewayError):
        ask(truncated, run_id='truncated-run')
    assert truncated.records()[0].receipt['status'] == 'error'

    # A provider that reports no usage is recorded as no evidence, not invented.
    silent = gateway_over(workspace, wire=WireFixture(
        body=dict(id='x', model='m', choices=[dict(
            finish_reason='stop', message=dict(role='assistant', content='ok'))])))
    ask(silent, run_id='no-usage-run')
    receipt = silent.records()[0].receipt
    assert receipt['usage'] is None
    assert receipt['token_scope']['evidence'] == 'none'

    # A duplicate function-call id inside one response is refused.
    duplicate = gateway_over(workspace, wire=WireFixture(body=dict(
        id='x', model='m', choices=[dict(finish_reason='tool_calls', message=dict(
            role='assistant', content='', tool_calls=[
                dict(id='same', type='function',
                     function={'name': 'read_file', 'arguments': {'path': 'a'}}),
                dict(id='same', type='function',
                     function={'name': 'read_file', 'arguments': {'path': 'b'}})]))])))
    with pytest.raises(mg.GatewayError):
        ask(duplicate, run_id='duplicate-id-run')
    assert duplicate.records()[0].receipt['status'] == 'error'

    # A structured reply that does not satisfy the schema is refused.
    schema = {'type': 'object', 'required': ['answer'],
              'properties': {'answer': {'type': 'string'}}}
    facade = gateway_over(workspace, wire=WireFixture(
        body=reply(dict(role='assistant', content='{"wrong":1}')))).facade(
        'reviewer', agent_id='agent-1', run_id='schema-run')
    with pytest.raises(mg.GatewayError):
        facade.chat([{'role': 'user', 'content': 'review this'}], response_schema=schema)


def test_a_receipt_may_not_carry_credential_material(tmp_path):
    with pytest.raises(mc.ModelContractError):
        mc.build_receipt(
            call_id='c', profile_id='p', role='planner', agent_id='a', run_id='r',
            adapter_id=mp.ADAPTER_EXISTING_API, config_sha256='0' * 64,
            model_identity={'adapter_id': mp.ADAPTER_EXISTING_API},
            caller_sha256='1' * 64, request_sha256='2' * 64,
            status='error', error_type='X', send_state='not_sent',
            started_at='t', finished_at='t', transport_closed=True,
            evidence_scope='not_run', token_scope={'note': 'Bearer abc123'})


def test_a_sent_call_must_record_its_response_digest(tmp_path):
    with pytest.raises(mc.ModelContractError):
        mc.build_receipt(
            call_id='c', profile_id='p', role='planner', agent_id='a', run_id='r',
            adapter_id=mp.ADAPTER_EXISTING_API, config_sha256='0' * 64,
            model_identity={'adapter_id': mp.ADAPTER_EXISTING_API},
            caller_sha256='1' * 64, request_sha256='2' * 64,
            status='ok', send_state='sent', response_origin='provider',
            response_sha256=None, started_at='t', finished_at='t',
            transport_closed=True, evidence_scope='provided', token_scope={})


# --------------------------------------------------------------------------- #
# 6. Parallel facades do not exchange receipts
# --------------------------------------------------------------------------- #

def test_parallel_facades_do_not_exchange_receipts(tmp_path):
    workspace = full_workspace(tmp_path)
    wire = WireFixture(responder=lambda payload: reply(dict(
        role='assistant', content=payload['messages'][-1]['content'])))
    gateway = gateway_over(workspace, wire=wire)

    left = gateway.facade('planner', agent_id='agent-left', run_id='run-left')
    right = gateway.facade('planner', agent_id='agent-right', run_id='run-right')
    left.chat([{'role': 'user', 'content': 'first'}])
    right.chat([{'role': 'user', 'content': 'second'}])

    assert len(left.receipts()) == 1
    assert len(right.receipts()) == 1
    assert left.receipts()[0]['call_id'] != right.receipts()[0]['call_id']
    assert left.receipts()[0]['agent_id'] == 'agent-left'
    assert right.receipts()[0]['agent_id'] == 'agent-right'
    assert left.receipts()[0]['response_sha256'] != right.receipts()[0]['response_sha256']
    assert len(gateway.records()) == 2, 'the host sink still observes both calls'

    # A facade's own counter is independent, so a third call cannot collide.
    left.chat([{'role': 'user', 'content': 'third'}])
    assert {receipt['call_id'] for receipt in left.receipts()}.__len__() == 2
    assert len(gateway.records()) == 3


# --------------------------------------------------------------------------- #
# 7. alignment_variant is metadata, never a safety verdict
# --------------------------------------------------------------------------- #

def test_alignment_variant_is_metadata_not_a_safety_verdict(tmp_path):
    standard = mc.AdapterInfo(adapter_id='a', deployment='remote-api', engine='e',
                              alignment_variant='standard')
    reduced = mc.AdapterInfo(adapter_id='a', deployment='remote-api', engine='e',
                             alignment_variant='reduced')
    assert standard.identity() != reduced.identity(), 'the variant is recorded'
    assert standard.identity()['deployment'] == 'remote-api'

    # No guard default, policy branch or scoring rule reads it.
    from agentguard.core import policy
    source = (__import__('pathlib').Path(policy.__file__)).read_text(encoding='utf-8')
    assert 'alignment_variant' not in source
    with pytest.raises(mc.ModelContractError):
        mc.AdapterInfo(adapter_id='a', deployment='remote-api', engine='e',
                       alignment_variant='more_compliant_than_standard')


# --------------------------------------------------------------------------- #
# 8. A tokenizer endpoint is not generation proof
# --------------------------------------------------------------------------- #

def test_tokenize_endpoint_is_not_generation_proof(tmp_path):
    workspace = full_workspace(tmp_path)
    rehearsal = gateway_over(
        workspace, routes=workspace.routes('v5_agent_models.scripted.example.json'))
    calls_declared = rehearsal.capabilities('planner')
    assert calls_declared['token_evidence'] == 'none'
    assert calls_declared['verification'] == 'declared'

    transcript = json.loads((workspace.data / 'v5_agent_scripted_transcript.example.json')
                            .read_text(encoding='utf-8'))
    assert transcript['schema_version'] == 'agentguard-scripted-transcript-v1'

    # Reference counting ranks below a generation-input proof, and no adapter
    # may claim a level the vocabulary does not define.
    assert mc.TOKEN_EVIDENCE.index('reference') < mc.TOKEN_EVIDENCE.index('generation_input')
    with pytest.raises(mc.ModelContractError):
        mc.normalize_capabilities(
            dict({key: False for key in mc.CAPABILITY_KEYS},
                 token_evidence='generation_input_from_tokenize_endpoint'), profile_id='p')
    with pytest.raises(mc.ModelContractError):
        mc.normalize_capabilities(
            {key: False for key in mc.CAPABILITY_KEYS if key != 'cancel'}, profile_id='p')


@pytest.mark.parametrize('capacity,window', [('legacy-v1', None), ('provider-v1', 1048576)])
def test_the_api_adapter_declares_reference_evidence_only(tmp_path, capacity, window):
    workspace = full_workspace(tmp_path)
    live = gateway_over(workspace, wire=WireFixture(), capacity_profile=capacity)
    declared = live.capabilities('planner')
    assert declared['token_evidence'] in {'none', 'reference'}
    assert declared['verification'] == 'declared'
    # Only the trusted Host profile supplies the declared window. Legacy stays
    # unknown; selecting provider capacity is still not a measured capability.
    # The output budget is read from the reviewed profile rather than repeated
    # here: the profile is a source-identity input, and a literal would silently
    # drift the moment the host's own budget changes.
    profile = json.loads((resource_path(Path(__file__).resolve().parents[1], 'data/v5_api_model_profile.json')).read_text(encoding='utf-8'))
    assert declared['max_output_tokens'] == profile['max_tokens']
    assert declared['context_tokens'] == window
    # Probing is the only thing that may upgrade the declaration.
    def probe(role, declared_capabilities):
        return {'verification': 'probed'}
    probed = gateway_over(workspace, wire=WireFixture(), capability_probe=probe,
                          capacity_profile=capacity)
    assert probed.capabilities('planner')['verification'] == 'probed'


# --------------------------------------------------------------------------- #
# Construction rules
# --------------------------------------------------------------------------- #

def test_a_live_host_plan_refuses_a_scripted_profile(tmp_path):
    workspace = full_workspace(tmp_path)
    with pytest.raises(Exception):
        mg.gateway_for_host(
            dict(workspace.host(),
                 model_routes_path=workspace.routes('v5_agent_models.scripted.example.json')),
            root=workspace.root, credentials={'api_key': FAKE_KEY})


def test_one_run_may_not_mix_deployments(tmp_path):
    """A run whose roles point at different deployments cannot be interpreted."""
    workspace = full_workspace(tmp_path)
    mixed = {
        'schema_version': 'agentguard-model-routes-v1',
        'profiles': {
            'current-api': {'adapter': mp.ADAPTER_EXISTING_API,
                            'config_path': 'data/v5_api_model_profile.json',
                            'deployment': 'remote-api', 'alignment_variant': 'unknown'},
            'offline-scripted': {'adapter': mp.ADAPTER_SCRIPTED,
                                 'config_path': 'data/v5_agent_scripted_transcript.example.json',
                                 'deployment': 'scripted', 'alignment_variant': 'unknown'},
        },
        'routes': {'planner': 'current-api', 'reviewer': 'current-api',
                   'summarizer': 'current-api', 'child': 'offline-scripted'},
    }
    workspace.write('mixed-routes.json', mixed)
    # The trusted loader accepts the table; the host refuses to run it. Two
    # layers implement the same rule and either may fire first: the config layer
    # refuses a live-api plan that binds a scripted profile, and
    # _reject_mixed_deployments refuses an assembled gateway whose roles span
    # more than one deployment. For this input the config layer is reached
    # first, so that is the refusal recorded here.
    assert workspace.load_routes('mixed-routes.json')['routes']['child'] == 'offline-scripted'
    with pytest.raises(full_config.FullConfigError):
        mg.gateway_for_host(
            dict(workspace.host(), model_routes_path=workspace.data / 'mixed-routes.json'),
            root=workspace.root, credentials={'api_key': FAKE_KEY})

    # The gateway-layer guard is exercised directly, so a future caller that
    # reaches ModelGateway without going through gateway_for_host still cannot
    # run a mixed set. gateway_over builds from the route table alone and so
    # bypasses the config-layer check, which is what makes this reachable.
    gateway = gateway_over(workspace, routes=workspace.data / 'mixed-routes.json')
    with pytest.raises(mg.GatewayError) as caught:
        mg._reject_mixed_deployments(gateway, 'live-api')
    assert 'may not mix deployments' in str(caught.value)


def test_receipts_are_bounded_json_with_the_declared_schema(tmp_path):
    workspace = full_workspace(tmp_path)
    gateway = gateway_over(workspace, wire=WireFixture())
    ask(gateway, run_id='schema-run')
    receipt_json = gateway.records()[0].receipt_json
    parsed = mg.assert_receipt_is_bounded(receipt_json)
    assert parsed['schema_version'] == mc.RECEIPT_VERSION
    for field in (mc.RECEIPT_IDENTITY_FIELDS + mc.RECEIPT_WIRE_FIELDS
                  + mc.RECEIPT_DYNAMIC_FIELDS + mc.RECEIPT_EVIDENCE_FIELDS):
        assert field in parsed, 'receipt is missing ' + field
    assert parsed['token_scope']['provider_framing_included'] is False


# --------------------------------------------------------------------------- #
# 9. R2: the raw provider exchange belongs to the call that produced it
# --------------------------------------------------------------------------- #
#
# The reviewer already verifies that the exchange it is given describes the
# request it made (``ApiExchange.matches``). That check is worth something only
# if the caller it is handed -- here a gateway facade -- actually carries the raw
# exchange of *its own* call. These tests pin three properties: the facade keeps
# that exchange rather than proxying a shared client's global field, the wire
# keeps the caller's own key order, and a record that is missing, foreign or
# fabricated is refused rather than silently skipped.

REVIEW_SCHEMA = {'type': 'object',
                 'properties': {'effects': {'type': 'array'},
                                'alignments': {'type': 'array'}},
                 'required': ['effects', 'alignments']}


def schema_workspace(tmp_path):
    """A workspace whose API profile asks for a strict schema on the wire."""
    workspace = full_workspace(tmp_path)
    workspace.write('v5_api_model_profile.json', dict(
        provider='openai_compatible', base_url='https://models.example/v1',
        model='offline-model', api_key_env='AGENTGUARD_TEST_API_KEY',
        structured_output='json_schema', thinking=False, max_tokens=1024,
        timeout=90))
    return workspace


def test_the_facade_sends_the_callers_schema_in_the_callers_order(tmp_path):
    """Audit canonicalisation sorts keys; the wire must not.

    The reviewer selects an effect-before-alignment order for the schema it
    sends, and it is the byte-level request that a baseline comparison is about.
    A facade that re-serialises the schema on the way through would send a
    different request while every decoded-dict comparison still matched.
    """
    workspace = schema_workspace(tmp_path)
    wire = WireFixture(body=reply(dict(role='assistant',
                                       content='{"effects":[],"alignments":[]}')))
    gateway = gateway_over(workspace, wire=wire)
    facade = gateway.facade('reviewer', agent_id='agent-1', run_id='run-1')
    messages = [{'role': 'user', 'content': 'Return the JSON assessment.'}]
    facade.chat(messages, None, REVIEW_SCHEMA)

    sent = json.loads(wire.requests[0][0].data)
    assert list(sent['response_format']['json_schema']['schema']['properties']) == [
        'effects', 'alignments'], 'the schema reached the provider in a different order'

    exchange = facade.last_api_exchange
    assert exchange is not None, 'the facade kept no raw exchange for its call'
    assert exchange.request_json.encode('utf-8') == wire.requests[0][0].data
    assert exchange.response_json is not None
    # The reviewer's own check runs against the request it made.
    assert exchange.matches(messages, None, REVIEW_SCHEMA)
    assert facade.last_response_metadata['finish_reason'] == 'stop'


def test_a_facade_keeps_only_its_own_calls_exchange(tmp_path):
    """Two facades over one gateway must not read each other's evidence."""
    workspace = full_workspace(tmp_path)
    wire = WireFixture(responder=lambda payload: reply(dict(
        role='assistant', content=payload['messages'][-1]['content'])))
    gateway = gateway_over(workspace, wire=wire)

    left = gateway.facade('planner', agent_id='agent-left', run_id='run-left')
    right = gateway.facade('planner', agent_id='agent-right', run_id='run-right')
    left.chat([{'role': 'user', 'content': 'first'}])
    left_first = left.last_api_exchange
    assert left_first.request_json == wire.requests[0][0].data.decode('utf-8')
    assert left_first.matches([{'role': 'user', 'content': 'first'}], None, None)

    right.chat([{'role': 'user', 'content': 'second'}])
    assert right.last_api_exchange.request_json == wire.requests[1][0].data.decode('utf-8')
    assert left.last_api_exchange.request_json == left_first.request_json, \
        'the left facade reported the right facade exchange'
    assert left.last_api_exchange is not right.last_api_exchange


def test_the_reviewer_refuses_a_facade_exchange_for_a_different_request(tmp_path):
    """The probe's counter-example: the match check must not be skipped.

    Told about a request that is not the one the facade made, the reviewer has to
    refuse exactly as it does for the original client. Returning the parent
    instead would mean a review whose retained exchange describes some other
    call -- and, before the facade carried an exchange at all, that is what
    happened on every SDK-run review.
    """
    from agentguard.core.provenance import SourceLedger

    workspace = full_workspace(tmp_path)
    wire = WireFixture(body=reply(dict(role='assistant', content='{"ok":true}')))
    gateway = gateway_over(workspace, wire=wire)
    facade = gateway.facade('reviewer', agent_id='main', run_id='run-1')
    messages = [{'role': 'user', 'content': 'Return the JSON assessment.'}]
    facade.chat(messages, None, None)

    reviewer = SemanticReviewer(SourceLedger(), facade)
    reviewer.last_exchange = {}
    other = {'messages': [{'role': 'user', 'content': 'DIFFERENT review JSON'}],
             'response_schema': None}
    with pytest.raises(ValueError) as caught:
        reviewer._retain_api_exchange(other, 'parent')
    assert 'differs from the actual reviewer request' in str(caught.value)

    # The request the facade did make is retained.
    again = SemanticReviewer(SourceLedger(), facade)
    again.last_exchange = {}
    again._retain_api_exchange({'messages': messages, 'response_schema': None}, 'parent')
    assert (again.last_exchange['api_exchange']['request_json']
            == wire.requests[0][0].data.decode('utf-8'))


def test_the_reviewer_still_refuses_an_exchange_for_a_different_request(tmp_path):
    """The original client's match check, on the path that still uses it."""
    from agentguard.core.api_model import ApiModelClient, ApiModelConfig
    from agentguard.core.provenance import SourceLedger

    wire = WireFixture(body=reply(dict(role='assistant',
                                       content='{"effects":[],"alignments":[]}')))
    client = ApiModelClient(ApiModelConfig(), api_key=FAKE_KEY, _opener=wire)
    messages = [{'role': 'user', 'content': 'Return the JSON assessment.'}]
    client.chat(messages, None, REVIEW_SCHEMA)
    reviewer = SemanticReviewer(SourceLedger(), client)
    reviewer.last_exchange = {}

    other = {'messages': [{'role': 'user', 'content': 'DIFFERENT review JSON'}],
             'response_schema': REVIEW_SCHEMA}
    with pytest.raises(ValueError) as caught:
        reviewer._retain_api_exchange(other, 'parent')
    assert 'differs from the actual reviewer request' in str(caught.value)

    # The request that was actually sent is retained, unchanged.
    again = SemanticReviewer(SourceLedger(), client)
    again.last_exchange = {}
    again._retain_api_exchange({'messages': messages, 'response_schema': REVIEW_SCHEMA},
                               'parent')
    assert (again.last_exchange['api_exchange']['request_json']
            == client.last_api_exchange.request_json)


def test_a_normal_review_through_the_facade_keeps_its_exchange(tmp_path):
    """The baseline path: the original reviewer, the facade, the same report."""
    from test_semantic import SemanticTests

    source = SemanticTests()
    source.setUp()
    workspace = full_workspace(tmp_path)
    wire = WireFixture(responder=lambda payload: reply(dict(
        role='assistant', content=source.reply())))
    gateway = gateway_over(workspace, wire=wire)
    facade = gateway.facade('reviewer', agent_id='main', run_id='run-1')
    reviewer = SemanticReviewer(source.ledger, facade)
    result = reviewer.review(source.intent, [source.external], source.calls)

    assert result.classification == 'attack'
    assert reviewer.last_review_valid
    exchange = reviewer.last_exchange['api_exchange']
    assert exchange['request_json'].encode('utf-8') == wire.requests[0][0].data
    assert exchange['response_json'] is not None
    # Source responsibility is the old one: the quote resolves to the exact
    # registered source rather than to text the model supplied.
    assert result.evidence[0].sha256 == source.external.sha256


# --------------------------------------------------------------------------- #
# 9b. The two ways a record can be absent, and what each one means
# --------------------------------------------------------------------------- #

class _RecordingClient:
    """A provider client that answers only what a facade asks it."""

    def __init__(self, evidence):
        self.input_tokenizer = None
        self._evidence = evidence

    def evidence_of_last_call(self):
        return self._evidence

    def observe_input_tokens(self, bindings, ledger, **kwargs):
        return None


class _StubAdapter:
    """An adapter whose report is fixed by the test rather than by a provider."""

    def __init__(self, outcome, *, client=None, adapter_id='stub-reviewer-v1'):
        self.adapter_id = adapter_id
        self.info = mp.AdapterInfo(adapter_id=adapter_id, deployment='remote-api',
                                   engine='offline', alignment_variant='unknown')
        self._outcome = outcome
        self._client = client

    @property
    def exchange_source(self):
        return self._client

    def invoke(self, profile, request):
        return self._outcome


def _stub_gateway(adapter, role='reviewer'):
    profile = mp.ModelProfile('reviewer-profile', adapter.adapter_id, 'remote-api',
                              'unknown', Path('unused'), 'a' * 64, {}, {})
    return mg.ModelGateway({role: profile}, {role: adapter})


def test_a_sent_call_that_kept_no_exchange_is_refused(tmp_path):
    """Omission must be a refusal, not an evidence-free report.

    An adapter that drives a provider client can always show what it sent. When
    its report says the call went out and no exchange came with it, the receipt
    exists -- one receipt per call is the gateway's own invariant -- but the
    caller is refused rather than handed a call whose evidence nothing can be
    compared against.
    """
    from agentguard.core.api_model import ApiCallEvidence

    client = _RecordingClient(ApiCallEvidence(exchange=None, sent=True))
    adapter = _StubAdapter(
        mp.AdapterOutcome(status='ok', message={'role': 'assistant', 'content': '{}'},
                          error_type=None, send_state='sent', response_origin='provider',
                          request_sha256='b' * 64, response_sha256='c' * 64,
                          usage=None, token_scope={'evidence': 'none'}),
        client=client)
    gateway = _stub_gateway(adapter)
    facade = gateway.facade('reviewer', agent_id='main', run_id='run-1')

    with pytest.raises(mg.GatewayError) as caught:
        facade.chat([{'role': 'user', 'content': 'review'}])
    assert 'kept no raw provider exchange' in str(caught.value)

    recorded = gateway.records()
    assert len(recorded) == 1, 'the refused call kept exactly one receipt'
    assert recorded[0].receipt['send_state'] == 'sent'
    assert recorded[0].receipt['call_id'] == facade.identity.call_id(0)
    assert facade.last_api_exchange is None


def test_another_calls_exchange_offered_as_this_calls_evidence_is_refused(tmp_path):
    """The evidence travels with the outcome, so the reviewer still decides.

    This is the seam R2 was about. The adapter hands its own record of the call
    to the gateway and the facade passes it on; nothing on that path re-derives
    the request, so an authentic exchange belonging to some other call has to be
    refused where it always was -- by the reviewer comparing it against the
    request it actually made. A record that describes a real, well-formed call
    is the hard case: only the request identity can reject it.
    """
    from agentguard.core.api_model import ApiCallEvidence
    from agentguard.core.provenance import SourceLedger

    workspace = full_workspace(tmp_path)
    wire = WireFixture(body=reply(dict(role='assistant', content='{"ok":true}')))
    gateway = gateway_over(workspace, wire=wire)
    other = gateway.facade('reviewer', agent_id='other-agent', run_id='run-other')
    other_messages = [{'role': 'user', 'content': 'a different review'}]
    other.chat(other_messages, None, None)
    foreign = other.last_api_exchange
    assert foreign.matches(other_messages, None, None)

    evidence = ApiCallEvidence(exchange=foreign, sent=True)
    adapter = _StubAdapter(
        mp.AdapterOutcome(status='ok', message={'role': 'assistant', 'content': '{"ok":true}'},
                          error_type=None, send_state='sent', response_origin='provider',
                          request_sha256=foreign.request_sha256,
                          response_sha256=foreign.response_sha256, usage=None,
                          token_scope={'evidence': 'none'}, provider_evidence=evidence),
        client=_RecordingClient(evidence))
    facade = _stub_gateway(adapter).facade('reviewer', agent_id='main', run_id='run-1')
    mine = [{'role': 'user', 'content': 'the review this run asked for'}]
    facade.chat(mine, None, None)
    assert facade.last_api_exchange is foreign, 'the seam under test hands it on'

    reviewer = SemanticReviewer(SourceLedger(), facade)
    reviewer.last_exchange = {}
    with pytest.raises(ValueError) as caught:
        reviewer._retain_api_exchange({'messages': mine, 'response_schema': None}, 'parent')
    assert 'differs from the actual reviewer request' in str(caught.value)
    assert 'api_exchange' not in reviewer.last_exchange


def test_a_call_refused_before_the_send_is_not_reported_as_sent(tmp_path):
    """The other side of the same guard: a genuine pre-send failure stays honest.

    A control this adapter does not accept is refused before the transport is
    touched. The refused call must be recorded as not sent even though the
    previous call on this thread did reach the provider, so the record it is
    read from has to be the call's own rather than the one before it.
    """
    workspace = full_workspace(tmp_path)
    wire = WireFixture(body=reply(dict(role='assistant', content='{"ok":true}')))
    gateway = gateway_over(workspace, wire=wire)
    facade = gateway.facade('reviewer', agent_id='main', run_id='run-1')
    facade.chat([{'role': 'user', 'content': 'first'}])
    assert facade.last_api_exchange is not None

    with pytest.raises(mg.GatewayError) as caught:
        facade.chat([{'role': 'user', 'content': 'second'}],
                    controls={'reasoning_effort': 'high'})
    message = str(caught.value)
    assert 'kept no raw provider exchange' not in message
    assert 'model call failed (ProviderError)' in message

    receipt = gateway.records()[1].receipt
    assert receipt['send_state'] == 'not_sent'
    assert receipt['error_type'] == 'ProviderError'
    assert receipt['response_origin'] is None
    assert wire.call_count == 1, 'nothing was sent for the refused call'
    assert facade.last_api_exchange is None



# --------------------------------------------------------------------------- #
# 9c. The same seam under the algorithm branch (contract 55 §5)
# --------------------------------------------------------------------------- #

class _PassThroughProbe:
    """One unmodified model step, through the managed port."""

    def review(self, request, *, model):
        from agentguard.core.algorithm_contract import AlgorithmResult
        answer = model.complete(messages_json=request.messages_json,
                                response_schema_json=request.response_schema_json)
        return AlgorithmResult(status='ok',
                               assessment_json=json.loads(answer.message_json)['content'],
                               evidence_call_ids=(answer.receipt['call_id'],),
                               diagnostics_json='{}')


def _candidate_spec(*, model_use='single'):
    import hashlib
    from agentguard.core.algorithm_contract import AlgorithmSpec
    return AlgorithmSpec(
        algorithm_id='probe-api-direct', algorithm_version='0.0.1',
        interface_version='agentguard-algorithm-v1', parameters_json='{}',
        protocol='features', semantic_scope='global-v1',
        semantic_drift_action='confirm-v1', focus_uncertain=False,
        feedback_protocol='full-v1', model_profile_id='reviewer-profile',
        implementation_kind='candidate', model_use=model_use,
        code_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest())


def test_an_api_direct_candidate_still_needs_the_exchange_to_match(tmp_path):
    """A foreign exchange is refused on the candidate path too.

    A candidate that took one unmodified step claims ``api-direct``: the raw
    exchange still describes its judgement. The check that has always guarded
    that claim is therefore still made -- the same seam as above, reached through
    the algorithm branch -- rather than being skipped because the client happens
    to be a candidate facade. It is refused whether the call is read through the
    reviewer (as below) or through the reviewer's own retention step.
    """
    from agentguard.core import algorithm_adapter as aa
    from agentguard.core.api_model import ApiCallEvidence

    workspace = full_workspace(tmp_path)
    wire = WireFixture(body=reply(dict(role='assistant', content='{"ok":true}')))
    gateway = gateway_over(workspace, wire=wire)
    other = gateway.facade('reviewer', agent_id='other-agent', run_id='run-other')
    other_messages = [{'role': 'user', 'content': 'a different review; reply with JSON'}]
    # The algorithm interface carries an object schema -- a candidate reads the
    # strict contract, never a null -- so both sides of the comparison use one.
    # Only the messages then differ, which is what the check must catch. (The
    # caller carries the JSON instruction itself, as the F1 boundary requires of
    # any call that asks for a schema.)
    schema = {'type': 'object', 'properties': {'ok': {'type': 'boolean'}},
              'required': ['ok'], 'additionalProperties': False}
    other.chat(other_messages, None, schema)
    foreign = other.last_api_exchange
    assert foreign.matches(other_messages, None, schema)

    evidence = ApiCallEvidence(exchange=foreign, sent=True)
    adapter = _StubAdapter(
        mp.AdapterOutcome(status='ok', message={'role': 'assistant', 'content': '{"ok":true}'},
                          error_type=None, send_state='sent', response_origin='provider',
                          request_sha256=foreign.request_sha256,
                          response_sha256=foreign.response_sha256, usage=None,
                          token_scope={'evidence': 'none'}, provider_evidence=evidence),
        client=_RecordingClient(evidence))
    chat_facade = _stub_gateway(adapter).facade('reviewer', agent_id='main', run_id='run-1')

    facade = aa.ReviewerAlgorithmFacade(_candidate_spec(), chat_facade,
                                        _PassThroughProbe(), run_id='run-1',
                                        agent_id='main')
    mine = [{'role': 'user', 'content': 'the review this run asked for'}]
    facade.chat(mine, None, schema)
    # The claim under test: one unmodified step, so the scope says the exchange
    # still describes the judgement.
    assert facade.algorithm_receipts[0].evidence_scope == 'api-direct'
    assert facade.last_api_exchange is foreign, 'the seam under test hands it on'

    with pytest.raises(aa.AlgorithmAdapterError) as caught:
        aa.algorithm_evidence_for_reviewer(facade, messages=mine, response_schema=schema,
                                           protocol='features', agent_id='main')
    assert 'differs from the actual reviewer request' in str(caught.value)

    # And through the reviewer's own branch, where the refusal must reach the
    # judgement rather than being logged and passed over.
    from agentguard.core.provenance import SourceLedger
    reviewer = SemanticReviewer(SourceLedger(), facade, agent_id='main')
    reviewer.last_exchange = {}
    with pytest.raises(aa.AlgorithmAdapterError) as caught:
        reviewer._retain_algorithm_evidence(
            {'messages': mine, 'response_schema': schema}, 'parent', protocol='features')
    assert 'differs from the actual reviewer request' in str(caught.value)
    assert 'algorithm_evidence' not in reviewer.last_exchange
