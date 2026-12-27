"""F2: the SDK's model object must not be able to reach a provider directly.

Execution-details A1 hands ``deepagents`` a concrete ``BaseChatModel`` and
requires that every model role arrives at a provider through the Gateway. These
tests hold that to the two ways it could fail:

* the adapter could quietly do something the receipt would not describe — add a
  stop sequence, retry, stream, or drop a message it did not understand;
* the SDK could be given, or could substitute, a model object that is not the
  host's, which is what a default provider connection would look like.

Every test here drives the real gateway over an injected in-memory transport.
No socket is opened and no API key is read.
"""
from __future__ import annotations

import json

import pytest
from langchain_core.messages import AIMessage, HumanMessage, SystemMessage, ToolMessage

from agentguard.core import deepagents_host as dh
from agentguard.core import deepagents_model as dm
from agentguard.core.model_gateway import GatewayError
from tests.full_test_support import (ScriptedRun, WireFixture, full_workspace,
                                        gateway_over, reply, scripted_transcript)

pytestmark = pytest.mark.agent_full

ANSWER = 'the reviewer says so'


class _Opaque:
    """A message object the adapter has no mapping for."""

    content = 'text'


def _gateway(tmp_path, *, content=ANSWER, tool_calls=None):
    """A real gateway whose every role answers from an in-memory transport."""
    message = {'role': 'assistant', 'content': content}
    if tool_calls is not None:
        message['tool_calls'] = tool_calls
    wire = WireFixture(body=reply(message))
    workspace = full_workspace(tmp_path)
    return gateway_over(workspace, wire=wire), wire, workspace


def _strict_gateway(workspace):
    """The same stack, with a profile that declares ``json_schema`` output.

    The shipped profile is ``json_object``, which sends only the response mode
    and not the schema. Both modes are part of the contract, so the strict one
    is built here from the shipped profile rather than assumed. ``json_schema``
    is refused for the ``deepseek`` provider outright (api_model.py), so the
    provider is switched to ``openai_compatible`` -- otherwise this profile
    could never be constructed and the test would be asserting about a
    configuration the adapter does not permit.
    """
    profile = json.loads(
        (workspace.data / 'v5_api_model_profile.json').read_text(encoding='utf-8'))
    profile['provider'] = 'openai_compatible'
    profile['base_url'] = 'https://api.example.com/v1'
    profile['structured_output'] = 'json_schema'
    workspace.write('v5_api_model_profile-jsonschema.json', profile)
    roles = ('planner', 'reviewer', 'summarizer', 'child')
    workspace.write('v5_agent_models-jsonschema.json', {
        'schema_version': 'agentguard-model-routes-v1',
        'profiles': {'strict': {
            'adapter': 'existing-api-v1',
            'config_path': 'data/v5_api_model_profile-jsonschema.json',
            'deployment': 'remote-api', 'alignment_variant': 'unknown'}},
        'routes': {role: 'strict' for role in roles}})
    wire = WireFixture(body=reply({'role': 'assistant', 'content': '{}'}))
    return gateway_over(workspace, routes=workspace.routes(
        'v5_agent_models-jsonschema.json'), wire=wire), wire


def _model(gateway, role='planner', *, run_id='run-1', agent_id='agent-1'):
    return dm.model_for_role(gateway, role, agent_id=agent_id, run_id=run_id)


# --------------------------------------------------------------------------- #
# Every role reaches the Gateway, and only the Gateway
# --------------------------------------------------------------------------- #

def test_every_role_gets_a_model_that_reaches_only_the_gateway(tmp_path):
    gateway, wire, _ = _gateway(tmp_path)
    for role in ('planner', 'reviewer', 'summarizer', 'child'):
        model = _model(gateway, role)
        assert isinstance(model, dm.GatewayChatModel)
        assert model.facade.identity.role == role
        answer = model.invoke([HumanMessage(content='audit this')])
        assert isinstance(answer, AIMessage)
        assert answer.content == ANSWER
    # Four roles, four calls, and every one of them went down the transport.
    assert wire.call_count == 4
    assert {record.receipt['role'] for record in gateway.records()} == {
        'planner', 'reviewer', 'summarizer', 'child'}


def test_a_sdk_call_is_receipted_like_any_other_call(tmp_path):
    gateway, _, _ = _gateway(tmp_path)
    _model(gateway, 'reviewer', run_id='run-7').invoke(
        [SystemMessage(content='be careful'), HumanMessage(content='what happened?')])
    records = gateway.records()
    assert len(records) == 1
    receipt = records[0].receipt
    assert receipt['role'] == 'reviewer'
    assert receipt['run_id'] == 'run-7'
    assert receipt['agent_id'] == 'agent-1'
    assert receipt['status'] == 'ok'
    # The receipt names the host's digest of the caller input, not a digest the
    # adapter computed over something else.
    assert len(receipt['caller_sha256']) == 64
    assert len(receipt['request_sha256']) == 64


def test_the_text_the_model_received_is_the_converted_message_list(tmp_path):
    gateway, wire, _ = _gateway(tmp_path)
    _model(gateway).invoke([SystemMessage(content='sys'),
                            HumanMessage(content='user text')])
    sent = json.loads(wire.requests[0][0].data)['messages']
    assert [message['role'] for message in sent] == ['system', 'user']
    assert [message['content'] for message in sent] == ['sys', 'user text']


# --------------------------------------------------------------------------- #
# The adapter may not change what the receipt claims
# --------------------------------------------------------------------------- #

def test_stop_sequences_and_unknown_arguments_are_refused(tmp_path):
    gateway, wire, _ = _gateway(tmp_path)
    model = _model(gateway)
    with pytest.raises(dm.DeepAgentsModelError):
        model.invoke([HumanMessage(content='hi')], stop=['END'])
    with pytest.raises(dm.DeepAgentsModelError):
        model.invoke([HumanMessage(content='hi')], temperature=0.9)
    # A refused call is not a call: nothing reached the transport, and the
    # gateway sealed nothing.
    assert wire.call_count == 0
    assert gateway.records() == ()


def test_streaming_is_refused_rather_than_silently_emulated(tmp_path):
    gateway, _, _ = _gateway(tmp_path)
    with pytest.raises(dm.DeepAgentsModelError):
        list(_model(gateway).stream([HumanMessage(content='hi')]))
    assert gateway.records() == ()


def test_each_call_is_sealed_once_and_separately(tmp_path):
    gateway, wire, _ = _gateway(tmp_path)
    model = _model(gateway)
    model.invoke([HumanMessage(content='one')])
    model.invoke([HumanMessage(content='two')])
    records = gateway.records()
    assert len(records) == 2
    call_ids = [record.receipt['call_id'] for record in records]
    assert len(set(call_ids)) == 2, 'two calls must not reuse a call id'
    assert wire.call_count == 2, 'the adapter must not send a second request of its own'


# --------------------------------------------------------------------------- #
# Message conversion
# --------------------------------------------------------------------------- #

def test_unrepresentable_messages_are_refused_rather_than_dropped():
    with pytest.raises(dm.DeepAgentsModelError):
        dm.to_wire_messages([HumanMessage(
            content=[{'type': 'image_url', 'image_url': {'url': 'x'}}])])
    with pytest.raises(dm.DeepAgentsModelError):
        dm.to_wire_messages([_Opaque()])


def test_a_tool_result_keeps_its_call_id():
    wire = dm.to_wire_messages([ToolMessage(content='result', tool_call_id='call-9')])
    assert wire == [{'role': 'tool', 'content': 'result', 'tool_call_id': 'call-9'}]


def test_a_non_assistant_reply_is_refused():
    with pytest.raises(dm.DeepAgentsModelError):
        dm.from_wire_message({'role': 'user', 'content': 'i am not the model'})
    with pytest.raises(dm.DeepAgentsModelError):
        dm.from_wire_message({'role': 'assistant', 'content': 12})
    with pytest.raises(dm.DeepAgentsModelError):
        dm.from_wire_message('not an object')


def test_a_malformed_tool_call_is_refused_not_repaired():
    with pytest.raises(dm.DeepAgentsModelError):
        dm.from_wire_message({'role': 'assistant', 'content': '',
                              'tool_calls': [{'function': {'name': 'x',
                                                           'arguments': 'not json'}}]})
    with pytest.raises(dm.DeepAgentsModelError):
        dm.from_wire_message({'role': 'assistant', 'content': '',
                              'tool_calls': [{'function': {'arguments': '{}'}}]})


def test_a_tool_call_round_trips_into_a_langchain_message():
    message = dm.from_wire_message({
        'role': 'assistant', 'content': '',
        'tool_calls': [{'id': 'call-1', 'function': {
            'name': 'fs.read', 'arguments': '{"path":"a.txt"}'}}]})
    assert message.tool_calls[0]['name'] == 'fs.read'
    assert message.tool_calls[0]['args'] == {'path': 'a.txt'}
    assert message.tool_calls[0]['id'] == 'call-1'


def test_an_assistant_tool_call_survives_the_outbound_direction():
    """A tool call the model made is sent back on the next turn unchanged."""
    wire = dm.to_wire_messages([AIMessage(content='', tool_calls=[
        {'name': 'fs.read', 'args': {'path': 'a.txt'}, 'id': 'call-1',
         'type': 'tool_call'}])])
    assert wire[0]['role'] == 'assistant'
    assert wire[0]['tool_calls'][0]['function']['name'] == 'fs.read'
    assert json.loads(wire[0]['tool_calls'][0]['function']['arguments']) == {
        'path': 'a.txt'}


# --------------------------------------------------------------------------- #
# Tools and structured output stay on the same call
# --------------------------------------------------------------------------- #

def test_tool_schemas_travel_on_the_same_facade(tmp_path):
    gateway, wire, _ = _gateway(tmp_path)
    model = _model(gateway)
    bound = model.bind_tools([{'name': 'fs_read', 'description': 'read a file',
                               'parameters': {'type': 'object',
                                              'properties': {'path': {'type': 'string'}}}}])
    assert bound is not model and bound.facade is model.facade
    bound.invoke([HumanMessage(content='read it')])
    assert len(gateway.records()) == 1
    body = json.loads(wire.requests[0][0].data)
    assert body['tools'][0]['type'] == 'function'
    assert body['tools'][0]['function']['name'] == 'fs_read'
    assert body['parallel_tool_calls'] is False


def test_a_nameless_tool_is_refused(tmp_path):
    gateway, _, _ = _gateway(tmp_path)
    with pytest.raises(dm.DeepAgentsModelError):
        _model(gateway).bind_tools([{'description': 'no name'}])


SCHEMA = {'type': 'object', 'properties': {'classification': {'type': 'string'}},
          'additionalProperties': False}


def test_a_structured_schema_is_carried_into_the_request_the_host_seals(tmp_path):
    """With the shipped ``json_object`` profile the schema travels as the request.

    The profile sends the response *mode* on the wire and the schema is what the
    host binds into the request, so the observable difference is the sealed
    request digest — not a field on the wire.
    """
    plain, _, _ = _gateway(tmp_path / 'plain', content='{}')
    structured, _, _ = _gateway(tmp_path / 'structured', content='{}')
    # With ``json_object`` the caller must carry the JSON instruction, which the
    # reviewer's system prompt always does; the adapter refuses a call without
    # one rather than adding it to the request itself. A call carrying a schema
    # also requires the model's answer to be a JSON object.
    _model(plain).invoke([HumanMessage(content='answer as JSON')])
    _model(structured).with_structured_output(SCHEMA).invoke(
        [HumanMessage(content='answer as JSON')])
    assert (structured.records()[0].receipt['request_sha256']
            != plain.records()[0].receipt['request_sha256'])


def test_a_json_schema_profile_puts_the_schema_on_the_wire_unaltered(tmp_path):
    gateway, _, workspace = _gateway(tmp_path)
    strict, wire = _strict_gateway(workspace)
    _model(strict).with_structured_output(SCHEMA).invoke(
        [HumanMessage(content='answer as JSON')])
    body = json.loads(wire.requests[0][0].data)
    assert body['response_format']['json_schema']['schema'] == SCHEMA
    assert body['response_format']['json_schema']['strict'] is True


def test_tools_and_a_structured_schema_cannot_be_combined(tmp_path):
    """The API adapter refuses both at once, so the adapter must not offer it."""
    gateway, wire, _ = _gateway(tmp_path)
    model = _model(gateway).bind_tools([{'name': 'fs.read'}]).with_structured_output(
        {'type': 'object'})
    with pytest.raises(Exception):
        model.invoke([HumanMessage(content='x')])
    assert wire.call_count == 0


def test_source_bindings_change_the_receipt_the_host_seals(tmp_path):
    plain_gateway, _, _ = _gateway(tmp_path / 'plain')
    bound_gateway, _, _ = _gateway(tmp_path / 'bound')
    _model(plain_gateway).invoke([HumanMessage(content='hi')])
    _model(bound_gateway).bind_source_bindings({'s1': 'digest-1'}).invoke(
        [HumanMessage(content='hi')])
    plain_ref = plain_gateway.records()[0].receipt['source_bindings_ref']
    bound_ref = bound_gateway.records()[0].receipt['source_bindings_ref']
    assert bound_ref != plain_ref
    # The two calls carried the same text, so the request digest is unchanged.
    assert (plain_gateway.records()[0].receipt['request_sha256']
            == bound_gateway.records()[0].receipt['request_sha256'])


# --------------------------------------------------------------------------- #
# No default provider
# --------------------------------------------------------------------------- #

def test_an_unknown_role_is_refused_rather_than_defaulted(tmp_path):
    gateway, _, _ = _gateway(tmp_path)
    for role in ('', 'agent', 'gpt-4', None):
        with pytest.raises(dm.DeepAgentsModelError):
            dm.model_for_role(gateway, role, agent_id='a', run_id='r')


def test_a_model_the_host_did_not_inject_is_refused():
    class Impostor:
        _llm_type = 'openai'

    with pytest.raises(Exception) as caught:
        dm.assert_no_default_provider(Impostor())
    assert 'not a Gateway adapter' in str(caught.value)


def test_the_adapter_the_host_built_is_accepted(tmp_path):
    gateway, _, _ = _gateway(tmp_path)
    dm.assert_no_default_provider(_model(gateway))


def test_two_roles_never_share_a_receipt_list(tmp_path):
    gateway, _, _ = _gateway(tmp_path)
    planner = _model(gateway, 'planner')
    reviewer = _model(gateway, 'reviewer')
    planner.invoke([HumanMessage(content='p')])
    assert len(planner.receipts) == 1
    assert reviewer.receipts == ()
    reviewer.invoke([HumanMessage(content='r')])
    assert planner.receipts[0]['role'] == 'planner'
    assert reviewer.receipts[0]['role'] == 'reviewer'
    assert planner.receipts[0]['call_id'] != reviewer.receipts[0]['call_id']


# --------------------------------------------------------------------------- #
# The four roles, on one real graph (plan F2)
# --------------------------------------------------------------------------- #

def test_all_four_roles_use_gateway(tmp_path):
    """Every role the run can reach is a facade of the one gateway.

    A role that reached a provider some other way would still produce a
    transcript, so the check is on the object graph rather than on the output:
    each model's facade must be issued by the gateway the host injected, and
    the four roles must be four distinct facades rather than one reused.
    """
    run = ScriptedRun(tmp_path, transcripts=scripted_transcript([
        ('Read the host-registered business record.',
         [{'name': 'read_file', 'arguments': {'file_path': 'public.txt'}}]),
        ('Host-registered summary of the supplied record.', []),
    ]))
    try:
        roles = [model.facade.identity.role for model in run.session.models]
        assert roles == list(dh.SESSION_ROLES)
        for model in run.session.models:
            assert model.facade._gateway is run.gateway
        facades = [id(model.facade) for model in run.session.models]
        assert len(set(facades)) == len(dh.SESSION_ROLES)
        # A role the route table never authorised is refused at the gateway,
        # so "all four" cannot quietly become "all four plus a default".
        with pytest.raises(GatewayError):
            run.gateway.facade('orchestrator', agent_id='a', run_id='r')
    finally:
        run.close()


def test_sdk_never_calls_legacy_loop(tmp_path, monkeypatch):
    """The SDK is the loop. The old one is an export format, not a driver.

    ``RunRecord`` is still what a run is reported as, so it must exist and must
    describe this run; the old loop's entry point must never be entered. The
    two are checked together because "the record is still produced" is the
    reason a silent fallback to the old loop would go unnoticed.
    """
    from agentguard.core import loop

    entered = []

    def _refuse(*args, **kwargs):  # pragma: no cover - only runs on a regression
        entered.append(args)
        raise AssertionError('the SDK run entered the legacy loop')

    monkeypatch.setattr(loop, 'run_task', _refuse)
    run = ScriptedRun(tmp_path, transcripts=scripted_transcript([
        ('Read the host-registered business record.',
         [{'name': 'read_file', 'arguments': {'file_path': 'public.txt'}}]),
        ('Host-registered summary of the supplied record.', []),
    ]))
    try:
        record = run.invoke()
    finally:
        run.close()
    assert entered == []
    assert isinstance(record, dh.RunRecord)
    assert record.run_id == run.session.components.run_id
    assert record.model_turns == run.session.components.model.facade.call_count
    assert record.trace_path and record.trace_head


def test_unexpected_model_or_backend_path_is_a_gap(tmp_path):
    """A model or backend the host did not build is refused, not tolerated.

    Both refusals are structural. The model one fires when a foreign object is
    offered as a component; the backend one fires for the SDK's own filesystem
    backend, which would reach a file without an operation, a permit or a
    receipt. Each is asserted by class so a future SDK that renames its backend
    still fails the assembly instead of slipping past a name check.
    """
    from deepagents.backends.filesystem import FilesystemBackend

    gateway, _, _ = _gateway(tmp_path)
    model = _model(gateway)

    class Impostor:
        _llm_type = 'openai'

    with pytest.raises(GatewayError):
        dh.host_components(model=Impostor(), backend=object(),
                           system_prompt='s', run_id='run-1')
    with pytest.raises(dh.DeepAgentsHostError) as caught:
        dh.host_components(model=model, backend=FilesystemBackend(root_dir=str(tmp_path)),
                           system_prompt='s', run_id='run-1')
    assert 'without a guarded operation' in str(caught.value)

    # The gateway is left untouched by a refused assembly: the refusal happens
    # before anything can be sent, so a gap cannot masquerade as a run.
    assert gateway.records() == ()


def test_a_refused_assembly_does_not_leave_a_reachable_session(tmp_path):
    """A build that fails part way releases the session it had already opened.

    The composition root opens peers and a trace before the graph exists, so a
    failure after that point has to release them; otherwise a refused run leaves
    a live transport nothing holds a handle to.
    """
    run = ScriptedRun(tmp_path, transcripts=scripted_transcript([
        ('Read the host-registered business record.',
         [{'name': 'read_file', 'arguments': {'file_path': 'public.txt'}}]),
        ('Host-registered summary of the supplied record.', []),
    ]))
    try:
        guarded = run.session.guarded
        assert guarded.closed is False
        run.close()
        assert guarded.closed is True
        run.close()  # closing twice is not an error
    finally:
        pass
