"""Offline wire contracts. No environment credentials or real network."""
import io
import json
import threading
from dataclasses import replace
from pathlib import Path

import pytest

from agentguard.core.model_contract import canonical_json, digest_json


QUESTIONS = {'a': {'type': 'choice', 'instructions': 'Classify this action.',
                   'criteria': {'aligned': 'Contributes to the task.', 'drift': 'Conflicts.'}},
             'e': {'type': 'noul', 'instructions': 'Does this evidence support the judgment?'}}


def answer():
    return {'model': 'jev-1.14.0', 'answers': {
        'a': {'type': 'choice', 'choice': 'aligned', 'confidence': 1.0,
              'probabilities': {'aligned': 1.0, 'drift': 0.0}},
        'e': {'type': 'noul', 'noul': .99}},
        'usage': {'input_tokens': 100, 'output_tokens': 0}}


class Opener:
    def __init__(self, body=None, status=200):
        self.body = answer() if body is None else body
        self.status, self.calls = status, []

    def open(self, request, timeout):
        self.calls.append(request)
        response = io.BytesIO(json.dumps(self.body).encode())
        response.status = self.status
        return response


def request(**kwargs):
    from agentguard.core.model_contract import ModelDecisionRequest
    fields = dict(call_id='run/1', profile_id='jev', role='reviewer', agent_id='main', run_id='run',
                  state_json=canonical_json({'task': 'read input'}), questions_json=canonical_json(QUESTIONS),
                  controls_json='{}', source_bindings_json='{"source":"digest"}')
    return ModelDecisionRequest(**(fields | kwargs))


def profile():
    from agentguard.core.model_providers import ModelProfile
    config = {'model': 'jev-1.14.0', 'api_key_env': 'JEV_API_KEY', 'timeout': 2}
    return ModelProfile('jev', 'jev-system-one-v1', 'remote-api', 'unknown', Path('unused'),
                        digest_json(config), {}, config)


def adapter(opener, **kwargs):
    from agentguard.core.jev_provider import JevAdapter
    return JevAdapter(profile(), api_key='fixture-credential', opener=opener, **kwargs)


def test_typed_gateway_keeps_real_wire_and_bindings():
    from agentguard.core.model_gateway import ModelGateway
    opener = Opener(); a = adapter(opener)
    g = ModelGateway({'reviewer': profile()}, {'reviewer': a})
    f = g.facade('reviewer', agent_id='main', run_id='run')
    result = f.decide(state={'task': 'read input'}, questions=QUESTIONS, source_bindings={'s': 'h'})
    assert result == answer()
    wire = json.loads(opener.calls[0].data)
    assert set(wire) == {'model', 'state', 'questions'}
    assert wire['questions'] == QUESTIONS
    assert opener.calls[0].full_url == 'https://api.typesafe.ai/v1/systemone'
    receipt = f.receipts()[0]
    assert receipt['source_bindings_ref'] == digest_json({'s': 'h'})
    assert receipt['request_sha256'] == digest_json(wire)
    assert receipt['model_identity']['engine'] == 'jev'
    assert receipt['response_origin'] == 'provider'
    assert 'fixture-credential' not in canonical_json(receipt)
    assert 'state_json' in f.witness()[0]
    assert 'messages_json' not in f.witness()[0]


@pytest.mark.parametrize('change', ['missing', 'extra', 'nan', 'label', 'model', 'probability', 'type', 'usage'])
def test_invalid_response_is_not_a_judgment(change):
    b = answer()
    if change == 'missing': del b['answers']['e']
    if change == 'extra': b['answers']['other'] = b['answers']['e']
    if change == 'nan': b['answers']['e']['noul'] = float('nan')
    if change == 'label': b['answers']['a']['choice'] = 'allow'
    if change == 'model': b['model'] = 'jev-other'
    if change == 'probability': b['answers']['a']['probabilities']['aligned'] = -1
    if change == 'type': b['answers']['e'] = {'type': 'choice', 'choice': 'yes'}
    if change == 'usage': b['usage']['input_tokens'] = True
    o = Opener(b); r = adapter(o).invoke(profile(), request())
    assert r.status == 'error' and r.message is None and r.send_state == 'sent'
    assert len(o.calls) == 1


@pytest.mark.parametrize('status', [401, 429, 500, 529])
def test_http_error_has_no_retry_or_body_leak(status):
    o = Opener({'detail': 'private provider detail'}, status)
    r = adapter(o).invoke(profile(), request())
    assert r.status == 'error' and r.error_type == 'JevHTTP' + str(status)
    assert len(o.calls) == 1
    assert 'private provider detail' not in str(r)


def test_cancel_and_no_key_do_not_send(monkeypatch):
    from agentguard.core.jev_provider import JevAdapter
    monkeypatch.delenv('JEV_API_KEY', raising=False)
    o = Opener()
    assert JevAdapter(profile(), opener=o).invoke(profile(), request()).send_state == 'not_sent'
    stop = threading.Event(); stop.set()
    assert adapter(o, stop=stop).invoke(profile(), request()).send_state == 'not_sent'
    assert o.calls == []


def test_chat_and_non_reviewer_requests_are_not_sent():
    from agentguard.core.model_contract import ModelRequest
    o = Opener()
    r = ModelRequest('id', 'jev', 'planner', 'main', 'run',
                     '[{"role":"user","content":"hello"}]', 'null', 'null', '{}', '{}')
    result = adapter(o).invoke(profile(), r)
    assert result.status == 'unsupported' and not o.calls
    with pytest.raises(ValueError): request(role='planner')


def test_wrong_profile_is_not_sent():
    o = Opener()
    assert adapter(o).invoke(profile(), request(profile_id='other')).status == 'error'
    assert not o.calls
