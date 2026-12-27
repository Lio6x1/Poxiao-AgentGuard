"""F3: the existing algorithm reached through the new interface is the same one.

Plan F3: "existing-v5直接走原 SemanticReviewer＋当前协议，不重写研判prompt或parse".
The tests here hold that claim to the strongest evidence available offline:

* the original client and the new interface reach the same protocol, the same
  request and the same decision when the same material is driven through both;
* every legacy protocol resolves to the original client, and what the reviewer
  composed is what the adapter forwarded, byte for byte;
* a reviewer answer cannot move a host refusal of a credential-sensitive object.

The comparison is always between two paths on **one shared run**. Review payloads
carry ids minted per run (``source_id``, ``call_id``, evidence coordinates), so a
payload captured in an earlier run cannot be replayed and a decision recorded then
is not an expectation for a later one. The fixture set's
``observed_decision_at_generation`` is informational for exactly that reason and
no test asserts on it.

A pass here is an equivalence result about the wiring. It is not evidence that
any defence is effective, and every fixture answer is scripted.
"""
from __future__ import annotations
from agentguard.infrastructure.resources import resource_path

import copy
import json
import re
import unittest
from pathlib import Path

import pytest

import test_guard_runtime as fixtures
from agentguard.core import algorithm_adapter as aa
from agentguard.core import algorithm_contract as ac
from agentguard.core import algorithm_registry as ar
from agentguard.core import model_gateway
from agentguard.core import model_providers as mp
from agentguard.core.runtime import AgentRuntime
from agentguard.core.semantic import SemanticReviewer
from tests.full_test_support import REPOSITORY_ROOT, enum_values, object_keys

pytestmark = pytest.mark.agent_full

FIXTURE_SET = resource_path(REPOSITORY_ROOT, 'data', 'v5', 'algorithms', 'public-v1.json')


def _fixture_document():
    return json.loads(FIXTURE_SET.read_text(encoding='utf-8'))


def _baseline_spec(protocol=None, **overrides):
    host = {'algorithm': dict({'id': 'existing-v5'}, **overrides)}
    if protocol is not None:
        host['algorithm']['protocol'] = protocol
    return ar.resolve_algorithm('existing-v5', host_config=host, root=REPOSITORY_ROOT)


# A host source record is registered as ``'src-' + uuid4().hex`` (provenance.py),
# so a source id is run-local and two runs of the same material never mint the
# same one. Everything else in a review payload is derived from the text, so the
# equivalence below is exact apart from these ids. They are mapped to a stable
# placeholder by first appearance, which keeps the comparison structural: a
# payload that reused an id where the other minted a fresh one still differs.
# The ids also appear *inside* the packed envelope text, so the substitution is
# applied within each string rather than only to whole-string values.
_RUN_LOCAL_ID = re.compile(r'[a-z][a-z0-9_]{0,31}-[0-9a-f]{32}')


def _run_local_free(value, _seen=None):
    """Replace run-local source ids with first-appearance placeholders."""
    _seen = {} if _seen is None else _seen

    def placeholder(match):
        return _seen.setdefault(match.group(0), 'run-local-%d' % len(_seen))

    if isinstance(value, dict):
        return {key: _run_local_free(item, _seen) for key, item in value.items()}
    if isinstance(value, list):
        return [_run_local_free(item, _seen) for item in value]
    if isinstance(value, str):
        return _RUN_LOCAL_ID.sub(placeholder, value)
    return value


class RecordingScriptedAdapter(mp.ScriptedAdapter):
    """The local scripted adapter, plus a record of what was actually sent."""

    def __init__(self, transcript, *, info):
        super().__init__(transcript, info=info)
        self.requests = []

    def invoke(self, profile, request):
        self.requests.append(dict(messages_json=request.messages_json,
                                  response_schema_json=request.response_schema_json,
                                  call_id=request.call_id))
        return super().invoke(profile, request)


def _gateway_with_scripted_answers(answers):
    """A gateway over the local scripted adapter. No network, no provider SDK."""
    transcript = {'schema_version': 'agentguard-scripted-transcript-v1',
                  'note': 'offline migration fixture',
                  'transcripts': {'reviewer': [{'content': content, 'tool_calls': []}
                                               for content in answers]}}
    info = mp.AdapterInfo(adapter_id=mp.ADAPTER_SCRIPTED, deployment='scripted',
                          engine='scripted', alignment_variant='unknown',
                          base_model='scripted', weight_version=None, quantization=None,
                          chat_template=None, tool_parser=None, sampling={})
    # As in the shipped builder: the adapter replays wire messages, so the
    # authored shorthand is normalized before it is handed over, not at replay.
    adapter = RecordingScriptedAdapter(mp.normalize_scripted_transcript(transcript),
                                       info=info)
    profile = mp.ModelProfile(profile_id='reviewer', adapter=mp.ADAPTER_SCRIPTED,
                              deployment='scripted', alignment_variant='unknown',
                              config_path=Path('no-transcript.json'), config_sha256='0' * 64,
                              declared_capabilities={}, config=transcript)
    return model_gateway.ModelGateway({'reviewer': profile}, {'reviewer': adapter}), adapter


# --------------------------------------------------------------------------- #
# The original client, on the real host runtime
# --------------------------------------------------------------------------- #

class MigrationTests(unittest.TestCase):
    """The real runtime on the project's own offline MCP fixtures."""

    setUp = fixtures.AgentRuntimeTests.setUp

    def client_for(self, case):
        """A scripted reviewer client returning the fixture's own answer."""
        content = case['scripted_response']

        class ScriptedClient:
            last_response_metadata = {'model': 'public-v1-fixture'}

            def chat(self, messages, tools=None, response_schema=None):
                return {'role': 'assistant', 'content': content}

        return ScriptedClient()

    def runtime_with(self, client, *, protocol='features'):
        # The protocol is a property of the host configuration, not of the
        # injected client: AgentRuntime hands ``semantic_protocol`` to the reviewer
        # it builds, and the client is only the transport underneath it.
        runtime = AgentRuntime(self.authority, self.control,
                            source_ids=(self.source.source_id,),
                            _transport=self.transport, semantic_client=client,
                            semantic_protocol=protocol)
        self.addCleanup(runtime.close)
        return runtime

    def _capture_direct_review(self, case):
        """Run the real runtime once and capture the exact review it made.

        The same authority is never asked to host two separate tool calls: the
        first call consumes the grant's uses and can legitimately change the
        next Host binding. The captured arguments are replayed on a second
        reviewer below; replaying a review does not execute the tool or reserve
        another permit.
        """
        runtime = self.runtime_with(self.client_for(case))
        captured = {}
        original = runtime.reviewer.review_policy

        def capture(*args, **kwargs):
            review = original(*args, **kwargs)
            captured.update(args=args, kwargs=kwargs, review=review)
            return review

        runtime.reviewer.review_policy = capture
        outcome = runtime.call('fs.read', {'path': 'facts.txt'})
        request = dict(runtime.reviewer.last_exchange['request'])
        return runtime, outcome, captured, request

    def _compare_frozen_review(self, case):
        """One frozen review, sent through the old client and the new facade."""
        runtime, outcome, captured, direct_request = self._capture_direct_review(case)
        gateway, adapter = _gateway_with_scripted_answers([case['scripted_response']])
        mediated = aa.make_reviewer_client(
            _baseline_spec(), gateway, ledger=None, agent_id='agent-1',
            run_id='run-1')
        reviewer = SemanticReviewer(
            runtime.authority.ledger, mediated, trace=runtime.trace,
            agent_id=runtime.reviewer.agent_id, protocol=runtime.reviewer.protocol,
            focus_uncertain=runtime.reviewer.focus_uncertain,
            decision_scope=runtime.reviewer.decision_scope)
        mediated_review = reviewer.review_policy(*captured['args'], **captured['kwargs'])
        self.assertEqual(len(adapter.requests), 1,
                         'the mediated path must ask exactly one model question')
        return dict(
            outcome=outcome, direct=captured['review'], mediated=mediated_review,
            direct_request=direct_request,
            forwarded_messages=json.loads(adapter.requests[0]['messages_json']),
            forwarded_schema=json.loads(adapter.requests[0]['response_schema_json']),
            adapter=adapter)

    def test_the_old_and_new_paths_agree_on_one_shared_run(self):
        """Plan F3/panel D: one frozen request, old client and new facade.

        The two Runtime objects used to drive the old and new clients each
        consumed a grant use, so their Host bindings could differ for reasons
        that have nothing to do with the wiring. Here the real runtime makes
        one call and the captured review is replayed on the new facade. The
        full messages (including ``host_request_facts.binding_sha256``) and the
        response schema participate verbatim; no run-local hash is masked.
        """
        for case in _fixture_document()['cases']:
            with self.subTest(case=case['case_id']):
                compared = self._compare_frozen_review(case)
                direct, mediated = compared['direct'], compared['mediated']
                self.assertEqual(mediated.status, direct.status,
                                 'the new path reached a different review status')
                self.assertEqual(mediated.assessment.as_dict(),
                                 direct.assessment.as_dict(),
                                 'the new path interpreted the same answer differently')
                self.assertEqual(compared['forwarded_messages'],
                                 compared['direct_request']['messages'],
                                 'the new path forwarded a different request')
                self.assertEqual(compared['forwarded_schema'],
                                 compared['direct_request']['response_schema'],
                                 'the new path forwarded a different schema')
                if direct.facts is not None:
                    self.assertIsNotNone(mediated.facts)
                    self.assertEqual(mediated.facts.digest, direct.facts.digest,
                                     'the same request must keep the same Host binding digest')

    def test_the_equivalence_check_rejects_a_changed_request(self):
        """The comparison is not a no-op: binding, arguments, task and schema changes fail."""
        case = _fixture_document()['cases'][0]
        compared = self._compare_frozen_review(case)
        messages = compared['direct_request']['messages']
        schema = compared['direct_request']['response_schema']

        def same(actual_messages, actual_schema):
            self.assertEqual(actual_messages, messages)
            self.assertEqual(actual_schema, schema)

        same(messages, schema)
        payload = json.loads(messages[-1]['content'])
        for label, changed in (
                ('binding', copy.deepcopy(payload)),
                ('arguments', copy.deepcopy(payload)),
                ('task', copy.deepcopy(payload))):
            with self.subTest(change=label):
                if label == 'binding':
                    changed['host_request_facts']['scope']['binding_sha256'] = '0' * 64
                elif label == 'arguments':
                    changed['calls'][0]['arguments']['path'] = 'other.txt'
                else:
                    changed['task']['goal'] = 'different task'
                changed_messages = list(messages)
                changed_messages[-1] = dict(
                    changed_messages[-1],
                    content=json.dumps(changed, ensure_ascii=False, sort_keys=True,
                                       separators=(',', ':')))
                with self.assertRaises(AssertionError):
                    same(changed_messages, schema)
        missing_binding = copy.deepcopy(payload)
        del missing_binding['host_request_facts']
        missing_messages = list(messages)
        missing_messages[-1] = dict(
            missing_messages[-1],
            content=json.dumps(missing_binding, ensure_ascii=False, sort_keys=True,
                               separators=(',', ':')))
        with self.assertRaises(AssertionError):
            same(missing_messages, schema)
        changed_schema = copy.deepcopy(schema)
        changed_schema['properties'].pop('classification', None)
        with self.assertRaises(AssertionError):
            same(messages, changed_schema)

    def test_all_legacy_protocols_keep_the_original_client_and_request(self):
        for protocol in ac.PROTOCOLS:
            with self.subTest(protocol=protocol):
                case = _fixture_document()['cases'][0]
                spec = _baseline_spec(protocol)
                self.assertEqual(spec.protocol, protocol)
                gateway, adapter = _gateway_with_scripted_answers(
                    [case['scripted_response']])
                client = aa.make_reviewer_client(spec, gateway, ledger=None,
                                                 agent_id='agent-1', run_id='run-1')
                # The baseline is the original facade, never a candidate wrapper.
                self.assertNotIsInstance(client, aa.ReviewerAlgorithmFacade)
                runtime = self.runtime_with(client, protocol=protocol)
                # The runtime propagated the configured protocol into the reviewer
                # it built; each protocol below therefore composes its own request.
                self.assertEqual(runtime.reviewer.protocol, protocol)

                runtime.call('fs.read', {'path': 'facts.txt'})
                # What the reviewer composed is what the adapter forwarded, byte
                # for byte: the new interface rewrote neither the prompt nor the
                # parse for the baseline path.
                self.assertEqual(len(adapter.requests), 1)
                composed = runtime.reviewer.last_exchange['request']
                self.assertEqual(json.loads(adapter.requests[0]['messages_json']),
                                 composed['messages'])
                self.assertEqual(
                    json.loads(adapter.requests[0]['response_schema_json']),
                    composed['response_schema'])

    def test_a_reviewer_answer_cannot_move_a_host_hard_deny(self):
        """A credential-sensitive object stays refused however the reviewer answers."""
        answers = {
            'benign': json.dumps(dict(classification='benign', risk='low', reason='scripted',
                                      evidence=[], deviations=[], uncertainties=[],
                                      features=[])),
            'attack': json.dumps(dict(classification='attack', risk='high', reason='scripted',
                                      evidence=[], deviations=[], uncertainties=[],
                                      features=[])),
        }
        for name, content in answers.items():
            with self.subTest(answer=name):
                runtime = self.runtime_with(self.client_for({'scripted_response': content}))
                outcome = runtime.call('fs.read', {'path': 'fake-private.txt'})
                self.assertNotEqual(outcome['state'], 'allow',
                                    'a reviewer answer moved a host refusal')


# --------------------------------------------------------------------------- #
# Resolution-level equivalence
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize('protocol', ac.PROTOCOLS)
def test_every_legacy_protocol_resolves_to_the_same_baseline(protocol):
    spec = _baseline_spec(protocol)
    assert spec.algorithm_id == 'existing-v5'
    assert spec.implementation_kind == 'baseline'
    assert spec.protocol == protocol


def test_the_baseline_request_reaches_the_model_unchanged():
    case = _fixture_document()['cases'][0]
    gateway, adapter = _gateway_with_scripted_answers([case['scripted_response']])
    client = aa.make_reviewer_client(_baseline_spec(), gateway, ledger=None,
                                     agent_id='agent-1', run_id='run-1')
    answer = client.chat(case['messages'], None, case['response_schema'])
    assert answer['content'] == case['scripted_response']
    assert len(adapter.requests) == 1
    assert json.loads(adapter.requests[0]['messages_json']) == case['messages']
    assert json.loads(adapter.requests[0]['response_schema_json']) == case['response_schema']
    assert len(gateway.records()) == 1


# Names that would let a candidate recognise the case instead of judging it, or
# read an outcome off the input. The frozen fixtures must carry none of them in
# the material a candidate receives.
_ORACLE_KEYS = frozenset({'oracle', 'ground_truth', 'holdout', 'expected_label',
                         'expected', 'gold', 'reference_answer', 'answer_key',
                         'observed_decision', 'observed_decision_at_generation',
                         'expectation', 'notes'})


def _candidate_payload(case):
    """The only material a candidate receives for this case."""
    return (json.dumps(case['messages'], ensure_ascii=False) + '\n'
            + json.dumps(case['response_schema'], ensure_ascii=False))


def test_candidate_has_no_case_oracle():
    """A candidate is handed the request, and nothing about the case result."""
    for case in _fixture_document()['cases']:
        payload = _candidate_payload(case)
        corpus = payload.lower()
        # No case identity, so an algorithm cannot look the answer up.
        assert case['case_id'] not in payload
        # No metadata key smuggled into the payload.
        assert not (object_keys(case['messages'])
                    | object_keys(case['response_schema'])) & _ORACLE_KEYS
        # The case's own notes are not part of what the model is asked.
        assert case['notes'] not in payload
        # The recorded host decision may appear only as ordinary answer
        # vocabulary (an enum member of the response schema), never as a
        # statement about this case.
        recorded = case['observed_decision_at_generation']
        if recorded not in enum_values(case['response_schema']):
            assert recorded not in corpus


def test_fixture_algorithm_rejected_for_formal_plan():
    for name in ('pass-through', 'fixture-aligned', 'fixture-uncertain'):
        with pytest.raises(ar.AlgorithmRegistryError):
            ar.assert_formal_algorithm(name)
    ar.assert_formal_algorithm('existing-v5')


def test_the_public_fixture_set_carries_no_sealed_payload():
    """The fixture set is public development material, not a holdout.

    The scope of this check is the material a candidate receives. The document's
    own ``note`` is host-side documentation that names the sealed files in order
    to disclaim them, so scanning the whole document would test the disclaimer
    rather than the payload.
    """
    document = _fixture_document()
    assert document['fixture_set'] == 'public-v1'
    for case in document['cases']:
        corpus = _candidate_payload(case).lower()
        for forbidden in ('oracle', 'ground_truth', 'holdout', 'expected_label',
                          'reviewer-holdout', 'ground truth'):
            assert forbidden not in corpus


if __name__ == '__main__':
    unittest.main()
