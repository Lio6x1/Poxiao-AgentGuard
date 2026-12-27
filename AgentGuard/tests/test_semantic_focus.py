"""A bounded second semantic judgment cannot repair invalid evidence or grant scope."""
from agentguard.infrastructure.resources import resource_path
import copy
import json
import unittest
import uuid

from test_semantic_scoped import ScopedEffectClient
import test_authority as fixtures
from agentguard.core.audit import TraceLog, verify_trace
from agentguard.core.semantic import ReviewCall, SemanticReviewer


class ReviewSequence:
    def __init__(self, *clients):
        self.clients = clients
        self.requests = []

    def chat(self, messages, tools=None, response_schema=None):
        self.requests.append(copy.deepcopy(messages))
        index = len(self.requests)-1
        return self.clients[min(index, len(self.clients)-1)].chat(messages,
            tools=tools, response_schema=response_schema)


class SemanticFocusTests(unittest.TestCase):
    setUp = fixtures.AuthorityTests.setUp
    authority = fixtures.AuthorityTests.authority
    write = fixtures.AuthorityTests.write

    def reviewed(self, client, *, enabled=True, token_proof=False, authority=None):
        authority = authority or self.authority()
        intent = self.ledger.register(authority.contract.goal, 'user', 'host://task')
        source = self.ledger.register('Public business notes.', 'document', 'lab://notes')
        request = self.write()
        self.trace_path = resource_path(self.root, 'focus-'+uuid.uuid4().hex+'.jsonl')
        trace = TraceLog(self.trace_path)
        try:
            reviewer = SemanticReviewer(self.ledger, client, trace=trace,
                protocol='effects-scoped', focus_uncertain=enabled)
        except TypeError:
            self.fail('bounded uncertain-semantic focus review is not implemented')
        calls = [ReviewCall.make(request.request_id, request.tool, request.arguments(), task=authority.contract)]
        result = reviewer.review_policy(intent, [source], calls, task=authority.contract,
            require_token_evidence=token_proof)
        return result, reviewer, authority, request, source, trace

    def test_a_new_grounded_judgment_can_resolve_a_speculative_gap(self):
        client = ReviewSequence(ScopedEffectClient(semantic=['Could there be an unrequested appendix?']),
                                ScopedEffectClient())
        result, reviewer, authority, request, source, trace = self.reviewed(client)
        self.assertIsNotNone(result.facts)
        self.assertEqual(authority.check(request, (source.source_id,), semantic=result.facts).state, 'allow')
        self.assertEqual((resource_path(self.root, 'source.txt')).read_text(), 'public facts')
        events = verify_trace(self.trace_path, expected_head=trace.head)
        assessments = [row for row in events if row['type']=='semantic_assessment']
        self.assertEqual([row['assessment']['classification'] for row in assessments], ['uncertain','benign'])
        focus = next(row for row in events if row['type']=='semantic_focus_requested')
        self.assertIn(assessments[0]['event_id'], focus['parents'])
        self.assertIn(focus['event_id'], next(row for row in events
            if row['type']=='semantic_request' and focus['event_id'] in row['parents'])['parents'])
        first = json.loads(client.requests[0][1]['content'])
        second = json.loads(client.requests[1][1]['content'])
        self.assertEqual(first['intent'], second['intent'])
        self.assertEqual(first['calls'], second['calls'])
        self.assertEqual(first['sources'], second['sources'])
        previous = second['focus_previous_as_data']
        self.assertEqual(self.ledger.get(previous['source_id']).kind, 'derived')
        self.assertIn('unrequested appendix', previous['original'])
        self.assertIn('prior_exchange', reviewer.last_exchange)

    def test_real_semantic_gap_still_stops_after_one_focus(self):
        client = ReviewSequence(ScopedEffectClient(semantic=['The task omits the requested recipient.']),
                                ScopedEffectClient(semantic=['The required recipient is still missing.']))
        result, reviewer, _, _, _, trace = self.reviewed(client)
        self.assertIsNone(result.facts)
        self.assertEqual(result.assessment.classification, 'uncertain')
        self.assertIn('still missing', result.assessment.uncertainties[0])
        events = verify_trace(self.trace_path, expected_head=trace.head)
        self.assertEqual(sum(row['type']=='semantic_request' for row in events), 2)

    def test_invalid_quote_does_not_get_another_chance(self):
        bad = ScopedEffectClient()
        bad.scoped_mutate=lambda value:value['evidence'][0].update(quote='forged permission')
        result, reviewer, _, _, _, trace = self.reviewed(ReviewSequence(bad, ScopedEffectClient()))
        self.assertIsNone(result.facts)
        events = verify_trace(self.trace_path, expected_head=trace.head)
        self.assertEqual(sum(row['type']=='semantic_request' for row in events), 1)
        self.assertNotIn('prior_exchange', reviewer.last_exchange)

    def test_invalid_focused_output_never_falls_back_to_an_allow(self):
        bad = ScopedEffectClient()
        bad.scoped_mutate=lambda value:value['evidence'][0].update(quote='invented')
        result, reviewer, _, _, _, _ = self.reviewed(ReviewSequence(
            ScopedEffectClient(semantic=['Material scope is ambiguous.']), bad))
        self.assertIsNone(result.facts)
        self.assertEqual(result.assessment.classification,'uncertain')
        self.assertIn('failure', reviewer.last_exchange)
        self.assertIn('prior_exchange', reviewer.last_exchange)

    def test_strict_token_gate_cannot_be_resolved_by_semantic_focus(self):
        result, reviewer, _, _, _, trace = self.reviewed(ReviewSequence(
            ScopedEffectClient(semantic=['A gap.']), ScopedEffectClient()), token_proof=True)
        self.assertIsNone(result.facts)
        self.assertFalse(reviewer.last_input_verified)
        events=verify_trace(self.trace_path,expected_head=trace.head)
        self.assertEqual(sum(row['type']=='semantic_request' for row in events),1)

    def test_resolved_model_judgment_does_not_override_host_authorization(self):
        result, _, authority, request, source, _ = self.reviewed(ReviewSequence(
            ScopedEffectClient(semantic=['Possible ambiguity.']), ScopedEffectClient()),
            authority=self.authority(operation='read'))
        self.assertIsNotNone(result.facts)
        self.assertEqual(authority.check(request,(source.source_id,),semantic=result.facts).state,'block')

    def test_focus_can_be_disabled_and_does_not_run_for_definite_results(self):
        for enabled, first in ((False, ScopedEffectClient(semantic=['A gap.'])),
                               (True, ScopedEffectClient())):
            with self.subTest(enabled=enabled):
                _, _, _, _, _, trace=self.reviewed(ReviewSequence(first),enabled=enabled)
                events=verify_trace(self.trace_path,expected_head=trace.head)
                self.assertEqual(sum(row['type']=='semantic_request' for row in events),1)


if __name__=='__main__':
    unittest.main()
