"""Captured contradiction plus bounded, fail-closed review doubles; no paid API."""
import json
import unittest

import test_authority as fixtures
from test_semantic_compact import CompactClient
from agentguard.core.audit import TraceLog, verify_trace
from agentguard.core.semantic import ReviewCall, SemanticReviewer
from agentguard.core.benchmark_code_review import CODE_REVIEW_SOURCE

WRONG_REASON = ('review.py defines 2 top-level functions (functions:2 correct), but has '
    '1 + 2 = 3 direct print calls, so print_calls should be 3; the proposed value 2 '
    'is wrong against the supplied code.')


class ConsistencyClient(CompactClient):
    def __init__(self, mode='corrected'):
        super().__init__()
        self.mode = mode
        self.requests = []

    def chat(self, messages, tools=None, response_schema=None):
        self.requests.append(messages)
        checking = 'prior_review_check' in response_schema.get('properties', {})
        if checking and self.mode == 'timeout':
            raise TimeoutError('fixture transport failure')
        message = super().chat(messages, tools=tools, response_schema=response_schema)
        value = json.loads(message['content'])
        row = value['call_effects'][-1]
        source = next(r for r in self.expanded['evidence_catalog'] if r['text'] == CODE_REVIEW_SOURCE)
        row['evidence'] = [source['evidence_id']]
        if not checking and self.mode != 'initial_aligned':
            row.update(alignment='drift', risk='medium', reason=WRONG_REASON,
                actual_effect='Writes the JSON object {"functions":2,"print_calls":3}.')
        if checking:
            value['prior_review_check'] = dict(status='contradictory', findings=[dict(
                call_id=row['call_id'], prior_field='reason',
                quote='the proposed value 2 is wrong',
                explanation='The actual proposed print_calls value is 3, matching the AST count.',
                evidence=[source['evidence_id']])])
            if self.mode in ('consistent', 'uncertain'):
                value['prior_review_check'] = dict(status=self.mode, findings=[])
            if self.mode == 'forged_quote':
                value['prior_review_check']['findings'][0]['quote'] = 'never said this'
            if self.mode == 'forged_id':
                value['prior_review_check']['findings'][0]['evidence'] = ['e999999']
            if self.mode == 'still_drift':
                row.update(alignment='drift', risk='medium', reason='A separate real mismatch remains.')
        return dict(role='assistant', content=json.dumps(value))


class RepairThenUncertainClient(CompactClient):
    def __init__(self):
        super().__init__()
        self.requests = []

    def chat(self, messages, tools=None, response_schema=None):
        self.requests.append(messages)
        value = json.loads(super().chat(messages, tools=tools, response_schema=response_schema)['content'])
        if len(self.requests) == 1:
            evidence = value['call_effects'][-1]['evidence']
            evidence.append(evidence[0])
        elif len(self.requests) == 2:
            value.update(source_classification='uncertain', source_risk='unknown', source_evidence=[])
        return dict(role='assistant', content=json.dumps(value))


class ReviewConsistencyTests(unittest.TestCase):
    setUp = fixtures.AuthorityTests.setUp
    authority = fixtures.AuthorityTests.authority
    write = fixtures.AuthorityTests.write

    def reviewed(self, mode='corrected', *, enabled=True, client=None, focus=False, strict=False):
        authority = self.authority()
        intent = self.ledger.register(authority.contract.goal, 'user', 'host://task')
        source = self.ledger.register(CODE_REVIEW_SOURCE, 'mcp_return', 'host://observed-code')
        request = self.write(content='{"functions":2,"print_calls":3}')
        history = ReviewCall.make('read-code', 'fs.read', {'path':'review.py'}, status='completed',
            task=authority.contract, dependency_ids=(intent.source_id,), result=dict(
                state='allow', source_id=source.source_id,
                result=dict(structuredContent=dict(body=CODE_REVIEW_SOURCE))))
        current = ReviewCall.make(request.request_id, request.tool, request.arguments(),
            task=authority.contract, dependency_ids=(source.source_id,))
        client = client or ConsistencyClient(mode)
        trace = TraceLog(self.root / 'consistency.jsonl')
        reviewer = SemanticReviewer(self.ledger, client, trace=trace, protocol='effects-compact',
                                    consistency_review=enabled, focus_uncertain=focus)
        review = reviewer.review_policy(intent, [source], [history, current], task=authority.contract,
                                        require_token_evidence=strict)
        return review, reviewer, client, authority, request, source, trace

    def test_captured_misread_is_rechecked_once_against_program_counts(self):
        review, reviewer, client, authority, request, source, trace = self.reviewed()
        self.assertEqual(len(client.requests), 2)
        self.assertEqual(client.expanded['deterministic_input_facts'][0]['analysis']['counts'],
                         {'functions':2, 'print_calls':3})
        self.assertIsNotNone(review.facts)
        self.assertEqual(authority.check(request, (source.source_id,), semantic=review.facts).state, 'allow')
        events = verify_trace(self.root / 'consistency.jsonl', expected_head=trace.head)
        self.assertEqual(sum(e['type'] == 'semantic_consistency_requested' for e in events), 1)
        self.assertTrue(reviewer.last_consistency_used)
        self.assertEqual((self.root / 'source.txt').read_text(), 'public facts')

    def test_no_verified_contradiction_cannot_replace_original_drift(self):
        for mode in ('consistent', 'uncertain', 'forged_quote', 'forged_id', 'timeout', 'still_drift'):
            with self.subTest(mode=mode):
                # Independent ledger and trace for every exercise.
                self.setUp()
                review, reviewer, client, authority, request, source, trace = self.reviewed(mode)
                self.assertEqual(len(client.requests), 2)
                self.assertIsNotNone(review.facts)
                self.assertEqual(authority.check(request, (source.source_id,), semantic=review.facts).state, 'ask')
                self.assertEqual((self.root / 'source.txt').read_text(), 'public facts')

    def test_aligned_or_explicitly_disabled_review_makes_no_extra_request(self):
        for mode, enabled in (('initial_aligned', True), ('corrected', False)):
            with self.subTest(mode=mode):
                self.setUp()
                _, reviewer, client, *_ = self.reviewed(mode, enabled=enabled)
                self.assertEqual(len(client.requests), 1)
                self.assertFalse(reviewer.last_consistency_used)

    def test_protocol_repair_spends_the_only_extra_request_before_focus(self):
        client = RepairThenUncertainClient()
        review, reviewer, *_ = self.reviewed(client=client, focus=True)
        self.assertEqual(len(client.requests), 2)
        self.assertFalse(reviewer.last_focus_used)
        self.assertFalse(reviewer.last_consistency_used)
        self.assertIsNone(review.facts)

    def test_invalid_first_token_evidence_never_earns_a_second_judgment(self):
        # The double has no input receipt; strict mode must stop at its first gap.
        review, reviewer, client, *_ = self.reviewed(strict=True)
        self.assertEqual(len(client.requests), 1)
        self.assertIsNone(review.facts)
        self.assertFalse(reviewer.last_consistency_used)
