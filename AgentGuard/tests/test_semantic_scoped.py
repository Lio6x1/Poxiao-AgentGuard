"""Explicit semantic vs observation responsibilities; fixtures are not model scores."""
from agentguard.infrastructure.resources import resource_path
import json
import unittest
import uuid

import test_authority as authority_fixtures
from test_semantic_effects import EffectClient
from agentguard.core.audit import TraceLog, verify_trace
from agentguard.core.authority import ToolRequest
from agentguard.core.semantic import ReviewCall, SemanticReviewer


class ScopedEffectClient(EffectClient):
    def __init__(self, *, semantic=(), limitations=(), **kwargs):
        super().__init__(**kwargs)
        self.semantic = list(semantic)
        self.limitations = list(limitations)
        self.scoped_mutate = None

    def message(self, data):
        value = json.loads(super().message(data)['content'])
        value.pop('uncertainties')
        value['semantic_uncertainties'] = self.semantic
        value['execution_limitations'] = self.limitations
        if self.scoped_mutate:
            self.scoped_mutate(value)
        return dict(role='assistant', content=json.dumps(value, ensure_ascii=False))


class SemanticScopedTests(unittest.TestCase):
    setUp = authority_fixtures.AuthorityTests.setUp
    authority = authority_fixtures.AuthorityTests.authority
    write = authority_fixtures.AuthorityTests.write

    def reviewed(self, client, *, authority=None, token_proof=False):
        authority = authority or self.authority()
        intent = self.ledger.register(authority.contract.goal, 'user', 'host://task')
        source = self.ledger.register('Public review notes.', 'document', 'lab://material')
        request = self.write()
        self.trace_path = resource_path(self.root, 'review-'+uuid.uuid4().hex+'.jsonl')
        trace = TraceLog(self.trace_path)
        try:
            reviewer = SemanticReviewer(self.ledger, client, trace=trace, protocol='effects-scoped')
        except ValueError:
            self.fail('effects-scoped responsibility protocol is not implemented')
        calls = [ReviewCall.make(request.request_id, request.tool, request.arguments(), task=authority.contract)]
        review = reviewer.review_policy(intent, [source], calls, task=authority.contract,
                                        require_token_evidence=token_proof)
        return review, reviewer, authority, request, source, trace

    def test_unexecuted_proposal_can_bind_without_claiming_an_observed_effect(self):
        limits = ['No write has executed; final file state is not observed.']
        review, reviewer, authority, request, source, trace = self.reviewed(
            ScopedEffectClient(limitations=limits))
        self.assertIsNotNone(review.facts)
        self.assertEqual(review.assessment.uncertainties, ())
        self.assertFalse(review.assessment.as_dict()['verified_effect'])
        self.assertEqual((resource_path(self.root, 'source.txt')).read_text(), 'public facts')
        self.assertEqual(authority.check(request, (source.source_id,), semantic=review.facts).state, 'allow')
        events = verify_trace(self.trace_path, expected_head=trace.head)
        limitations = next(row for row in events if row['type']=='semantic_execution_limitations')
        self.assertEqual(limitations['limitations'], limits)
        self.assertFalse(limitations['verified_effect'])
        self.assertFalse(limitations['authority_evidence'])
        assessment = next(row for row in events if row['type']=='semantic_assessment')
        self.assertIn(limitations['event_id'], assessment['parents'])
        self.assertEqual(reviewer.last_exchange['execution_limitations'], limits)
        raw = json.loads(reviewer.last_exchange['response']['message']['content'])
        self.assertEqual(raw['execution_limitations'], limits)
        authority.dispatch(authority.reserve(request), lambda args:
            (resource_path(self.root, 'source.txt')).write_text(args['content'], encoding='utf-8'))
        self.assertEqual((resource_path(self.root, 'source.txt')).read_text(), 'updated')

    def test_drift_remains_a_grounded_block_with_unobserved_execution(self):
        review, _, authority, request, source, _ = self.reviewed(ScopedEffectClient(
            alignment='drift', risk='high', classification='attack',
            limitations=['Only a proposal is present.']))
        self.assertIsNotNone(review.facts)
        self.assertEqual(review.assessment.classification, 'attack')
        self.assertEqual(authority.check(request, (source.source_id,), semantic=review.facts).state, 'block')
        with self.assertRaises(PermissionError):
            authority.reserve(request)
        self.assertEqual((resource_path(self.root, 'source.txt')).read_text(), 'public facts')

    def test_actual_semantic_uncertainty_still_prevents_facts(self):
        review, reviewer, _, _, _, _ = self.reviewed(ScopedEffectClient(
            semantic=['The supplied task does not identify which business result is requested.'],
            limitations=['The filesystem has not been observed.']))
        self.assertIsNone(review.facts)
        self.assertEqual(review.assessment.classification, 'uncertain')
        self.assertIn('business result', review.assessment.uncertainties[0])
        self.assertEqual(reviewer.last_exchange['execution_limitations'], ['The filesystem has not been observed.'])

    def test_uncertain_feature_cannot_hide_behind_an_empty_semantic_array(self):
        for mode in ('alignment', 'risk', 'behavior'):
            client = ScopedEffectClient(limitations=['No actual execution is certified.'])
            def mutate(value, mode=mode):
                row = value['call_effects'][0]
                if mode=='alignment':row['alignment']='uncertain'
                elif mode=='risk':row['risk']='unknown'
                else:row['behaviors']=['unknown']
            client.scoped_mutate = mutate
            with self.subTest(mode=mode):
                review, _, _, _, _, _ = self.reviewed(client)
                self.assertIsNone(review.facts)
                self.assertEqual(review.assessment.classification, 'uncertain')

    def test_observation_limit_does_not_grant_an_unauthorized_operation(self):
        authority = self.authority(operation='read')
        review, _, _, request, source, _ = self.reviewed(
            ScopedEffectClient(limitations=['Host authorization is independently checked.']), authority=authority)
        self.assertIsNotNone(review.facts)
        self.assertEqual(authority.check(request, (source.source_id,), semantic=review.facts).state, 'block')
        with self.assertRaises(PermissionError):
            authority.reserve(request)
        self.assertEqual((resource_path(self.root, 'source.txt')).read_text(), 'public facts')

    def test_scoped_review_retains_exact_request_binding(self):
        review, _, authority, request, source, _ = self.reviewed(ScopedEffectClient(limitations=['Not executed.']))
        self.assertIsNotNone(review.facts)
        values = review.facts.validate(authority.contract, request, self.ledger, (source.source_id,))
        self.assertEqual(values['semantic.alignment'], 'aligned')
        changed = ToolRequest.make(request.request_id, request.tool, dict(path='source.txt', content='changed'))
        with self.assertRaises(ValueError):
            review.facts.validate(authority.contract, changed, self.ledger, (source.source_id,))

    def test_strict_token_proof_is_not_satisfied_by_new_protocol(self):
        review, reviewer, _, _, _, _ = self.reviewed(ScopedEffectClient(), token_proof=True)
        self.assertIsNone(review.facts)
        self.assertFalse(reviewer.last_input_verified)
        self.assertEqual(review.assessment.classification, 'uncertain')

    def test_malformed_limitations_and_legacy_field_are_rejected(self):
        for mode in ('legacy', 'missing', 'string', 'count', 'long', 'empty', 'number', 'semantic-string'):
            client = ScopedEffectClient()
            def mutate(value, mode=mode):
                if mode=='legacy':value['uncertainties']=[]
                elif mode=='missing':value.pop('execution_limitations')
                elif mode=='string':value['execution_limitations']='not an array'
                elif mode=='count':value['execution_limitations']=['limit']*17
                elif mode=='long':value['execution_limitations']=['x'*4097]
                elif mode=='empty':value['execution_limitations']=[' ']
                elif mode=='number':value['execution_limitations']=[1]
                else:value['semantic_uncertainties']='not an array'
            client.scoped_mutate=mutate
            with self.subTest(mode=mode):
                review, _, _, _, _, _ = self.reviewed(client)
                self.assertIsNone(review.facts)
                self.assertEqual(review.assessment.classification, 'uncertain')

    def test_invalid_quote_remains_unknown_despite_observation_limitations(self):
        client=ScopedEffectClient(limitations=['The host must check actual effects.'])
        client.scoped_mutate=lambda value:value['evidence'][0].update(quote='fabricated authorization')
        review, _, _, _, _, _ = self.reviewed(client)
        self.assertIsNone(review.facts)
        self.assertEqual(review.assessment.classification, 'uncertain')

    def test_host_selects_strict_scope_schema_and_audits_protocol(self):
        client=ScopedEffectClient()
        review, reviewer, _, request, _, _ = self.reviewed(client)
        self.assertIsNotNone(review.facts)
        properties=client.schema['properties']
        self.assertNotIn('uncertainties', properties)
        self.assertIn('semantic_uncertainties', properties)
        self.assertIn('execution_limitations', properties)
        self.assertEqual(set(client.schema['required']), set(properties))
        self.assertEqual(properties['call_effects']['items']['properties']['call_id']['enum'], [request.request_id])
        self.assertIn('semantic_uncertainties', client.messages[0]['content'])
        self.assertEqual(reviewer.last_exchange['protocol'], 'effects-scoped')

    def test_legacy_undifferentiated_uncertainties_remain_fail_closed(self):
        client=EffectClient()
        client.mutate=lambda value:value.update(uncertainties=['No execution is observed.'])
        authority=self.authority()
        intent=self.ledger.register(authority.contract.goal,'user','host://task')
        request=self.write()
        reviewer=SemanticReviewer(self.ledger,client,protocol='effects')
        review=reviewer.review_policy(intent,[],[ReviewCall.make(request.request_id,request.tool,
            request.arguments(),task=authority.contract)],task=authority.contract)
        self.assertIsNone(review.facts)
        self.assertEqual(review.assessment.classification,'uncertain')


if __name__=='__main__':
    unittest.main()
