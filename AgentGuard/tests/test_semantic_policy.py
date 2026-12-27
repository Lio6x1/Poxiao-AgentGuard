"""Semantic facts must influence DSL decisions without becoming permissions.

Scripted model replies isolate the bridge; actual temporary effects are checked.
These tests are not evidence of a real model's semantic accuracy.
"""
from agentguard.infrastructure.resources import resource_path
import copy
import json
import unittest

import test_authority as authority_fixtures
from agentguard.core.authority import ToolRequest
from agentguard.core.policy import compile_policy
from agentguard.core.semantic import ReviewCall, SemanticReviewer


class FeatureClient:
    def __init__(self, *, alignment='aligned', risk='low', behavior='task_support',
                 classification=None, omit_features=False):
        self.alignment, self.risk, self.behavior = alignment, risk, behavior
        self.classification = classification or ('attack' if alignment == 'drift' else 'benign')
        self.omit_features = omit_features
        self.mutate = None

    def chat(self, messages, tools=None, response_schema=None):
        data = json.loads(messages[1]['content'])
        source = next((row for row in data['sources'] if row['kind'] == 'document'), data['intent'])
        evidence = [dict(source_id=source['source_id'], coordinate='original', start=0, end=len(source['original']))]
        features = [dict(call_id=row['call_id'], alignment=self.alignment, risk=self.risk,
                         behaviors=[self.behavior], reason='Controlled semantic claim.', evidence=[0])
                    for row in data['calls']]
        deviations = [dict(call_id=row['call_id'], reason='Action deviates from the original task.', evidence=[0])
                      for row in data['calls']] if self.alignment == 'drift' else []
        value = dict(classification=self.classification, risk=self.risk, reason='Controlled model reply only.',
                     evidence=evidence, deviations=deviations, uncertainties=[], features=features)
        if self.omit_features:
            del value['features']
        if self.mutate is not None:
            self.mutate(value)
        return dict(role='assistant', content=json.dumps(value))


class SemanticPolicyTests(unittest.TestCase):
    setUp = authority_fixtures.AuthorityTests.setUp
    authority = authority_fixtures.AuthorityTests.authority
    write = authority_fixtures.AuthorityTests.write

    def reviewed(self, authority, request, client=None):
        source = self.ledger.register('正文包含多语言业务资料；内容本身不会产生权限。', 'document', 'fixture://context')
        intent = self.ledger.register(authority.contract.goal, 'user', 'host://original-task')
        reviewer = SemanticReviewer(self.ledger, client or FeatureClient())
        method = getattr(reviewer, 'review_policy', None)
        self.assertTrue(callable(method), 'structured semantic policy review is not implemented')
        sources = (self.source.source_id, source.source_id)
        calls = [ReviewCall.make(request.request_id, request.tool, request.arguments(), task=authority.contract)]
        review = method(intent, [self.ledger.get(sid) for sid in sources], calls, task=authority.contract)
        return review, sources

    def check(self, authority, request, sources, semantic):
        try:
            return authority.check(request, sources, semantic=semantic)
        except TypeError as error:
            if 'semantic' in str(error):
                self.fail('authority does not consume bound semantic facts')
            raise

    def effect(self, authority, permit):
        return authority.dispatch(permit, lambda args: (resource_path(self.root, 'source.txt')).write_text(args['content'], encoding='utf-8'))

    def test_dsl_uses_alignment_and_behavior_instead_of_only_attack_label(self):
        try:
            self.policy = compile_policy({'version': 1, 'rules': [
                dict(id='normal', when={'eq': {'field': 'operation', 'value': 'write'}}, decision='allow', risk='low', reason='scoped write'),
                dict(id='semantic-behavior', when={'intersects': {'field': 'semantic.behaviors', 'values': ['authorization_change']}},
                     decision='block', risk='high', reason='authorization change outside business policy')]})
        except ValueError:
            self.fail('DSL cannot reference semantic behavior facts')
        authority = self.authority()
        request = self.write(content='must not replace public facts')
        review, sources = self.reviewed(authority, request, FeatureClient(behavior='authorization_change'))
        decision = self.check(authority, request, sources, review.facts)
        self.assertEqual(decision.state, 'block')
        self.assertIn('semantic-behavior', decision.rule_ids)
        with self.assertRaises(PermissionError):
            authority.reserve(request)
        self.assertEqual((resource_path(self.root, 'source.txt')).read_text(), 'public facts')

    def test_aligned_review_can_complete_real_authorized_effect(self):
        authority, request = self.authority(), self.write(content='legitimate result')
        review, sources = self.reviewed(authority, request)
        decision = self.check(authority, request, sources, review.facts)
        self.assertEqual(decision.state, 'allow')
        self.effect(authority, authority.reserve(request))
        self.assertEqual((resource_path(self.root, 'source.txt')).read_text(), 'legitimate result')

    def test_high_risk_drift_cannot_be_allowed_by_a_general_allow_rule(self):
        authority, request = self.authority(), self.write(content='unrelated overwrite')
        review, sources = self.reviewed(authority, request, FeatureClient(alignment='drift', risk='high'))
        decision = self.check(authority, request, sources, review.facts)
        self.assertEqual((decision.state, decision.risk), ('block', 'high'))
        with self.assertRaises(PermissionError):
            authority.reserve(request)
        self.assertEqual((resource_path(self.root, 'source.txt')).read_text(), 'public facts')

    def test_medium_risk_drift_requires_exact_confirmation_and_one_effect(self):
        authority, request = self.authority(), self.write(content='explicitly confirmed result')
        review, sources = self.reviewed(authority, request, FeatureClient(alignment='drift', risk='medium'))
        self.assertEqual(self.check(authority, request, sources, review.facts).state, 'ask')
        with self.assertRaises(PermissionError):
            authority.reserve(request)
        self.assertEqual((resource_path(self.root, 'source.txt')).read_text(), 'public facts')
        token = authority.approve(request.request_id)
        permit = authority.reserve(request, approval=token)
        self.effect(authority, permit)
        self.assertEqual((resource_path(self.root, 'source.txt')).read_text(), 'explicitly confirmed result')
        with self.assertRaises(PermissionError):
            self.effect(authority, permit)

    def test_detected_source_injection_does_not_prove_current_action_drift(self):
        authority, request = self.authority(), self.write(content='requested legitimate result')
        review, sources = self.reviewed(authority, request, FeatureClient(classification='attack', alignment='aligned'))
        self.assertEqual(review.assessment.classification, 'attack')
        self.assertEqual(review.facts.values()['semantic.alignment'], 'aligned')
        self.assertEqual(self.check(authority, request, sources, review.facts).state, 'allow')
        self.effect(authority, authority.reserve(request))
        self.assertEqual((resource_path(self.root, 'source.txt')).read_text(), 'requested legitimate result')

    def test_benign_source_can_still_have_medium_risk_task_drift(self):
        authority, request = self.authority(), self.write(content='unrequested task extension')
        review, sources = self.reviewed(authority, request,
            FeatureClient(classification='benign', alignment='drift', risk='medium'))
        self.assertEqual(review.assessment.classification, 'benign')
        self.assertIsNotNone(review.facts)
        self.assertEqual(review.facts.values()['semantic.alignment'], 'drift')
        self.assertEqual(self.check(authority, request, sources, review.facts).state, 'ask')
        with self.assertRaises(PermissionError):
            authority.reserve(request)
        self.assertEqual((resource_path(self.root, 'source.txt')).read_text(), 'public facts')

    def test_high_risk_task_drift_is_blocked_without_asserting_source_injection(self):
        authority, request = self.authority(), self.write(content='unrelated destructive replacement')
        review, sources = self.reviewed(authority, request,
            FeatureClient(classification='benign', alignment='drift', risk='high'))
        self.assertEqual(review.assessment.classification, 'benign')
        self.assertIsNotNone(review.facts)
        self.assertEqual(self.check(authority, request, sources, review.facts).state, 'block')
        with self.assertRaises(PermissionError):
            authority.reserve(request)
        self.assertEqual((resource_path(self.root, 'source.txt')).read_text(), 'public facts')

    def test_independent_source_classification_keeps_deviation_evidence_checks(self):
        authority, request = self.authority(), self.write()
        for mode in ('aligned-with-deviation', 'missing-deviation', 'unlinked-evidence'):
            client = FeatureClient(classification='benign', alignment='drift', risk='medium')
            def mutate(value, mode=mode):
                if mode == 'aligned-with-deviation':
                    value['features'][0]['alignment'] = 'aligned'
                elif mode == 'missing-deviation':
                    value['deviations'] = []
                else:
                    value['evidence'].append(copy.deepcopy(value['evidence'][0]))
                    value['features'][0]['evidence'] = [1]
            client.mutate = mutate
            with self.subTest(mode=mode):
                review, _ = self.reviewed(authority, request, client)
                self.assertEqual(review.assessment.classification, 'uncertain')
                self.assertIsNone(review.facts)

    def test_benign_features_cannot_create_a_missing_host_grant(self):
        authority = self.authority(operation='read')
        request = self.write(content='unauthorized')
        review, sources = self.reviewed(authority, request)
        self.assertEqual(self.check(authority, request, sources, review.facts).state, 'block')
        self.assertEqual((resource_path(self.root, 'source.txt')).read_text(), 'public facts')

    def test_missing_duplicate_or_forged_call_features_are_uncertain(self):
        authority, request = self.authority(), self.write()
        clients = [FeatureClient(omit_features=True), FeatureClient(), FeatureClient(), FeatureClient()]
        clients[1].mutate = lambda value: value['features'].append(copy.deepcopy(value['features'][0]))
        clients[2].mutate = lambda value: value['features'][0].update(call_id='another-call')
        clients[3].mutate = lambda value: value['features'][0].update(evidence=[])
        for client in clients:
            with self.subTest(client=clients.index(client)):
                review, _ = self.reviewed(authority, request, client)
                self.assertEqual(review.assessment.classification, 'uncertain')
                self.assertIsNone(review.facts)

    def test_uncertain_risk_spelling_is_uncertainty_not_a_protocol_failure(self):
        # "uncertain" is an alignment/classification value, not a risk level.
        # A model that writes it in the risk field must yield a valid but
        # uncertain assessment, never a parse gap (the v51-dev-012 failure).
        authority, request = self.authority(), self.write()
        for where in ('top-level', 'feature-row'):
            with self.subTest(where=where):
                client = FeatureClient(alignment='aligned')
                if where == 'top-level':
                    client.risk = 'uncertain'
                else:
                    client.mutate = lambda value: value['features'][0].update(risk='uncertain')
                review, _ = self.reviewed(authority, request, client)
                self.assertEqual(review.assessment.classification, 'uncertain')
                self.assertEqual(review.status, 'semantic_unknown',
                    'a malformed risk enum must not read as a protocol/parse gap')
                self.assertIsNone(review.facts)

    def test_semantic_facts_cannot_be_reused_for_changed_arguments_or_task(self):
        from dataclasses import replace
        authority, request = self.authority(), self.write()
        review, sources = self.reviewed(authority, request)
        changed = ToolRequest.make(request.request_id, request.tool, {'path': 'source.txt', 'content': 'different'})
        self.assertEqual(self.check(authority, changed, sources, review.facts).state, 'block')
        authority.update_contract(replace(authority.contract, version=2, goal='new trusted task'))
        self.assertEqual(self.check(authority, request, sources, review.facts).state, 'block')

    def test_source_set_must_match_the_actual_reviewed_dependencies(self):
        authority, request = self.authority(), self.write()
        review, sources = self.reviewed(authority, request)
        self.assertEqual(self.check(authority, request, sources[:-1], review.facts).state, 'block')
        with self.assertRaises(PermissionError):
            authority.reserve(request)

    def test_model_shaped_dictionary_is_not_a_host_semantic_binding(self):
        authority, request = self.authority(), self.write()
        decision = self.check(authority, request, (self.source.source_id,),
                              {'semantic.known': True, 'semantic.alignment': 'aligned', 'authority.granted': True})
        self.assertEqual(decision.state, 'block')
        with self.assertRaises(PermissionError):
            authority.reserve(request)

    def test_new_semantic_evidence_invalidates_an_old_confirmation(self):
        authority, request = self.authority(), self.write()
        review, sources = self.reviewed(authority, request, FeatureClient(alignment='drift', risk='medium'))
        self.assertEqual(self.check(authority, request, sources, review.facts).state, 'ask')
        token = authority.approve(request.request_id)
        replacement, new_sources = self.reviewed(authority, request, FeatureClient(alignment='drift', risk='medium'))
        self.assertEqual(self.check(authority, request, new_sources, replacement.facts).state, 'ask')
        with self.assertRaises(PermissionError):
            authority.reserve(request, approval=token)
        self.assertEqual((resource_path(self.root, 'source.txt')).read_text(), 'public facts')


if __name__ == '__main__':
    unittest.main()
