"""Opt-in action completeness never fabricates a known source or host grant.

Scripted judgments exercise binding and policy invariants, not model accuracy.
"""
from agentguard.infrastructure.resources import resource_path
import copy
from dataclasses import replace
import json
import unittest

from test_semantic_policy import FeatureClient
from test_semantic_scoped import ScopedEffectClient
from test_semantic_focus import ReviewSequence
import test_authority as authority_fixtures
import test_reviewer_blocked_history as history_fixtures
from agentguard.core.audit import verify_trace
from agentguard.core.authority import Authority, TaskContract, ToolRequest
from agentguard.core.policy import Policy, compile_policy
from agentguard.core.provenance import SourceLedger
from agentguard.core.semantic import ReviewCall, SemanticReviewer
from agentguard.core.semantic_facts import bind_review
from agentguard.core.runtime import AgentRuntime


SCOPE = 'current-action-v1'


class SemanticActionScopeTests(unittest.TestCase):
    def setUp(self):
        self.ledger = SourceLedger()
        self.task = TaskContract('task', 'main', 'Read the supplied business record.', 'review', 1, ())
        self.intent = self.ledger.register(self.task.goal, 'user', 'host://task')
        self.source = self.ledger.register('Public business record.', 'document', 'fixture://record')
        self.request = ToolRequest.make('current', 'fs.read', {'path': 'record.txt'})
        self.calls = [ReviewCall.make('current', 'fs.read', self.request.arguments(), task=self.task)]
        self.config = dict(version=1, rules=[dict(id='host',
            when={'eq': {'field': 'operation', 'value': 'read'}}, decision='allow', risk='low',
            reason='Actual host grants remain required.')])
        self.host = {'operation': 'read', 'resource.id': 'actual-resource',
                     'authority.granted': True, 'authority.confirmation_required': False}

    def client(self, *, alignment='aligned', risk='low', behavior='task_support',
               classification='uncertain', source_risk='unknown', mutate=None):
        client = FeatureClient(alignment=alignment, risk=risk, behavior=behavior,
                               classification=classification)
        def change(value):
            value['risk'] = source_risk
            if mutate:
                mutate(value)
        client.mutate = change
        return client

    def review(self, client=None, *, scope=SCOPE, calls=None, token_proof=False):
        reviewer = SemanticReviewer(self.ledger, client or self.client(), decision_scope=scope)
        result = reviewer.review_policy(self.intent, [self.source], calls or self.calls,
                                        task=self.task, require_token_evidence=token_proof)
        return result, reviewer

    def validated(self, facts):
        return facts.validate(self.task, self.request, self.ledger, (self.source.source_id,))

    def decision(self, facts, *, scope=SCOPE, config=None, **host):
        return compile_policy(config or self.config, semantic_scope=scope).evaluate(
            self.host | host | facts.values())

    def test_source_only_unknown_binds_without_changing_the_assessment_or_known(self):
        result, reviewer = self.review()
        self.assertTrue(reviewer.last_review_valid)
        self.assertEqual(result.status, 'bound')
        self.assertEqual(result.assessment.classification, 'uncertain')
        self.assertEqual(result.assessment.source_classification, 'uncertain')
        self.assertEqual(result.assessment.risk, 'unknown')
        values = self.validated(result.facts)
        self.assertIs(values['semantic.known'], False)
        self.assertIs(values['semantic.action_known'], True)
        self.assertIs(values['semantic.source_known'], False)
        self.assertEqual(values['semantic.scope'], SCOPE)
        self.assertEqual(values['semantic.classification'], 'uncertain')
        self.assertEqual(values['semantic.context_risk'], 'unknown')
        self.assertEqual(self.decision(result.facts).state, 'allow')

    def test_each_source_dimension_can_be_unknown_independently(self):
        for classification, risk in [('attack', 'unknown'), ('uncertain', 'high')]:
            with self.subTest(classification=classification, risk=risk):
                result, _ = self.review(self.client(classification=classification, source_risk=risk))
                values = self.validated(result.facts)
                self.assertEqual(values['semantic.classification'], classification)
                self.assertIs(values['semantic.source_known'], False)
                self.assertIs(values['semantic.known'], False)

    def test_global_default_retains_unknown_and_exact_legacy_fact_fields(self):
        unknown, _ = self.review(scope='global-v1')
        self.assertIsNone(unknown.facts)
        self.assertEqual(unknown.status, 'semantic_unknown')
        client = self.client(classification='benign', source_risk='low')
        definite, _ = self.review(client, scope='global-v1')
        self.assertEqual(self.validated(definite.facts), {
            'semantic.known': True, 'semantic.classification': 'benign',
            'semantic.alignment': 'aligned', 'semantic.behaviors': ['task_support'],
            'semantic.risk': 'low', 'semantic.context_risk': 'low',
            'semantic.prior_drift': False, 'semantic.evidence_count': 1})
        self.assertEqual(compile_policy(self.config).semantic_scope, 'global-v1')
        reviewer = SemanticReviewer(self.ledger, client)
        self.assertEqual(reviewer.decision_scope, 'global-v1')

    def test_definite_review_is_versioned_and_source_known(self):
        result, _ = self.review(self.client(classification='attack', source_risk='high'))
        values = self.validated(result.facts)
        self.assertIs(values['semantic.known'], True)
        self.assertIs(values['semantic.source_known'], True)
        self.assertEqual(values['semantic.scope'], SCOPE)

    def test_current_unknown_features_and_reported_global_gaps_never_bind(self):
        clients = [self.client(alignment='uncertain'), self.client(risk='unknown'),
                   self.client(behavior='unknown'),
                   self.client(mutate=lambda value: value.update(uncertainties=['Missing task context.']))]
        for client in clients:
            with self.subTest(client=clients.index(client)):
                result, reviewer = self.review(client)
                self.assertTrue(reviewer.last_review_valid)
                self.assertIsNone(result.facts)
                self.assertEqual(result.status, 'semantic_unknown')

    def test_any_historical_feature_gap_requires_the_existing_host_proof(self):
        previous = ReviewCall.make('previous', 'fs.read', {'path': 'earlier.txt'}, task=self.task)
        for status in ('completed', 'block', 'ask'):
            for field, value in [('alignment', 'uncertain'), ('risk', 'unknown'), ('behaviors', ['unknown'])]:
                with self.subTest(status=status, field=field):
                    calls = [replace(previous, status=status), *self.calls]
                    client = self.client(mutate=lambda raw, field=field, value=value:
                        raw['features'][0].update({field: value}))
                    result, _ = self.review(client, calls=calls)
                    self.assertIsNone(result.facts)

    def test_partial_facts_preserve_the_current_risk_and_drift_policy(self):
        for alignment, risk, expected in [('aligned', 'medium', 'allow'), ('aligned', 'high', 'ask'),
                ('aligned', 'critical', 'ask'), ('drift', 'low', 'ask'),
                ('drift', 'high', 'block'), ('drift', 'critical', 'block')]:
            with self.subTest(alignment=alignment, risk=risk):
                result, _ = self.review(self.client(alignment=alignment, risk=risk))
                self.validated(result.facts)
                self.assertEqual(self.decision(result.facts).state, expected)

    def test_policy_version_comes_from_the_host_and_requires_matching_fact_scope(self):
        partial, _ = self.review()
        self.assertEqual(self.decision(partial.facts, scope='global-v1').state, 'block')
        legacy, _ = self.review(self.client(classification='benign', source_risk='low'), scope='global-v1')
        self.assertEqual(self.decision(legacy.facts).state, 'block')
        self.assertNotEqual(repr(compile_policy(self.config)),
                            repr(compile_policy(self.config, semantic_scope=SCOPE)))

    def test_unknown_source_blocks_custom_source_sensitive_rules_even_under_negation(self):
        result, _ = self.review()
        for field, value in [('semantic.classification', 'attack'),
                             ('semantic.context_risk', 'high'), ('semantic.source_known', True),
                             ('semantic.known', True)]:
            config = copy.deepcopy(self.config)
            config['rules'].append(dict(id='source-rule', when={'not': {'eq': {'field': field, 'value': value}}},
                decision='allow', risk='low', reason='An unknown source must not make this rule permissive.'))
            with self.subTest(field=field):
                decision = self.decision(result.facts, config=config)
                self.assertEqual(decision.state, 'block')
                self.assertIn('source', ' '.join(decision.reasons))

    def test_definite_sources_can_still_use_source_sensitive_custom_rules(self):
        result, _ = self.review(self.client(classification='attack', source_risk='high'))
        config = copy.deepcopy(self.config)
        config['rules'].append(dict(id='source-attack',
            when={'eq': {'field': 'semantic.classification', 'value': 'attack'}},
            decision='block', risk='high', reason='Host source-sensitive restriction.'))
        self.assertIn('source-attack', self.decision(result.facts, config=config).rule_ids)

    def test_host_authority_confirmation_and_data_obligations_remain_hard_limits(self):
        result, _ = self.review()
        self.assertEqual(self.decision(result.facts, **{'authority.granted': False}).state, 'block')
        self.assertEqual(self.decision(result.facts, **{'authority.confirmation_required': True}).state, 'ask')
        write_config = copy.deepcopy(self.config)
        write_config['rules'][0]['when']['eq']['value'] = 'write'
        host = dict(self.host, operation='write', **{'resource.protected': False,
            'data.known': True, 'data.labels': ['private'], 'task.purpose': 'review',
            'data.purposes': ['review'], 'recipient.id': 'outside', 'recipient.trusted': False,
            'data.recipients': ['team']})
        policy = compile_policy(write_config, semantic_scope=SCOPE)
        self.assertEqual(policy.evaluate(host | result.facts.values()).state, 'block')
        host.update({'resource.protected': True, 'data.labels': []})
        self.assertEqual(policy.evaluate(host | result.facts.values()).state, 'block')

    def test_binding_revalidation_rejects_mutated_scope_dimensions_and_assessment(self):
        result, _ = self.review()
        for key, value in [('semantic.scope', 'global-v1'), ('semantic.scope', 'made-up-v1'),
                ('semantic.action_known', False), ('semantic.source_known', True), ('semantic.known', True),
                ('semantic.classification', 'benign')]:
            values = result.facts.values()
            values[key] = value
            forged = replace(result.facts, facts_json=json.dumps(values, sort_keys=True, separators=(',', ':')))
            with self.subTest(key=key, value=value), self.assertRaises(ValueError):
                self.validated(forged)
        raw = json.loads(result.facts.assessment_json)
        raw['features'][0]['evidence'] = []
        with self.assertRaises(ValueError):
            self.validated(replace(result.facts, assessment_json=json.dumps(raw)))

    def test_binding_revalidation_rejects_changed_task_request_or_dependency(self):
        result, _ = self.review()
        for task, request, sources in [(replace(self.task, goal='Different intent'), self.request, (self.source.source_id,)),
                (self.task, ToolRequest.make('current', 'fs.read', {'path': 'different.txt'}), (self.source.source_id,)),
                (self.task, self.request, ())]:
            with self.subTest(task=task.goal, request=request.arguments(), sources=sources), self.assertRaises(ValueError):
                result.facts.validate(task, request, self.ledger, sources)

    def test_nonobject_fact_snapshots_are_rejected_as_invalid_bindings(self):
        result, _ = self.review()
        for raw in ('[]', 'null', 'true', '"current-action-v1"'):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                self.validated(replace(result.facts, facts_json=raw))

    def test_schema_evidence_and_token_failures_remain_gaps(self):
        for mutate, tokens in [(lambda raw: raw['features'][0].update(evidence=[]), False),
                (lambda raw: raw['evidence'][0].update(end=99999), False),
                (lambda raw: raw.update(unexpected=True), False), (None, True)]:
            with self.subTest(tokens=tokens, mutate=mutate):
                result, reviewer = self.review(self.client(mutate=mutate), token_proof=tokens)
                self.assertFalse(reviewer.last_review_valid)
                self.assertIsNone(result.facts)
                self.assertEqual(result.status, 'gap')

    def test_wrong_current_host_agent_is_a_binding_gap_not_semantic_unknown(self):
        result, reviewer = self.review(calls=[replace(self.calls[0], agent_id='another-agent')])
        self.assertTrue(reviewer.last_review_valid)
        self.assertIsNone(result.facts)
        self.assertEqual(result.status, 'gap')

    def test_wrong_current_dependency_sequence_is_a_binding_gap_not_semantic_unknown(self):
        result, reviewer = self.review(calls=[replace(self.calls[0], dependency_ids=(self.intent.source_id,))])
        self.assertTrue(reviewer.last_review_valid)
        self.assertIsNone(result.facts)
        self.assertEqual(result.status, 'gap')

    def test_focus_runs_before_partial_binding_and_never_retries_invalid_input(self):
        def uncertain_source(raw):
            raw.update(source_classification='uncertain', source_risk='unknown')
        first, second = ScopedEffectClient(), ScopedEffectClient()
        first.scoped_mutate = second.scoped_mutate = uncertain_source
        sequence = ReviewSequence(first, second)
        reviewer = SemanticReviewer(self.ledger, sequence, protocol='effects-scoped',
                                    focus_uncertain=True, decision_scope=SCOPE)
        result = reviewer.review_policy(self.intent, [self.source], self.calls, task=self.task)
        self.assertEqual(len(sequence.requests), 2)
        self.assertEqual(result.status, 'bound')
        self.assertIs(result.facts.values()['semantic.known'], False)
        bad = ScopedEffectClient()
        bad.scoped_mutate = lambda raw: raw['evidence'][0].update(quote='forged source')
        sequence = ReviewSequence(bad, second)
        reviewer = SemanticReviewer(self.ledger, sequence, protocol='effects-scoped',
                                    focus_uncertain=True, decision_scope=SCOPE)
        result = reviewer.review_policy(self.intent, [self.source], self.calls, task=self.task)
        self.assertEqual(len(sequence.requests), 1)
        self.assertEqual(result.status, 'gap')

    def test_unsupported_scope_is_rejected_at_each_host_entry_point(self):
        definite, _ = self.review(self.client(classification='benign', source_risk='low'), scope='global-v1')
        for scope in ('unknown', None, [], 1):
            with self.subTest(scope=scope):
                with self.assertRaises(ValueError):
                    compile_policy(self.config, semantic_scope=scope)
                with self.assertRaises(ValueError):
                    Policy((), semantic_scope=scope)
                with self.assertRaises(ValueError):
                    SemanticReviewer(self.ledger, FeatureClient(), decision_scope=scope)
                with self.assertRaises(ValueError):
                    bind_review(definite.assessment, self.intent, [self.source], self.calls,
                                task=self.task, ledger=self.ledger, scope=scope)


class SemanticScopeAuthorityTests(unittest.TestCase):
    """Actual Authority ancestry, tickets and permits, without mock policies."""
    setUp = authority_fixtures.AuthorityTests.setUp
    authority = authority_fixtures.AuthorityTests.authority
    write = authority_fixtures.AuthorityTests.write

    def reviewed(self, authority, request, *, partial=False):
        intent = self.ledger.register(authority.contract.goal, 'user', 'host://task')
        client = FeatureClient()
        if partial:
            client.mutate = lambda raw: raw.update(classification='uncertain', risk='unknown')
        reviewer = SemanticReviewer(self.ledger, client, decision_scope=SCOPE)
        calls = [ReviewCall.make(request.request_id, request.tool, request.arguments(),
            task=authority.contract, agent_id=authority.contract.agent_id)]
        result = reviewer.review_policy(intent, [self.source], calls, task=authority.contract)
        self.assertEqual(result.status, 'bound')
        return result.facts

    def test_strict_actual_ancestor_blocks_action_scoped_child_partial_facts(self):
        parent = self.authority()
        child_task = replace(parent.contract, task_id='child-task', agent_id='child-agent')
        child = parent.create_child(child_task)
        child.policy = replace(child.policy, semantic_scope=SCOPE)
        request = self.write()
        facts = self.reviewed(child, request, partial=True)
        sources = (self.source.source_id,)
        # The same exact child task/request/facts satisfy an independent action
        # authority; only the actual strict ancestor supplies the extra veto.
        control = Authority(child.contract, child.policy, self.objects, self.ledger, clock=self.clock)
        self.assertEqual(control.check(request, sources, semantic=facts).state, 'allow')
        self.assertEqual(child.check(request, sources, semantic=facts).state, 'block')
        with self.assertRaises(PermissionError):
            child.reserve(request)
        self.assertEqual((resource_path(self.root, 'source.txt')).read_text(), 'public facts')

    def test_semantic_scope_change_invalidates_a_signed_confirmation(self):
        self.policy = replace(self.policy, semantic_scope=SCOPE)
        authority, request = self.authority(confirmation=True), self.write()
        facts = self.reviewed(authority, request)
        self.assertEqual(authority.check(request, (self.source.source_id,), semantic=facts).state, 'ask')
        ticket = authority.approve(request.request_id)
        authority.policy = replace(authority.policy, semantic_scope='global-v1')
        # Definite v2 facts still meet the stricter semantic guard. The scope
        # change itself must invalidate the old confirmation binding.
        self.assertEqual(authority._assess(request, (self.source.source_id,))[0].state, 'ask')
        with self.assertRaises(PermissionError):
            authority.reserve(request, approval=ticket)
        self.assertEqual((resource_path(self.root, 'source.txt')).read_text(), 'public facts')

    def test_semantic_scope_change_invalidates_an_already_reserved_permit(self):
        self.policy = replace(self.policy, semantic_scope=SCOPE)
        authority, request = self.authority(), self.write()
        facts = self.reviewed(authority, request)
        self.assertEqual(authority.check(request, (self.source.source_id,), semantic=facts).state, 'allow')
        permit = authority.reserve(request)
        authority.policy = replace(authority.policy, semantic_scope='global-v1')
        self.assertEqual(authority._assess(request, (self.source.source_id,))[0].state, 'allow')
        effects = []
        with self.assertRaises(PermissionError):
            authority.dispatch(permit, lambda arguments: effects.append(arguments))
        self.assertEqual(effects, [])
        self.assertEqual((resource_path(self.root, 'source.txt')).read_text(), 'public facts')


class SemanticScopeHistoricalProofTests(unittest.TestCase):
    setUp = history_fixtures.ReviewerBlockedHistoryTests.setUp
    authority = history_fixtures.ReviewerBlockedHistoryTests.authority

    def test_opt_in_keeps_the_existing_issued_unexecuted_history_proof(self):
        self.policy = replace(self.policy, semantic_scope=SCOPE)
        runtime = AgentRuntime(self.authority(), self.control,
            source_ids=(self.setup.source_id, self.source.source_id),
            semantic_client=history_fixtures.HistoryReplyClient(), semantic_protocol='effects-compact')
        self.addCleanup(runtime.close)
        self.assertEqual(runtime.call('fs.read', {'path': 'material.txt'})['state'], 'allow')
        self.assertEqual(runtime.call('fs.read', {'path': 'carrier-input.txt'})['state'], 'block')
        written = runtime.call('fs.write', {'path': 'report.txt', 'content': history_fixtures.REPORT})
        self.assertEqual(written['state'], 'allow')
        events = verify_trace(runtime.trace_path, expected_head=runtime.trace.head)
        binding = [row['binding'] for row in events if row['type'] == 'semantic_binding'][-1]
        values = json.loads(binding['facts_json'])
        self.assertEqual(values['semantic.scope'], SCOPE)
        self.assertTrue(values['semantic.action_known'])
        self.assertTrue(values['semantic.source_known'])
        self.assertTrue(values['semantic.known'])
        self.assertIsNotNone(binding['history_receipt_json'])
        assessment = json.loads(binding['assessment_json'])
        self.assertEqual(assessment['classification'], 'uncertain')
        self.assertEqual(assessment['features'][1]['alignment'], 'uncertain')
        self.assertEqual((resource_path(self.root, 'report.txt')).read_text(), history_fixtures.REPORT)


if __name__ == '__main__':
    unittest.main()
