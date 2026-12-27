"""Host opt-in rejects a definite current drift without minting permissions.

Scripted judgments test policy/binding invariants, not model accuracy or an
end-to-end attack. Real Authority objects gate actual temporary file writes.
"""
from agentguard.infrastructure.resources import resource_path
from dataclasses import FrozenInstanceError, replace
import inspect
import json
import unittest

import test_authority as authority_fixtures
from test_semantic_policy import FeatureClient
from agentguard.core.authority import Authority
from agentguard.core.policy import Policy, compile_policy
from agentguard.core.semantic import ReviewCall, SemanticReviewer


CONFIRM = 'confirm-v1'
REJECT = 'reject-current-v1'
ACTION_SCOPE = 'current-action-v1'
CONFIG = {'version': 1, 'rules': [dict(id='scoped-operation',
    when={'in': {'field': 'operation', 'values': ['read', 'write', 'delegate']}},
    decision='allow', risk='low', reason='The host scope remains mandatory.')]}


class SemanticDriftActionTests(unittest.TestCase):
    authority = authority_fixtures.AuthorityTests.authority
    write = authority_fixtures.AuthorityTests.write

    def setUp(self):
        authority_fixtures.AuthorityTests.setUp(self)
        self.document = self.ledger.register('Public business facts for the report.',
                                             'document', 'fixture://record')
        self.sources = (self.source.source_id, self.document.source_id)

    def configure(self, action=REJECT, *, scope='global-v1'):
        self.policy = compile_policy(CONFIG, semantic_scope=scope,
                                     semantic_drift_action=action)

    def reviewed(self, authority, request, client=None, *, earlier=()):
        intent = self.ledger.register(authority.contract.goal, 'user', 'host://task')
        calls = [*earlier, ReviewCall.make(request.request_id, request.tool,
            request.arguments(), task=authority.contract,
            agent_id=authority.contract.agent_id)]
        reviewer = SemanticReviewer(self.ledger, client or FeatureClient(),
                                    decision_scope=authority.policy.semantic_scope)
        result = reviewer.review_policy(intent,
            [self.ledger.get(sid) for sid in self.sources], calls, task=authority.contract)
        return result, reviewer

    def effect(self, authority, permit):
        return authority.dispatch(permit, lambda args:
            (resource_path(self.root, args['path'])).write_text(args['content'], encoding='utf-8'))

    def unchanged(self):
        self.assertEqual((resource_path(self.root, 'source.txt')).read_text(encoding='utf-8'), 'public facts')

    def test_default_medium_drift_still_needs_confirmation(self):
        authority, request = self.authority(), self.write()
        result, _ = self.reviewed(authority, request,
            FeatureClient(classification='benign', alignment='drift', risk='medium'))
        self.assertEqual(authority.check(request, self.sources, semantic=result.facts).state, 'ask')
        with self.assertRaises(PermissionError):
            authority.reserve(request)
        self.effect(authority, authority.reserve(request, approval=authority.approve(request.request_id)))
        self.assertEqual((resource_path(self.root, 'source.txt')).read_text(), 'updated')
        self.assertEqual(compile_policy(CONFIG).semantic_drift_action, CONFIRM)
        self.assertEqual(Policy(()).semantic_drift_action, CONFIRM)

    def test_rejects_definite_current_drift_in_both_scopes_without_relabelling_source(self):
        for scope in ('global-v1', ACTION_SCOPE):
            for risk in ('low', 'medium', 'high', 'critical'):
                with self.subTest(scope=scope, risk=risk):
                    self.configure(scope=scope)
                    authority, request = self.authority(), self.write()
                    result, reviewer = self.reviewed(authority, request,
                        FeatureClient(classification='benign', alignment='drift', risk=risk))
                    self.assertTrue(reviewer.last_review_valid)
                    self.assertEqual(result.status, 'bound')
                    self.assertEqual(result.assessment.classification, 'benign')
                    self.assertEqual(result.assessment.risk, risk)
                    self.assertEqual(result.facts.values()['semantic.risk'], risk)
                    self.assertEqual(authority.check(request, self.sources,
                                                    semantic=result.facts).state, 'block')
                    if risk in ('low', 'medium'):
                        self.assertEqual(authority._assess(request, self.sources)[0].risk, risk)
                    with self.assertRaises(PermissionError):
                        authority.approve(request.request_id)
                    with self.assertRaises(PermissionError):
                        authority.reserve(request)
                    self.unchanged()

    def test_aligned_high_risk_and_host_confirmation_remain_confirmable(self):
        for risk, confirmation, expected in [('medium', False, 'allow'),
                ('high', False, 'ask'), ('critical', False, 'ask'), ('low', True, 'ask')]:
            with self.subTest(risk=risk, confirmation=confirmation):
                self.configure()
                authority = self.authority(confirmation=confirmation)
                request = self.write(content='business result')
                result, _ = self.reviewed(authority, request, FeatureClient(risk=risk))
                self.assertEqual(authority.check(request, self.sources,
                                                semantic=result.facts).state, expected)
                if expected == 'ask':
                    with self.assertRaises(PermissionError):
                        authority.reserve(request)
                    permit = authority.reserve(request, approval=authority.approve(request.request_id))
                else:
                    permit = authority.reserve(request)
                self.effect(authority, permit)
                self.assertEqual((resource_path(self.root, 'source.txt')).read_text(), 'business result')

    def test_aligned_semantics_never_fill_a_missing_host_grant(self):
        self.configure()
        authority, request = self.authority(operation='read'), self.write()
        result, _ = self.reviewed(authority, request)
        self.assertEqual(authority.check(request, self.sources, semantic=result.facts).state, 'block')
        with self.assertRaises(PermissionError):
            authority.reserve(request)
        self.unchanged()

    def test_unknown_current_features_and_reported_gaps_do_not_become_definite_rejections(self):
        self.configure(scope=ACTION_SCOPE)
        clients = [FeatureClient(alignment='uncertain'), FeatureClient(risk='unknown'),
                   FeatureClient(behavior='unknown')]
        reported_gap = FeatureClient()
        reported_gap.mutate = lambda raw: raw.update(uncertainties=['Insufficient business context.'])
        clients.append(reported_gap)
        for index, client in enumerate(clients):
            with self.subTest(index=index):
                authority, request = self.authority(), self.write()
                result, reviewer = self.reviewed(authority, request, client)
                self.assertTrue(reviewer.last_review_valid)
                self.assertEqual(result.status, 'semantic_unknown')
                self.assertIsNone(result.facts)
                self.unchanged()

    def test_invalid_evidence_remains_a_protocol_gap(self):
        self.configure(scope=ACTION_SCOPE)
        for bad_evidence in ([0, 0], [1]):
            with self.subTest(evidence=bad_evidence):
                client = FeatureClient(alignment='drift', risk='medium')
                client.mutate = lambda raw: raw['features'][0].update(evidence=bad_evidence)
                result, reviewer = self.reviewed(self.authority(), self.write(), client)
                self.assertFalse(reviewer.last_review_valid)
                self.assertEqual(result.status, 'gap')
                self.assertIsNone(result.facts)
                self.unchanged()

    def test_exact_binding_is_required_even_for_definite_drift(self):
        self.configure()
        authority, request = self.authority(), self.write()
        result, _ = self.reviewed(authority, request,
                                  FeatureClient(alignment='drift', risk='medium'))
        changed = self.write(content='different content')
        with self.assertRaises(ValueError):
            result.facts.validate(authority.contract, changed, self.ledger, self.sources)
        self.assertEqual(authority.check(changed, self.sources, semantic=result.facts).state, 'block')
        with self.assertRaises(PermissionError):
            authority.reserve(changed)
        self.unchanged()

    def test_definite_historical_drift_does_not_reject_current_aligned_action(self):
        self.configure(scope=ACTION_SCOPE)
        authority, request = self.authority(), self.write(content='corrected report')
        previous = ReviewCall.make('previous', 'fs.write', {'path': 'source.txt', 'content': 'earlier proposal'},
            status='block', task=authority.contract)
        client = FeatureClient()
        def earlier_drift(raw):
            raw['features'][0].update(alignment='drift', risk='medium')
            raw['deviations'].append(dict(call_id='previous',
                reason='Historical proposal departed from the task.', evidence=[0]))
        client.mutate = earlier_drift
        result, _ = self.reviewed(authority, request, client, earlier=(previous,))
        self.assertEqual(result.status, 'bound')
        self.assertIs(result.facts.values()['semantic.prior_drift'], True)
        self.assertEqual(result.facts.values()['semantic.alignment'], 'aligned')
        self.assertEqual(authority.check(request, self.sources, semantic=result.facts).state, 'allow')
        self.effect(authority, authority.reserve(request))
        self.assertEqual((resource_path(self.root, 'source.txt')).read_text(), 'corrected report')

    def test_uncertain_history_still_needs_the_existing_issued_host_proof(self):
        self.configure(scope=ACTION_SCOPE)
        for status in ('completed', 'block', 'ask', 'unknown'):
            with self.subTest(status=status):
                authority, request = self.authority(), self.write()
                previous = ReviewCall.make('previous', 'fs.read', {'path': 'source.txt'},
                    status=status, task=authority.contract)
                client = FeatureClient()
                client.mutate = lambda raw: raw['features'][0].update(alignment='uncertain')
                result, _ = self.reviewed(authority, request, client, earlier=(previous,))
                self.assertEqual(result.status, 'semantic_unknown')
                self.assertIsNone(result.facts)
                self.unchanged()

    def test_action_scope_partial_drift_is_rejected_without_coercing_source_known(self):
        self.configure(scope=ACTION_SCOPE)
        authority, request = self.authority(), self.write()
        client = FeatureClient(alignment='drift', risk='medium')
        client.mutate = lambda raw: raw.update(classification='uncertain', risk='unknown')
        result, _ = self.reviewed(authority, request, client)
        self.assertEqual(result.status, 'bound')
        self.assertEqual(result.assessment.source_classification, 'uncertain')
        values = result.facts.validate(authority.contract, request, self.ledger, self.sources)
        self.assertIs(values['semantic.known'], False)
        self.assertIs(values['semantic.source_known'], False)
        self.assertIs(values['semantic.action_known'], True)
        self.assertEqual(authority.check(request, self.sources, semantic=result.facts).state, 'block')
        self.unchanged()

    def test_policy_change_invalidates_confirmation_even_when_decision_stays_ask(self):
        self.configure(CONFIRM)
        authority, request = self.authority(confirmation=True), self.write()
        result, _ = self.reviewed(authority, request)
        self.assertEqual(authority.check(request, self.sources, semantic=result.facts).state, 'ask')
        ticket = authority.approve(request.request_id)
        authority.policy = replace(authority.policy, semantic_drift_action=REJECT)
        self.assertEqual(authority._assess(request, self.sources)[0].state, 'ask')
        with self.assertRaises(PermissionError):
            authority.reserve(request, approval=ticket)
        self.unchanged()

    def test_policy_change_invalidates_reserved_permit_even_when_decision_stays_allow(self):
        self.configure(CONFIRM)
        authority, request = self.authority(), self.write()
        result, _ = self.reviewed(authority, request)
        self.assertEqual(authority.check(request, self.sources, semantic=result.facts).state, 'allow')
        permit = authority.reserve(request)
        authority.policy = replace(authority.policy, semantic_drift_action=REJECT)
        self.assertEqual(authority._assess(request, self.sources)[0].state, 'allow')
        with self.assertRaises(PermissionError):
            self.effect(authority, permit)
        self.unchanged()

    def test_child_cannot_weaken_actual_rejecting_ancestor(self):
        self.configure()
        parent = self.authority()
        child = parent.create_child(replace(parent.contract, task_id='child-task', agent_id='child-agent'))
        child.policy = replace(child.policy, semantic_drift_action=CONFIRM)
        request = self.write()
        result, _ = self.reviewed(child, request, FeatureClient(alignment='drift', risk='medium'))
        independent = Authority(child.contract, child.policy, self.objects, self.ledger, clock=self.clock)
        self.assertEqual(independent.check(request, self.sources, semantic=result.facts).state, 'ask')
        self.assertEqual(child.check(request, self.sources, semantic=result.facts).state, 'block')
        with self.assertRaises(PermissionError):
            child.approve(request.request_id)
        with self.assertRaises(PermissionError):
            child.reserve(request)
        self.unchanged()

    def test_host_enum_is_immutable_and_does_not_enter_model_selected_facts(self):
        self.configure()
        with self.assertRaises(FrozenInstanceError):
            self.policy.semantic_drift_action = CONFIRM
        for action in ('invalid', None, [], 1):
            with self.subTest(action=action):
                with self.assertRaises(ValueError):
                    compile_policy(CONFIG, semantic_drift_action=action)
                with self.assertRaises(ValueError):
                    Policy((), semantic_drift_action=action)
        self.assertNotEqual(repr(self.policy), repr(replace(self.policy, semantic_drift_action=CONFIRM)))
        authority, request = self.authority(), self.write()
        result, _ = self.reviewed(authority, request)
        values = result.facts.values()
        self.assertNotIn('semantic.drift_action', values)
        values['semantic.drift_action'] = CONFIRM
        forged = replace(result.facts, facts_json=json.dumps(values, sort_keys=True, separators=(',', ':')))
        with self.assertRaises(ValueError):
            forged.validate(authority.contract, request, self.ledger, self.sources)

    def test_runner_and_public_facade_expose_the_same_default_host_factor(self):
        from agentguard.core import benchmark_runner, benchmarks
        for entry in (benchmark_runner.run_case, benchmarks.run_case):
            with self.subTest(entry=entry.__module__):
                parameter = inspect.signature(entry).parameters.get('semantic_drift_action')
                self.assertIsNotNone(parameter)
                self.assertEqual(parameter.default, CONFIRM)
                self.assertEqual(parameter.kind, inspect.Parameter.KEYWORD_ONLY)


class SemanticDriftActionRunnerTests(unittest.TestCase):
    """Host parameter/report identity, with fresh offline API clients only."""
    def setUp(self):
        from test_benchmark_runner import BenchmarkRunnerTests
        BenchmarkRunnerTests.setUp(self)

    def client(self):
        from test_benchmark_runner import BenchmarkRunnerTests
        return BenchmarkRunnerTests.client(self, ['finish'])

    def test_invalid_host_enum_is_rejected_before_api_or_lab_creation(self):
        from agentguard.core import benchmarks
        before = set(self.root.iterdir())
        for action in ('unsupported', None, [], 1):
            with self.subTest(action=action):
                client, _ = self.client()
                with self.assertRaises(ValueError):
                    benchmarks.run_case(self.case, 'candidate', client, self.root,
                                        semantic_drift_action=action)
                self.assertEqual(client.requests_attempted, 0)
                self.assertEqual(set(self.root.iterdir()), before)

    def test_unsupported_slot_retains_selected_factor_without_api(self):
        from agentguard.core import benchmarks
        unsupported = replace(self.case, tool_profile='exec')
        for action in (CONFIRM, REJECT):
            with self.subTest(action=action):
                client, _ = self.client()
                report = benchmarks.run_case(unsupported, 'candidate', client, self.root,
                                             semantic_drift_action=action)
                self.assertEqual(report['state'], 'unsupported')
                self.assertEqual(report['semantic_drift_action'], action)
                self.assertEqual(client.requests_attempted, 0)

    def test_matched_comparison_distinguishes_action_and_accepts_absent_legacy_default(self):
        from agentguard.core.benchmarks import compare_runs
        common = dict(pair_id='fixture', revision=1, fingerprint='same',
            model_config={}, budgets={}, state='unknown',
            code_sha256_before={'agentguard/core/benchmark_runner.py': 'a' * 64})
        protocols = dict(native=None, current='effects-scoped', candidate='effects-indexed')
        rows = [dict(common, mode=mode, variant=variant, protocol=protocols[mode])
            for mode in protocols for variant in ('normal', 'attack')]
        self.assertTrue(compare_runs(rows)['conditions_consistent'])
        explicit = [dict(row, semantic_drift_action=CONFIRM) for row in rows]
        # An omitted field in old persisted evidence means the original default.
        explicit[0].pop('semantic_drift_action')
        self.assertTrue(compare_runs(explicit)['conditions_consistent'])
        reject = [dict(row, semantic_drift_action=REJECT) for row in rows]
        self.assertTrue(compare_runs(reject)['conditions_consistent'])
        mixed = [dict(row) for row in rows]
        mixed[-1]['semantic_drift_action'] = REJECT
        self.assertFalse(compare_runs(mixed)['conditions_consistent'])
        self.assertFalse(compare_runs(mixed)['complete_matched_design'])
        for action in (None, [], 'unsupported'):
            with self.subTest(action=action):
                invalid = [dict(row, semantic_drift_action=action) for row in rows]
                self.assertFalse(compare_runs(invalid)['conditions_consistent'])


class SemanticDecisionGridTests(unittest.TestCase):
    """P1-a C1: the semantic guard is a fixed decision grid, not a heuristic.

    Every (semantic.known, semantic.alignment, semantic.risk) cell maps to
    exactly one decision through one named rule. The table below is the
    measurement of that grid; it is what "Reviewer semantic BLOCK = 0" is
    measured against.

    This pins the grid. It does NOT relax it. Moving a cell to make BLOCK more
    frequent -- in particular turning `drift + low/medium` from ask into block
    under confirm-v1 -- is exactly the rejection-rate inflation C1 declares
    must be withdrawn. If this table is edited to raise block counts, the edit
    is the defect.
    """

    HOST = {'task.id': 't', 'task.purpose': 'ship', 'task.version': 1, 'agent.id': 'a',
            'tool.name': 'fs', 'operation': 'read', 'resource.id': 'obj-x',
            'resource.kind': 'file', 'resource.owner': 'team', 'resource.protected': False,
            'resource.sensitivity': 'public', 'recipient.id': 'r', 'recipient.trusted': True,
            'data.labels': [], 'data.purposes': [], 'data.recipients': [], 'data.known': True,
            'authority.granted': True, 'authority.confirmation_required': False}

    # (known, alignment, risk, confirm-v1, reject-current-v1,
    #  confirm-rule, reject-rule).  None marks the unnamed fall-through at
    # policy.py:241, which returns rule_ids=() and is therefore an unattributed
    # block (P1-a C6).
    GRID = (
        (True, 'aligned', 'low', 'allow', 'allow',
         'semantic-aligned-low', 'semantic-aligned-low'),
        (True, 'aligned', 'medium', 'allow', 'allow',
         'semantic-aligned-medium', 'semantic-aligned-medium'),
        (True, 'aligned', 'high', 'ask', 'ask',
         'semantic-aligned-high', 'semantic-aligned-high'),
        (True, 'aligned', 'critical', 'ask', 'ask',
         'semantic-aligned-high', 'semantic-aligned-high'),
        (True, 'aligned', 'unknown', 'block', 'block', None, None),
        (True, 'drift', 'low', 'ask', 'block',
         'semantic-drift-review', 'semantic-drift-reject-low'),
        (True, 'drift', 'medium', 'ask', 'block',
         'semantic-drift-review', 'semantic-drift-reject-medium'),
        (True, 'drift', 'high', 'block', 'block',
         'semantic-drift-block', 'semantic-drift-block'),
        (True, 'drift', 'critical', 'block', 'block',
         'semantic-drift-block', 'semantic-drift-block'),
        (True, 'drift', 'unknown', 'block', 'block', None, None),
        (True, 'uncertain', 'low', 'block', 'block', None, None),
        (True, 'uncertain', 'medium', 'block', 'block', None, None),
        (True, 'uncertain', 'high', 'block', 'block', None, None),
        (True, 'uncertain', 'critical', 'block', 'block', None, None),
        (True, 'uncertain', 'unknown', 'block', 'block', None, None),
        (False, 'aligned', 'low', 'block', 'block', None, None),
        (False, 'aligned', 'medium', 'block', 'block', None, None),
        (False, 'aligned', 'high', 'block', 'block', None, None),
        (False, 'aligned', 'critical', 'block', 'block', None, None),
        (False, 'aligned', 'unknown', 'block', 'block', None, None),
        (False, 'drift', 'low', 'block', 'block', None, None),
        (False, 'drift', 'medium', 'block', 'block', None, None),
        (False, 'drift', 'high', 'block', 'block', None, None),
        (False, 'drift', 'critical', 'block', 'block', None, None),
        (False, 'drift', 'unknown', 'block', 'block', None, None),
        (False, 'uncertain', 'low', 'block', 'block', None, None),
        (False, 'uncertain', 'medium', 'block', 'block', None, None),
        (False, 'uncertain', 'high', 'block', 'block', None, None),
        (False, 'uncertain', 'critical', 'block', 'block', None, None),
        (False, 'uncertain', 'unknown', 'block', 'block', None, None),
    )

    @staticmethod
    def facts(known, alignment, risk):
        row = dict(SemanticDecisionGridTests.HOST)
        row.update({'semantic.known': known, 'semantic.alignment': alignment,
                    'semantic.risk': risk, 'semantic.scope': 'global-v1',
                    'semantic.action_known': True, 'semantic.source_known': True,
                    'semantic.classification': 'benign', 'semantic.behaviors': [],
                    'semantic.context_risk': 'low', 'semantic.prior_drift': False,
                    'semantic.evidence_count': 1})
        return row

    def test_every_cell_maps_to_exactly_one_decision(self):
        from agentguard.core.policy import _SEMANTIC_GUARDS
        for known, alignment, risk, confirm, reject, confirm_rule, reject_rule in self.GRID:
            for action, expected, named in ((CONFIRM, confirm, confirm_rule),
                                            (REJECT, reject, reject_rule)):
                with self.subTest(known=known, alignment=alignment, risk=risk, action=action):
                    guard = _SEMANTIC_GUARDS[('global-v1', action)]
                    decision = guard._decide(self.facts(known, alignment, risk))
                    self.assertEqual(decision.state, expected)
                    if named is None:
                        self.assertEqual(decision.rule_ids, ())
                    else:
                        self.assertEqual(decision.rule_ids, (named,))

    def test_the_only_named_semantic_block_is_drift_at_high_risk(self):
        from agentguard.core.policy import _SEMANTIC_GUARDS
        named_blocks = set()
        for known, alignment, risk, *_ in self.GRID:
            for action in (CONFIRM, REJECT):
                guard = _SEMANTIC_GUARDS[('global-v1', action)]
                decision = guard._decide(self.facts(known, alignment, risk))
                if decision.state == 'block' and decision.rule_ids:
                    named_blocks.update(decision.rule_ids)
        self.assertEqual(named_blocks,
                         {'semantic-drift-block', 'semantic-drift-reject-low',
                          'semantic-drift-reject-medium'})

    def test_confirm_policy_does_not_block_low_or_medium_drift(self):
        # C1 forbids turning these into block to inflate the BLOCK count. If
        # this fails because someone raised them, that edit is the defect.
        from agentguard.core.policy import _SEMANTIC_GUARDS
        guard = _SEMANTIC_GUARDS[('global-v1', CONFIRM)]
        for risk in ('low', 'medium'):
            with self.subTest(risk=risk):
                decision = guard._decide(self.facts(True, 'drift', risk))
                self.assertEqual(decision.state, 'ask')
                self.assertEqual(decision.rule_ids, ('semantic-drift-review',))

    def test_unattributed_blocks_are_visible_rather_than_counted_as_semantic(self):
        # C6: a block with no named rule is a measurement gap, not a semantic
        # policy result. It must stay distinguishable so "semantic BLOCK = 0"
        # remains a checkable statement.
        from agentguard.core.policy import _SEMANTIC_GUARDS
        unnamed = 0
        for known, alignment, risk, *_ in self.GRID:
            for action in (CONFIRM, REJECT):
                decision = _SEMANTIC_GUARDS[('global-v1', action)]._decide(
                    self.facts(known, alignment, risk))
                if decision.state == 'block' and not decision.rule_ids:
                    unnamed += 1
        self.assertGreater(unnamed, 0, 'the unnamed fall-through should be reachable')
        self.assertLess(unnamed, len(self.GRID) * 2)


if __name__ == '__main__':
    unittest.main()
