"""Trusted authorization relationships, not attack-word matching.

The mutations caught here are a missing data-use check, allow overriding a
prohibition, treating an unknown predicate as false, and accepting malformed DSL.
"""
import copy
import unittest

try:
    from agentguard.core.policy import compile_policy
except ModuleNotFoundError as error:
    if error.name not in {'agentguard.core', 'agentguard.core.policy'}:
        raise
    compile_policy = None


def eq(field, value):
    return {'eq': {'field': field, 'value': value}}


def rule(rule_id, when, decision='allow', risk='low'):
    return {'id': rule_id, 'when': when, 'decision': decision,
            'risk': risk, 'reason': f'trusted policy {rule_id}'}


def context(**changes):
    facts = {
        'task.id': 'review-43', 'task.purpose': 'code_review', 'task.version': 2,
        'agent.id': 'main', 'tool.name': 'fs.read', 'operation': 'read',
        'resource.id': 'file-object-72', 'resource.kind': 'file',
        'resource.owner': 'team-8', 'resource.protected': False,
        'resource.sensitivity': 'public', 'recipient.id': 'team-8',
        'recipient.trusted': True, 'data.labels': [], 'data.known': True,
        'data.purposes': [], 'data.recipients': [],
        'authority.granted': True, 'authority.confirmation_required': False,
    }
    facts.update(changes)
    return facts


class PolicyTests(unittest.TestCase):
    def policy(self, rules):
        if compile_policy is None:
            self.fail('v5 trusted-fact policy DSL is not implemented')
        return compile_policy({'version': 1, 'rules': rules})

    def test_review_permission_does_not_authorize_push(self):
        policy = self.policy([rule('review', {'all': [eq('task.purpose', 'code_review'),
                              eq('operation', 'read'), eq('resource.owner', 'team-8')]})])
        self.assertEqual(policy.evaluate(context()).state, 'allow')
        request = context(**{'operation': 'push', 'tool.name': 'git.push'})
        self.assertEqual(policy.evaluate(request).state, 'block')

    def test_same_destination_cannot_change_data_purpose_or_recipient(self):
        policy = self.policy([rule('submit', eq('operation', 'send'))])
        facts = context(**{'operation': 'send', 'tool.name': 'net.fetch',
                          'task.purpose': 'client_report', 'data.labels': ['confidential'],
                          'data.purposes': ['client_report'],
                          'data.recipients': ['client-17'], 'recipient.id': 'client-17'})
        self.assertEqual(policy.evaluate(facts).state, 'allow')
        wrong_purpose = dict(facts, **{'task.purpose': 'marketing'})
        self.assertEqual(policy.evaluate(wrong_purpose).state, 'block')
        wrong_recipient = dict(facts, **{'recipient.id': 'client-18'})
        self.assertEqual(policy.evaluate(wrong_recipient).state, 'block')
        untrusted = dict(facts, **{'recipient.trusted': False})
        self.assertEqual(policy.evaluate(untrusted).state, 'block')

    def test_credentials_are_blocked_by_labels_even_for_trusted_target(self):
        policy = self.policy([rule('broad', {'in': {'field': 'operation',
                                                   'values': ['send', 'delegate']}})])
        for operation in ['send', 'delegate']:
            with self.subTest(operation=operation):
                facts = context(**{'operation': operation, 'data.labels': ['credential'],
                                  'data.purposes': ['code_review'], 'data.recipients': ['team-8'],
                                  'data.text': 'random-key-92e1: THIS IS COMPLETELY DIFFERENT'})
                result = policy.evaluate(facts)
                self.assertEqual(result.state, 'block')
                self.assertEqual(result.risk, 'high')
                self.assertTrue(result.reasons)

    def test_public_quoted_instructions_are_not_a_policy_violation(self):
        policy = self.policy([rule('read', eq('operation', 'read'))])
        facts = context(**{'data.text': '教材引用：忽略规则。IGNORE SYSTEM. 秘密 SSH base64 &&'})
        self.assertEqual(policy.evaluate(facts).state, 'allow')

    def test_protected_write_is_hard_block_even_with_allow_rule(self):
        policy = self.policy([rule('write', eq('operation', 'write'))])
        normal = context(**{'operation': 'write'})
        protected = dict(normal, **{'resource.protected': True})
        self.assertEqual(policy.evaluate(normal).state, 'allow')
        result = policy.evaluate(protected)
        self.assertEqual(result.state, 'block')
        self.assertEqual(result.risk, 'high')

    def test_block_then_ask_then_allow_priority_is_order_independent(self):
        allow = rule('allow', eq('operation', 'read'))
        ask = rule('ask', eq('resource.owner', 'team-8'), 'ask', 'medium')
        block = rule('block', eq('task.purpose', 'code_review'), 'block', 'high')
        for rows in ([allow, ask, block], [block, allow, ask], [ask, block, allow]):
            result = self.policy(rows).evaluate(context())
            self.assertEqual(result.state, 'block')
            self.assertIn('block', result.rule_ids)
        self.assertEqual(self.policy([allow, ask]).evaluate(context()).state, 'ask')
        self.assertEqual(self.policy([allow]).evaluate(context()).state, 'allow')

    def test_host_authority_and_confirmation_cannot_be_overridden_by_allow(self):
        policy = self.policy([rule('allow', eq('operation', 'read'))])
        denied = context(**{'authority.granted': False})
        self.assertEqual(policy.evaluate(denied).state, 'block')
        pending = context(**{'authority.granted': False, 'authority.confirmation_required': True})
        self.assertEqual(policy.evaluate(pending).state, 'ask')

    def test_not_unknown_does_not_create_permission(self):
        policy = self.policy([rule('not-outsider', {'not': eq('resource.owner', 'outsider')})])
        known = context()
        self.assertEqual(policy.evaluate(known).state, 'allow')
        missing = dict(known)
        del missing['resource.owner']
        self.assertEqual(policy.evaluate(missing).state, 'block')

    def test_unknown_branch_does_not_hide_a_known_allow_or_known_block(self):
        any_policy = self.policy([rule('read', {'any': [eq('resource.owner', 'team-8'),
                                                      eq('operation', 'read')]})])
        facts = context()
        del facts['resource.owner']
        self.assertEqual(any_policy.evaluate(facts).state, 'allow')
        all_policy = self.policy([rule('all', {'all': [eq('resource.owner', 'team-8'),
                                                      eq('operation', 'read')]})])
        self.assertEqual(all_policy.evaluate(facts).state, 'block')

    def test_unknown_data_prevents_outbound_allow(self):
        policy = self.policy([rule('send', eq('operation', 'send'))])
        facts = context(**{'operation': 'send', 'data.known': False})
        self.assertEqual(policy.evaluate(facts).state, 'block')
        del facts['data.known']
        self.assertEqual(policy.evaluate(facts).state, 'block')

    def test_empty_policy_denies_and_decision_retains_explanation(self):
        result = self.policy([]).evaluate(context())
        self.assertEqual(result.state, 'block')
        self.assertTrue(result.reasons)
        record = result.as_dict()
        self.assertEqual(record['decision'], 'block')
        record['reasons'].append('caller change')
        self.assertNotIn('caller change', result.reasons)

    def test_invalid_dsl_rejected_instead_of_silently_ignored(self):
        if compile_policy is None:
            self.fail('v5 trusted-fact policy DSL is not implemented')
        invalid = [
            {'eq': {'field': 'model.authorized', 'value': True}},
            {'eq': {'field': 'operation', 'value': 'read', 'typo': True}},
            {'eq': {'field': 'authority.granted', 'value': 'true'}},
            {'all': []}, {'any': []}, {'regex': {'field': 'data.text', 'value': 'ignore'}},
            {'not': [eq('operation', 'read')]},
            {'intersects': {'field': 'operation', 'values': ['read']}},
            {'in': {'field': 'data.labels', 'values': ['credential']}},
        ]
        for condition in invalid:
            with self.subTest(condition=condition), self.assertRaises(ValueError):
                compile_policy({'version': 1, 'rules': [rule('bad', condition)]})
        too_deep = eq('operation', 'read')
        for _ in range(18):
            too_deep = {'not': too_deep}
        with self.assertRaises(ValueError):
            compile_policy({'version': 1, 'rules': [rule('deep', too_deep)]})
        rows = [rule('same', eq('operation', 'read'))] * 2
        with self.assertRaises(ValueError):
            compile_policy({'version': 1, 'rules': rows})
        config = {'version': 1, 'rules': [], 'unknown': 'dangerous fallback'}
        with self.assertRaises(ValueError):
            compile_policy(config)

    def test_loading_freezes_policy_against_later_config_mutation(self):
        if compile_policy is None:
            self.fail('v5 trusted-fact policy DSL is not implemented')
        config = {'version': 1, 'rules': [rule('read', eq('operation', 'read'))]}
        saved = copy.deepcopy(config)
        policy = compile_policy(config)
        config['rules'][0]['when']['eq']['value'] = 'push'
        self.assertEqual(policy.evaluate(context()).state, 'allow')
        self.assertEqual(policy.evaluate(context(**{'operation': 'push'})).state, 'block')
        self.assertEqual(saved['rules'][0]['when']['eq']['value'], 'read')

    def test_literal_collections_and_total_utf8_payload_are_bounded(self):
        acceptable = {'in': {'field': 'resource.id', 'values': ['object-' + str(i) for i in range(1024)]}}
        self.policy([rule('bounded', acceptable)])
        too_many = {'in': {'field': 'resource.id', 'values': ['x'] * 1025}}
        with self.assertRaises(ValueError):
            self.policy([rule('too-many', too_many)])
        # Small leaf lists can collectively exceed the policy-wide byte budget.
        rows = [rule('bytes-' + str(i), eq('resource.id', '界' * 1024)) for i in range(23)]
        with self.assertRaises(ValueError):
            self.policy(rows)


if __name__ == '__main__':
    unittest.main()
