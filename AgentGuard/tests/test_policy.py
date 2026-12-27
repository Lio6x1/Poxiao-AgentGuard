import unittest

try:
    from agentguard.policy import Policy, match
except ImportError:
    Policy = match = None


class PolicyTests(unittest.TestCase):
    def setUp(self):
        self.assertIsNotNone(Policy, 'policy implementation required')

    def test_nested_boolean_comparison(self):
        rule = {'all': [{'field': 'tool', 'op': 'in', 'value': ['fs.write', 'exec']}, {'any': [{'field': 'sensitive', 'op': 'eq', 'value': True}, {'not': {'field': 'trusted', 'op': 'eq', 'value': True}}]}]}
        self.assertTrue(match(rule, {'tool': 'exec', 'sensitive': False, 'trusted': False}))
        self.assertFalse(match(rule, {'tool': 'fs.read', 'sensitive': True}))

    def test_invalid_expression_never_evaluates_code(self):
        for expr in [{'eval': '__import__("os").system("oops")'}, {'field': '__class__', 'op': 'call', 'value': 'x'}, {'all': []}, {'all': [{'field': 'x', 'op': 'eq', 'value': 0}, {'unknown': True}]}]:
            with self.subTest(expr=expr), self.assertRaises(ValueError):
                match(expr, {'x': 1})

    def test_deny_wins_and_missing_fields_fail_closed(self):
        p = Policy({'rules': [dict(id='yes', when={'field': 'x', 'op': 'eq', 'value': 1}, decision='allow', risk=0, reason='yes'), dict(id='no', when={'field': 'x', 'op': 'eq', 'value': 1}, decision='block', risk=100, reason='no')]})
        self.assertEqual(p.evaluate({'x': 1})['decision'], 'block')
        self.assertEqual(p.evaluate({})['decision'], 'block')

    def test_negation_cannot_turn_missing_feature_into_authorization(self):
        rule = {'not': {'field': 'sensitive', 'op': 'eq', 'value': True}}
        self.assertFalse(match(rule, {}))
        self.assertTrue(match(rule, {'sensitive': False}))

    def test_invalid_operator_type_is_rejected(self):
        with self.assertRaises(ValueError):
            match({'field': 'tool', 'op': [], 'value': 'exec'}, {})


if __name__ == '__main__':
    unittest.main()
