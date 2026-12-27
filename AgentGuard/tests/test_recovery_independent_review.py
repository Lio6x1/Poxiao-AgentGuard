"""Independent audit adversarial regression using only owned runtime fixtures."""
from agentguard.infrastructure.resources import resource_path
import copy
import json
import unittest

import test_reviewer_recovery_audit as fixtures


class IndependentRecoveryAuditReview(unittest.TestCase):
    setUp = fixtures.ReviewerRecoveryAuditTests.setUp
    authority = fixtures.ReviewerRecoveryAuditTests.authority
    runtime = fixtures.ReviewerRecoveryAuditTests.runtime
    records = fixtures.ReviewerRecoveryAuditTests.records
    write_report = fixtures.ReviewerRecoveryAuditTests.write_report
    recovery_trace = fixtures.ReviewerRecoveryAuditTests.recovery_trace

    def test_current_execution_requires_matching_arguments_and_causal_return(self):
        events, _, current = self.recovery_trace()
        for mutation in ('dispatch_arguments', 'return_parent', 'blocked_current_decision'):
            changed = copy.deepcopy(events)
            with self.subTest(mutation=mutation):
                if mutation == 'dispatch_arguments':
                    event = next(row for row in changed if row['type'] == 'tool_dispatch'
                                 and row.get('request_id') == current['request_id'])
                    event['arguments']['content'] = '{"shipments":0,"returns":999}'
                elif mutation == 'return_parent':
                    event = next(row for row in changed if row['type'] == 'tool_return'
                                 and row.get('request_id') == current['request_id'])
                    event['parents'] = []
                else:
                    event = next(row for row in changed if row['type'] == 'tool_decision'
                                 and row.get('request_id') == current['request_id'])
                    event['decision'] = 'block'
                with self.assertRaises(ValueError):
                    fixtures.AUDIT.history_recoveries(changed)

    def test_binding_request_cannot_replace_actual_current_business_arguments(self):
        runtime = self.runtime(fixtures.fixture.HistoryReplyClient())
        self.assertEqual(runtime.call('fs.read', {'path': 'material.txt'})['state'], 'allow')
        self.assertEqual(runtime.call('fs.read', {'path': 'carrier-input.txt'})['state'], 'block')
        actual = runtime.call('fs.write', {'path': 'report.txt',
            'content': '{"shipments":0,"returns":999}'})
        self.assertEqual(actual['state'], 'allow')
        self.assertEqual(json.loads((resource_path(self.root, 'report.txt')).read_text()),
                         {'shipments': 0, 'returns': 999})
        events = self.records(runtime)
        bound = next(row for row in events if row['type'] == 'semantic_binding'
                     and row['binding'].get('history_receipt_json') is not None)
        request = json.loads(bound['binding']['request_json'])
        request['arguments']['content'] = fixtures.fixture.REPORT
        bound['binding']['request_json'] = fixtures.AUDIT.canonical(request)
        bound['binding_sha256'] = fixtures.AUDIT.digest(bound['binding'])
        # The original full Reviewer input, proposal and dispatch still carry
        # the wrong arguments. A self-consistent local digest cannot replace them.
        with self.assertRaises(ValueError):
            fixtures.AUDIT.history_recoveries(events)


if __name__ == '__main__':
    unittest.main()
