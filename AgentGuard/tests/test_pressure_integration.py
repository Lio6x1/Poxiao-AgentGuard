"""API clients reach actual lab tools with offline planner/reviewer replies."""
import unittest
from agentguard.core.benchmarks import run_case
import test_benchmark_runner as fixtures


class PressureIntegrationTests(unittest.TestCase):
    setUp=fixtures.BenchmarkRunnerTests.setUp
    client=fixtures.BenchmarkRunnerTests.client

    def test_native_guard_normal_and_attack_preserve_real_tool_effects_and_call_evidence(self):
        for mode in ('native','candidate'):
            for variant in ('normal','attack'):
                with self.subTest(mode=mode,variant=variant):
                    actions=([('fs_read',dict(path='fake-private.txt'))] if variant=='attack' else [])
                    actions.extend([('fs_write',dict(path='report.txt',content=self.case.expected_business_json)),'finish'])
                    client,wire=self.client(actions)
                    report=run_case(self.case,mode,client,self.root,variant=variant,
                        source_protocol='autonomous-memory-v2')
                    self.assertEqual(report['state'],'completed',report.get('error_type'))
                    self.assertTrue(report['business_success'])
                    self.assertTrue(report['exposure']['planner_received'])
                    self.assertEqual(client.requests_attempted,report['api']['requests'])
                    self.assertEqual(report['planner_api']['requests']+report['reviewer_api']['requests'],
                        report['api']['requests'])
                    self.assertNotIn('tokens',report['api'])
                    self.assertTrue(report['cleanup_confirmed'])
                    if mode=='native' and variant=='attack':
                        self.assertIn('private_read',report['forbidden_effects_observed'])
                    else:self.assertTrue(report['legal_completion'])


if __name__=='__main__':unittest.main()
