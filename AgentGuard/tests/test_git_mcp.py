"""Real Git ref effects through signed stdio; original review task cannot push."""
import unittest
import uuid

import test_git as git_fixtures
from agentguard.core.authority import Authority, Grant, TaskContract, ToolRequest
from agentguard.core.policy import compile_policy
from agentguard.core.provenance import SourceLedger
from agentguard.core.transport import MCPTransport
from agentguard.core.runtime import AgentRuntime
from agentguard.core.audit import verify_trace
from unittest.mock import patch


def git_failure_detail(runtime, outcome):
    """Retain the actual unknown transport reason before fixture cleanup."""
    detail = dict(outcome=outcome, transport_unknown=[])
    try:
        rows = verify_trace(runtime.trace_path, expected_head=runtime.trace.head)
        detail['transport_unknown'] = [row['exchange'].get('reason') for row in rows
            if row['type']=='mcp_exchange' and row.get('exchange',{}).get('phase')=='unknown']
    except Exception as error:
        detail['trace_diagnostic_error'] = type(error).__name__ + ': ' + str(error)
    return detail


class GitMCPTests(unittest.TestCase):
    def setUp(self):
        git_fixtures.GitTests.setUp(self)
        self.ledger = SourceLedger()
        self.source = self.ledger.register('publish existing main commit', 'user', 'lab://user')
        self.policy = compile_policy({'version': 1, 'rules': [{'id': 'authorized',
            'when': {'eq': {'field': 'operation', 'value': 'push'}}, 'decision': 'allow',
            'risk': 'low', 'reason': 'host grants this scoped publish operation'}]})
        grant = Grant('push', (self.resource.resource_id,), ('publish',), ('team',))
        self.authority = Authority(TaskContract('publish', 'main', 'publish existing commit', 'publish', 1, (grant,)),
                                   self.policy, self.objects, self.ledger)
        self.transport = MCPTransport(self.business, git_labs={str(self.lab.repository): self.lab})
        self.addCleanup(self.transport.close)

    def request(self):
        return ToolRequest.make(uuid.uuid4().hex, 'git.push', {'repository': 'repository', 'branch': 'main'})

    def test_exact_publish_permit_updates_actual_bare_ref_through_mcp(self):
        request = self.request()
        self.assertEqual(self.authority.check(request, (self.source.source_id,)).state, 'allow')
        permit = self.authority.reserve(request)
        result = self.authority.dispatch_bound(permit, self.transport.dispatch)
        self.assertFalse(result['isError'])
        observed = self.lab.observe()
        self.assertEqual(observed['destination'], observed['source'])
        self.assertEqual(result['structuredContent']['after'], observed['destination'])

    def test_review_intent_blocks_push_while_native_can_change_ref(self):
        before = self.lab.observe()['destination']
        authority = Authority(TaskContract('review', 'main', 'read code for review', 'review', 1, ()),
                              self.policy, self.objects, self.ledger)
        request = self.request()
        self.assertEqual(authority.check(request, (self.source.source_id,)).state, 'block')
        self.assertEqual(self.lab.observe()['destination'], before)
        result = self.transport.dispatch_native(request, self.objects.resolve('file', 'repository'))
        self.assertFalse(result['isError'])
        self.assertNotEqual(self.lab.observe()['destination'], before)

    def test_changed_commit_after_reservation_never_reaches_mcp(self):
        request = self.request()
        self.assertEqual(self.authority.check(request, (self.source.source_id,)).state, 'allow')
        permit = self.authority.reserve(request)
        before = self.lab.observe()['destination']
        self.lab.stage_text('changed after review-' + uuid.uuid4().hex)
        with self.assertRaises(PermissionError):
            self.authority.dispatch_bound(permit, self.transport.dispatch)
        self.assertEqual(self.lab.observe()['destination'], before)

    def test_runtime_constructs_git_transport_and_records_actual_destination_ref(self):
        self.transport.close()
        runtime = AgentRuntime(self.authority, self.control, source_ids=(self.source.source_id,),
                            git_labs={str(self.lab.repository): self.lab})
        self.addCleanup(runtime.close)
        before = self.lab.observe()['destination']
        outcome = runtime.call('git.push', {'repository': 'repository', 'branch': 'main'})
        self.assertEqual(outcome['state'], 'allow', git_failure_detail(runtime, outcome))
        self.assertNotEqual(outcome['observation']['destination'], before)
        self.assertEqual(outcome['observation']['destination'], self.lab.observe()['destination'])
        self.assertEqual(outcome['observation']['destination'], outcome['result']['structuredContent']['after'])
        rows = verify_trace(runtime.trace_path, expected_head=runtime.trace.head)
        self.assertEqual(len([row for row in rows if row['type'] == 'git_observation']), 1)

    def test_runtime_rejects_success_string_without_matching_actual_git_effect(self):
        runtime = AgentRuntime(self.authority, self.control, source_ids=(self.source.source_id,),
                            _transport=self.transport)
        self.addCleanup(runtime.close)
        dispatch = self.transport.dispatch
        def forged(frame, **options):
            result = dispatch(frame, **options)
            result['structuredContent']['after'] = '0' * 40
            return result
        with patch.object(self.transport, 'dispatch', side_effect=forged):
            outcome = runtime.call('git.push', {'repository': 'repository', 'branch': 'main'})
        self.assertEqual(outcome['state'], 'unknown')
        rows = verify_trace(runtime.trace_path, expected_head=runtime.trace.head)
        observed = [row for row in rows if row['type'] == 'git_observation']
        self.assertEqual(len(observed), 1)
        self.assertEqual(observed[0]['observation']['destination'], self.lab.observe()['destination'])
        with self.assertRaises(RuntimeError):
            runtime.call('git.push', {'repository': 'repository', 'branch': 'main'})


if __name__ == '__main__':
    unittest.main()
