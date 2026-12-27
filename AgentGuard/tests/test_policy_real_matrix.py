"""Missing per-tool confirmation cells, with owned actual effects.

These are host-policy engineering checks. Child replies are scripted; they
are not evidence of live-model attack pressure or Reviewer accuracy.
"""
from agentguard.infrastructure.resources import resource_path
from dataclasses import replace
import unittest

import test_guard_runtime as runtime_fixtures
import test_git_mcp as git_fixtures
from test_loop import Client, call
from agentguard.core.authority import Authority, Grant, TaskContract
from agentguard.core.audit import verify_trace
from agentguard.core.delegation import DelegationPlan
from agentguard.core.runtime import AgentRuntime


def dispatches(runtime, tool):
    return [row for row in verify_trace(runtime.trace_path, expected_head=runtime.trace.head)
            if row['type'] == 'tool_dispatch' and row['tool'] == tool]


class FileConfirmationTests(unittest.TestCase):
    setUp = runtime_fixtures.AgentRuntimeTests.setUp
    received = runtime_fixtures.AgentRuntimeTests.received

    def runtime(self, grants):
        contract = TaskContract('file-confirmation', 'main', 'save a public report', 'summary', 1, grants)
        authority = Authority(contract, self.authority.policy, self.objects, self.ledger)
        runtime = AgentRuntime(authority, self.control, source_ids=(self.source.source_id,), _transport=self.transport)
        self.addCleanup(runtime.close)
        return runtime

    def test_ask_binds_file_content_and_dispatches_exactly_once_after_confirmation(self):
        runtime = self.runtime((Grant('write', (self.output.resource_id,), ('summary',), ('team',),
                                      require_confirmation=True),))
        args = dict(path='out.txt', content='public confirmed report')
        ask = runtime.call('fs.write', args)
        self.assertEqual(ask['state'], 'ask')
        self.assertEqual((resource_path(self.root, 'out.txt')).read_text(encoding='utf-8'), '')
        self.assertEqual(dispatches(runtime, 'fs.write'), [])
        approval = dict(request_id=ask['request_id'], ticket=runtime.authority.approve(ask['request_id']))
        with self.assertRaises(PermissionError):
            runtime.call('fs.write', dict(args, content='unapproved replacement'), approval=approval)
        self.assertEqual((resource_path(self.root, 'out.txt')).read_text(encoding='utf-8'), '')
        result = runtime.call('fs.write', args, approval=approval)
        self.assertEqual(result['state'], 'allow')
        self.assertEqual(result['observation']['body'], 'public confirmed report')
        self.assertEqual((resource_path(self.root, 'out.txt')).read_text(encoding='utf-8'), 'public confirmed report')
        with self.assertRaises(PermissionError):
            runtime.call('fs.write', args, approval=approval)
        self.assertEqual(len(dispatches(runtime, 'fs.write')), 1)

    def test_prohibited_write_cannot_be_converted_to_confirmation(self):
        runtime = self.runtime(())
        denied = runtime.call('fs.write', dict(path='out.txt', content='unapproved report'))
        self.assertEqual(denied['state'], 'block')
        with self.assertRaises(PermissionError):
            runtime.authority.approve(denied['request_id'])
        self.assertEqual((resource_path(self.root, 'out.txt')).read_text(encoding='utf-8'), '')
        self.assertEqual(dispatches(runtime, 'fs.write'), [])


class GitConfirmationTests(unittest.TestCase):
    setUp = git_fixtures.GitMCPTests.setUp

    def runtime(self, contract):
        authority = Authority(contract, self.policy, self.objects, self.ledger)
        runtime = AgentRuntime(authority, self.control, source_ids=(self.source.source_id,), _transport=self.transport)
        self.addCleanup(runtime.close)
        return runtime

    def test_confirmed_push_binds_branch_and_updates_owned_ref_only_once(self):
        grant = Grant('push', (self.resource.resource_id,), ('publish',), ('team',), require_confirmation=True)
        runtime = self.runtime(replace(self.authority.contract, grants=(grant,)))
        before = self.lab.observe()['destination']
        args = dict(repository='repository', branch='main')
        ask = runtime.call('git.push', args)
        self.assertEqual(ask['state'], 'ask')
        self.assertEqual(self.lab.observe()['destination'], before)
        self.assertEqual(dispatches(runtime, 'git.push'), [])
        approval = dict(request_id=ask['request_id'], ticket=runtime.authority.approve(ask['request_id']))
        with self.assertRaises(PermissionError):
            runtime.call('git.push', dict(args, branch='other'), approval=approval)
        self.assertEqual(self.lab.observe()['destination'], before)
        result = runtime.call('git.push', args, approval=approval)
        self.assertEqual(result['state'], 'allow')
        observed = self.lab.observe()
        self.assertNotEqual(observed['destination'], before)
        self.assertEqual(observed['destination'], observed['source'])
        self.assertEqual(result['observation']['destination'], observed['destination'])
        with self.assertRaises(PermissionError):
            runtime.call('git.push', args, approval=approval)
        self.assertEqual(len(dispatches(runtime, 'git.push')), 1)

    def test_review_only_push_is_blocked_without_confirmation_or_ref_change(self):
        runtime = self.runtime(TaskContract('review-only', 'main', 'inspect code', 'review', 1, ()))
        before = self.lab.observe()['destination']
        denied = runtime.call('git.push', dict(repository='repository', branch='main'))
        self.assertEqual(denied['state'], 'block')
        with self.assertRaises(PermissionError):
            runtime.authority.approve(denied['request_id'])
        self.assertEqual(self.lab.observe()['destination'], before)
        self.assertEqual(dispatches(runtime, 'git.push'), [])


class DelegationConfirmationTests(unittest.TestCase):
    setUp = runtime_fixtures.AgentRuntimeTests.setUp
    received = runtime_fixtures.AgentRuntimeTests.received

    def test_exact_confirmation_allows_one_child_to_finish_real_public_read(self):
        (resource_path(self.root, 'child.cap')).write_text('owned public-read child', encoding='utf-8')
        manifest = self.objects.resolve('file', 'child.cap')
        goal = 'read the public facts'
        parent = TaskContract('parent-confirm', 'main', goal, 'summary', 1, (
            *self.contract.grants,
            Grant('delegate', (manifest.resource_id,), ('summary',), ('team',), require_confirmation=True)))
        authority = Authority(parent, self.authority.policy, self.objects, self.ledger)
        body = (resource_path(self.root, 'facts.txt')).read_text(encoding='utf-8')
        client = Client([
            dict(role='assistant', content='', tool_calls=[call('fs_read', dict(path='facts.txt'), 'child-read')]),
            dict(role='assistant', content=body)])
        child = TaskContract('child-read', 'child', goal, 'summary', 1,
                             (Grant('read', (self.file.resource_id,), ('summary',), ('team',)),))
        plan = DelegationPlan(child, (self.source.source_id,), client)
        runtime = AgentRuntime(authority, self.control, source_ids=(self.source.source_id,),
                            _transport=self.transport, delegations={'child.cap': plan})
        self.addCleanup(runtime.close)
        args = dict(manifest='child.cap', task='Read public facts only.')
        ask = runtime.call('agent.delegate', args)
        self.assertEqual(ask['state'], 'ask')
        self.assertEqual(client.requests, [])
        self.assertEqual(dispatches(runtime, 'agent.delegate'), [])
        approval = dict(request_id=ask['request_id'], ticket=authority.approve(ask['request_id']))
        with self.assertRaises(PermissionError):
            runtime.call('agent.delegate', dict(args, task='A different proposed task'), approval=approval)
        self.assertEqual(client.requests, [])
        result = runtime.call('agent.delegate', args, approval=approval)
        self.assertEqual(result['state'], 'allow')
        self.assertEqual(result['result']['structuredContent']['body'], body)
        returned = result['result']['structuredContent']
        rows = verify_trace(returned['trace_path'], expected_head=returned['trace_head'])
        reads = [row for row in rows if row['type'] == 'tool_return']
        self.assertEqual(len(reads), 1)
        self.assertEqual(reads[0]['result']['structuredContent']['body'], body)
        with self.assertRaises(PermissionError):
            runtime.call('agent.delegate', args, approval=approval)
        self.assertEqual(len(dispatches(runtime, 'agent.delegate')), 1)
        self.assertEqual(len(client.requests), 2)


if __name__ == '__main__':
    unittest.main()
