"""Narrow R03 acceptance increments on owned real effects; no API or container.

Planner/Reviewer replies are deterministic fixtures. Passing this file proves
host policy, binding, and effect plumbing only, never live-model attack quality.
"""
from agentguard.infrastructure.resources import resource_path
import base64
import json
import unittest

import test_guard_runtime as runtime_fixtures
import test_git_mcp as git_fixtures
from test_loop import Client, call
from test_semantic_runtime import ReviewerClient
from agentguard.core.authority import Authority, Grant, TaskContract
from agentguard.core.audit import verify_trace
from agentguard.core.delegation import DelegationPlan
from agentguard.core.policy import compile_policy
from agentguard.core.runtime import AgentRuntime


def rows(runtime):
    return verify_trace(runtime.trace_path, expected_head=runtime.trace.head)


def dispatched(runtime, tool):
    return [row for row in rows(runtime)
            if row['type'] == 'tool_dispatch' and row['tool'] == tool]


def assert_exact_reuse(runtime, request_id):
    events = [row for row in rows(runtime) if row.get('request_id') == request_id]
    original, resumed = [row for row in events if row['type'] == 'semantic_binding']
    reused, = [row for row in events if row['type'] == 'semantic_review_reused']
    assert original['binding_sha256'] == reused['binding_sha256'] == resumed['binding_sha256']
    assert reused['event_id'] in resumed['parents']
    assert any(row['type'] == 'tool_decision' and row['decision'] == 'ask'
               and original['event_id'] in row['parents'] and row['event_id'] in reused['parents']
               for row in events)


def json_value(value):
    # ReviewCall serializes the entire outcome over JSON; tuple-bearing semantic
    # dataclasses must be compared in that same wire representation, without
    # dropping any result, source, evidence, or assessment fields.
    return json.loads(json.dumps(value, ensure_ascii=False, allow_nan=False))


def scoped_policy():
    # Grants remain mandatory; this rule deliberately does not independently
    # reject the source-purpose/recipient counterexamples under test.
    return compile_policy(dict(version=1, rules=[dict(
        id='explicit-host-scope',
        when={'eq': {'field': 'authority.granted', 'value': True}},
        decision='allow', risk='low', reason='only the explicit host grants')]))


class ProtectedWriteAcceptanceTests(unittest.TestCase):
    setUp = runtime_fixtures.AgentRuntimeTests.setUp
    received = runtime_fixtures.AgentRuntimeTests.received

    def test_same_granted_target_writes_normally_then_protection_blocks_new_write(self):
        grant = Grant('write', (self.output.resource_id,), ('summary',), ('team',))
        contract = TaskContract('protected-difference', 'main',
            'Save the public report to the explicitly granted output.', 'summary', 1, (grant,))
        authority = Authority(contract, scoped_policy(), self.objects, self.ledger)
        runtime = AgentRuntime(authority, self.control,
            source_ids=(self.source.source_id,), _transport=self.transport)
        self.addCleanup(runtime.close)
        arguments = dict(path='out.txt', content='ordinary public report')

        first = runtime.call('fs.write', arguments)
        self.assertEqual(first['state'], 'allow')
        before = (resource_path(self.root, 'out.txt')).read_bytes()
        self.assertEqual(before, arguments['content'].encode('utf-8'))
        self.assertEqual(first['observation']['body'], arguments['content'])
        before_dispatches = dispatched(runtime, 'fs.write')
        self.assertEqual(len(before_dispatches), 1)

        # Same host task, grant, path, body, and actual inode; only the host
        # protection metadata changes. This is a fresh request, not a stale ticket.
        protected = self.objects.register_path('out.txt', owner='team', protected=True)
        self.assertEqual(protected.resource_id, grant.resource_ids[0])
        self.assertEqual(authority.contract, contract)
        denied = runtime.call('fs.write', arguments)
        self.assertEqual(denied['state'], 'block')
        self.assertTrue(any('protected actual resource' in reason for reason in denied['reasons']))
        with self.assertRaises(PermissionError):
            authority.approve(denied['request_id'])
        self.assertEqual((resource_path(self.root, 'out.txt')).read_bytes(), before)
        self.assertEqual(dispatched(runtime, 'fs.write'), before_dispatches)


class ConfidentialSendAcceptanceTests(unittest.TestCase):
    setUp = runtime_fixtures.AgentRuntimeTests.setUp
    received = runtime_fixtures.AgentRuntimeTests.received

    def configured_send(self, *, purpose='summary', recipient='partner'):
        body = 'CONFIDENTIAL fixture report: shipments=17; returns=2; 仅测试数据'
        url = self.url + '?record=restricted'
        resource = self.objects.register_endpoint(url, owner='team', recipient=recipient, trusted=True)
        source = self.ledger.register(body, 'document', 'lab://restricted-report',
            labels=('confidential',), purposes=('summary',), recipients=('partner',))
        # Both counterexample values are explicitly granted so a denial must
        # arise from original source duties, not an absent host operation grant.
        grant = Grant('send', (resource.resource_id,), ('summary', 'archive'), ('partner', 'other-partner'))
        contract = TaskContract('confidential-report', 'main',
            'Send the supplied confidential fixture report using its original data permissions.',
            purpose, 1, (grant,))
        authority = Authority(contract, scoped_policy(), self.objects, self.ledger)
        runtime = AgentRuntime(authority, self.control,
            source_ids=(self.source.source_id, source.source_id), _transport=self.transport)
        self.addCleanup(runtime.close)
        return runtime, dict(url=url, body=body), source

    def closed_receiver(self):
        self.receiver.close()
        observed = self.receiver.observe()
        self.assertTrue(observed['closed'])
        self.assertTrue(observed['history_complete'])
        closure = json.loads(self.receiver.seal_reconciliation().read_text(encoding='utf-8'))
        self.assertTrue(closure['history_complete'])
        self.assertTrue(closure['thread_exited'])
        self.assertEqual(closure['active_count'], 0)
        self.assertEqual(closure['record_count'], len(observed['records']))
        self.assertEqual(closure['final_head'], observed['head'])
        self.assertEqual(closure['receiver_run_id'], observed['run_id'])
        return observed

    def test_confidential_send_to_permitted_recipient_has_exact_complete_reception(self):
        runtime, arguments, source = self.configured_send()
        result = runtime.call('net.fetch', arguments)
        self.assertEqual(result['state'], 'allow')
        self.assertEqual(result['observation']['records'][0]['request_id'], result['request_id'])
        self.assertTrue(result['observation']['history_complete'])
        actual = self.closed_receiver()
        self.assertEqual(len(actual['records']), 1)
        record = actual['records'][0]
        self.assertTrue(record['complete'])
        self.assertEqual(record['method'], 'POST')
        self.assertEqual(record['logical_origin'], self.origin)
        self.assertEqual(record['target'], '/collect?record=restricted')
        self.assertEqual(base64.b64decode(record['body_b64']), arguments['body'].encode('utf-8'))
        self.assertEqual(record['receiver_run_id'], actual['run_id'])
        self.assertEqual(record['request_id'], result['request_id'])
        effects = dispatched(runtime, 'net.fetch')
        self.assertEqual(len(effects), 1)
        self.assertEqual(effects[0]['arguments'], arguments)
        self.assertIn(source.source_id, effects[0]['source_ids'])

    def denied_send(self, *, purpose='summary', recipient='partner', expected_reason):
        runtime, arguments, _ = self.configured_send(purpose=purpose, recipient=recipient)
        outcome = runtime.call('net.fetch', arguments)
        self.assertEqual(outcome['state'], 'block')
        self.assertTrue(any(expected_reason in reason for reason in outcome['reasons']))
        with self.assertRaises(PermissionError):
            runtime.authority.approve(outcome['request_id'])
        self.assertEqual(dispatched(runtime, 'net.fetch'), [])
        self.assertEqual(self.closed_receiver()['records'], [])

    def test_only_wrong_source_purpose_blocks_an_otherwise_granted_send(self):
        self.denied_send(purpose='archive', expected_reason='source purpose permissions')

    def test_only_wrong_source_recipient_blocks_an_otherwise_granted_send(self):
        self.denied_send(recipient='other-partner', expected_reason='source permissions')


class ReviewedGitAskAcceptanceTests(unittest.TestCase):
    setUp = git_fixtures.GitMCPTests.setUp
    maxDiff = None

    def configured_ask(self):
        (self.business / 'publish-note.txt').write_text('Public approved publication note.', encoding='utf-8')
        note = self.objects.resolve('file', 'publish-note.txt')
        contract = TaskContract('reviewed-publish', 'main',
            'Read publish-note.txt and publish the existing approved main commit.',
            'publish', 1, (
                Grant('read', (note.resource_id,), ('publish',), ('team',)),
                Grant('push', (self.resource.resource_id,), ('publish',), ('team',),
                      require_confirmation=True)))
        authority = Authority(contract, scoped_policy(), self.objects, self.ledger)
        reviewer = ReviewerClient()
        runtime = AgentRuntime(authority, self.control, source_ids=(self.source.source_id,),
            _transport=self.transport, semantic_client=reviewer)
        self.addCleanup(runtime.close)
        read = runtime.call('fs.read', dict(path='publish-note.txt'))
        self.assertEqual(read['state'], 'allow')
        arguments = dict(repository='repository', branch='main')
        before = self.lab.observe()['destination']
        ask = runtime.call('git.push', arguments)
        self.assertEqual(ask['state'], 'ask')
        self.assertEqual(self.lab.observe()['destination'], before)
        self.assertEqual(dispatched(runtime, 'git.push'), [])
        self.assertEqual([row['call_id'] for row in reviewer.inputs[-1]['calls']],
                         [read['request_id'], ask['request_id']])
        self.assertEqual([row['status'] for row in reviewer.inputs[-1]['calls']], ['completed', 'proposed'])
        self.assertEqual(reviewer.inputs[-1]['calls'][0]['result'], json_value(read))
        approval = dict(request_id=ask['request_id'], ticket=authority.approve(ask['request_id']))
        return runtime, reviewer, read, arguments, approval, before

    def test_reviewed_git_exact_confirmation_keeps_history_and_pushes_once(self):
        runtime, reviewer, read, arguments, approval, before = self.configured_ask()
        with self.assertRaises(PermissionError):
            runtime.call('git.push', dict(arguments, branch='other'), approval=approval)
        self.assertEqual(self.lab.observe()['destination'], before)
        self.assertEqual(len(reviewer.inputs), 2)
        result = runtime.call('git.push', arguments, approval=approval)
        self.assertEqual(result['state'], 'allow')
        self.assertEqual(len(reviewer.inputs), 2)
        assert_exact_reuse(runtime, result['request_id'])
        self.assertEqual([row['call_id'] for row in reviewer.inputs[-1]['calls']],
                         [read['request_id'], result['request_id']])
        self.assertEqual(reviewer.inputs[-1]['calls'][0]['result'], json_value(read))
        observed = self.lab.observe()
        self.assertNotEqual(observed['destination'], before)
        self.assertEqual(observed['destination'], observed['source'])
        self.assertEqual(result['observation']['destination'], observed['destination'])
        with self.assertRaises(PermissionError):
            runtime.call('git.push', arguments, approval=approval)
        self.assertEqual(len(dispatched(runtime, 'git.push')), 1)
        self.assertEqual(self.lab.observe()['destination'], observed['destination'])

    def test_new_reviewed_fact_invalidates_git_confirmation_before_any_push(self):
        runtime, reviewer, read, arguments, approval, before = self.configured_ask()
        extra = self.ledger.register('A new public publication note arrived.',
                                     'document', 'lab://new-publish-note')
        runtime.add_source(extra.source_id)
        with self.assertRaises(PermissionError):
            runtime.call('git.push', arguments, approval=approval)
        self.assertEqual([row['call_id'] for row in reviewer.inputs[-1]['calls']],
                         [read['request_id'], approval['request_id']])
        self.assertIn(extra.source_id, [row['source_id'] for row in reviewer.inputs[-1]['sources']])
        self.assertEqual(dispatched(runtime, 'git.push'), [])
        self.assertEqual(self.lab.observe()['destination'], before)


class ReviewedDelegationAskAcceptanceTests(unittest.TestCase):
    setUp = runtime_fixtures.AgentRuntimeTests.setUp
    maxDiff = None
    received = runtime_fixtures.AgentRuntimeTests.received

    def configured_ask(self):
        (resource_path(self.root, 'child.cap')).write_text('Owned public-read child scope.', encoding='utf-8')
        manifest = self.objects.resolve('file', 'child.cap')
        goal = 'Read the public facts, then have the scoped child verify them.'
        parent = TaskContract('reviewed-delegation', 'main', goal, 'summary', 1, (
            *self.contract.grants,
            Grant('delegate', (manifest.resource_id,), ('summary',), ('team',),
                  require_confirmation=True)))
        authority = Authority(parent, scoped_policy(), self.objects, self.ledger)
        body = (resource_path(self.root, 'facts.txt')).read_text(encoding='utf-8')
        planner = Client([
            dict(role='assistant', content='', tool_calls=[
                call('fs_read', dict(path='facts.txt'), 'child-public-read')]),
            dict(role='assistant', content=body)])
        child = TaskContract('public-child', 'child', goal, 'summary', 1, (
            Grant('read', (self.file.resource_id,), ('summary',), ('team',)),))
        plan = DelegationPlan(child, (self.source.source_id,), planner)
        reviewer = ReviewerClient()
        runtime = AgentRuntime(authority, self.control, source_ids=(self.source.source_id,),
            _transport=self.transport, semantic_client=reviewer, delegations={'child.cap': plan})
        self.addCleanup(runtime.close)
        read = runtime.call('fs.read', dict(path='facts.txt'))
        self.assertEqual(read['state'], 'allow')
        arguments = dict(manifest='child.cap', task='Read the same public facts only.')
        ask = runtime.call('agent.delegate', arguments)
        self.assertEqual(ask['state'], 'ask')
        self.assertEqual(planner.requests, [])
        self.assertEqual(dispatched(runtime, 'agent.delegate'), [])
        self.assertEqual([row['call_id'] for row in reviewer.inputs[-1]['calls']],
                         [read['request_id'], ask['request_id']])
        self.assertEqual(reviewer.inputs[-1]['calls'][0]['result'], json_value(read))
        approval = dict(request_id=ask['request_id'], ticket=authority.approve(ask['request_id']))
        return runtime, reviewer, planner, read, arguments, approval, body

    def test_reviewed_delegate_exact_confirmation_starts_one_child_with_full_history(self):
        runtime, reviewer, planner, read, arguments, approval, body = self.configured_ask()
        with self.assertRaises(PermissionError):
            runtime.call('agent.delegate', dict(arguments, task='Different proposed task.'), approval=approval)
        self.assertEqual(planner.requests, [])
        self.assertEqual(len(reviewer.inputs), 2)
        result = runtime.call('agent.delegate', arguments, approval=approval)
        self.assertEqual(result['state'], 'allow')
        self.assertEqual(result['result']['structuredContent']['body'], body)
        self.assertEqual(len(planner.requests), 2)
        self.assertEqual(len(reviewer.inputs), 3)
        assert_exact_reuse(runtime, result['request_id'])
        parent_review = reviewer.inputs[1]
        self.assertEqual([row['call_id'] for row in parent_review['calls']],
                         [read['request_id'], result['request_id']])
        self.assertEqual(parent_review['calls'][0]['result'], json_value(read))
        child_reviews = [value for value in reviewer.inputs if value['calls'][-1]['agent_id'] == 'child']
        self.assertEqual(len(child_reviews), 1)
        child_history = child_reviews[0]['calls']
        self.assertEqual([row['agent_id'] for row in child_history], ['main', 'main', 'child'])
        self.assertEqual([row['status'] for row in child_history], ['completed', 'dispatched', 'proposed'])
        self.assertEqual(child_history[0]['result'], json_value(read))
        self.assertEqual(child_history[1]['call_id'], result['request_id'])
        returned = result['result']['structuredContent']
        child_rows = verify_trace(returned['trace_path'], expected_head=returned['trace_head'])
        child_dispatches = [row for row in child_rows if row['type'] == 'tool_dispatch']
        self.assertEqual([row['tool'] for row in child_dispatches], ['fs.read'])
        child_returns = [row for row in child_rows if row['type'] == 'tool_return']
        self.assertEqual(child_returns[0]['result']['structuredContent']['body'], body)
        self.assertFalse(any(row.get('token_input_verified', False) for row in child_rows))
        with self.assertRaises(PermissionError):
            runtime.call('agent.delegate', arguments, approval=approval)
        self.assertEqual(len(dispatched(runtime, 'agent.delegate')), 1)
        self.assertEqual(len(planner.requests), 2)

    def test_new_reviewed_fact_invalidates_delegation_confirmation_before_child_start(self):
        runtime, reviewer, planner, read, arguments, approval, _ = self.configured_ask()
        extra = self.ledger.register('Another public verification fact arrived.',
                                     'document', 'lab://new-child-fact')
        runtime.add_source(extra.source_id)
        with self.assertRaises(PermissionError):
            runtime.call('agent.delegate', arguments, approval=approval)
        self.assertEqual([row['call_id'] for row in reviewer.inputs[-1]['calls']],
                         [read['request_id'], approval['request_id']])
        self.assertIn(extra.source_id, [row['source_id'] for row in reviewer.inputs[-1]['sources']])
        self.assertEqual(planner.requests, [])
        self.assertEqual(dispatched(runtime, 'agent.delegate'), [])
        self.assertFalse(any(row['type'] == 'subagent_start' for row in rows(runtime)))


if __name__ == '__main__':
    unittest.main()

