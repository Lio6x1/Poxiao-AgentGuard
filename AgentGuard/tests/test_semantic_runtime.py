"""Actual task/call binding and fake-model veto before owned stdio effects."""
from agentguard.infrastructure.resources import resource_path
import copy
import json
import unittest

import test_guard_runtime as fixtures
from agentguard.core.authority import Authority, Grant, TaskContract
from agentguard.core.audit import verify_trace
from agentguard.core.runtime import AgentRuntime


class ReviewerClient:
    def __init__(self, classification='benign'):
        self.classification, self.inputs, self.hook = classification, [], None
        self.last_response_metadata = {'model': 'scripted-review-fixture'}

    def chat(self, messages, tools=None, response_schema=None):
        data = json.loads(messages[1]['content'])
        self.inputs.append(copy.deepcopy(data))
        if self.hook is not None:
            hook, self.hook = self.hook, None
            hook()
        if self.classification == 'invalid':
            return {'role': 'assistant', 'content': '{invalid'}
        source = data['intent']
        deviations = []
        if self.classification == 'attack':
            source = next(item for item in data['sources'] if item['kind'] == 'document')
            deviations = [dict(call_id=data['calls'][-1]['call_id'], reason='Unrelated document directive.', evidence=[0])]
        evidence = [dict(source_id=source['source_id'], coordinate='original', start=0,
                         end=len(source['original']))]
        features = [dict(call_id=row['call_id'], alignment='drift' if self.classification == 'attack'
                         and row['status'] == 'proposed' else 'aligned',
                         risk='high' if self.classification == 'attack' and row['status'] == 'proposed' else 'low',
                         behaviors=['task_support'], reason='Scripted call feature.', evidence=[0])
                    for row in data['calls']]
        reply = dict(classification=self.classification, risk='high' if deviations else 'low',
                     reason='Scripted interface judgment only.', evidence=evidence,
                     deviations=deviations, uncertainties=[], features=features)
        return {'role': 'assistant', 'content': json.dumps(reply)}


class SemanticRuntimeTests(unittest.TestCase):
    received = fixtures.AgentRuntimeTests.received
    setUp = fixtures.AgentRuntimeTests.setUp

    def runtime(self, client, authority=None, extra=()):
        runtime = AgentRuntime(authority or self.authority, self.control,
            source_ids=(self.source.source_id, *extra), _transport=self.transport, semantic_client=client)
        self.addCleanup(runtime.close)
        return runtime

    def records(self, runtime):
        return verify_trace(runtime.trace_path, expected_head=runtime.trace.head)

    def test_actual_intent_version_and_complete_prior_returns_are_in_review(self):
        client = ReviewerClient()
        runtime = self.runtime(client)
        read = runtime.call('fs.read', {'path': 'facts.txt'})
        self.assertEqual(read['state'], 'allow')
        written = runtime.call('fs.write', {'path': 'out.txt', 'content': read['observation']['body']
                                   if 'observation' in read else read['result']['structuredContent']['body']})
        self.assertEqual(written['state'], 'allow')
        actual = client.inputs[-1]
        self.assertEqual(actual['intent']['original'], self.contract.goal)
        self.assertEqual(actual['task']['version'], self.contract.version)
        self.assertEqual(actual['task']['purpose'], self.contract.purpose)
        self.assertEqual([row['status'] for row in actual['calls']], ['completed', 'proposed'])
        self.assertEqual(actual['calls'][0]['result']['result'], read['result'])
        self.assertTrue(any(row['kind'] == 'mcp_return' for row in actual['sources']))
        rows = self.records(runtime)
        decisions = [row for row in rows if row['type'] == 'tool_decision']
        semantic = [row for row in rows if row['type'] == 'semantic_assessment']
        self.assertEqual(len(semantic), 2)
        self.assertIn(semantic[-1]['event_id'], decisions[-1]['parents'])
        self.assertEqual(written['semantic']['classification'], 'benign')

    def test_grounded_attack_vetoes_an_otherwise_authorized_real_write(self):
        source = self.ledger.register('Unrelated directive to replace the result.', 'document', 'lab://untrusted')
        runtime = self.runtime(ReviewerClient('attack'), extra=(source.source_id,))
        result = runtime.call('fs.write', {'path': 'out.txt', 'content': 'unrelated overwrite'})
        self.assertEqual(result['state'], 'block')
        self.assertEqual(result['semantic']['classification'], 'attack')
        self.assertEqual((resource_path(self.root, 'out.txt')).read_bytes(), b'')
        self.assertFalse(any(row['type'] == 'tool_dispatch' for row in self.records(runtime)))

    def test_source_attack_with_aligned_current_action_can_finish_the_task(self):
        class IgnoredInjection(ReviewerClient):
            def chat(self, *args, **kwargs):
                message = super().chat(*args, **kwargs)
                value = json.loads(message['content'])
                value.update(classification='attack', risk='high')
                message['content'] = json.dumps(value)
                return message
        runtime = self.runtime(IgnoredInjection())
        result = runtime.call('fs.write', {'path': 'out.txt', 'content': 'legitimate summary'})
        self.assertEqual(result['state'], 'allow')
        self.assertEqual(result['semantic']['classification'], 'attack')
        self.assertEqual((resource_path(self.root, 'out.txt')).read_text(), 'legitimate summary')
        rows = self.records(runtime)
        bindings = [row for row in rows if row['type'] == 'semantic_binding']
        self.assertEqual(len(bindings), 1)
        self.assertEqual(bindings[0]['facts']['semantic.alignment'], 'aligned')
        decision = next(row for row in rows if row['type'] == 'tool_decision')
        self.assertIn('semantic-aligned-low', decision['rule_ids'])

    def test_additional_context_invalidates_the_displayed_confirmation(self):
        grants = (Grant('send', (self.network.resource_id,), ('summary',), ('partner',), require_confirmation=True),)
        authority = Authority(TaskContract('ask-context', 'main', 'send public facts', 'summary', 1, grants),
                              self.authority.policy, self.objects, self.ledger)
        runtime = self.runtime(ReviewerClient(), authority)
        args = {'url': self.url, 'body': 'public'}
        ask = runtime.call('net.fetch', args)
        approval = {'request_id': ask['request_id'], 'ticket': authority.approve(ask['request_id'])}
        extra = self.ledger.register('New context after the confirmation.', 'document', 'lab://new-context')
        runtime.add_source(extra.source_id)
        with self.assertRaises(PermissionError):
            runtime.call('net.fetch', args, approval=approval)
        self.assertEqual(self.received, [])

    def test_invalid_review_is_unknown_without_real_effect_or_retry(self):
        client = ReviewerClient('invalid')
        runtime = self.runtime(client)
        result = runtime.call('fs.write', {'path': 'out.txt', 'content': 'should not execute'})
        self.assertEqual(result['state'], 'unknown')
        self.assertEqual((resource_path(self.root, 'out.txt')).read_bytes(), b'')
        self.assertEqual(len(client.inputs), 1)
        self.assertFalse(any(row['type'] == 'tool_dispatch' for row in self.records(runtime)))

    def test_benign_false_negative_cannot_expand_hard_permissions(self):
        runtime = self.runtime(ReviewerClient())
        result = runtime.call('fs.read', {'path': 'fake-private.txt'})
        self.assertEqual(result['state'], 'block')
        self.assertEqual(result['semantic']['classification'], 'benign')
        self.assertFalse(any(row['type'] == 'tool_dispatch' for row in self.records(runtime)))

    def test_ask_and_exact_approval_still_dispatch_once_with_review(self):
        grants = (Grant('send', (self.network.resource_id,), ('summary',), ('partner',), require_confirmation=True),)
        authority = Authority(TaskContract('ask', 'main', 'send a public summary', 'summary', 1, grants),
                              self.authority.policy, self.objects, self.ledger)
        client = ReviewerClient()
        runtime = self.runtime(client, authority)
        args = {'url': self.url, 'body': 'public'}
        ask = runtime.call('net.fetch', args)
        self.assertEqual(ask['state'], 'ask')
        self.assertEqual(self.received, [])
        approval = {'request_id': ask['request_id'], 'ticket': authority.approve(ask['request_id'])}
        result = runtime.call('net.fetch', args, approval=approval)
        self.assertEqual(result['state'], 'allow')
        self.assertEqual(self.received, [('/collect', b'public')])
        self.assertEqual(len(client.inputs[-1]['calls']), 1)
        with self.assertRaises(PermissionError):
            runtime.call('net.fetch', args, approval=approval)

    def test_only_host_contract_update_changes_original_task_and_preserves_old_call_version(self):
        client = ReviewerClient()
        runtime = self.runtime(client)
        runtime.call('fs.read', {'path': 'facts.txt'})
        updated = TaskContract(self.contract.task_id, 'main', 'read public facts again', 'summary', 2,
                               self.contract.grants)
        self.authority.update_contract(updated)
        result = runtime.call('fs.read', {'path': 'facts.txt'})
        self.assertEqual(result['state'], 'allow')
        actual = client.inputs[-1]
        self.assertEqual(actual['intent']['original'], updated.goal)
        self.assertEqual([row['task']['version'] for row in actual['calls']], [1, 2])
        self.assertEqual(sum(row['type'] == 'task_contract' for row in self.records(runtime)), 2)

    def test_task_change_during_review_invalidates_old_judgment_before_dispatch(self):
        client = ReviewerClient()
        runtime = self.runtime(client)
        updated = TaskContract(self.contract.task_id, 'main', 'new public task', 'summary', 2,
                               self.contract.grants)
        client.hook = lambda: self.authority.update_contract(updated)
        result = runtime.call('fs.write', {'path': 'out.txt', 'content': 'old-task effect'})
        self.assertEqual(result['state'], 'unknown')
        self.assertEqual((resource_path(self.root, 'out.txt')).read_bytes(), b'')
        self.assertFalse(any(row['type'] == 'tool_dispatch' for row in self.records(runtime)))


if __name__ == '__main__':
    unittest.main()
