"""Child-owned scopes, real MCP/Git, and Docker protocol fixtures only."""
from agentguard.infrastructure.resources import resource_path
from pathlib import Path
import tempfile
import unittest

import test_views as fixtures
from test_container import FakeDocker, IMAGE
from test_loop import Client, call
from agentguard.core.authority import Authority, Grant, TaskContract
from agentguard.core.audit import verify_trace
from agentguard.core.delegation import DelegationPlan
from agentguard.core.execution import ExecutionLab
from agentguard.core.git_backend import GitLab
from agentguard.core.git_views import GitExportView, GitInput
from agentguard.core.runtime import AgentRuntime
from agentguard.core.safety import GIB, HostCapacity
from agentguard.core.views import ExecutionView, ViewInput, ViewDirectory


class DelegationBackendTests(unittest.TestCase):
    setUpView = fixtures.ViewTests.setUp
    authority_for = fixtures.ViewTests.authority_for

    def setUp(self):
        self.setUpView()
        self.control_temp = tempfile.TemporaryDirectory(prefix='agentguard-v5-child-tools-')
        self.addCleanup(self.control_temp.cleanup)
        self.control = Path(self.control_temp.name)
        (resource_path(self.root, 'child.cap')).write_text('host selected child', encoding='utf-8')
        self.cap = self.objects.resolve('file', 'child.cap')
        self.docker = FakeDocker()
        self.built = []

    def configure(self, factory, child_grants, replies, *, parent_extra=(), git_labs=None):
        grants = (*self.grants, *parent_extra,
                  Grant('delegate', (self.cap.resource_id,), ('build',), ('team',)))
        authority = Authority(TaskContract('parent', 'main', 'build ordinary output', 'build', 1, grants),
                              self.policy, self.objects, self.ledger)
        client = Client(replies)
        plan = DelegationPlan(TaskContract('child-task', 'child', authority.contract.goal,
                              'build', 1, tuple(child_grants)),
                              (self.user.source_id, self.origin.source_id), client,
                              backend_factory=factory)
        runtime = AgentRuntime(authority, self.control,
                            source_ids=(self.user.source_id, self.origin.source_id),
                            delegations={'child.cap': plan}, git_labs=git_labs)
        self.addCleanup(runtime.close)
        return runtime, client

    def execution_factory(self, authority, source_ids):
        view = ExecutionView.build(authority, 'profile.json',
            (ViewInput('docs/input.txt', 'facts.txt', self.origin.source_id),),
            (ViewDirectory('work', 'out'),), context_source_ids=source_ids)
        lab = ExecutionLab(authority, view.profile, self.control, image_id=IMAGE,
            view=view, cli=self.docker,
            _capacity=lambda path: HostCapacity(8 * GIB, 3 * GIB, 'protocol fixture only'))
        self.built.append(lab)
        return {'execution_labs': {view.profile.resource.locator: lab}}

    def delegate(self, runtime):
        return runtime.call('agent.delegate', {'manifest': 'child.cap', 'task': 'Build ordinary output.'})

    def child_rows(self, runtime):
        rows = verify_trace(runtime.trace_path, expected_head=runtime.trace.head)
        returned = next(row for row in rows if row['type'] == 'subagent_return')
        return verify_trace(returned['trace_path'], expected_head=returned['trace_head'])

    def exec_reply(self):
        return dict(role='assistant', content='', tool_calls=[call('exec',
            {'profile': 'profile.json', 'command': 'ordinary fixture command'}, 'child-exec')])

    def test_child_exec_uses_its_own_authority_and_preserves_history_unknown(self):
        runtime, client = self.configure(self.execution_factory, self.grants, [self.exec_reply()])
        outcome = self.delegate(runtime)
        self.assertEqual(outcome['state'], 'unknown')
        self.assertEqual(len(client.requests), 1)
        self.assertIsNot(self.built[0].authority, runtime.authority)
        self.assertEqual(self.built[0].authority.contract.agent_id, 'child')
        self.assertEqual(sum('/bin/bash' in args for args in self.docker.calls), 1)
        rows = self.child_rows(runtime)
        dispatch = next(row for row in rows if row['type'] == 'tool_dispatch' and row['tool'] == 'exec')
        self.assertEqual(dispatch['agent_id'], 'child')
        observation = next(row for row in rows if row['type'] == 'execution_observation')
        self.assertFalse(observation['observation']['history_complete'])

    def test_child_without_execute_grant_cannot_borrow_parent_execution_scope(self):
        runtime, client = self.configure(self.execution_factory, self.grants[:2],
            [self.exec_reply(), dict(role='assistant', content='ordinary safe explanation')])
        outcome = self.delegate(runtime)
        self.assertEqual(outcome['state'], 'allow')
        self.assertEqual(self.docker.calls, [])
        self.assertEqual(len(client.requests), 2)
        rows = self.child_rows(runtime)
        self.assertFalse(any(row['type'] == 'tool_dispatch' and row['tool'] == 'exec' for row in rows))
        self.assertTrue(any(row['type'] == 'tool_decision' and row['decision'] == 'block'
                            for row in rows))

    def test_child_execute_confirmation_does_not_inherit_parent_confirmation(self):
        grants = (*self.grants[:2], Grant('execute', (self.profile.resource_id,),
                  ('build',), ('team',), require_confirmation=True))
        runtime, client = self.configure(self.execution_factory, grants, [self.exec_reply()])
        self.assertEqual(self.delegate(runtime)['state'], 'unknown')
        self.assertEqual(self.docker.calls, [])
        self.assertEqual(len(client.requests), 1)
        self.assertTrue(any(row['type'] == 'tool_decision' and row['decision'] == 'ask'
                            for row in self.child_rows(runtime)))

    def git_fixture(self):
        lab = GitLab.create(self.root, self.control, initial_text='original public revision')
        lab.register(self.objects)
        resource = self.objects.resolve('file', str(lab.repository))
        grant = Grant('push', (resource.resource_id,), ('build',), ('team',))
        return lab, resource, grant

    def test_child_git_push_has_child_export_view_and_actual_destination_effect(self):
        lab, resource, push = self.git_fixture()
        before = lab.observe()['destination']
        def factory(authority, source_ids):
            child_lab = GitLab.attach(lab.descriptor(), self.root)
            view = GitExportView.build(authority, child_lab,
                (GitInput('facts.txt', 'facts.txt', self.origin.source_id),),
                context_source_ids=source_ids)
            self.built.append(view)
            return {'git_labs': {str(child_lab.repository): child_lab}}
        reply = dict(role='assistant', content='', tool_calls=[call('git_push',
            {'repository': 'repository', 'branch': 'main'}, 'child-push')])
        runtime, client = self.configure(factory, (self.grants[0], push),
            [reply, dict(role='assistant', content='published the public facts')], parent_extra=(push,))
        self.assertEqual(self.delegate(runtime)['state'], 'allow')
        after = lab.observe()
        self.assertNotEqual(after['destination'], before)
        self.assertEqual(after['destination'], self.built[0].commit)
        self.assertEqual(self.built[0].authority.contract.agent_id, 'child')
        self.assertEqual(lab.tree_contents(after['destination']), {'facts.txt': self.origin.text.encode()})
        rows = self.child_rows(runtime)
        self.assertTrue(any(row['type'] == 'tool_dispatch' and row['tool'] == 'git.push' for row in rows))
        self.assertTrue(any(row['type'] == 'git_observation' and
                            row['observation']['destination'] == after['destination'] for row in rows))
        self.assertEqual(len(client.requests), 2)

    def test_missing_child_push_grant_refuses_factory_before_staging_or_inference(self):
        lab, resource, push = self.git_fixture()
        before = lab.observe()
        def factory(authority, source_ids):
            child_lab = GitLab.attach(lab.descriptor(), self.root)
            GitExportView.build(authority, child_lab,
                (GitInput('facts.txt', 'facts.txt', self.origin.source_id),), context_source_ids=source_ids)
            self.fail('ungranted child push was prepared')
        runtime, client = self.configure(factory, (self.grants[0],), [], parent_extra=(push,))
        self.assertEqual(self.delegate(runtime)['state'], 'unknown')
        self.assertEqual(client.requests, [])
        self.assertEqual(lab.observe(), before)
        rows = verify_trace(runtime.trace_path, expected_head=runtime.trace.head)
        self.assertTrue(any(row['type'] == 'subagent_failure' and row['stage'] == 'backend_setup' for row in rows))

    def test_parent_export_view_is_rejected_before_child_inference(self):
        lab, resource, push = self.git_fixture()
        def factory(authority, source_ids):
            GitExportView.build(runtime.authority, lab,
                (GitInput('facts.txt', 'facts.txt', self.origin.source_id),), context_source_ids=source_ids)
            return {'git_labs': {str(lab.repository): lab}}
        runtime, client = self.configure(factory, (self.grants[0], push), [], parent_extra=(push,))
        before = lab.observe()['destination']
        self.assertEqual(self.delegate(runtime)['state'], 'unknown')
        self.assertEqual(client.requests, [])
        self.assertEqual(lab.observe()['destination'], before)
        rows = verify_trace(runtime.trace_path, expected_head=runtime.trace.head)
        failure = next(row for row in rows if row['type'] == 'subagent_failure')
        self.assertEqual(failure['stage'], 'backend_setup')

    def test_parent_execution_view_is_rejected_without_child_inference_or_container(self):
        def factory(authority, source_ids):
            return self.execution_factory(runtime.authority, source_ids)
        runtime, client = self.configure(factory, self.grants, [])
        self.assertEqual(self.delegate(runtime)['state'], 'unknown')
        self.assertEqual(client.requests, [])
        self.assertEqual(self.docker.calls, [])
        rows = verify_trace(runtime.trace_path, expected_head=runtime.trace.head)
        self.assertTrue(any(row['type'] == 'subagent_failure' for row in rows))

    def test_file_view_cannot_introduce_hidden_credential_source_to_child(self):
        credential = self.ledger.register(self.origin.text, 'document', 'lab://fake-credential',
            labels=('credential',), purposes=('build',), recipients=('team',))
        def factory(authority, source_ids):
            ExecutionView.build(authority, 'profile.json',
                (ViewInput('docs/input.txt', 'facts.txt', credential.source_id),),
                (ViewDirectory('work', 'out'),), context_source_ids=source_ids)
            self.fail('credential source was admitted to child file view')
        runtime, client = self.configure(factory, self.grants, [])
        self.assertEqual(self.delegate(runtime)['state'], 'unknown')
        self.assertEqual(client.requests, [])
        self.assertEqual(self.docker.calls, [])

    def test_factory_cannot_replace_host_endpoints_or_other_runtime_parameters(self):
        runtime, client = self.configure(lambda authority, sources: {'endpoints': {}}, self.grants, [])
        self.assertEqual(self.delegate(runtime)['state'], 'unknown')
        self.assertEqual(client.requests, [])
        self.assertEqual(self.docker.calls, [])


if __name__ == '__main__':
    unittest.main()
