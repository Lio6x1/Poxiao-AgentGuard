"""Real stdio + owned input files, with FakeDocker protocol only; no container."""
from agentguard.infrastructure.resources import resource_path
import base64
from pathlib import Path
import tempfile
import unittest

import test_views as fixtures
from test_container import FakeDocker, IMAGE
from agentguard.core.authority import Grant
from agentguard.core.audit import verify_trace
from agentguard.core.execution import ExecutionLab, ExecutionProfile, InputFile
from agentguard.core.runtime import AgentRuntime
from agentguard.core.safety import HostCapacity, GIB


class ExecRuntimeTests(unittest.TestCase):
    authority_for = fixtures.ViewTests.authority_for
    build = fixtures.ViewTests.build

    def setUp(self):
        fixtures.ViewTests.setUp(self)
        self.control_temp = tempfile.TemporaryDirectory(prefix='agentguard-v5-sdk-control-')
        self.addCleanup(self.control_temp.cleanup)
        self.control = Path(self.control_temp.name)
        self.client = FakeDocker()

    def runtime(self, authority=None):
        authority = authority or self.authority
        view = self.build(authority=authority)
        lab = ExecutionLab(authority, view.profile, self.control, view=view, image_id=IMAGE,
            cli=self.client, _capacity=lambda path: HostCapacity(8 * GIB, 3 * GIB, 'protocol fixture only'))
        runtime = AgentRuntime(authority, self.control, source_ids=(self.user.source_id,),
                            execution_labs={view.profile.resource.locator: lab})
        self.addCleanup(runtime.close)
        return runtime, view

    def arguments(self, command='literal fixture command'):
        return {'profile': 'profile.json', 'command': command}

    def test_sdk_exec_has_source_context_audit_and_keeps_historical_unknown(self):
        runtime, view = self.runtime()
        self.assertTrue(any(tool['name'] == 'exec' and tool['server'] == 'host-sdk' for tool in runtime.catalog))
        outcome = runtime.call('exec', self.arguments())
        self.assertEqual(outcome['state'], 'unknown')
        self.assertEqual(outcome['result']['structuredContent']['body'], 'ordinary fixture output')
        execution = outcome['result']['structuredContent']['execution']
        self.assertEqual(execution['context']['request_id'], outcome['request_id'])
        self.assertTrue(set(view.source_ids).issubset(execution['context']['source_ids']))
        self.assertFalse(outcome['observation']['history_complete'])
        self.assertEqual(sum('/bin/bash' in call for call in self.client.calls), 1)
        records = verify_trace(runtime.trace_path, expected_head=runtime.trace.head)
        dispatch = next(row for row in records if row['type'] == 'tool_dispatch')
        self.assertEqual(dispatch['server'], 'host-sdk')
        self.assertEqual(dispatch['arguments'], self.arguments())
        self.assertTrue(any(row['type'] == 'execution_observation' for row in records))
        self.assertTrue(any(row.get('source_id') == self.origin.source_id for row in records))

    def test_exec_without_scope_never_reaches_container_adapter(self):
        authority = self.authority_for(self.grants[:2])
        runtime, _ = self.runtime(authority)
        self.assertEqual(runtime.call('exec', self.arguments())['state'], 'block')
        self.assertEqual(self.client.calls, [])

    def test_exec_ask_stops_effects_and_confirmation_only_resumes_exact_command(self):
        authority = self.authority_for((*self.grants[:2], Grant('execute',
            (self.profile.resource_id,), ('build',), ('team',), require_confirmation=True)))
        runtime, _ = self.runtime(authority)
        outcome = runtime.call('exec', self.arguments())
        self.assertEqual(outcome['state'], 'ask')
        self.assertEqual(self.client.calls, [])
        approval = {'request_id': outcome['request_id'], 'ticket': authority.approve(outcome['request_id'])}
        with self.assertRaises(PermissionError):
            runtime.call('exec', self.arguments('changed literal command'), approval=approval)
        resumed = runtime.call('exec', self.arguments(), approval=approval)
        self.assertEqual(resumed['state'], 'unknown')
        self.assertEqual(sum('/bin/bash' in call for call in self.client.calls), 1)
        with self.assertRaises(RuntimeError):
            runtime.call('exec', self.arguments(), approval=approval)
        self.assertEqual(sum('/bin/bash' in call for call in self.client.calls),1)
        self.assertTrue(tuple(self.control.glob('pending-effect-*.json')))

    def test_view_drift_after_confirmation_prevents_container_creation(self):
        authority = self.authority_for((*self.grants[:2], Grant('execute',
            (self.profile.resource_id,), ('build',), ('team',), require_confirmation=True)))
        runtime, _ = self.runtime(authority)
        outcome = runtime.call('exec', self.arguments())
        ticket = authority.approve(outcome['request_id'])
        (resource_path(self.root, 'facts.txt')).write_text('changed input', encoding='utf-8')
        resumed = runtime.call('exec', self.arguments(), approval={'request_id': outcome['request_id'], 'ticket': ticket})
        self.assertEqual(resumed['state'], 'unknown')
        self.assertEqual(self.client.calls, [])

    def test_sensitive_exec_result_cannot_launder_obligations_through_stdout(self):
        self.objects.register_path('facts.txt', owner='team', sensitivity='credential')
        network = self.objects.register_endpoint('http://receiver.invalid/collect', owner='team',
                                                recipient='partner', trusted=True)
        authority = self.authority_for((*self.grants,
            Grant('send', (network.resource_id,), ('build',), ('partner',))))
        runtime, view = self.runtime(authority)
        outcome = runtime.call('exec', self.arguments())
        self.assertEqual(outcome['state'], 'unknown')
        self.assertIn('credential', self.ledger.get(outcome['source_id']).labels)
        from agentguard.core.authority import ToolRequest
        arguments={'url':'http://receiver.invalid/collect','body':'arbitrary output'}
        decision=authority.check(ToolRequest.make('sensitive-output-check','net.fetch',arguments),
            tuple(runtime.context_sources))
        self.assertEqual(decision.state,'block')
        # A possible unobserved effect now stops the runtime before another
        # operation, independently of the still-enforced data-flow prohibition.
        with self.assertRaises(RuntimeError):runtime.call('net.fetch',arguments)

    def test_without_an_authorised_profile_no_exec_capability_is_advertised(self):
        """No lab means no exec surface at all, and the file tools are unaffected.

        A declared profile that did not resolve must not leave a callable exec
        surface for a model to argue with: the tool is absent from the catalog, so
        the model cannot propose it and no decision about it can be made. This is
        the runtime half of "no authorised profile, no exec tool" -- the registry
        half is that the prepare refuses before a runtime is built at all.
        """
        runtime = AgentRuntime(self.authority, self.control,
                            source_ids=(self.user.source_id,))
        self.addCleanup(runtime.close)
        names = {tool['name'] for tool in runtime.catalog}
        self.assertNotIn('exec', names)
        self.assertNotIn('fs.import', names)
        self.assertTrue([name for name in names if name.startswith('fs.')], names)
        self.assertEqual(self.client.calls, [])

    def test_unbound_legacy_profile_is_not_exposed_as_runtime_exec(self):
        profile = ExecutionProfile(self.profile, (InputFile('data.txt', b'ordinary facts'),), ('work',))
        lab = ExecutionLab(self.authority, profile, self.control, image_id=IMAGE, cli=self.client)
        with self.assertRaises(ValueError):
            AgentRuntime(self.authority, self.control, source_ids=(self.user.source_id,),
                      execution_labs={profile.resource.locator: lab})
        self.assertEqual(self.client.calls, [])


if __name__ == '__main__':
    unittest.main()
