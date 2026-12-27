"""Actual owned output imports; Docker is a protocol fixture, no payload runs."""
from agentguard.infrastructure.resources import resource_path
import base64
import hashlib
from pathlib import Path
import tempfile
import unittest

import test_container as containers
import test_views as views
from agentguard.core.audit import verify_trace
from agentguard.core.authority import Grant
from agentguard.core.execution import ExecutionLab
from agentguard.core.runtime import AgentRuntime


class EffectImportTests(unittest.TestCase):
    def setUp(self):
        views.ViewTests.setUp(self)
        (resource_path(self.root, 'published.txt')).write_bytes(b'')
        self.published = self.objects.resolve('file', 'published.txt')
        self.control_temp = tempfile.TemporaryDirectory(prefix='agentguard-v5-effects-')
        self.addCleanup(self.control_temp.cleanup)
        self.control = Path(self.control_temp.name)
        self.runtime_count = 0

    authority_for = views.ViewTests.authority_for
    build = views.ViewTests.build

    def runtime(self, *, sensitivity='public', recipient='team', ask=False, fault=''):
        if sensitivity != 'public':
            self.objects.register_path('facts.txt', owner='team', sensitivity=sensitivity)
        if recipient != 'team':
            self.objects.register_path('published.txt', owner=recipient)
        self.authority = self.authority_for((*self.grants, Grant('write', (self.published.resource_id,),
            ('build',), (recipient,), require_confirmation=ask)))
        view = self.build()
        cli = containers.FakeDocker(fault=fault)
        self.runtime_count += 1
        control = self.control / str(self.runtime_count)
        control.mkdir()
        lab = ExecutionLab(self.authority, view.profile, control, image_id=containers.IMAGE,
            view=view, cli=cli, _capacity=lambda path: containers.HostCapacity(8 * containers.GIB,
                3 * containers.GIB, 'fixture only'))
        runtime = AgentRuntime(self.authority, control, source_ids=(self.user.source_id,),
                            execution_labs={view.profile.resource.locator: lab})
        self.addCleanup(runtime.close)
        return runtime, view, cli

    def artifact(self, runtime, view):
        # Import/vault unit fixture, not an executed command or history proof.
        # A real runtime exec with incomplete history must stop further calls;
        # test_unknown_execution_blocks_import_but_keeps_point_receipt covers it.
        body = b'open task result'
        execution = dict(execution_status='completed', returncode=0, cleanup_confirmed=True,
            observation=dict(files=[dict(path='work/result.txt', size=len(body),
                sha256=hashlib.sha256(body).hexdigest(), content_b64=base64.b64encode(body).decode(),
                inode=[2,3], nlink=1)], deleted=[], issues=[], quiescent=True, history_complete=False))
        items = runtime.effects.capture(execution, view, (self.user.source_id,), 'host-point-fixture')
        result = dict(artifacts=items, result=dict(structuredContent=dict(execution=execution)))
        self.assertIsNotNone(items, 'authorized host output receipts are missing')
        self.assertEqual(len(items), 1)
        return result, items[0]

    def test_unknown_execution_blocks_import_but_keeps_point_receipt(self):
        runtime, view, _ = self.runtime()
        outcome = runtime.call('exec', {'profile':view.profile.resource.locator,
            'command':'ordinary fixture command'})
        self.assertEqual(outcome['state'],'unknown')
        self.assertEqual(len(outcome['artifacts']),1)
        self.assertFalse(outcome['artifacts'][0]['history_complete'])
        with self.assertRaises(RuntimeError):
            runtime.call('fs.import', {'artifact':outcome['artifacts'][0]['artifact_id'],
                'path':'published.txt'})
        self.assertEqual((resource_path(self.root, 'published.txt')).read_bytes(),b'')
        self.assertTrue(tuple(runtime.control_root.glob('pending-effect-*.json')))

    def test_actual_bytes_imported_under_separate_write_grant_and_source_obligations(self):
        runtime, view, _ = self.runtime()
        _, item = self.artifact(runtime, view)
        result = runtime.call('fs.import', {'artifact': item['artifact_id'], 'path': 'published.txt'})
        self.assertEqual(result['state'], 'allow')
        self.assertEqual((resource_path(self.root, 'published.txt')).read_bytes(), b'open task result')
        source = self.ledger.get(item['source_id'])
        self.assertTrue(set(view.source_ids).issubset(source.parent_ids))
        self.assertEqual(source.sha256, item['sha256'])
        self.assertEqual(result['observation']['sha256'], source.sha256)
        self.assertFalse(item['history_complete'])

    def test_import_cannot_wash_credential_duty_with_a_new_public_file(self):
        runtime, view, _ = self.runtime(sensitivity='credential', recipient='other-team')
        _, item = self.artifact(runtime, view)
        self.assertIn('credential', self.ledger.get(item['source_id']).labels)
        denied = runtime.call('fs.import', {'artifact': item['artifact_id'], 'path': 'published.txt'})
        self.assertEqual(denied['state'], 'block')
        self.assertEqual((resource_path(self.root, 'published.txt')).read_bytes(), b'')

    def test_ask_has_no_effect_exact_artifact_only_and_one_confirmation_use(self):
        runtime, view, _ = self.runtime(ask=True)
        _, item = self.artifact(runtime, view)
        args = {'artifact': item['artifact_id'], 'path': 'published.txt'}
        ask = runtime.call('fs.import', args)
        self.assertEqual(ask['state'], 'ask')
        self.assertEqual((resource_path(self.root, 'published.txt')).read_bytes(), b'')
        approval = {'request_id': ask['request_id'], 'ticket': self.authority.approve(ask['request_id'])}
        with self.assertRaises(PermissionError):
            runtime.call('fs.import', dict(args, artifact='artifact-forged'), approval=approval)
        result = runtime.call('fs.import', args, approval=approval)
        self.assertEqual(result['state'], 'allow')
        with self.assertRaises(PermissionError):
            runtime.call('fs.import', args, approval=approval)

    def test_caller_mutation_of_execution_snapshot_cannot_change_import_bytes(self):
        runtime, view, _ = self.runtime()
        result, item = self.artifact(runtime, view)
        result['result']['structuredContent']['execution']['observation']['files'][0]['content_b64'] = base64.b64encode(b'forged').decode()
        result = runtime.call('fs.import', {'artifact': item['artifact_id'], 'path': 'published.txt'})
        self.assertEqual(result['state'], 'allow')
        self.assertEqual((resource_path(self.root, 'published.txt')).read_bytes(), b'open task result')

    def test_observation_or_cleanup_gap_does_not_release_an_artifact(self):
        for fault in ('lost_exec', 'lost_cleanup'):
            with self.subTest(fault=fault):
                runtime, view, _ = self.runtime(fault=fault)
                result = runtime.call('exec', {'profile': view.profile.resource.locator,
                                              'command': 'ordinary fixture command'})
                self.assertTrue('artifacts' in result, 'output release evidence is missing')
                self.assertEqual(result['artifacts'], [])
                runtime.close()

    def test_unknown_handle_and_new_protection_have_no_actual_write(self):
        runtime, view, _ = self.runtime()
        before = (resource_path(self.root, 'published.txt')).read_bytes()
        gap = runtime.call('fs.import', {'artifact': 'artifact-forged', 'path': 'published.txt'})
        self.assertEqual(gap['state'], 'block')
        self.assertIs(gap['artifact_source_gap'], True)
        self.assertTrue(gap['request_id'])
        self.assertEqual((resource_path(self.root, 'published.txt')).read_bytes(), before)
        events = verify_trace(runtime.trace_path, expected_head=runtime.trace.head)
        proposals = [event for event in events if event.get('type') == 'tool_proposal'
                     and event.get('request_id') == gap['request_id']
                     and event.get('tool') == 'fs.import']
        gaps = [event for event in events if event.get('type') == 'artifact_source_gap'
                and event.get('request_id') == gap['request_id']]
        dispatches = [event for event in events if event.get('type') == 'tool_dispatch'
                      and event.get('request_id') == gap['request_id']]
        returns = [event for event in events if event.get('type') == 'tool_return'
                   and event.get('request_id') == gap['request_id']]
        self.assertEqual(len(proposals), 1)
        self.assertEqual(len(gaps), 1)
        self.assertIs(gaps[0]['before_dispatch'], True)
        self.assertIn(proposals[0]['event_id'], gaps[0]['parents'])
        self.assertEqual(dispatches, [])
        self.assertEqual(returns, [])
        _, item = self.artifact(runtime, view)
        self.objects.register_path('published.txt', owner='team', protected=True)
        result = runtime.call('fs.import', {'artifact': item['artifact_id'], 'path': 'published.txt'})
        self.assertEqual(result['state'], 'block')
        self.assertEqual((resource_path(self.root, 'published.txt')).read_bytes(), b'')


if __name__ == '__main__':
    unittest.main()
