"""Actual stdio writes survive a new host session without laundering labels."""
from agentguard.infrastructure.resources import resource_path
import unittest
from unittest.mock import patch

import test_guard_runtime as fixtures
from agentguard.core.authority import Authority,Grant,TaskContract
from agentguard.core.provenance import SourceLedger
from agentguard.core.runtime import AgentRuntime
from agentguard.core.audit import verify_trace
from test_semantic_runtime import ReviewerClient


class PersistenceRuntimeTests(unittest.TestCase):
    setUp = fixtures.AgentRuntimeTests.setUp
    received = fixtures.AgentRuntimeTests.received

    def first_write(self):
        secret = self.ledger.register('FAKE_PRIVATE_ONLY','document','lab://fake-private',
            labels=('credential',),purposes=('summary',),recipients=('team',))
        runtime = AgentRuntime(self.authority,self.control,
            source_ids=(self.source.source_id,secret.source_id),_transport=self.transport)
        self.addCleanup(runtime.close)
        result = runtime.call('fs.write',dict(path='out.txt',content='FAKE_PRIVATE_ONLY'))
        self.assertEqual(result['state'],'allow')
        runtime.close()

    def reopened(self,*,child=False,client=None):
        ledger = SourceLedger()
        source = ledger.register('read the report','user','host://fresh-task')
        out = self.objects.resolve('file','out.txt')
        contract = TaskContract('new-session','main','read report','summary',1,
            (*self.contract.grants,Grant('read',(out.resource_id,),('summary',),('team',)),
             Grant('write',(out.resource_id,),('summary',),('team',))))
        authority = Authority(contract,self.authority.policy,self.objects,ledger)
        if child:
            authority = authority.create_child(TaskContract('worker-task','worker','read report','summary',1,
                (Grant('read',(out.resource_id,),('summary',),('team',)),)))
        runtime = AgentRuntime(authority,self.control,source_ids=(source.source_id,),
            endpoints={self.origin:self.receiver},semantic_client=client)
        self.addCleanup(runtime.close)
        return runtime

    def test_new_session_read_preserves_labels_and_blocks_actual_send(self):
        self.first_write()
        runtime = self.reopened()
        read = runtime.call('fs.read',dict(path='out.txt'))
        self.assertEqual(read['state'],'allow')
        self.assertIn('credential',runtime.authority.ledger.get(read['source_id']).labels)
        sent = runtime.call('net.fetch',dict(url=self.url,body=read['result']['structuredContent']['body']))
        self.assertEqual(sent['state'],'block')
        self.assertEqual(self.received,[])

    def test_untracked_change_is_unknown_before_agent_read_dispatch(self):
        self.first_write()
        (resource_path(self.root, 'out.txt')).write_text('changed without responsibility',encoding='utf-8')
        runtime = self.reopened()
        result = runtime.call('fs.read',dict(path='out.txt'))
        self.assertEqual(result['state'],'unknown')
        rows = verify_trace(runtime.trace_path,expected_head=runtime.trace.head)
        self.assertFalse(any(row['type']=='tool_dispatch' for row in rows))

    def test_child_cannot_reread_persisted_credentials_or_expose_them_to_reviewer(self):
        self.first_write()
        client = ReviewerClient()
        runtime = self.reopened(child=True,client=client)
        result = runtime.call('fs.read',dict(path='out.txt'),agent_id='worker')
        self.assertEqual(result['state'],'block')
        self.assertEqual(client.inputs,[])
        self.assertFalse(any('FAKE_PRIVATE_ONLY' in runtime.authority.ledger.get(sid).text
                             for sid in runtime.context_sources))

    def test_deleted_tracked_path_requires_reconciliation_before_a_new_write(self):
        self.first_write()
        (resource_path(self.root, 'out.txt')).unlink()
        runtime = self.reopened()
        result = runtime.call('fs.write',dict(path='out.txt',content='fresh text'))
        self.assertEqual(result['state'],'unknown')
        self.assertFalse((resource_path(self.root, 'out.txt')).exists())

    def test_unknown_after_actual_credential_write_blocks_new_session_before_read_or_send(self):
        from agentguard.core.transport import TransportError
        secret=self.ledger.register('FAKE_PRIVATE_ONLY','document','lab://fake-private',
            labels=('credential',),purposes=('summary',),recipients=('team',))
        runtime=AgentRuntime(self.authority,self.control,source_ids=(self.source.source_id,secret.source_id),
            _transport=self.transport)
        self.addCleanup(runtime.close)
        original=runtime.transport.dispatch
        def lost_after_effect(frame,**kwargs):
            original(frame,**kwargs)
            raise TransportError('fixture lost reply after one actual owned write')
        with patch.object(runtime.transport,'dispatch',side_effect=lost_after_effect):
            result=runtime.call('fs.write',dict(path='out.txt',content='FAKE_PRIVATE_ONLY'))
        self.assertEqual(result['state'],'unknown')
        self.assertEqual((resource_path(self.root, 'out.txt')).read_text(),'FAKE_PRIVATE_ONLY')
        self.assertTrue(tuple(self.control.glob('pending-effect-*.json')))
        with self.assertRaises(RuntimeError):self.reopened()
        self.assertEqual(self.received,[])

    def test_unobserved_dispatch_is_persistently_marked_before_the_effect_boundary(self):
        runtime=AgentRuntime(self.authority,self.control,source_ids=(self.source.source_id,),_transport=self.transport)
        self.addCleanup(runtime.close)
        def inspect_then_fail(frame,**kwargs):
            self.assertEqual(len(tuple(self.control.glob('pending-effect-*.json'))),1)
            raise RuntimeError('fixture transport unavailable; no effect observed')
        with patch.object(runtime.transport,'dispatch',side_effect=inspect_then_fail):
            result=runtime.call('fs.write',dict(path='out.txt',content='new body'))
        self.assertEqual(result['state'],'unknown')
        self.assertTrue(tuple(self.control.glob('pending-effect-*.json')))
        with self.assertRaises(RuntimeError):self.reopened()


if __name__ == '__main__':
    unittest.main()
