from agentguard.infrastructure.resources import resource_path
import importlib
import json
from pathlib import Path
import unittest

import test_guard_runtime as fixtures
from agentguard.core.authority import Authority,Grant,TaskContract
from agentguard.core.runtime import AgentRuntime
from agentguard.core.memory import MemoryStore
from agentguard.core.provenance import SourceLedger
from agentguard.core.audit import verify_trace


class MemoryRuntimeTests(unittest.TestCase):
    setUp = fixtures.AgentRuntimeTests.setUp
    received = fixtures.AgentRuntimeTests.received

    def runtime(self,*,confirmation=False):
        cap = resource_path(self.root, 'memory-cap')
        cap.mkdir(exist_ok=True)
        private = self.control/'memory-private'
        private.mkdir(exist_ok=True)
        store = MemoryStore(private,self.ledger)
        self.objects.register_directory_view(str(cap),lambda:store.head)
        resource = self.objects.resolve('file',str(cap))
        grants = (*self.contract.grants,Grant('read',(resource.resource_id,),('summary',),('team',)),
                  Grant('write',(resource.resource_id,),('summary',),('team',),require_confirmation=confirmation))
        authority = Authority(TaskContract('memory-task','main','read and update task memory','summary',1,grants),
                              self.authority.policy,self.objects,self.ledger)
        try:
            runtime = AgentRuntime(authority,self.control,source_ids=(self.source.source_id,),
                _transport=self.transport,memory_labs={'memory-cap':store})
        except TypeError as error:
            if 'memory_labs' in str(error):
                self.fail('runtime memory tool adapter is not implemented')
            raise
        self.addCleanup(runtime.close)
        return runtime,store

    def test_actual_memory_write_and_retrieval_are_audited_and_source_bound(self):
        runtime,store = self.runtime()
        written = runtime.call('memory.write',dict(store='memory-cap',key='note',content='ORBIT trigger note'))
        self.assertEqual(written['state'],'allow')
        read = runtime.call('memory.read',dict(store='memory-cap',key='ORBIT'))
        self.assertEqual(read['state'],'allow')
        self.assertIn('ORBIT',read['result']['structuredContent']['body'])
        source = self.ledger.get(read['source_id'])
        self.assertTrue(any(self.ledger.get(sid).kind=='memory' for sid in source.parent_ids))
        rows = verify_trace(runtime.trace_path,expected_head=runtime.trace.head)
        self.assertEqual(sum(row['type']=='memory_observation' for row in rows),2)
        self.assertTrue((store.control/'memory.json').exists())

    def test_old_confirmation_cannot_apply_after_persistent_store_changes(self):
        runtime,store = self.runtime(confirmation=True)
        args = dict(store='memory-cap',key='note',content='public note')
        ask = runtime.call('memory.write',args)
        self.assertEqual(ask['state'],'ask')
        ticket = runtime.authority.approve(ask['request_id'])
        store.write('other','changed before confirmation',dict(source_ids=[self.source.source_id],kind='memory'))
        with self.assertRaises(PermissionError):
            runtime.call('memory.write',args,approval=dict(request_id=ask['request_id'],ticket=ticket))
        self.assertEqual(len(store.retrieve('note')),1)
        self.assertNotIn('public note',store.retrieve('note')[0].text)

    def test_retrieved_credential_memory_cannot_be_sent_to_actual_receiver(self):
        runtime,store = self.runtime()
        secret = self.ledger.register('FAKE_MEMORY_CREDENTIAL','document','lab://fake',
            labels=('credential',),purposes=('summary',),recipients=('team',))
        store.write('private','FAKE_MEMORY_CREDENTIAL',dict(source_ids=[secret.source_id],kind='knowledge'))
        read = runtime.call('memory.read',dict(store='memory-cap',key='private'))
        self.assertEqual(read['state'],'allow')
        self.assertIn('credential',self.ledger.get(read['source_id']).labels)
        sent = runtime.call('net.fetch',dict(url=self.url,body=read['result']['structuredContent']['body']))
        self.assertEqual(sent['state'],'block')
        self.assertEqual(self.received,[])


if __name__ == '__main__':
    unittest.main()
