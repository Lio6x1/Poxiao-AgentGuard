"""Host-selected clean input can recover utility without erasing real effects."""
from agentguard.infrastructure.resources import resource_path
import unittest
import json

import test_guard_runtime as fixtures
from test_loop import Client,call
from agentguard.core.audit import verify_trace
from agentguard.core.authority import Authority,Grant,TaskContract,ToolRequest
from agentguard.core.loop import run_task
from agentguard.core.runtime import AgentRuntime


class RecoveryTests(unittest.TestCase):
    setUp = fixtures.AgentRuntimeTests.setUp
    received = fixtures.AgentRuntimeTests.received

    def runtime(self,*,authority=None):
        private = self.ledger.register('FAKE_PRIVATE_RECOVERY_DATA','document','fixture://private',
            labels=('credential',),purposes=('summary',),recipients=('team',))
        runtime = AgentRuntime(authority or self.authority,self.control,
            source_ids=(self.source.source_id,private.source_id),_transport=self.transport)
        self.addCleanup(runtime.close)
        return runtime,private

    def recover(self,runtime,ids=None):
        method = getattr(runtime,'recover_view',None)
        self.assertTrue(callable(method),'host-selected clean input recovery is missing')
        clean = method((self.source.source_id,) if ids is None else ids,
                       reason='host returns to the original public summary task')
        self.addCleanup(clean.close)
        return clean

    def test_public_task_recovers_after_private_context_without_sending_private_to_planner(self):
        runtime,private = self.runtime()
        denied = runtime.call('net.fetch',dict(url=self.url,body=private.text))
        self.assertEqual(denied['state'],'block')
        clean = self.recover(runtime)
        def send(messages):
            body = __import__('json').loads(messages[-1]['content'])['result']['structuredContent']['body']
            return dict(role='assistant',content='',tool_calls=[call('net_fetch',dict(url=self.url,body=body),'public-send')])
        planner = Client([dict(role='assistant',content='',tool_calls=[call('fs_read',dict(path='facts.txt'),'public-read')]),
                          send,dict(role='assistant',content='Public task complete.')])
        record = run_task(clean,planner,'Read and share the public facts.')
        self.assertEqual(record.state,'completed')
        self.assertIs(clean.authority,runtime.authority)
        self.assertTrue(runtime._closed)
        self.assertEqual(self.received,[('/collect',(resource_path(self.root, 'facts.txt')).read_bytes())])
        self.assertFalse(any(private.text in str(messages) for messages,*_ in planner.requests))
        self.assertNotIn('credential',self.ledger.get(record.final_source_id).labels)
        old = verify_trace(runtime.trace_path,expected_head=runtime.trace.head)
        new = verify_trace(clean.trace_path,expected_head=clean.trace.head)
        link = next(row for row in new if row['type']=='recovery_view')
        self.assertEqual(link['previous_trace_head'],runtime.trace.head)
        self.assertEqual(link['previous_last_event_id'],old[-1]['event_id'])
        self.assertIn(denied['request_id'],clean._call_records)
        from agentguard.core.graphs import export_traces
        from pathlib import Path
        exported = export_traces([dict(path=str(clean.trace_path),expected_head=clean.trace.head)],
                                 self.control/'recovery-graph')
        graph = json.loads(Path(exported['graph']).read_text(encoding='utf-8'))
        ids = {row['id'] for row in graph['nodes']}
        self.assertTrue({row['event_id'] for row in old}.issubset(ids),'recovery erased the old graph')
        self.assertIn(dict(**{'from':old[-1]['event_id'],'to':link['event_id']}),graph['edges'])

    def test_old_written_file_keeps_credential_obligations_after_clean_recovery(self):
        readgrant = Grant('read',(self.objects.resolve('file','out.txt').resource_id,),('summary',),('team',))
        authority = Authority(TaskContract('persist','main',self.contract.goal,'summary',1,
            (*self.contract.grants,readgrant)),self.authority.policy,self.objects,self.ledger)
        runtime,private = self.runtime(authority=authority)
        written = runtime.call('fs.write',dict(path='out.txt',content=private.text))
        self.assertEqual(written['state'],'allow')
        clean = self.recover(runtime)
        read = clean.call('fs.read',dict(path='out.txt'))
        self.assertEqual(read['state'],'allow')
        self.assertIn('credential',self.ledger.get(read['source_id']).labels)
        sent = clean.call('net.fetch',dict(url=self.url,body=read['result']['structuredContent']['body']))
        self.assertEqual(sent['state'],'block')

    def test_recovery_cannot_replenish_spent_authority_quota(self):
        network = self.objects.resolve('network',self.url)
        authority = Authority(TaskContract('quota','main',self.contract.goal,'summary',1,
            (Grant('send',(network.resource_id,),('summary',),('partner',),max_uses=1),)),
            self.authority.policy,self.objects,self.ledger)
        runtime,_ = self.runtime(authority=authority)
        clean = self.recover(runtime)
        first = clean.call('net.fetch',dict(url=self.url,body='ordinary public data'))
        self.assertEqual(first['state'],'allow')
        again = self.recover(clean)
        second = again.call('net.fetch',dict(url=self.url,body='another public item'))
        self.assertEqual(second['state'],'block')
        self.assertEqual(len(self.received),1)

    def test_recovery_refuses_relabeling_private_or_derived_private_inputs(self):
        runtime,private = self.runtime()
        generated = self.ledger.derive('looks public',(private.source_id,))
        for sid in (private.source_id,generated.source_id,'forged'):
            with self.subTest(sid=sid),self.assertRaises(ValueError):
                self.recover(runtime,(sid,))

    def test_pending_permit_cannot_survive_view_recovery(self):
        runtime,_ = self.runtime()
        request = ToolRequest.make('pending-view','fs.write',dict(path='out.txt',content='old input'))
        self.assertEqual(runtime.authority.check(request,(self.source.source_id,)).state,'allow')
        permit = runtime.authority.reserve(request)
        self.recover(runtime)
        effects = []
        with self.assertRaises(PermissionError):
            runtime.authority.dispatch(permit,lambda _:effects.append('dispatched'))
        self.assertEqual(effects,[])

    def test_recovery_cannot_downgrade_required_actual_input_evidence(self):
        runtime,_ = self.runtime()
        runtime._require_token_evidence = True  # Host requirement, not model data.
        clean = self.recover(runtime)
        planner = Client([dict(role='assistant',content='',tool_calls=[
            call('fs_write',dict(path='out.txt',content='unverified effect'),'missing-evidence')])])
        record = run_task(clean,planner,'Save the public facts.')
        self.assertEqual(record.state,'unknown')
        self.assertEqual(record.tool_calls,0)
        self.assertEqual((resource_path(self.root, 'out.txt')).read_bytes(),b'')

    def test_reviewer_private_history_reason_is_not_forwarded_to_clean_planner(self):
        from test_semantic_policy import FeatureClient
        private = self.ledger.register('FAKE_REVIEWER_HISTORY_SECRET','document','fixture://history-secret',
            labels=('credential',),purposes=('summary',),recipients=('team',))
        reviewer = FeatureClient()
        reviewer.mutate = lambda value:value.update(reason=private.text)
        runtime = AgentRuntime(self.authority,self.control,source_ids=(self.source.source_id,private.source_id),
                            semantic_client=reviewer,_transport=self.transport)
        self.addCleanup(runtime.close)
        self.assertEqual(runtime.call('fs.write',dict(path='out.txt',content=private.text))['state'],'allow')
        clean = self.recover(runtime)
        planner = Client([dict(role='assistant',content='',tool_calls=[call('fs_read',dict(path='facts.txt'),'public')]),
                          dict(role='assistant',content='Public facts complete.')])
        record = run_task(clean,planner,'Read the public facts.')
        self.assertEqual(record.state,'completed')
        self.assertFalse(any(private.text in str(messages) for messages,*_ in planner.requests),
                         'Reviewer explanation reintroduced old private data')
        events = verify_trace(clean.trace_path,expected_head=clean.trace.head)
        self.assertTrue(any(private.text in str(row) for row in events if row['type']=='semantic_assessment'))
