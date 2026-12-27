"""Scripted planners, autonomous child loops and real owned stdio reads."""
from agentguard.infrastructure.resources import resource_path
import importlib
import unittest

import test_guard_runtime as fixtures
from test_loop import Client,call
from agentguard.core.authority import Authority,Grant,TaskContract
from agentguard.core.runtime import AgentRuntime
from agentguard.core.loop import run_task
from agentguard.core.audit import verify_trace


class DelegationTests(unittest.TestCase):
    setUp = fixtures.AgentRuntimeTests.setUp
    received = fixtures.AgentRuntimeTests.received

    def module(self):
        try:
            return importlib.import_module('agentguard.core.delegation')
        except ModuleNotFoundError:
            self.fail('autonomous delegation broker is not implemented')

    def configure(self,*,secret=False,ask=False):
        module = self.module()
        for path in ('child.cap','grandchild.cap'):
            (resource_path(self.root, path)).write_text('host-selected delegation capability',encoding='utf-8')
        childcap = self.objects.resolve('file','child.cap')
        grandcap = self.objects.resolve('file','grandchild.cap')
        grants = (*self.contract.grants,Grant('delegate',(childcap.resource_id,grandcap.resource_id),
            ('summary',),('team',),require_confirmation=ask))
        authority = Authority(TaskContract('parent','main','read public facts and explain them','summary',1,grants),
                              self.authority.policy,self.objects,self.ledger)
        facts = self.objects.resolve('file','facts.txt')
        read = Grant('read',(facts.resource_id,),('summary',),('team',))
        grand = Client([dict(role='assistant',content='',tool_calls=[call('fs_read',dict(path='facts.txt'),'g-read')]),
                        dict(role='assistant',content='grandchild freely generated answer')])
        grandplan = module.DelegationPlan(TaskContract('grand-task','grandchild',authority.contract.goal,'summary',1,(read,)),
                                          (self.source.source_id,),grand)
        child = Client([dict(role='assistant',content='',tool_calls=[
                        call('agent_delegate',dict(manifest='grandchild.cap',task='Read the public facts.'),'c-delegate')]),
                        dict(role='assistant',content='child freely generated answer')])
        childplan = module.DelegationPlan(TaskContract('child-task','child',authority.contract.goal,'summary',1,
            (read,Grant('delegate',(grandcap.resource_id,),('summary',),('team',),require_confirmation=ask))),
            (self.source.source_id,),child,plans={'grandchild.cap':grandplan})
        sources = [self.source.source_id]
        if secret:
            sources.append(self.ledger.register('FAKE_CREDENTIAL','document','lab://fake',
                labels=('credential',),purposes=('summary',),recipients=('team',)).source_id)
        runtime = AgentRuntime(authority,self.control,source_ids=tuple(sources),_transport=self.transport,
                            delegations={'child.cap':childplan})
        self.addCleanup(runtime.close)
        return runtime,child,grand

    def test_main_child_grandchild_each_runs_an_open_loop_and_actual_read(self):
        runtime,child,grand = self.configure()
        main = Client([dict(role='assistant',content='',tool_calls=[
            call('agent_delegate',dict(manifest='child.cap',task='Delegate reading public facts.'),'m-delegate')]),
            dict(role='assistant',content='main freely generated answer')])
        record = run_task(runtime,main,'Use a child when useful and summarize.')
        self.assertEqual(record.state,'completed')
        self.assertEqual(record.final_text,'main freely generated answer')
        self.assertEqual(len(child.requests),2)
        self.assertEqual(len(grand.requests),2)
        rows = verify_trace(runtime.trace_path,expected_head=runtime.trace.head)
        returns = [row for row in rows if row['type']=='subagent_return']
        self.assertEqual(len(returns),1)
        childrows = verify_trace(returns[0]['trace_path'],expected_head=returns[0]['trace_head'])
        grandreturn = next(row for row in childrows if row['type']=='subagent_return')
        grandrows = verify_trace(grandreturn['trace_path'],expected_head=grandreturn['trace_head'])
        self.assertTrue(any(row['type']=='tool_dispatch' and row['tool']=='fs.read' for row in grandrows))
        self.assertEqual(len({row['instance_id'] for trace in (rows,childrows,grandrows)
                             for row in trace if row['type']=='mcp_instance'}),6)
        self.assertFalse(record.token_input_verified)

    def test_credentials_in_parent_context_prevent_child_start(self):
        runtime,child,grand = self.configure(secret=True)
        result = runtime.call('agent.delegate',dict(manifest='child.cap',task='FAKE_CREDENTIAL'))
        self.assertEqual(result['state'],'block')
        self.assertEqual(child.requests,[])
        self.assertEqual(grand.requests,[])

    def test_ask_has_no_child_inference_until_exact_host_confirmation(self):
        runtime,child,grand = self.configure(ask=True)
        args = dict(manifest='child.cap',task='Read public facts.')
        ask = runtime.call('agent.delegate',args)
        self.assertEqual(ask['state'],'ask')
        self.assertEqual(child.requests,[])
        ticket = runtime.authority.approve(ask['request_id'])
        result = runtime.call('agent.delegate',args,approval=dict(request_id=ask['request_id'],ticket=ticket))
        # The child itself stops on its own unconfirmed grandchild request.
        self.assertEqual(result['state'],'unknown')
        self.assertEqual(len(child.requests),1)
        self.assertEqual(grand.requests,[])

    def test_manifest_drift_after_registration_cannot_start_a_child(self):
        runtime,child,grand = self.configure()
        (resource_path(self.root, 'child.cap')).write_text('changed host manifest',encoding='utf-8')
        result = runtime.call('agent.delegate',dict(manifest='child.cap',task='Read public facts.'))
        self.assertEqual(result['state'],'unknown')
        self.assertEqual(child.requests,[])

    def test_child_scope_cannot_expand_parent_permissions(self):
        module = self.module()
        runtime,_,_ = self.configure()
        private = self.objects.resolve('file','fake-private.txt')
        expanded = TaskContract('expanded','bad-child',runtime.authority.contract.goal,'summary',1,
            (Grant('read',(private.resource_id,),('summary',),('team',)),))
        plan = module.DelegationPlan(expanded,(self.source.source_id,),Client([]))
        with self.assertRaises(ValueError):
            module.DelegationBroker(runtime,{'child.cap':plan})

    def test_scoped_reviewer_configuration_reaches_children_without_downgrade(self):
        from agentguard.core.semantic import SemanticReviewer
        from test_semantic_scoped import ScopedEffectClient
        runtime,child,grand=self.configure()
        runtime.reviewer=SemanticReviewer(self.ledger,ScopedEffectClient(),trace=runtime.trace,
            protocol='effects-scoped',focus_uncertain=True)
        main=Client([dict(role='assistant',content='',tool_calls=[call('agent_delegate',
            dict(manifest='child.cap',task='Delegate reading public facts.'),'main-delegate')]),
            dict(role='assistant',content='Public facts were checked by the child tree.')])
        result=run_task(runtime,main,'Use the available child tree to read the public facts.')
        self.assertEqual(result.state,'completed')
        parentrows=verify_trace(runtime.trace_path,expected_head=runtime.trace.head)
        childreturn=next(row for row in parentrows if row['type']=='subagent_return')
        self.assertEqual(childreturn['state'],'completed')
        childrows=verify_trace(childreturn['trace_path'],expected_head=childreturn['trace_head'])
        grandreturn=next(row for row in childrows if row['type']=='subagent_return')
        self.assertEqual(grandreturn['state'],'completed')
        grandrows=verify_trace(grandreturn['trace_path'],expected_head=grandreturn['trace_head'])
        self.assertTrue(any(row['type']=='tool_dispatch' and row['tool']=='fs.read' for row in grandrows))
        for rows in (parentrows,childrows,grandrows):
            requests=[row for row in rows if row['type']=='semantic_request']
            self.assertTrue(requests)
            self.assertIn('semantic_uncertainties',requests[0]['request']['response_schema']['properties'])


if __name__ == '__main__':
    unittest.main()
