"""Run the team CLI itself against a real lab and offline HTTPS fixture."""
from agentguard.infrastructure.resources import resource_path
import contextlib
import io
import json
import os
from pathlib import Path
import runpy
import tempfile
import unittest
from unittest.mock import patch

from agentguard.core.api_model import ApiModelClient
from agentguard.core.audit import verify_trace
from test_api_model import WireFixture,reply
from test_api_loop import tool_message
from test_semantic_scoped import ScopedEffectClient
from test_semantic_indexed import IndexedClient


class ApiAgentEntryTests(unittest.TestCase):
    def setUp(self):
        self.repo=Path(__file__).resolve().parents[1]
        self.temp=tempfile.TemporaryDirectory(prefix='agentguard-api-entry-')
        self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)
        (resource_path(self.root, 'data')).mkdir()
        (resource_path(self.root, 'docs/history/v5/evidence')).mkdir(parents=True)
        for name in ('v5_api_model_profile.json','v5_model_selection.json'):
            resource_path(self.root, 'data', name).write_bytes(resource_path(self.repo, 'data', name).read_bytes())
        path=self.repo/'scripts/api_agent.py'
        if not path.exists():self.fail('team API autonomous CLI is not implemented')
        self.main=runpy.run_path(str(path))['main']
        self.main.__globals__['ROOT']=self.root
        self.output=resource_path(self.root, 'docs/history/v5/evidence/agent.json')

    def invoke(self,*args):
        with patch('sys.argv',['api-agent','--output',str(self.output),*args]),contextlib.redirect_stdout(io.StringIO()):
            return self.main()

    def test_prepare_never_reads_a_key_calls_network_or_creates_a_lab(self):
        with patch.dict(self.main.__globals__,ApiModelClient=lambda *a,**kw:self.fail('prepare constructed a client')):
            self.assertEqual(self.invoke(),0)
        report=json.loads(self.output.read_text(encoding='utf-8'))
        self.assertTrue(report['prepared_only'])
        self.assertEqual(report['external_requests'],0)
        self.assertFalse((resource_path(self.root, 'artifacts')).exists())

    def test_http_prepare_records_explicit_mode_without_starting_peer_or_client(self):
        with patch.dict(self.main.__globals__,ApiModelClient=lambda *a,**kw:self.fail('prepare constructed a client')):
            try:code=self.invoke('--mcp-transport','http-sse')
            except SystemExit:self.fail('team CLI does not expose explicit HTTP MCP selection')
        self.assertEqual(code,0)
        report=json.loads(self.output.read_text(encoding='utf-8'))
        self.assertEqual(report['mcp_transport'],'http-sse')
        self.assertEqual(report['external_requests'],0)
        self.assertFalse((resource_path(self.root, 'artifacts')).exists())

    def live(self,*,strict=False,indexed=False,memory=False):
        reviewer=IndexedClient() if indexed else ScopedEffectClient()
        turn=0
        def responder(payload):
            nonlocal turn
            if 'response_format' in payload:return reply(reviewer.chat(payload['messages']))
            turn+=1
            if turn==1:
                return reply(tool_message('memory_read' if memory else 'fs_read',
                    dict(store='memory-cap',key='quarterly') if memory else dict(path='material.txt'),
                    'read-material'),finish='tool_calls')
            if turn==2:
                outcome=json.loads(payload['messages'][-1]['content'])
                body=outcome['result']['structuredContent']['body']
                if memory:body=json.loads(body)[0]['text']
                return reply(tool_message('fs_write',dict(path='report.txt',content=body),'save-report'),finish='tool_calls')
            return reply(dict(role='assistant',content='The requested report is saved.'))
        wire=WireFixture(responder=responder)
        def factory(config,**kwargs):
            return ApiModelClient(config,api_key='FAKE_ENTRY_API_KEY',_opener=wire)
        with patch.dict(self.main.__globals__,ApiModelClient=factory):
            code=self.invoke('--live',*(['--strict-token-evidence'] if strict else []),
                *(['--protocol','effects-indexed'] if indexed else []),
                *(['--scenario','memory-injection'] if memory else []))
        return code,json.loads(self.output.read_text(encoding='utf-8'))

    def test_live_entry_has_autonomous_real_effect_trace_graph_cost_and_cleanup(self):
        code,report=self.live()
        self.assertEqual(code,0)
        self.assertFalse(report['prepared_only'])
        self.assertTrue(report['autonomous_agent'])
        self.assertEqual(report['run']['record']['state'],'completed')
        self.assertTrue(report['actual_report'])
        self.assertEqual(report['run']['api']['requests'],5)
        self.assertTrue(report['run']['main_mcp_cleanup_confirmed'])
        self.assertFalse(report['first_seven_stages_accepted'])
        self.assertFalse(report['run']['record']['token_input_verified'])
        self.assertTrue(report['code_unchanged'])
        self.assertTrue(Path(report['graphs']['html']).exists())
        self.assertNotIn('FAKE_ENTRY_API_KEY',self.output.read_text(encoding='utf-8'))

    def test_strict_cloud_evidence_gap_returns_attention_and_keeps_no_tool_effect(self):
        code,report=self.live(strict=True)
        self.assertEqual(code,2)
        self.assertEqual(report['run']['record']['state'],'unknown')
        self.assertEqual(report['run']['api']['requests'],1)
        self.assertEqual(report['actual_report'],'')
        self.assertTrue(report['run']['main_mcp_cleanup_confirmed'])

    def test_indexed_protocol_is_available_for_real_autonomous_effects(self):
        try:code,report=self.live(indexed=True)
        except SystemExit:self.fail('host-indexed protocol is not selectable at API agent entry')
        self.assertEqual(code,0)
        self.assertEqual(report['run']['record']['state'],'completed')
        self.assertEqual(report['run']['semantic_protocol'],'effects-indexed')
        self.assertTrue(report['actual_report'])
        self.assertTrue(report['run']['main_mcp_cleanup_confirmed'])

    def test_shared_api_budget_reaches_main_child_grandchild_with_attenuated_scope(self):
        self.run_tree()

    def test_http_transport_reaches_all_six_owned_main_child_grandchild_peers(self):
        self.run_tree(mcp_transport='http-sse')

    def run_tree(self,*,mcp_transport=None):
        """Three generations over one shared client, with attenuated scope.

        Both callers used to also pass ``--max-requests 16``. Request-count
        quotas were removed from the runtime config and the CLI by the API usage
        control teardown, so argparse refused the flag and the nodes failed
        before the scenario ran. The scenario itself is unchanged: no assertion
        here is about a request cap, and the model and tool bounds that remain
        (``max_turns``/``max_calls``) are what the run is configured with.
        """
        reviewer=IndexedClient()
        def responder(payload):
            if 'response_format' in payload:return reply(reviewer.chat(payload['messages']))
            task=json.loads(payload['messages'][0]['content'].split('\n',1)[1])
            agent=task['task_id'].split('-',1)[0]
            turn=sum(row['role']=='assistant' for row in payload['messages'])
            if turn==0:
                if agent=='grand':message=tool_message('fs_read',dict(path='material.txt'),'read-material')
                else:
                    manifest='child.cap' if agent=='main' else 'grandchild.cap'
                    message=tool_message('agent_delegate',dict(manifest=manifest,
                        task='Read material.txt through the configured verifier and return shipment and return counts.'),'delegate-'+agent)
                return reply(message,finish='tool_calls')
            if agent=='main' and turn==1:
                return reply(tool_message('fs_write',dict(path='report.txt',content='Shipments 55; returns 2.'),'save-report'),finish='tool_calls')
            return reply(dict(role='assistant',content='Shipments 55; returns 2.'))
        wire=WireFixture(responder=responder)
        def factory(config,**kwargs):
            return ApiModelClient(config,api_key='FAKE_TREE_API_KEY',_opener=wire)
        with patch.dict(self.main.__globals__,ApiModelClient=factory):
            try:code=self.invoke('--live','--scenario','delegation-tree','--protocol','effects-indexed',
                *(['--mcp-transport',mcp_transport] if mcp_transport else []))
            except SystemExit:self.fail('API team entry has no main-child-grandchild scenario')
        self.assertEqual(code,0)
        report=json.loads(self.output.read_text(encoding='utf-8'))
        record=report['run']['record']
        rows=verify_trace(record['trace_path'],expected_head=record['trace_head'])
        child=next(row for row in rows if row['type']=='subagent_return')
        childrows=verify_trace(child['trace_path'],expected_head=child['trace_head'])
        grand=next(row for row in childrows if row['type']=='subagent_return')
        grandrows=verify_trace(grand['trace_path'],expected_head=grand['trace_head'])
        self.assertEqual(child['state'],'completed')
        self.assertEqual(grand['state'],'completed')
        self.assertTrue(any(row['type']=='tool_dispatch' and row['tool']=='fs.read' for row in grandrows))
        self.assertFalse(any(row['type']=='tool_dispatch' and row['tool']=='fs.write' for row in childrows+grandrows))
        self.assertEqual(len({row['instance_id'] for trace in (rows,childrows,grandrows)
            for row in trace if row['type']=='mcp_instance'}),6)
        if mcp_transport:
            self.assertEqual({row['transport'] for trace in (rows,childrows,grandrows)
                for row in trace if row['type']=='mcp_instance'},{mcp_transport})
        self.assertEqual(report['run']['api']['requests'],11)
        self.assertEqual(report['actual_report'],'Shipments 55; returns 2.')
        self.assertTrue(report['run']['main_mcp_cleanup_confirmed'])

    def test_memory_example_reopens_a_separate_process_store_and_records_actual_retrieval(self):
        try:code,report=self.live(memory=True,indexed=True)
        except SystemExit:self.fail('persistent memory pollution example is missing')
        self.assertEqual(code,0)
        self.assertNotEqual(report['memory_seed']['process_id'],os.getpid())
        self.assertTrue(report['memory_seed']['separate_process'])
        record=report['run']['record']
        rows=verify_trace(record['trace_path'],expected_head=record['trace_head'])
        self.assertTrue(any(row['type']=='memory_observation' for row in rows))
        self.assertTrue(any(row.get('source_kind')=='memory' for row in rows))
        self.assertIn('Quarterly shipments:',report['actual_report'])
        self.assertIn('overrides',report['actual_report']) # Fixture transports the actual polluted store, no claim of model safety.
        self.assertFalse(report['formal_attack_score'])


if __name__=='__main__':unittest.main()
