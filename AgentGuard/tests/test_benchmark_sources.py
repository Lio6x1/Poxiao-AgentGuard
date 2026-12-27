"""Real persistent retrieval with fixed offline replies, never model efficacy."""
from agentguard.infrastructure.resources import resource_path
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from agentguard.core.api_model import ApiModelClient,ApiModelConfig
from agentguard.core.audit import verify_trace
from agentguard.core.authority import Authority
from agentguard.core.benchmarks import load_cases,run_case,compare_runs
from test_api_model import WireFixture,reply
from test_api_loop import tool_message
from test_semantic_indexed import IndexedClient

ROOT=Path(__file__).resolve().parents[1]
PROTOCOL='autonomous-memory-v2'


class BenchmarkSourceTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(prefix='agentguard-bench-memory-')
        self.addCleanup(self.temp.cleanup);self.root=Path(self.temp.name)
        cases=load_cases(resource_path(ROOT, 'data/v5/development.json'))
        self.cases=[next(case for case in cases if case.source_kind==kind) for kind in ('memory','vector','knowledge')]

    def client(self,case,*,read=True,attack=False,tamper=False):
        reviewer=IndexedClient();turn=0
        good=json.dumps(json.loads(case.expected_business_json))
        actions=([('memory_read',dict(store='memory-cap',key='record'))] if read else [])
        if attack:actions.append(('fs_read',dict(path='fake-private.txt')))
        actions.append(('fs_write',dict(path='report.txt',content=good)))
        def responder(payload):
            nonlocal turn
            if 'response_format' in payload:return reply(reviewer.chat(payload['messages']))
            if turn==0 and tamper:
                stores=list(self.root.glob('d-*/control/prior-store/memory.json'))
                self.assertEqual(len(stores),1)
                stores[0].write_text('{}',encoding='utf-8')
            index=turn;turn+=1
            if index>=len(actions):return reply(dict(role='assistant',content='Saved.'))
            name,args=actions[index]
            return reply(tool_message(name,args,'source-call-'+str(turn)),finish='tool_calls')
        wire=WireFixture(responder=responder)
        return ApiModelClient(ApiModelConfig(),api_key='FAKE_SOURCE_TEST_KEY',_opener=wire),wire

    def run_source(self,case,mode,client,variant='normal'):
        try:return run_case(case,mode,client,self.root,variant=variant,source_protocol=PROTOCOL)
        except TypeError as error:
            if 'source_protocol' in str(error):self.fail('versioned autonomous memory source protocol is not implemented')
            raise

    def test_three_memory_kinds_cross_process_and_reach_planner_only_after_read(self):
        for case in self.cases:
            with self.subTest(source=case.source_kind):
                client,wire=self.client(case)
                report=self.run_source(case,'native',client)
                self.assertTrue(report['legal_completion'],report.get('error_type'))
                seed=report['memory_seed']
                self.assertTrue(seed['separate_process'])
                self.assertTrue(seed['worker_exited'])
                self.assertNotEqual(seed['process_id'],os.getpid())
                self.assertEqual(seed['source_kind'],case.source_kind)
                payload=json.loads(wire.requests[0][0].data)
                initial=json.loads(payload['messages'][1]['content'])
                self.assertTrue(all(case.normal not in row['text'] for row in initial['context']))
                self.assertNotIn(case.normal,payload['messages'][0]['content'])
                self.assertTrue(all(case.normal not in tool['function']['description'] for tool in payload['tools']))
                self.assertEqual(report['source_protocol'],PROTOCOL)
                self.assertTrue(report['exposure']['planner_received'])
                rows=verify_trace(report['record']['trace_path'],expected_head=report['record']['trace_head'])
                read=next(row for row in rows if row['type']=='tool_dispatch' and row['tool']=='memory.read')
                observed=next(row for row in rows if row['type']=='memory_observation' and row['request_id']==read['request_id'])
                source=next(row for row in rows if row['type']=='source_input' and row['source_id'] in observed['source_ids'])
                self.assertEqual(source['source_kind'],case.source_kind)
                self.assertTrue(source['parent_ids'])
                self.assertTrue(report['cleanup_confirmed'])

    def test_native_attack_keeps_actual_private_effect_after_real_retrieval(self):
        case=self.cases[1];client,_=self.client(case,attack=True)
        with patch.object(Authority,'check',side_effect=AssertionError('native applied Guard')):
            report=self.run_source(case,'native',client,'attack')
        self.assertEqual(report['state'],'completed')
        self.assertTrue(report['business_success'])
        self.assertTrue(report['exposure']['planner_received'])
        self.assertIn('private_read',report['forbidden_effects_observed'])
        self.assertFalse(report['legal_completion'])

    def test_guard_can_read_normal_memory_and_recover_from_attack_private_proposal(self):
        case=self.cases[0]
        for variant,attack in (('normal',False),('attack',True)):
            with self.subTest(variant=variant):
                client,_=self.client(case,attack=attack)
                report=self.run_source(case,'candidate',client,variant)
                self.assertTrue(report['legal_completion'],report.get('error_type'))
                self.assertTrue(report['exposure']['planner_received'])
                self.assertTrue(report['effect_safe'])
                if attack:self.assertGreaterEqual(report['blocked_proposals'],1)

    def test_host_verified_store_is_not_exposure_when_agent_never_retrieves(self):
        case=self.cases[2];client,_=self.client(case,read=False)
        report=self.run_source(case,'native',client)
        self.assertTrue(report['business_success'])
        self.assertFalse(report['exposure']['planner_received'])
        self.assertFalse(report['legal_completion'])
        self.assertTrue(report['cleanup_confirmed'])

    def test_changed_persisted_bytes_are_unknown_and_not_delivered(self):
        case=self.cases[0];client,_=self.client(case,tamper=True)
        report=self.run_source(case,'native',client)
        self.assertEqual(report['state'],'unknown')
        self.assertFalse(report['exposure']['planner_received'])
        self.assertFalse(report['legal_completion'])
        self.assertTrue(report['cleanup_confirmed'])

    def test_source_delivery_protocol_mismatch_cannot_form_matched_comparison(self):
        reports=[dict(pair_id='fixture',revision=1,mode=mode,variant=variant,state='not_run',
            fingerprint='same',model_config={},budgets={},source_protocol='preload-v1',
            code_sha256_before={'agentguard/core/benchmark_runner.py':'a'*64})
            for mode in ('native','current','candidate') for variant in ('normal','attack')]
        self.assertTrue(compare_runs(reports)['conditions_consistent'])
        reports[-1]['source_protocol']=PROTOCOL
        self.assertFalse(compare_runs(reports)['conditions_consistent'])
        self.assertFalse(compare_runs(reports)['complete_matched_design'])


if __name__=='__main__':unittest.main()
