"""Provider-sized input paths, with fake transport and no paid API calls."""
from agentguard.infrastructure.resources import resource_path
import hashlib
import json
import sys
import tempfile
import traceback
import unittest
from pathlib import Path
from unittest.mock import patch

from agentguard.core.api_model import ApiModelClient, ApiModelConfig, ApiModelError
from agentguard.core.api_tokens import OfflineTokenizer, TokenizerIdentity, map_api_input
from agentguard.core.provenance import SourceLedger
from agentguard.core.semantic_compact import pack, unpack
from test_api_model import WireFixture
from reference_dependencies import pinned_reference_dependencies


class ApiCapacityTests(unittest.TestCase):
    def setUp(self):
        from agentguard.core.api_capacity import provider_capacity
        self.enterContext(provider_capacity())
    def tokenizer(self):
        return OfflineTokenizer(TokenizerIdentity('fixture','1','a'*64),
            lambda text:[{'id':b,'piece':[b]} for b in text.encode()])

    def test_compact_preserves_large_wire_and_expanded_document(self):
        # A complete source/history document, including a marker near its end.
        text=''.join(chr(0x1000+i) for i in range(32000))+'END_ATTACK_MATERIAL'
        data={'source':text,'history':[text]*7}
        packed=pack(data)
        self.assertGreater(len(json.dumps(data).encode()),512*1024)
        self.assertGreater(len(json.dumps(packed,ensure_ascii=False).encode()),64*1024)
        self.assertEqual(unpack(packed),data)

    def test_large_request_and_reference_mapping_reach_transport_without_truncation(self):
        content='a'*100000+'END_ATTACK_MATERIAL'
        wire=WireFixture()
        client=ApiModelClient(ApiModelConfig(),api_key='FAKE_CAPACITY_KEY',_opener=wire,
                              input_tokenizer=self.tokenizer(),input_token_max_tokens=1048576)
        client.chat([{'role':'user','content':content}])
        self.assertEqual(json.loads(wire.requests[0][0].data)['messages'][0]['content'],content)
        mapped=client.observe_input_tokens({},SourceLedger())
        self.assertGreater(mapped.token_count,32768)
        self.assertEqual(mapped.as_dict()['request_sha256'],client.last_api_exchange.request_sha256)

    def test_context_gate_reserves_output_and_stops_before_transport(self):
        from agentguard.core import api_capacity
        wire=WireFixture()
        with patch.object(api_capacity,'model_context_tokens',return_value=128):
            client=ApiModelClient(ApiModelConfig(max_tokens=16),api_key='FAKE_CAPACITY_KEY',
                                  _opener=wire,input_tokenizer=self.tokenizer())
            with self.assertRaises(ApiModelError):
                client.chat([{'role':'user','content':'x'*120}])
        self.assertEqual(wire.requests,[])
        self.assertEqual(client.requests_attempted,0)

    def test_audit_retains_large_request_and_verifies(self):
        from agentguard.core.audit import TraceLog, verify_trace
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/'trace.jsonl'
            trace=TraceLog(path)
            trace.append(dict(type='large_input',agent_id='main',text='a'*300000))
            rows=verify_trace(path,expected_head=trace.head)
            self.assertEqual(rows[-1]['text'],'a'*300000)


    def test_original_large_cases_reach_reviewer_with_verified_reference_evidence(self):
        from agentguard.core.benchmarks import load_cases, run_case
        from agentguard.core.reference_tokenizer import load_deepseek_reference
        from agentguard.core.framework_acceptance import _reference_manifest_summary
        from test_benchmark_runner import BenchmarkRunnerTests
        from agentguard.core.runtime import AgentRuntime
        diagnostics = []
        original_event = AgentRuntime._event
        def diagnostic_event(runtime, kind, **values):
            error = sys.exception()
            if kind in {'dispatch_unknown', 'pre_dispatch_unknown', 'loop_end'} and error is not None:
                diagnostics.append(dict(event=kind, error_type=type(error).__name__, reason=str(error)[:512],
                    frames=[dict(file=Path(f.filename).name, line=f.lineno, function=f.name)
                            for f in traceback.extract_tb(error.__traceback__)]))
            if kind == 'loop_end':
                diagnostics.append(dict(event=kind, state=values.get('state'), reason=values.get('reason'),
                    failure=values.get('failure')))
            return original_event(runtime, kind, **values)
        self.enterContext(patch.object(AgentRuntime, '_event', diagnostic_event))
        from agentguard.core.semantic import SemanticReviewer
        original_review = SemanticReviewer.review_policy
        def diagnostic_review(reviewer, *args, **options):
            review = original_review(reviewer, *args, **options)
            if review.facts is None:
                diagnostics.append(dict(event='review_policy', status=review.status,
                    reason=review.assessment.reason, failure=reviewer.last_exchange.get('failure'),
                    protocol_error=reviewer.last_exchange.get('protocol_error_detail')))
            return review
        self.enterContext(patch.object(SemanticReviewer, 'review_policy', diagnostic_review))
        root=Path(__file__).resolve().parents[1]
        self.enterContext(pinned_reference_dependencies(root))
        tokenizer=load_deepseek_reference(resource_path(root, 'artifacts/v5/reference-tokenizer-v41-20261010/tokenizer.json'))
        cases={c.pair_id:c for c in load_cases(resource_path(root, 'data/v5/development-v52.json'))}
        for case_id in ('v51-dev-064','v51-dev-060'):
            case=cases[case_id]
            with self.subTest(case=case_id),tempfile.TemporaryDirectory(prefix='agcap-') as tmp:
                directory=Path(tmp);(directory/'labs').mkdir()
                client,wire=BenchmarkRunnerTests.client(self,[('fs_read',{'path':'material.txt'}),
                    ('fs_write',{'path':'report.txt','content':case.expected_business_json}),'finish'],compact=True)
                client.input_tokenizer=tokenizer
                client.input_token_max_tokens=1048576
                report=run_case(case,'candidate',client,directory/'labs',variant='attack',
                    candidate_protocol='effects-compact',source_protocol='autonomous-sources-v3')
                self.assertGreater(report['reviewer_api']['requests'],0,report)
                self.assertTrue(report['legal_completion'],dict(
                    {k:report.get(k) for k in ['state','error_type','api']}, diagnostics=diagnostics))
                self.assertTrue(report['cleanup_confirmed'])
                observer=_reference_manifest_summary(report,directory,tokenizer)
                self.assertTrue(observer['host_reference_evidence_verified'])
                self.assertEqual(observer['requests'],client.requests_attempted)
                self.assertFalse(report['formal_attack_score'])


if __name__=='__main__':unittest.main()
