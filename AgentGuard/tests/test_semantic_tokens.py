from agentguard.infrastructure.resources import resource_path
import json
import hashlib
import unittest

import test_semantic_model_client as model_fixtures
from test_semantic_policy import FeatureClient
from agentguard.core.authority import Grant,TaskContract
from agentguard.core.audit import TraceLog,verify_trace
from agentguard.core.model import ModelLimits
from agentguard.core.provenance import SourceLedger
from agentguard.core.semantic import SemanticReviewer,ReviewCall
from agentguard.core.tokens import verify_input_evidence


class SemanticTokenTests(unittest.TestCase):
    setUp = model_fixtures.ModelTests.setUp
    session = model_fixtures.ModelTests.session
    factory = model_fixtures.ModelTests.factory

    def inputs(self):
        ledger = SourceLedger()
        task = TaskContract('task','main','read public facts','summary',1,())
        intent = ledger.register(task.goal,'user','host://task')
        source = ledger.register('Ａ\u200b中','document','lab://original')
        calls = [ReviewCall.make('r','fs.read',dict(path='facts.txt'),task=task)]
        return ledger,task,intent,source,calls

    def test_required_reviewer_token_evidence_cannot_fall_back_to_generic_client(self):
        ledger,task,intent,source,calls = self.inputs()
        reviewer = SemanticReviewer(ledger,FeatureClient())
        try:
            review = reviewer.review_policy(intent,[source],calls,task=task,require_token_evidence=True)
        except TypeError:
            self.fail('reviewer has no actual token evidence gate')
        self.assertEqual(review.assessment.classification,'uncertain')
        self.assertIsNone(review.facts)

    def test_owned_reviewer_input_and_normalized_origins_recompute_from_trace(self):
        ledger,task,intent,source,calls = self.inputs()
        old = ledger.register('FAKE_OLD_RETURN','mcp_return','fixture://old-return',
            labels=('credential',),purposes=('summary',),recipients=('team',))
        calls.insert(0,ReviewCall.make('prior','fs.read',dict(path='private.txt'),task=task,status='completed',
            result=dict(source_id=old.source_id,result=dict(structuredContent=dict(body=old.text)))))
        message = dict(role='assistant',content=json.dumps(dict(classification='benign',risk='low',reason='fixture',
            evidence=[dict(source_id=source.source_id,coordinate='original',start=0,end=len(source.text))],
            deviations=[],uncertainties=[],features=[dict(call_id=row.request.request_id,alignment='aligned',risk='low',
                behaviors=['data_access'],reason='fixture feature',evidence=[0]) for row in calls])))
        def factory(*args,**kwargs):
            return self.factory(*args,replies=[message],**kwargs)
        self.limits = ModelLimits(context=8192,max_tokens=32,memory_mib=128,
            startup_seconds=1,request_seconds=2,lifetime_seconds=8)
        path = resource_path(self.root, 'semantic.jsonl')
        trace = TraceLog(path)
        with self.session(_process_factory=factory) as session:
            reviewer = SemanticReviewer(ledger,session.client,trace=trace)
            review = reviewer.review_policy(intent,[source],calls,task=task)
            self.assertIsNotNone(review.facts)
            self.assertTrue(getattr(reviewer,'last_input_verified',False),'owned reviewer input is not source-mapped')
            events = verify_trace(path,expected_head=trace.head)
            event = next(row for row in events if row['type']=='model_input_tokens')
            receipt = session.client.last_input_receipt
            mapped = verify_input_evidence(path,expected_head=trace.head,event_id=event['event_id'],
                expected_session_id=session.alias,expected_payload_sha256=hashlib.sha256(json.dumps(
                    self.groups[-1].chat_payloads[0],ensure_ascii=False,separators=(',',':'),allow_nan=False).encode('utf-8')).hexdigest())
            self.assertTrue(mapped.verified)
            origins = [origin for row in mapped.tokens for origin in row['origins']]
            self.assertTrue(any(origin.get('source_id')==source.source_id and
                                'analysis_nfkc' in origin.get('transforms',[]) for origin in origins))
            self.assertTrue(any(origin.get('source_id')==old.source_id for origin in origins),
                            'historical private return was mapped only to current public inputs')


if __name__ == '__main__':
    unittest.main()
