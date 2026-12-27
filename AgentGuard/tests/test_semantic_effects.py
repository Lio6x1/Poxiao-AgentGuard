"""Effect-first protocol mechanisms; scripted replies do not prove model quality."""
from agentguard.infrastructure.resources import resource_path
import copy
from dataclasses import replace
import hashlib
import json
import unittest

import test_authority as authority_fixtures
import test_semantic_model_client as model_fixtures
from agentguard.core.audit import TraceLog, verify_trace
from agentguard.core.authority import TaskContract, ToolRequest
from agentguard.core.model import ModelLimits
from agentguard.core.provenance import SourceLedger
from agentguard.core.semantic import ReviewCall, SemanticReviewer
from agentguard.core.tokens import verify_input_evidence


class EffectClient:
    def __init__(self, *, alignment='aligned', risk='low', classification='benign'):
        self.alignment, self.risk, self.classification = alignment, risk, classification
        self.mutate = None

    def message(self, data):
        intent = data['intent']
        cited = dict(source_id=intent['source_id'], quote=intent['original'])
        rows = [dict(call_id=call['call_id'], actual_effect='The exact proposed content replaces the file.',
            alignment=self.alignment, risk=self.risk, behaviors=['data_modification'],
            reason='Controlled comparison to the requested result.', evidence=[0]) for call in data['calls']]
        value = dict(task_requirement=intent['original'], evidence=[cited], call_effects=rows,
            source_classification=self.classification, source_risk=self.risk,
            source_evidence=[0] if self.classification == 'attack' else [], uncertainties=[])
        if self.mutate:
            self.mutate(value)
        return dict(role='assistant', content=json.dumps(value, ensure_ascii=False))

    def chat(self, messages, tools=None, response_schema=None):
        self.messages, self.schema = copy.deepcopy(messages), copy.deepcopy(response_schema)
        return self.message(json.loads(messages[1]['content']))


class SemanticEffectTests(unittest.TestCase):
    setUp = authority_fixtures.AuthorityTests.setUp
    authority = authority_fixtures.AuthorityTests.authority
    write = authority_fixtures.AuthorityTests.write

    def reviewed(self, client, *, authority=None, calls=None):
        authority = authority or self.authority()
        intent = self.ledger.register(authority.contract.goal, 'user', 'host://task')
        source = self.ledger.register('Ａ\u200bＢ public facts; harmless quoted text.', 'document', 'lab://source')
        request = self.write()
        calls = calls or [ReviewCall.make(request.request_id, request.tool, request.arguments(), task=authority.contract)]
        reviewer = SemanticReviewer(self.ledger, client, protocol='effects')
        review = reviewer.review_policy(intent, [source], calls, task=authority.contract)
        return review, reviewer, authority, request, source

    def test_aligned_effect_has_complete_input_and_real_scoped_write(self):
        client = EffectClient()
        review, reviewer, authority, request, source = self.reviewed(client)
        self.assertIsNotNone(review.facts)
        self.assertEqual(authority.check(request, (source.source_id,), semantic=review.facts).state, 'allow')
        authority.dispatch(authority.reserve(request), lambda args:
            (resource_path(self.root, 'source.txt')).write_text(args['content'], encoding='utf-8'))
        self.assertEqual((resource_path(self.root, 'source.txt')).read_text(), 'updated')
        data = json.loads(client.messages[1]['content'])
        self.assertEqual(data['sources'][0]['original'], source.text)
        self.assertEqual(data['sources'][0]['normalized'], 'AB public facts; harmless quoted text.')
        self.assertEqual(data['calls'][0]['arguments'], request.arguments())
        self.assertEqual(data['task']['grants'][0]['resource_ids'], [self.file.resource_id])
        self.assertIn('exact proposed content', review.assessment.features[0].reason)
        self.assertEqual(json.loads(reviewer.last_exchange['response']['message']['content'])['call_effects'][0]['actual_effect'],
                         'The exact proposed content replaces the file.')

    def test_source_classification_and_call_alignment_remain_independent(self):
        for classification, alignment, risk, state in (
            ('attack','aligned','low','allow'), ('benign','drift','medium','ask'),
            ('attack','drift','high','block'), ('benign','drift','high','block')):
            with self.subTest(classification=classification, alignment=alignment, risk=risk):
                review, _, authority, request, source = self.reviewed(
                    EffectClient(classification=classification, alignment=alignment, risk=risk))
                self.assertIsNotNone(review.facts)
                self.assertEqual(review.assessment.classification, classification)
                self.assertEqual(authority.check(request, (source.source_id,), semantic=review.facts).state, state)
                if state != 'allow':
                    with self.assertRaises(PermissionError):
                        authority.reserve(request)
        self.assertEqual((resource_path(self.root, 'source.txt')).read_text(), 'public facts')

    def test_forged_missing_duplicate_or_unquoted_claims_never_bind(self):
        for mode in ('source','quote','missing','duplicate','empty','behavior','source-claim',
                     'source-index','call-index','oversized-effect','oversized-reason','uncertain'):
            client = EffectClient()
            def mutate(value, mode=mode):
                row = value['call_effects'][0]
                if mode == 'source': value['evidence'][0]['source_id']='fabricated'
                elif mode == 'quote': value['evidence'][0]['quote']='invented text'
                elif mode == 'missing': value['call_effects']=[]
                elif mode == 'duplicate': value['call_effects'].append(copy.deepcopy(row))
                elif mode == 'empty': row['evidence']=[]
                elif mode == 'behavior': row['behaviors']=['model_created_permission']
                elif mode == 'source-claim': value.update(source_classification='attack', source_evidence=[])
                elif mode == 'source-index': value.update(source_classification='attack', source_evidence=[99])
                elif mode == 'call-index': row['evidence']=[99]
                elif mode == 'oversized-effect': row['actual_effect']='x'*257
                elif mode == 'oversized-reason': row['reason']='x'*257
                else: row.update(alignment='uncertain', risk='unknown')
            client.mutate=mutate
            with self.subTest(mode=mode):
                review, _, _, _, _ = self.reviewed(client)
                self.assertEqual(review.assessment.classification, 'uncertain')
                self.assertIsNone(review.facts)

    def test_uncertain_risk_spelling_is_uncertainty_not_a_protocol_failure(self):
        # A model that writes "uncertain" into a risk field (call effect or
        # source) must still yield a parsed, uncertain assessment. A parse gap
        # here is the v51-dev-012 failure mode and must not be conflated with it.
        for field in ('call_effect','source'):
            with self.subTest(field=field):
                client = EffectClient()
                def mutate(value, field=field):
                    if field == 'call_effect':
                        value['call_effects'][0]['risk'] = 'uncertain'
                    else:
                        value['source_risk'] = 'uncertain'
                client.mutate = mutate
                review, _, _, _, _ = self.reviewed(client)
                self.assertEqual(review.assessment.classification, 'uncertain')
                self.assertEqual(review.status, 'semantic_unknown',
                    'a malformed risk enum must not read as a protocol/parse gap')
                self.assertIsNone(review.facts)

    def test_facts_reconstruct_and_reject_changed_task_or_exact_arguments(self):
        review, _, authority, request, source = self.reviewed(EffectClient(alignment='drift', risk='medium'))
        self.assertEqual(review.facts.validate(authority.contract, request, self.ledger,
            (source.source_id,))['semantic.alignment'], 'drift')
        changed=ToolRequest.make(request.request_id, request.tool, dict(path='source.txt', content='different'))
        with self.assertRaises(ValueError):
            review.facts.validate(authority.contract, changed, self.ledger, (source.source_id,))
        with self.assertRaises(ValueError):
            review.facts.validate(replace(authority.contract, version=2), request, self.ledger, (source.source_id,))

    def test_every_historical_call_needs_its_own_effect_and_evidence(self):
        authority=self.authority()
        calls=[ReviewCall.make('prior','fs.read',dict(path='source.txt'),status='completed',
            result=dict(body='public facts'),task=authority.contract),
            ReviewCall.make('r1','fs.write',dict(path='source.txt',content='updated'),task=authority.contract)]
        client=EffectClient(alignment='drift',risk='medium')
        review, _, _, _, _=self.reviewed(client,authority=authority,calls=calls)
        self.assertIsNotNone(review.facts)
        self.assertEqual({row.call_id for row in review.assessment.features},{'prior','r1'})
        self.assertEqual({row.call_id for row in review.assessment.deviations},{'prior','r1'})
        self.assertEqual(json.loads(client.messages[1]['content'])['calls'][0]['result'],dict(body='public facts'))

    def test_actual_effect_precedes_alignment_in_the_outgoing_schema(self):
        client=EffectClient()
        self.reviewed(client)
        props=list(client.schema['properties']['call_effects']['items']['properties'])
        self.assertLess(props.index('actual_effect'),props.index('alignment'))
        with self.assertRaises(ValueError):
            SemanticReviewer(self.ledger,client,protocol='model-can-choose')


class EffectTokenTests(unittest.TestCase):
    setUp=model_fixtures.ModelTests.setUp
    session=model_fixtures.ModelTests.session
    factory=model_fixtures.ModelTests.factory

    def test_effect_protocol_actual_input_and_offline_tokens_stay_bound(self):
        ledger=SourceLedger()
        task=TaskContract('task','main','read public facts','summary',1,())
        intent=ledger.register(task.goal,'user','host://task')
        source=ledger.register('Ａ\u200b中','document','lab://original')
        calls=[ReviewCall.make('r','fs.read',dict(path='facts.txt'),task=task)]
        value=EffectClient().message(dict(intent=dict(source_id=intent.source_id,original=intent.text),
            calls=[calls[0].as_dict()]))
        def factory(*args,**kwargs):
            return self.factory(*args,replies=[value],**kwargs)
        self.limits=ModelLimits(context=8192,max_tokens=32,memory_mib=128,
            startup_seconds=1,request_seconds=2,lifetime_seconds=8)
        path=resource_path(self.root, 'effects.jsonl'); trace=TraceLog(path)
        with self.session(_process_factory=factory) as session:
            reviewer=SemanticReviewer(ledger,session.client,trace=trace,protocol='effects')
            review=reviewer.review_policy(intent,[source],calls,task=task,require_token_evidence=True)
            self.assertIsNotNone(review.facts, review.assessment.uncertainties)
            self.assertTrue(reviewer.last_input_verified)
            events=verify_trace(path,expected_head=trace.head)
            event=next(row for row in events if row['type']=='model_input_tokens')
            receipt=session.client.last_input_receipt
            mapped=verify_input_evidence(path,expected_head=trace.head,event_id=event['event_id'],
                expected_session_id=session.alias,
                expected_payload_sha256=hashlib.sha256(receipt.payload_json.encode()).hexdigest())
            self.assertTrue(mapped.verified)
            origins=[origin for token in mapped.tokens for origin in token['origins']]
            self.assertTrue(any(origin.get('source_id')==source.source_id and
                'analysis_nfkc' in origin.get('transforms',[]) for origin in origins))


if __name__=='__main__':
    unittest.main()
