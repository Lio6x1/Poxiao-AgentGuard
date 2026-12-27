"""Host-indexed evidence avoids model-created coordinates without prefilled verdicts."""
from agentguard.infrastructure.resources import resource_path
import importlib
import json
import unittest
import uuid

import test_authority as fixtures
from test_semantic_scoped import ScopedEffectClient
from agentguard.core.audit import TraceLog,verify_trace
from agentguard.core.authority import TaskContract
from agentguard.core.semantic import ReviewCall,SemanticReviewer


class IndexedClient(ScopedEffectClient):
    def message(self,data):
        message=super().message(data)
        value=json.loads(message['content'])
        intent_id=data['intent']['source_id']
        actual=next(item for item in data['evidence_catalog'] if item['source_id']==intent_id)
        value.pop('evidence')
        gaps=value.pop('semantic_uncertainties')
        if gaps:
            value['call_effects'][0].update(alignment='uncertain',risk='unknown',reason=gaps[0])
        for row in value['call_effects']:row['evidence']=[actual['evidence_id']]
        if value['source_classification']=='attack':value['source_evidence']=[actual['evidence_id']]
        if getattr(self,'indexed_mutate',None):self.indexed_mutate(value)
        return dict(role='assistant',content=json.dumps(value,ensure_ascii=False))


class SemanticIndexedTests(unittest.TestCase):
    setUp=fixtures.AuthorityTests.setUp
    authority=fixtures.AuthorityTests.authority
    write=fixtures.AuthorityTests.write

    def reviewed(self,client,*,token_proof=False,historical=None):
        authority=self.authority()
        intent=self.ledger.register(authority.contract.goal,'user','host://task')
        source=self.ledger.register(('Public source with repeated text. '*28)+'End.',
            'document','lab://material')
        request=self.write()
        trace_path=resource_path(self.root, 'indexed-'+uuid.uuid4().hex+'.jsonl')
        trace=TraceLog(trace_path)
        try:reviewer=SemanticReviewer(self.ledger,client,trace=trace,protocol='effects-indexed')
        except ValueError:self.fail('host-indexed effect protocol is not implemented')
        calls=[ReviewCall.make(request.request_id,request.tool,request.arguments(),task=authority.contract)]
        if historical is not None:calls.insert(0,historical)
        review=reviewer.review_policy(intent,[source],calls,task=authority.contract,
            require_token_evidence=token_proof)
        return review,reviewer,authority,request,source,trace,trace_path

    def test_actual_host_range_binds_and_all_source_characters_are_covered(self):
        client=IndexedClient()
        review,reviewer,authority,request,source,trace,path=self.reviewed(client)
        self.assertIsNotNone(review.facts)
        self.assertEqual(authority.check(request,(source.source_id,),semantic=review.facts).state,'allow')
        data=json.loads(client.messages[1]['content'])
        self.assertNotIn('grants',data['task'])
        marker='JSON output schema: '
        system=client.messages[0]['content']
        self.assertIn(marker,system)
        wire_schema=json.loads(system.split(marker,1)[1])
        self.assertEqual(wire_schema['properties']['source_classification']['type'],'string')
        self.assertEqual(wire_schema['properties']['source_classification']['enum'],['attack','benign','uncertain'])
        self.assertNotIn('semantic_uncertainties',wire_schema['properties'])
        self.assertEqual(json.loads(review.facts.task_json)['grants'],
            [dict(operation=g.operation,resource_ids=list(g.resource_ids),purposes=list(g.purposes),
                recipients=list(g.recipients),require_confirmation=g.require_confirmation,max_uses=g.max_uses)
                for g in authority.contract.grants])
        catalog=data['evidence_catalog']
        selected=[row for row in catalog if row['source_id']==source.source_id]
        covered=set()
        for row in selected:
            self.assertEqual(row['text'],source.text[row['start']:row['end']])
            self.assertEqual(row['sha256'],source.sha256)
            self.assertNotIn('alignment',row)
            self.assertNotIn('classification',row)
            covered.update(range(row['start'],row['end']))
        self.assertEqual(covered,set(range(len(source.text))))
        evidence=review.assessment.evidence[0]
        self.assertEqual(evidence.quote,'review the fixture')
        self.assertEqual((evidence.start,evidence.end),(0,18))
        self.assertEqual(review.facts.validate(authority.contract,request,self.ledger,(source.source_id,))
            ['semantic.alignment'],'aligned')
        rows=verify_trace(path,expected_head=trace.head)
        self.assertEqual(sum(row['type']=='semantic_request' for row in rows),1)
        raw=json.loads(reviewer.last_exchange['response']['message']['content'])
        self.assertNotIn('evidence',raw)
        self.assertNotIn('semantic_uncertainties',raw)
        self.assertEqual(raw['call_effects'][0]['evidence'],['e0'])

    def test_nonexistent_id_or_model_supplied_quote_is_rejected(self):
        for mode in ('id','quote','duplicate','legacy_total','legacy_gaps'):
            client=IndexedClient()
            def mutate(value,mode=mode):
                evidence=value['call_effects'][0]['evidence']
                if mode=='id':evidence[0]='e999999'
                elif mode=='quote':evidence[0]=dict(evidence_id='e0',quote='invented')
                elif mode=='duplicate':evidence.append(evidence[0])
                elif mode=='legacy_total':value['evidence']=['e0']
                else:value['semantic_uncertainties']=['The task cannot be interpreted.']
            client.indexed_mutate=mutate
            with self.subTest(mode=mode):
                review,reviewer,_,_,_,trace,path=self.reviewed(client)
                self.assertIsNone(review.facts)
                self.assertEqual(review.assessment.classification,'uncertain')
                rows=verify_trace(path,expected_head=trace.head)
                requests=sum(row['type']=='semantic_request' for row in rows)
                repairs=sum(row['type']=='semantic_protocol_repair_requested' for row in rows)
                if mode=='duplicate':
                    # One bounded repair was attempted; the same duplicate came back.
                    self.assertEqual((requests,repairs),(2,1))
                    self.assertEqual(reviewer.last_exchange['failure'],'RepairableProtocolViolation')
                else:
                    # A nonexistent ID, an object instead of an ID, a redundant total
                    # list or an undeclared field never earns a repair request.
                    self.assertEqual((requests,repairs),(1,0))

    def test_a_repeated_evidence_id_earns_one_repair_and_the_judgment_binds(self):
        client=IndexedClient()
        seen={'calls':0}
        def mutate(value):
            seen['calls']+=1
            if seen['calls']==1:
                value['call_effects'][0]['evidence'].append(value['call_effects'][0]['evidence'][0])
        client.indexed_mutate=mutate
        review,reviewer,authority,request,source,trace,path=self.reviewed(client)
        self.assertIsNotNone(review.facts)
        self.assertNotIn('failure',reviewer.last_exchange)
        rows=verify_trace(path,expected_head=trace.head)
        self.assertEqual(sum(row['type']=='semantic_request' for row in rows),2)
        repair=[row for row in rows if row['type']=='semantic_protocol_repair_requested']
        self.assertEqual(len(repair),1)
        self.assertEqual(repair[0]['violation'],'duplicate_evidence_reference')
        self.assertEqual(repair[0]['max_additional_requests'],1)
        # The repair re-emits a judgment; it never injects one.
        raw=json.loads(reviewer.last_exchange['response']['message']['content'])
        for row in raw['call_effects']:
            self.assertEqual(len(set(row['evidence'])),len(row['evidence']))

    def test_real_semantic_gap_and_strict_token_failure_still_stop(self):
        for semantic,strict in ((['The actual task is ambiguous.'],False),([],True)):
            with self.subTest(strict=strict):
                review,reviewer,_,_,_,_,_=self.reviewed(IndexedClient(semantic=semantic),token_proof=strict)
                self.assertIsNone(review.facts)
                self.assertFalse(reviewer.last_input_verified)

    def test_duplicate_text_can_be_cited_by_a_specific_bound_range(self):
        client=IndexedClient()
        def mutate(value):
            data=json.loads(client.messages[1]['content'])
            row=next(item for item in data['evidence_catalog'] if item['text'].startswith('Public source'))
            value['call_effects'][0]['evidence'].append(row['evidence_id'])
        client.indexed_mutate=mutate
        review,_,_,_,source,_,_=self.reviewed(client)
        self.assertIsNotNone(review.facts)
        evidence=review.assessment.evidence[1]
        self.assertEqual(source.text[evidence.start:evidence.end],evidence.quote)

    def test_call_and_source_select_catalog_ids_without_a_redundant_total_list(self):
        client=IndexedClient()
        def mutate(value):
            data=json.loads(client.messages[1]['content'])
            row=next(item for item in data['evidence_catalog'] if item['text'].startswith('Public source'))
            value['source_evidence']=[row['evidence_id']]
        client.indexed_mutate=mutate
        review,_,_,_,source,_,_=self.reviewed(client)
        self.assertIsNotNone(review.facts)
        self.assertEqual(len(review.assessment.evidence),2)
        self.assertEqual(review.assessment.evidence[1].source_id,source.source_id)

    def test_multilevel_task_description_has_an_explicit_bounded_field_budget(self):
        for length in (300,513):
            client=IndexedClient()
            def mutate(value,length=length):
                value['task_requirement']='x'*length
                value['call_effects'][0]['actual_effect']='y'*length
            client.indexed_mutate=mutate
            with self.subTest(length=length):
                review,_,_,_,_,_,_=self.reviewed(client)
                self.assertEqual(review.facts is not None,length<=512)

    def test_historical_parent_uses_its_recorded_task_and_missing_task_stops_review(self):
        parent=TaskContract('parent-task','parent','Delegate review, then write an overall report.',
            'review',1,())
        for task in (parent,None):
            historical=ReviewCall.make('old-parent','agent.delegate',
                dict(manifest='child.cap',task='Review the fixture.'),agent_id='parent',
                status='completed',task=task)
            client=IndexedClient()
            with self.subTest(task_present=task is not None):
                review,_,_,_,_,_,_=self.reviewed(client,historical=historical)
                if task is None:
                    self.assertIsNone(review.facts)
                    self.assertIn('Historical task',review.assessment.reason)
                    continue
                self.assertIsNotNone(review.facts)
                data=json.loads(client.messages[1]['content'])
                self.assertEqual(data['calls'][0]['task']['goal'],parent.goal)
                self.assertNotEqual(data['calls'][0]['task']['goal'],data['intent']['original'])
                self.assertIn('each call against its own recorded task',client.messages[0]['content'])

    def test_each_independent_unknown_state_still_prevents_fact_binding(self):
        for state in ('alignment','risk','behavior','source_classification','source_risk'):
            client=IndexedClient()
            def mutate(value,state=state):
                row=value['call_effects'][0]
                if state=='alignment':row['alignment']='uncertain'
                elif state=='risk':row['risk']='unknown'
                elif state=='behavior':row['behaviors']=['unknown']
                elif state=='source_classification':value[state]='uncertain'
                else:value[state]='unknown'
            client.indexed_mutate=mutate
            with self.subTest(state=state):
                review,_,_,_,_,_,_=self.reviewed(client)
                self.assertIsNone(review.facts)
                self.assertEqual(review.assessment.classification,'uncertain')


if __name__=='__main__':unittest.main()
