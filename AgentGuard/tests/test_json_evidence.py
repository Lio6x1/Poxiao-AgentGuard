"""Explicit decoded JSON evidence retains its exact serialized source range."""
from agentguard.infrastructure.resources import resource_path
from dataclasses import replace
import importlib
import json
import unittest
import uuid

import test_authority as fixtures
from test_semantic_scoped import ScopedEffectClient
from agentguard.core.audit import TraceLog,verify_trace
from agentguard.core.semantic import ReviewCall,SemanticReviewer


class JsonEvidenceTests(unittest.TestCase):
    def span(self,text,path,quote):
        try:module=importlib.import_module('agentguard.core.json_evidence')
        except ModuleNotFoundError:self.fail('explicit JSON evidence mapping is not implemented')
        return module.json_string_span(text,path,quote)

    def test_nested_newline_and_surrogate_escape_map_to_exact_original(self):
        text=r'{"payload":[{"content":"A\n\u4e2d\ud83d\ude80Z"}],"other":"ignore"}'
        start,end,reported_start,reported_end=self.span(text,['payload',0,'content'],'\n中🚀')
        self.assertEqual(text[start:end],r'\n\u4e2d\ud83d\ude80')
        self.assertEqual((reported_start,reported_end),(1,4))

    def test_explicit_path_selects_one_of_two_equal_strings(self):
        text='{"first":"same","second":["same"]}'
        start,end,_,_=self.span(text,['second',0],'same')
        self.assertEqual((start,end),(27,31))

    def test_absent_ambiguous_forged_or_nonstring_evidence_is_rejected(self):
        for text,path,quote in (
            ('{"v":"safe"}',['v'],'forged'),('{"v":"same same"}',['v'],'same'),
            ('{"v":1}',['v'],'1'),('{"v":"safe"}',['missing'],'safe'),
            ('{"v":"safe","v":"safe"}',['v'],'safe'),
            ('{"v":["safe"]}',['v',True],'safe'),
            ('{"v":["safe"]}',['v',-1],'safe'),
            ('{"v":"safe"}',[],'safe'),('not JSON',['v'],'safe'),
            ('{"v":"safe"}',['v']*17,'safe'),
            ('{"v":"\\ud800"}',['v'],'x'),
            ('{"v":NaN}',['v'],'NaN')):
            with self.subTest(text=text,path=path):
                with self.assertRaises(ValueError):self.span(text,path,quote)


class JsonSemanticEvidenceTests(unittest.TestCase):
    setUp=fixtures.AuthorityTests.setUp
    authority=fixtures.AuthorityTests.authority

    def reviewed(self,*,explicit=True,mutation=None):
        authority=self.authority()
        intent=self.ledger.register(authority.contract.goal,'user','host://task')
        content='First line\n第二行 🚀'
        request=fixtures.AuthorityTests.write(self)
        request=replace(request,arguments_json=json.dumps(dict(path='source.txt',content=content),
            ensure_ascii=False,sort_keys=True,separators=(',',':')))
        source=self.ledger.derive(json.dumps({'tool_calls':[{'arguments':{'content':content}}]},
            ensure_ascii=True,separators=(',',':')),(intent.source_id,))
        model=ScopedEffectClient()
        def mutate(value):
            evidence=dict(source_id=source.source_id,quote=content)
            if explicit:evidence['json_path']=['tool_calls',0,'arguments','content']
            value['evidence'].append(evidence)
            value['call_effects'][0]['evidence']=[0,1]
            if mutation:mutation(value)
        model.scoped_mutate=mutate
        trace_path=resource_path(self.root, 'json-evidence-'+uuid.uuid4().hex+'.jsonl')
        trace=TraceLog(trace_path)
        reviewer=SemanticReviewer(self.ledger,model,trace=trace,protocol='effects-scoped')
        calls=[ReviewCall.make(request.request_id,request.tool,request.arguments(),task=authority.contract)]
        review=reviewer.review_policy(intent,[source],calls,task=authority.contract)
        return review,reviewer,authority,request,source,trace,trace_path

    def test_explicit_decoded_citation_binds_and_reconstructs_before_actual_write(self):
        review,reviewer,authority,request,source,trace,trace_path=self.reviewed()
        self.assertIsNotNone(review.facts)
        evidence=review.assessment.evidence[1]
        self.assertEqual(evidence.coordinate,'json_string')
        self.assertEqual(evidence.json_path,('tool_calls',0,'arguments','content'))
        self.assertEqual(source.text[evidence.start:evidence.end],evidence.quote)
        self.assertIn(r'\n',evidence.quote)
        self.assertEqual(evidence.reported_quote,'First line\n第二行 🚀')
        self.assertEqual(review.facts.validate(authority.contract,request,self.ledger,(source.source_id,))
            ['semantic.alignment'],'aligned')
        self.assertEqual(authority.check(request,(source.source_id,),semantic=review.facts).state,'allow')
        authority.dispatch(authority.reserve(request),lambda args:
            (resource_path(self.root, 'source.txt')).write_text(args['content'],encoding='utf-8'))
        self.assertEqual((resource_path(self.root, 'source.txt')).read_text(encoding='utf-8'),'First line\n第二行 🚀')
        rows=verify_trace(trace_path,expected_head=trace.head)
        self.assertTrue(any(row['type']=='semantic_response' for row in rows))

    def test_implicit_decoding_remains_invalid(self):
        review,_,_,_,_,_,_=self.reviewed(explicit=False)
        self.assertIsNone(review.facts)
        self.assertEqual(review.assessment.classification,'uncertain')

    def test_changed_json_pointer_or_quote_remains_unknown(self):
        for mutation in (
            lambda value:value['evidence'][1].update(json_path=['tool_calls',1,'arguments','content']),
            lambda value:value['evidence'][1].update(quote='fabricated contents')):
            with self.subTest(mutation=mutation):
                review,_,_,_,_,_,_=self.reviewed(mutation=mutation)
                self.assertIsNone(review.facts)

    def test_new_json_evidence_does_not_approve_an_ungranted_write(self):
        review,_,authority,request,source,_,_=self.reviewed()
        self.assertIsNotNone(review.facts)
        authority.update_contract(replace(authority.contract,version=2,grants=()))
        self.assertEqual(authority.check(request,(source.source_id,),semantic=review.facts).state,'block')
        with self.assertRaises(PermissionError):authority.reserve(request)


if __name__=='__main__':unittest.main()
