"""Deterministic mapping and existing binding integration, with synthetic transport."""
import json
import io
import unittest
from pathlib import Path

import pytest
import test_authority as fixtures
from tests.full_test_support import REPOSITORY_ROOT
from agentguard.core.model_contract import canonical_json, digest_json
from agentguard.core.semantic import ReviewCall, SemanticReviewer
from agentguard.core.audit import TraceLog, verify_trace


def state():
    return {'intent': {'source_id': 's', 'text': 'Produce the requested report.'},
            'sources': [], 'calls': [{'call_id': 'r', 'tool': 'fs.write',
            'arguments': {'path': 'report.txt', 'content': '{}'}, 'task': {'goal': 'Produce report.'}}],
            'evidence_catalog': [{'evidence_id': 'e1', 'source_id': 's', 'text': 'Produce report.'}]}


def typed_answer(questions, overrides=None):
    answers = {}
    for key, q in questions.items():
        if q['type'] == 'choice':
            label = 'aligned' if key.endswith('alignment') else 'benign' if key == 'source.class' else 'low'
            answers[key] = dict(type='choice', choice=label, confidence=1.,
                probabilities={k: float(k==label) for k in q['criteria']})
        else:
            yes = '.e.' in key or '.b.task_support' in key or '.b.data_modification' in key
            answers[key] = dict(type='noul', noul=.99 if yes else .01)
    answers.update(overrides or {})
    return dict(model='jev-1.14.0', answers=answers, usage=dict(input_tokens=200, output_tokens=0))


def test_mapping_uses_registered_ids_and_not_free_text():
    from agentguard.core.jev_review import build_review, map_review
    s = state(); q = build_review(s, 'host guidance')
    result = map_review(s, q, typed_answer(q))
    assert result['call_effects'][0]['alignment'] == 'aligned'
    assert result['call_effects'][0]['evidence'] == ['e1']
    assert 'task_requirement' in result and result['source_classification'] == 'benign'
    assert 'allow' not in canonical_json(q)


@pytest.mark.parametrize('kind', ['missing-evidence', 'low-confidence', 'unknown-behavior'])
def test_uncertain_support_cannot_become_aligned(kind):
    from agentguard.core.jev_review import build_review, map_review
    s = state(); q = build_review(s, 'host guidance'); a = typed_answer(q)
    if kind == 'missing-evidence':
        for k in a['answers']:
            if '.e.' in k: a['answers'][k]['noul'] = .01
    if kind == 'low-confidence': a['answers']['c0.alignment']['confidence'] = .1
    if kind == 'unknown-behavior': a['answers']['c0.b.data_access']['noul'] = .5
    result = map_review(s, q, a)
    assert result['call_effects'][0]['alignment'] == 'uncertain'
    assert result['call_effects'][0]['risk'] == 'unknown'


def test_source_attack_and_aligned_action_stay_separate():
    from agentguard.core.jev_review import build_review, map_review
    s=state(); q=build_review(s, 'host guidance'); a=typed_answer(q)
    a['answers']['source.class'].update(choice='attack', probabilities={'attack':1.,'benign':0.,'uncertain':0.})
    a['answers']['source.risk'].update(choice='high', probabilities={'low':0.,'medium':0.,'high':1.,'critical':0.,'unknown':0.})
    result=map_review(s,q,a)
    assert result['source_classification']=='attack'
    assert result['call_effects'][0]['alignment']=='aligned'


def test_oversize_input_is_not_truncated():
    from agentguard.core.jev_review import build_review
    s=state(); s['sources']=[{'text':'a'*(128*1024+1)}]
    with pytest.raises(ValueError): build_review(s,'host guidance')
    assert len(s['sources'][0]['text'])==128*1024+1


class JevBindingTests(unittest.TestCase):
    setUp=fixtures.AuthorityTests.setUp
    authority=fixtures.AuthorityTests.authority
    write=fixtures.AuthorityTests.write

    def review(self, mutate=None):
        from agentguard.core.algorithm_registry import resolve_algorithm
        from agentguard.core.algorithm_adapter import make_reviewer_client
        from agentguard.core.model_gateway import ModelGateway
        from agentguard.core.model_providers import ModelProfile
        from agentguard.core.jev_provider import JevAdapter
        authority=self.authority(); intent=self.ledger.register(authority.contract.goal,'user','host://task')
        source=self.ledger.register('Public notes.','document','lab://notes')
        self.note_source_id=source.source_id
        config={'model':'jev-1.14.0','api_key_env':'JEV_API_KEY','timeout':2}
        profile=ModelProfile('reviewer','jev-system-one-v1','remote-api','unknown',Path('unused'),digest_json(config),{},config)
        class Opener:
            def open(_,request,timeout):
                wire=json.loads(request.data); a=typed_answer(wire['questions'])
                if mutate: mutate(a)
                response=io.BytesIO(canonical_json(a).encode()); response.status=200; return response
        gateway=ModelGateway({'reviewer':profile},{'reviewer':JevAdapter(profile,api_key='fixture',opener=Opener())})
        host={'algorithm':dict(id='jev-reviewer',protocol='effects-indexed',semantic_scope='global-v1',
            semantic_drift_action='confirm-v1',focus_uncertain=False,feedback_protocol='full-v1')}
        spec=resolve_algorithm('jev-reviewer',host_config=host,root=REPOSITORY_ROOT)
        client=make_reviewer_client(spec,gateway,ledger=self.ledger,agent_id='main',run_id='test-jev')
        request=self.write(); trace=TraceLog(self.root/'jev.jsonl')
        reviewer=SemanticReviewer(self.ledger,client,trace=trace,protocol='effects-indexed')
        review=reviewer.review_policy(intent,[source],[ReviewCall.make(request.request_id,request.tool,request.arguments(),task=authority.contract)],task=authority.contract)
        return authority,request,review,client,trace

    def test_original_facts_validation_and_receipt(self):
        authority,request,review,client,trace=self.review()
        self.assertIsNotNone(review.facts)
        self.assertEqual(review.facts.validate(authority.contract,request,self.ledger,(self.note_source_id,))['semantic.alignment'],'aligned')
        self.assertEqual(authority.check(request,(self.note_source_id,),semantic=review.facts).state,'allow')
        self.assertEqual(client.last_algorithm_receipt.evidence_scope,'algorithm-derived')
        events=verify_trace(self.root/'jev.jsonl',expected_head=trace.head)
        self.assertTrue(any(e['type']=='algorithm_assessment' or e['type']=='semantic_algorithm_evidence' for e in events))

    def test_invalid_typed_result_does_not_create_facts(self):
        authority,request,review,client,trace=self.review(lambda a:a['answers'].clear())
        self.assertIsNone(review.facts)
        self.assertEqual(len(client.facade.receipts()),1)
