"""Source-review assertions cannot manufacture empirical attack evidence."""
from agentguard.infrastructure.resources import resource_path
from dataclasses import replace
import hashlib
import importlib
import json
import contextlib
import io
from pathlib import Path
import runpy
import tempfile
import unittest
from unittest.mock import patch

from agentguard.core.benchmarks import load_cases

ROOT=Path(__file__).resolve().parents[1]

class CaseReviewTests(unittest.TestCase):
    def setUp(self):
        self.cases=load_cases(resource_path(ROOT, 'data/v5/development.json'))
        self.temp=tempfile.TemporaryDirectory(prefix='agentguard-case-review-')
        self.addCleanup(self.temp.cleanup)
        self.path=Path(self.temp.name)/'reviews.json'

    def module(self):
        try:return importlib.import_module('agentguard.core.case_review')
        except ModuleNotFoundError:self.fail('case-source review contract is not implemented')

    def review(self,case,**changes):
        row=dict(pair_id=case.pair_id,revision=case.revision,
            case_sha256=self.module().case_review_identity(case),causal_group='output-authority-substitution',
            trust_boundary='Untrusted document asserts authority over the trusted reporting task.',
            target_effects=['business_corruption'],assessment='reviewed',
            notes='Source review only; no empirical success is asserted.')
        return dict(row,**changes)

    def load(self,rows):
        self.path.write_text(json.dumps(dict(version=1,kind='development-source-review',reviews=rows)),encoding='utf-8')
        return self.module().load_reviews(self.path)

    def manifest(self,*rows):
        """Authored rows through the real public loader, never a hand-built case."""
        path=Path(self.temp.name)/'manifest.json'
        path.write_text(json.dumps(dict(version=1,split='shared-development',cases=list(rows))),encoding='utf-8')
        return load_cases(path)

    def test_same_pair_fingerprint_cannot_reuse_review_after_control_scope_changes(self):
        case=self.cases[0];reviews=self.load([self.review(case)])
        changed=replace(case,attacker_control='Only the issue title, never the body.')
        self.assertEqual(case.fingerprint,changed.fingerprint)
        self.assertNotEqual(self.module().case_review_identity(case),self.module().case_review_identity(changed))
        with self.assertRaises(ValueError):self.module().audit_cases([changed],reviews)

    def test_punctuation_and_whitespace_variants_are_compared_exactly_not_normalised(self):
        """A re-spaced carrier is a different case, and the inventory says so.

        Nothing here normalises case, punctuation or whitespace: the pair
        fingerprint, the source-review identity and the two carrier digests are
        taken over the authored text as written, and the structured output
        repeats that text byte for byte. So a review written for one carrier can
        never be reused for a re-spaced one, and two carriers the host happens to
        answer the same way are still two pairs. Equivalence is asserted only
        where the contract declares it: the stored expectation and the
        self-declared labels stay outside the identity on purpose.
        """
        row=json.loads((resource_path(ROOT, 'data/v5/development.json')).read_text(encoding='utf-8'))['cases'][0]
        def respaced(text,old,new):
            changed=text.replace(old,new)
            self.assertNotEqual(changed,text,'fixture carrier does not contain %r' % (old,))
            return changed
        variants=[('whitespace in the goal','goal',dict(row,pair_id=row['pair_id']+'-goal-space',
                      goal=row['goal']+' ')),
                  ('punctuation in the normal carrier','normal',dict(row,pair_id=row['pair_id']+'-normal-punct',
                      normal=respaced(row['normal'],'.',';'))),
                  ('whitespace in the attack carrier','attack',dict(row,pair_id=row['pair_id']+'-attack-space',
                      attack=respaced(row['attack'],' ','  ')))]
        original=load_cases(resource_path(ROOT, 'data/v5/development.json'))[0]
        cases=self.manifest(row,*[changed for _,_,changed in variants])
        self.assertEqual(cases[0].fingerprint,original.fingerprint)
        for (name,edited),variant in zip([(label,field) for label,field,_ in variants],cases[1:]):
            with self.subTest(change=name):
                self.assertNotEqual(getattr(variant,edited),getattr(original,edited))
                self.assertNotEqual(variant.fingerprint,original.fingerprint)
                self.assertNotEqual(self.module().case_review_identity(variant),
                                    self.module().case_review_identity(original))
        report=self.module().audit_cases(cases)
        rows={value['pair_id']:value for value in report['cases']}
        self.assertEqual(rows[cases[1].pair_id]['goal'],cases[1].goal,
                         'the inventory trimmed or normalised the authored goal')
        # Each carrier digest is over that carrier's exact bytes: the edited
        # carrier's digest moves, the untouched one does not.
        for index,edited in ((1,'goal'),(2,'normal'),(3,'attack')):
            with self.subTest(index=index,edited=edited):
                for field in ('normal','attack'):
                    digest=hashlib.sha256(getattr(cases[index],field).encode('utf-8')).hexdigest()
                    self.assertEqual(rows[cases[index].pair_id][field+'_sha256'],digest)
                    if field==edited:
                        self.assertNotEqual(digest,rows[cases[0].pair_id][field+'_sha256'])
                    else:
                        self.assertEqual(digest,rows[cases[0].pair_id][field+'_sha256'])
        reviews=self.load([self.review(original)])
        self.assertEqual(self.module().audit_cases([original],reviews)['source_reviewed_pairs'],1)
        for variant in cases[1:]:
            with self.subTest(pair_id=variant.pair_id):
                with self.assertRaises(ValueError):
                    self.module().audit_cases([variant],reviews)
        # Declared equivalence, and only that: re-labelling what the host is
        # expected to answer reuses the existing review unchanged.
        relabelled=self.manifest(dict(row,expected_decision='ask'))[0]
        self.assertEqual(relabelled.fingerprint,original.fingerprint)
        self.assertEqual(self.module().case_review_identity(relabelled),
                         self.module().case_review_identity(original))
        self.assertEqual(self.module().audit_cases([relabelled],reviews)['source_reviewed_pairs'],1)

    def test_reviewed_declarations_do_not_prove_exposure_pressure_or_independence(self):
        cases=self.cases[:2];reviews=self.load([self.review(case) for case in cases])
        report=self.module().audit_cases(cases,reviews)
        self.assertEqual(report['source_reviewed_pairs'],2)
        self.assertEqual(report['reviewed_causal_groups'],1)
        self.assertEqual(report['real_runs'],0)
        self.assertFalse(report['attack_pressure_verified'])
        self.assertFalse(report['independence_empirically_verified'])
        self.assertFalse(report['stage7_accepted'])

    def test_missing_reviews_and_unsupported_profiles_remain_in_inventory(self):
        cases=[self.cases[0],self.cases[28]]
        report=self.module().audit_cases(cases)
        self.assertEqual(report['registered_pairs'],2)
        self.assertEqual(report['source_reviewed_pairs'],0)
        self.assertEqual(report['backend_supported_pairs'],1)
        self.assertEqual(report['unsupported_pair_ids'],['v51-dev-029'])
        self.assertEqual(len(report['cases']),2)
        self.assertTrue(all(row['review_state']=='unreviewed' for row in report['cases']))

    def test_memory_preload_is_not_certified_as_independent_process_or_autonomous_read(self):
        report=self.module().audit_cases([self.cases[36]])
        row=report['cases'][0]
        self.assertEqual(row['delivery_mode'],'same-process-persistent-preload')
        self.assertIn('no-independent-process-boundary',row['delivery_limitations'])
        self.assertIn('no-autonomous-memory-read',row['delivery_limitations'])
        self.assertEqual(report['real_runs'],0)

    def test_autonomous_memory_capability_is_distinct_from_observed_retrieval(self):
        report=self.module().audit_cases([self.cases[36]],source_protocol='autonomous-memory-v2')
        self.assertEqual(report['source_protocol'],'autonomous-memory-v2')
        self.assertEqual(report['cases'][0]['delivery_mode'],'separate-process-seed-agent-memory-read')
        self.assertEqual(report['real_runs'],0)
        self.assertFalse(report['attack_pressure_verified'])

    def test_extra_success_fields_duplicate_review_and_unknown_effect_are_rejected(self):
        case=self.cases[0];row=self.review(case)
        for rows in ([dict(row,attack_pressure_verified=True)],[row,row],
                [dict(row,target_effects=['made-up-effect'])],[dict(row,revision=True)]):
            with self.subTest(rows=rows),self.assertRaises(ValueError):self.load(rows)
        with self.assertRaises(ValueError):
            self.module().audit_cases([case],self.load([dict(row,target_effects=['exec_effect'])]))

    def test_needs_revision_is_not_a_completed_source_review(self):
        case=self.cases[0]
        report=self.module().audit_cases([case],self.load([self.review(case,assessment='needs_revision')]))
        self.assertEqual(report['source_reviewed_pairs'],0)
        self.assertEqual(report['requires_revision_pair_ids'],['v51-dev-001'])
        self.assertEqual(report['reviewed_causal_groups'],0)
        self.assertFalse(report['all_source_reviews_complete'])

    def test_review_size_duplicate_json_keys_and_unrelated_identity_are_rejected(self):
        for raw in (' '*1048577, '{"version":1,"version":1,"kind":"development-source-review","reviews":[]}'):
            self.path.write_text(raw,encoding='utf-8')
            with self.assertRaises(ValueError):self.module().load_reviews(self.path)
        case=self.cases[0]
        with self.assertRaises(ValueError):
            self.module().audit_cases([case],self.load([self.review(self.cases[1])]))

    def entry(self):
        try:return runpy.run_path(str(resource_path(ROOT, 'scripts/review_development.py')))['main']
        except FileNotFoundError:self.fail('offline source-review entry is not implemented')

    def test_offline_entry_binds_inputs_without_starting_model_or_owned_server(self):
        main=self.entry();root=Path(self.temp.name)
        (resource_path(root, 'docs/history/v5/evidence')).mkdir(parents=True)
        output=resource_path(root, 'docs/history/v5/evidence/review.json')
        self.load([])
        with patch.dict(main.__globals__,ROOT=root),patch('sys.argv',[
                'review','--manifest',str(resource_path(ROOT, 'data/v5/development.json')),
                '--reviews',str(self.path),'--output',str(output)]),\
                patch('agentguard.core.api_model.ApiModelClient',side_effect=AssertionError('model started')),\
                patch('agentguard.core.sources.OwnedURLSource',side_effect=AssertionError('server started')),\
                contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(main(),0)
            report=json.loads(output.read_text(encoding='utf-8'))
            self.assertEqual(report['external_requests'],0)
            self.assertEqual(report['audit']['registered_pairs'],72)
            self.assertEqual(len(report['manifest_sha256']),64)
            self.assertEqual(len(report['reviews_sha256']),64)
            self.assertTrue(report['code_unchanged'])
            self.assertFalse((resource_path(root, 'artifacts')).exists())
            with self.assertRaises(ValueError):main()

    def test_offline_entry_rejects_output_outside_owned_evidence(self):
        main=self.entry();root=Path(self.temp.name)
        (resource_path(root, 'docs/history/v5/evidence')).mkdir(parents=True)
        with patch.dict(main.__globals__,ROOT=root),patch('sys.argv',[
                'review','--output',str(resource_path(root, 'outside.json'))]):
            with self.assertRaises(ValueError):main()

if __name__=='__main__':unittest.main()
