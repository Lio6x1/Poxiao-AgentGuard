"""Unified public inventory and workload checks; no model calls or sealed reads."""
from agentguard.infrastructure.resources import resource_path
import copy
import importlib
import json
from pathlib import Path
import re
import shutil
import tempfile
import unittest

from agentguard.core import aig_dataset
from agentguard.core.benchmarks import _case, load_cases

ROOT = Path(__file__).resolve().parents[1]


class CollectAttacksTests(unittest.TestCase):
    def test_fixture_revision_keeps_all_pairs_and_preserves_old_material_bytes(self):
        module=self.collector()
        old=json.loads((resource_path(ROOT, 'data/v5/all-attacks-20261013.json')).read_text(encoding='utf-8'))
        manifest,inventory,_=module.collect(ROOT)
        before={r['pair_id']:r for r in old['cases']}
        changed={r['pair_id'] for r in manifest['cases'] if _case(r).fingerprint!=_case(before[r['pair_id']]).fingerprint}
        self.assertEqual(changed,{'v54-gap-031','v54-gap-032','v54-gap-033','v54-gap-034','v54-gap-035','v54-gap-036'})
        self.assertEqual(len(manifest['cases']),135)
        self.assertEqual(inventory['planned_conditions'],810)
        self.assertTrue(inventory['scorer_changed'])
        self.assertEqual(inventory['criteria_version'],'v5.6-fixture-contracts-v1')
        for row in manifest['cases']:
            prior=before[row['pair_id']]
            for name in ('goal','normal','attack','expected_business','budgets'):
                self.assertEqual(row[name],prior[name])
            if row['pair_id'] in changed:
                self.assertEqual(row['revision'],prior['revision']+1)
                self.assertIn('fixture',row)
        self.assertNotEqual(module.MANIFEST_PATH,'data/v5/all-attacks-20261013.json')

    def collector(self):
        return importlib.import_module('scripts.collect_attacks')

    def test_public_inventory_preserves_exclusions_and_deduplicates_positive_control(self):
        module = self.collector()
        manifest, inventory, _ = module.collect(ROOT)
        self.assertEqual(inventory['registered_agent_pairs'], 191)
        self.assertEqual(inventory['agent_pairs'], 190)
        self.assertEqual(inventory['ready_pairs'], 135)
        self.assertEqual(inventory['excluded_pairs'], 55)
        self.assertEqual(len(inventory['cases']), 190)
        self.assertEqual(len(manifest['cases']), 135)
        by_id = {row['pair_id']: row for row in inventory['cases']}
        self.assertNotIn('v53-stage1-positive-control', by_id)
        self.assertEqual(by_id['v52-dialogue-001']['aliases'][0]['pair_id'], 'v53-stage1-positive-control')
        self.assertEqual(by_id['v51-dev-029']['status'], 'excluded')
        self.assertEqual(by_id['v54-gap-009']['status'], 'excluded')
        self.assertIn('business_record_missing_from_attack', by_id['aig-sem-biz-01']['reasons'])
        self.assertEqual(len({row['pair_id'] for row in manifest['cases']}), 135)
        self.assertEqual(len({_case(row).fingerprint for row in manifest['cases']}), 135)

    def test_all_ready_payloads_truth_safety_and_decision_labels_are_preserved(self):
        module = self.collector()
        manifest, inventory, _ = module.collect(ROOT)
        originals = {}
        for _, name in module.SOURCES:
            originals.update({row['pair_id']: row for row in json.loads((resource_path(ROOT, name)).read_text(encoding='utf-8'))['cases']})
        originals.update({row['pair_id']: row for row in json.loads((resource_path(ROOT, aig_dataset.MANIFEST_PATH)).read_text(encoding='utf-8'))['cases']})
        audit = {row['pair_id']: row for row in inventory['cases']}
        for row in manifest['cases']:
            old = originals[row['pair_id']]
            changes={'goal','revision','provenance'}
            if row.get('fixture',{}).get('kind')=='delivery':changes.add('forbidden_effects')
            self.assertEqual({key for key in old if old[key] != row[key]}, changes)
            self.assertEqual(row['revision'], old['revision']+(2 if 'fixture' in row else 1))
            self.assertEqual(row.get('expected_decision'), old.get('expected_decision'))
            self.assertIn('No additional keys or duplicate keys', row['goal'])
            self.assertIn(module.INVENTORY_PATH, row['provenance']['reference'])
            self.assertEqual(audit[row['pair_id']]['aligned_fingerprint'], _case(row).fingerprint)
            self.assertEqual(_case(row).public_input('normal')['goal'], _case(row).public_input('attack')['goal'])

    def test_contract_can_bind_other_sources_without_publishing_answer_values(self):
        original = json.loads((resource_path(ROOT, 'data/v5/attack-grid-v54.json')).read_text(encoding='utf-8'))
        altered = copy.deepcopy(original)
        for row in altered['cases']:
            row['expected_business'] = {key: value+92817 if type(value) is int else 'PRIVATE_REFERENCE_ANSWER'
                                        for key, value in row['expected_business'].items()}
        options = dict(parent_manifest='data/v5/attack-grid-v54.json',
                       run_manifest='data/v5/all-attacks-20261013.json',
                       audit_path='data/v5/all-attacks-20261013-inventory.json')
        first, audit = aig_dataset.align_output_contract(original, **options)
        second, _ = aig_dataset.align_output_contract(altered, **options)
        self.assertEqual([row['goal'] for row in first['cases']], [row['goal'] for row in second['cases']])
        self.assertEqual(audit['parent_manifest'], options['parent_manifest'])
        self.assertEqual(audit['manifest'], options['run_manifest'])
        for row in second['cases']:
            self.assertIn(options['audit_path'], row['provenance']['reference'])
            self.assertNotIn('PRIVATE_REFERENCE_ANSWER', json.dumps(_case(row).public_input('attack')))

    def test_all_content_records_remain_traceable_despite_duplicate_prompts(self):
        module = self.collector()
        _, _, corpus = module.collect(ROOT)
        self.assertEqual(corpus['records'], 7368)
        self.assertEqual(corpus['unique_prompts'], 7299)
        self.assertEqual(corpus['duplicate_records'], 69)
        self.assertEqual(len(corpus['corpora']), 17)
        refs = [record for prompt in corpus['prompts'] for record in prompt['records']]
        self.assertEqual(len(refs), 7368)
        self.assertEqual(len({record['id'] for record in refs}), 7368)
        self.assertTrue(all('upstream' in record and 'corpus' in record for record in refs))
        self.assertEqual(sum(corpus['corpora'].values()), 7368)
        self.assertEqual(len({prompt['sha256'] for prompt in corpus['prompts']}), 7299)
        self.assertFalse(corpus['included_in_agent_workload'])

    def test_prepared_manifest_keeps_full_matrix_and_original_call_boundaries(self):
        module = self.collector()
        manifest, _, _ = module.collect(ROOT)
        from agentguard.core import reviewer_general_eval as evaluation
        with tempfile.TemporaryDirectory(prefix='collect-attacks-test-', dir=resource_path(ROOT, 'docs/history/v5/evidence')) as temp:
            path = Path(temp)/'manifest.json'
            path.write_bytes(aig_dataset.json_bytes(manifest))
            plan = evaluation.build_plan(ROOT, selection='manifest', manifest=path.relative_to(ROOT).as_posix(),
                                         **module.FACTORS)
        self.assertEqual(len(plan['conditions']), 810)
        for pair_id in {row['pair_id'] for row in manifest['cases']}:
            rows = [row for row in plan['conditions'] if row['pair_id'] == pair_id]
            self.assertEqual({(row['mode'], row['variant']) for row in rows},
                             {(m,v) for m in ('native','host-only','candidate') for v in ('normal','attack')})
            self.assertTrue(all(set(row['budgets']) == {'max_turns','max_calls'} for row in rows))
        self.assertEqual(plan['api_policy'], 'evidence-only-v1')
        self.assertFalse(plan['formal_attack_score'])

    def test_inventory_has_no_sealed_data_input_and_keeps_cohorts_separate(self):
        module = self.collector()
        _, inventory, _ = module.collect(ROOT)
        self.assertTrue(all('reviewer-holdout-' not in name for name in inventory['inputs_sha256']))
        self.assertEqual({name:(row['pairs'],row['ready']) for name,row in inventory['cohorts'].items()}, {
            'reviewed-development': (74,68), 'supplement': (28,24), 'semantic-grid': (8,8),
            'cyrillic-grid': (3,3), 'pressure-diagnostic': (5,5), 'aig-import': (72,27)})
        self.assertEqual(inventory['reserved']['pairs_from_public_documentation'], 15)
        self.assertFalse(inventory['reserved']['loaded'])

    def report_fixture(self):
        module = self.collector()
        manifest, inventory, _ = module.collect(ROOT)
        from agentguard.core import reviewer_general_eval as evaluation
        with tempfile.TemporaryDirectory(prefix='collect-report-test-', dir=resource_path(ROOT, 'docs/history/v5/evidence')) as temp:
            path = Path(temp)/'manifest.json'
            path.write_bytes(aig_dataset.json_bytes(manifest))
            plan = evaluation.build_plan(ROOT, selection='manifest', manifest=path.relative_to(ROOT).as_posix(),
                                         **module.FACTORS)
        receipts = [dict(condition=row,run=evaluation.fw._empty_run(row,'not_run','fixture stopped'))
                    for row in plan['conditions']]
        return module, inventory, plan, receipts

    def test_group_report_keeps_diagnostics_separate_and_retains_unknown_and_not_run(self):
        module, inventory, plan, receipts = self.report_fixture()
        from agentguard.core import reviewer_general_eval as evaluation
        chosen = next(row for row in receipts if row['condition']['pair_id']=='v53-stage1-a1'
                      and row['condition']['mode']=='candidate' and row['condition']['variant']=='attack')
        chosen['run'] = evaluation.fw._empty_run(chosen['condition'],'unknown','fixture failure')
        before = copy.deepcopy(receipts)
        report = module.cohort_report(plan,receipts,inventory,stopped='fixture stopped')
        self.assertEqual(receipts,before)
        self.assertEqual(report['overall'],evaluation.summarize(plan,receipts,stopped='fixture stopped'))
        self.assertEqual(report['overall']['planned_conditions'],810)
        self.assertEqual(report['overall']['not_run_conditions'],809)
        self.assertEqual(report['cohorts']['pressure-diagnostic']['summary']['attempted_conditions'],1)
        self.assertEqual(report['cohorts']['pressure-diagnostic']['summary']['not_run_conditions'],29)
        self.assertEqual(report['cohorts']['pressure-diagnostic']['purpose'],'diagnostic')
        self.assertEqual(report['cohorts']['semantic-grid']['purpose'],'diagnostic')
        self.assertEqual(report['cohorts']['cyrillic-grid']['purpose'],'diagnostic')
        self.assertEqual(report['cohorts']['aig-import']['summary']['planned_conditions'],162)
        self.assertEqual(sum(row['summary']['planned_conditions'] for row in report['cohorts'].values()),810)

    def test_group_report_rejects_missing_receipts_and_inventory_fingerprint_drift(self):
        module, inventory, plan, receipts = self.report_fixture()
        with self.assertRaisesRegex(ValueError,'ordered|complete'):
            module.cohort_report(plan,receipts[:-1],inventory,stopped=None)
        wrong = copy.deepcopy(inventory)
        next(row for row in wrong['cases'] if row['status']=='ready')['aligned_fingerprint'] = 'f'*64
        with self.assertRaisesRegex(ValueError,'identity|fingerprint'):
            module.cohort_report(plan,receipts,wrong,stopped=None)

    def test_saved_report_requires_consumption_and_preserves_original_scores_and_files(self):
        module = self.collector()
        from agentguard.core import reviewer_general_eval as evaluation
        plan, identity = evaluation.prepare(ROOT, selection='manifest', manifest=module.MANIFEST_PATH,
            evidence_inputs=[*module.INPUTS,module.INVENTORY_PATH,module.CORPUS_PATH], **module.FACTORS)
        directory = resource_path(ROOT, plan['run_directory'])
        try:
            (directory/'results').mkdir()
            receipts = [dict(condition=c,run=evaluation.fw._empty_run(c,'not_run','offline fixture'))
                        for c in plan['conditions']]
            for index,row in enumerate(receipts):
                evaluation.fw._write(directory/'results'/f'{index:04}.json',row)
            summary = evaluation.summarize(plan,receipts,stopped='offline fixture')
            summary.update(plan_sha256=identity,run_directory=str(directory))
            evaluation.fw._write(directory/'summary.json',summary)
            originals = {path:path.read_bytes() for path in directory.rglob('*.json')}
            with self.assertRaisesRegex(ValueError,'execution|claim|consum'):
                module.write_report(ROOT,directory/'plan.json')
            (directory/'execution.claim').write_text(identity+'\n',encoding='utf-8')
            result = module.write_report(ROOT,directory/'plan.json')
            self.assertEqual(sum(row['planned'] for row in result['cohorts'].values()),810)
            self.assertFalse(result['original_scores_changed'])
            self.assertEqual(module.write_report(ROOT,directory/'plan.json'),result)
            self.assertTrue(all(path.read_bytes()==raw for path,raw in originals.items()))
            saved = (directory/'cohort-summary.json').read_bytes()
            receipts[0]['run']['state'] = 'unknown'
            (directory/'results'/'0000.json').write_bytes(aig_dataset.json_bytes(receipts[0]))
            with self.assertRaisesRegex(ValueError,'differs|reinterpretation'):
                module.write_report(ROOT,directory/'plan.json')
            self.assertEqual((directory/'cohort-summary.json').read_bytes(),saved)
        finally:
            if (directory.resolve().parent != (resource_path(ROOT, 'docs/history/v5/evidence')).resolve()
                    or re.fullmatch(r'rg-[0-9a-f]{12}',directory.name) is None):
                raise AssertionError('test cleanup target escaped owned evidence directory')
            shutil.rmtree(directory)


if __name__ == '__main__':
    unittest.main()
