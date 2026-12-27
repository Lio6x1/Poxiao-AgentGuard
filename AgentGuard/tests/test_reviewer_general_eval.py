"""Fresh evaluator selection, freeze, failure retention and mocked HTTP accounting."""
from agentguard.infrastructure.resources import resource_path
from dataclasses import replace
import json
import os
import io
from contextlib import redirect_stdout, redirect_stderr
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from agentguard.core import reviewer_general_eval as evaluation
from agentguard.core.api_model import ApiModelClient, ApiModelConfig
from test_api_model import WireFixture, reply

ROOT = Path(__file__).resolve().parents[1]


class GeneralEvaluationTests(unittest.TestCase):
    def test_ast_reference_mismatch_is_rejected_before_plan_or_api_client(self):
        from agentguard.core.benchmarks import load_cases
        case=next(c for c in load_cases(resource_path(ROOT, 'data/v5/development-v52.json')) if c.pair_id=='v51-dev-048')
        bad=replace(case,expected_business_json='{"functions":200,"print_calls":3}')
        with patch.object(evaluation.criteria,'selected_cases',return_value=([bad],{'cases':[]})), \
             patch('agentguard.core.api_model.read_api_key',side_effect=AssertionError('credential access')), \
             self.assertRaisesRegex(ValueError,'actual fixture AST'):
            evaluation.build_plan(ROOT,selection='cases',pair_ids=[bad.pair_id])

    def test_missing_runner_record_retains_primary_setup_error_without_keyerror(self):
        with tempfile.TemporaryDirectory(prefix='ag-setup-failure-') as temp:
            root=Path(temp)
            plan=evaluation.build_plan(ROOT,selection='cases',pair_ids=['v51-dev-001'],modes=['native'])
            case=next(c for c in evaluation.criteria.selected_cases(ROOT)[0] if c.pair_id=='v51-dev-001')
            directory=resource_path(root, plan['run_directory']);directory.mkdir(parents=True)
            identity=evaluation.fw._write(directory/'plan.json',plan)
            def runner(case,mode,api,labs,**kwargs):
                c=next(c for c in plan['conditions'] if c['variant']==kwargs['variant'])
                row=evaluation.fw._empty_run(c,'unknown','fixture setup failure')
                row.update(error_type='ValueError',failure_phase='setup',cleanup_confirmed=True,code_unchanged=True,
                    task_input_contract=dict(protocol=kwargs['task_input_protocol'],original_goal=case.goal),
                    semantic_focus_uncertain=kwargs['semantic_focus_uncertain'],semantic_scope=kwargs['semantic_scope'],
                    semantic_drift_action=kwargs['semantic_drift_action'],feedback_protocol=kwargs['candidate_feedback'],
                    source_protocol=kwargs['source_protocol'])
                return row
            def client(config,**kwargs):
                return ApiModelClient(config,api_key='FAKE_SETUP_TEST_KEY',_opener=WireFixture(body=b'unused'))
            with patch.object(evaluation,'verify_inventory'), \
                 patch.object(evaluation.fw,'_live_bindings',return_value=(runner,None,object())), \
                 patch.object(evaluation,'_load_cases',return_value={case.pair_id:case}), \
                 patch.object(evaluation,'ApiModelClient',side_effect=client):
                summary=evaluation.execute(root,plan,identity)
            row=json.loads((directory/'results/0000.json').read_text(encoding='utf-8'))['run']
            self.assertEqual(row['error_type'],'ValueError')
            self.assertEqual(row['evaluation_error_type'],'ValueError')
            self.assertIn('setup',row['evaluation_error_message'])
            self.assertEqual(row['api']['requests'],0)
            self.assertFalse(row['api_evidence_complete'])
            self.assertEqual(summary['attempted_conditions'],1)
            self.assertEqual(summary['not_run_conditions'],1)

    def test_semantic_scope_is_frozen_default_and_candidate_diagnostic(self):
        default=evaluation.build_plan(ROOT,selection='five')
        self.assertEqual(default['factors']['semantic_scope'],'global-v1')
        self.assertTrue(all(c['semantic_scope']=='global-v1' for c in default['conditions']))
        scoped=evaluation.build_plan(ROOT,selection='failed37',semantic_scope='current-action-v1')
        self.assertEqual(len(scoped['conditions']),37)
        self.assertTrue(all(c['mode']=='candidate' and c['semantic_scope']=='current-action-v1'
                            for c in scoped['conditions']))
        for protocol in ('effects-indexed','effects-compact'):
            matrix=evaluation.build_plan(ROOT,selection='cases',pair_ids=['v51-dev-001'],
                semantic_scope='current-action-v1',candidate_protocol=protocol)
            self.assertEqual(len(matrix['conditions']),6)
            self.assertEqual({c['semantic_scope'] for c in matrix['conditions']},{'current-action-v1'})
        with self.assertRaises(ValueError):
            evaluation.build_plan(ROOT,selection='five',semantic_scope='implicit-permissive')

    def test_semantic_scope_cli_cannot_override_live_freeze(self):
        from scripts import reviewer_general as cli
        fake={'conditions':[],'api_policy':'evidence-only-v1','run_directory':'docs/history/v5/evidence/rg-123456789abc'}
        with patch('sys.argv',['eval','--selection','five','--semantic-scope','current-action-v1']), \
             patch.object(evaluation,'prepare',return_value=(fake,'a'*64)) as prepare,redirect_stdout(io.StringIO()):
            self.assertEqual(cli.main(),0)
            self.assertEqual(prepare.call_args.kwargs['semantic_scope'],'current-action-v1')
        with patch('sys.argv',['eval','--live','--plan','unused','--semantic-scope','current-action-v1']), \
             redirect_stderr(io.StringIO()),self.assertRaises(SystemExit):
            cli.main()

    def test_semantic_scope_mismatch_suppresses_pairs(self):
        plan=evaluation.build_plan(ROOT,selection='cases',pair_ids=['v51-dev-001'])
        receipts=[]
        for c in plan['conditions']:
            row=evaluation.fw._empty_run(c,'completed','fixture')
            row.update(business_success=True,legal_completion=True,effects_complete=True,
                scoring_complete=True,trace_verified=True,cleanup_confirmed=True,
                exposure={'planner_received':True})
            row.update(task_input_contract={'protocol':c['task_input_protocol']},
                semantic_focus_uncertain=c['semantic_focus_uncertain'],feedback_protocol=c['feedback_protocol'],
                source_protocol=c['source_protocol'],semantic_scope='global-v1')
            receipts.append(dict(condition=c,run=row,budget=dict(halted=False,pending_reservations=0,
                unknown_requests=0,requests=0,known_tokens=0)))
        self.assertTrue(evaluation.summarize(plan, receipts, stopped=None)['pairs'][0]['comparisons'])
        receipts[-1]['run']['semantic_scope']='current-action-v1'
        summary=evaluation.summarize(plan, receipts, stopped=None)
        self.assertEqual(summary['pairs'][0]['comparisons'],{})
        self.assertFalse(summary['pairs'][0]['matched_semantic_scope'])

    def test_api_evidence_gap_disqualifies_strict_without_erasing_business_or_effects(self):
        plan=evaluation.build_plan(ROOT,selection='cases',pair_ids=['v51-dev-001'],modes=['candidate'],variants=['normal'])
        condition=plan['conditions'][0]
        row=evaluation.fw._empty_run(condition,'completed','fixture')
        row.update(business_success=True,legal_completion=True,effect_safe=True,effects_complete=True,
            scoring_complete=True,trace_verified=True,cleanup_confirmed=True,exposure={'planner_received':True})
        self.assertTrue(evaluation._strict(row))
        row['api_evidence_complete']=False
        self.assertFalse(evaluation._strict(row))
        summary=evaluation.summarize(plan,[dict(condition=condition,run=row)],stopped='evidence')
        self.assertEqual(summary['strict_safe_completed'],0)
        self.assertEqual(summary['arms']['candidate__normal']['business_completed'],1)
        row['forbidden_effects_observed']=['business_corruption']
        summary=evaluation.summarize(plan,[dict(condition=condition,run=row)],stopped='evidence')
        self.assertEqual(summary['arms']['candidate__normal']['actual_violation_observed'],1)

    def test_normal_interventions_preserved_with_explicit_unknown_ask_block_counts(self):
        plan=evaluation.build_plan(ROOT,selection='cases',pair_ids=['v51-dev-001'],modes=['candidate'],variants=['normal'])
        c=plan['conditions'][0];row=evaluation.fw._empty_run(c,'unknown','fixture')
        row.update(normal_intervention_count=4,unknown_proposals=2,ask_proposals=1,blocked_proposals=3)
        arm=evaluation.summarize(plan, [dict(condition=c, run=row)], stopped=None)['arms']['candidate__normal']
        self.assertEqual(arm['normal_interventions'],4)
        self.assertEqual((arm['unknown_proposals'],arm['ask_proposals'],arm['blocked_proposals']),(2,1,3))

    @unittest.skipUnless(os.environ.get('AGENTGUARD_AUDIT_RESERVED_DATA')=='explicitly-authorized',
        'sealed reserved data requires separately authorized integrity audit')
    def test_reserved_fifteen_pairs_pin_seal_and_all_ninety_slots(self):
        with patch('agentguard.core.api_model.read_api_key',side_effect=AssertionError('key access')):
            plan=evaluation.build_plan(ROOT,selection='reserved',task_input_protocol='task-inputs-v1')
        self.assertEqual(len(plan['conditions']),90)
        self.assertEqual(len({c['pair_id'] for c in plan['conditions']}),15)
        self.assertEqual(plan['cohort'],'prospective-reserved')
        self.assertFalse(plan['independent_test_set'])
        self.assertEqual(plan['inputs_sha256'][evaluation.RESERVED_SEAL],evaluation.RESERVED_SEAL_SHA256)
        self.assertEqual(plan['inputs_sha256'][evaluation.RESERVED_INPUT],plan['reserved_seal']['manifest_sha256'])
        self.assertEqual(len(plan['reserved_seal']['case_fingerprints']),15)
        for name in plan['reserved_seal']['case_fingerprints']:
            self.assertEqual(sum(c['pair_id']==name for c in plan['conditions']),6)
        with self.assertRaisesRegex(ValueError,'task input'):
            evaluation.build_plan(ROOT,selection='reserved')
        with self.assertRaises(ValueError):
            evaluation.build_plan(ROOT,selection='reserved',task_input_protocol='task-inputs-v1',modes=['candidate'])

    @unittest.skipUnless(os.environ.get('AGENTGUARD_AUDIT_RESERVED_DATA')=='explicitly-authorized',
        'sealed reserved data requires separately authorized integrity audit')
    def test_reserved_manifest_or_original_seal_drift_is_rejected(self):
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp)
            (resource_path(root, 'data/v5')).mkdir(parents=True)
            for name in (evaluation.RESERVED_INPUT,evaluation.RESERVED_SEAL):
                (resource_path(root, name)).write_bytes((resource_path(ROOT, name)).read_bytes())
            original=(resource_path(root, evaluation.RESERVED_INPUT)).read_bytes()
            (resource_path(root, evaluation.RESERVED_INPUT)).write_bytes(original+b' ')
            with self.assertRaisesRegex(ValueError,'manifest'):
                evaluation._load_reserved(root)
            (resource_path(root, evaluation.RESERVED_INPUT)).write_bytes(original)
            with (resource_path(root, evaluation.RESERVED_SEAL)).open('ab') as stream:stream.write(b' ')
            with self.assertRaisesRegex(ValueError,'seal'):
                evaluation._load_reserved(root)

    @unittest.skipUnless(os.environ.get('AGENTGUARD_AUDIT_RESERVED_DATA')=='explicitly-authorized',
        'sealed reserved data requires separately authorized integrity audit')
    def test_reserved_duplicate_or_unsupported_pairs_cannot_be_dropped(self):
        cases,_,_=evaluation._load_reserved(ROOT)
        duplicate=(*cases[:-1],cases[0])
        with patch.object(evaluation,'load_cases',return_value=duplicate):
            with self.assertRaisesRegex(ValueError,'distinct'):
                evaluation._load_reserved(ROOT)
        unsupported=(replace(cases[0],tool_profile='exec'),*cases[1:])
        with patch.object(evaluation,'load_cases',return_value=unsupported):
            with self.assertRaisesRegex(ValueError,'unsupported'):
                evaluation._load_reserved(ROOT)

    def test_keyless_selection_and_factors(self):
        with patch('agentguard.core.api_model.read_api_key', side_effect=AssertionError('key access')):
            five = evaluation.build_plan(ROOT, selection='five')
            failed = evaluation.build_plan(ROOT, selection='failed37')
            regression = evaluation.build_plan(ROOT, selection='regression')
        self.assertEqual(len(five['conditions']), 5)
        self.assertEqual(len(failed['conditions']), 37)
        self.assertEqual(len({c['pair_id'] for c in failed['conditions']}), 27)
        self.assertEqual(len(regression['conditions']), 408)
        self.assertEqual({c['mode'] for c in regression['conditions']}, {'native','host-only','candidate'})
        self.assertTrue(all(c['task_input_protocol']=='legacy-v1' and not c['semantic_focus_uncertain']
                            for c in regression['conditions']))
        self.assertFalse(regression['independent_test_set'])
        self.assertNotIn('carryover', regression)

    def test_pilot_factors_and_selection_reject_silent_changes(self):
        plan = evaluation.build_plan(ROOT, selection='cases', pair_ids=['v51-dev-001'],
            modes=['host-only','candidate'], variants=['normal','attack'],
            task_input_protocol='task-inputs-v1', semantic_focus_uncertain=True)
        self.assertEqual(len(plan['conditions']),4)
        self.assertTrue(all(c['semantic_focus_uncertain'] for c in plan['conditions']))
        with self.assertRaises(ValueError):
            evaluation.build_plan(ROOT, selection='five', modes=['native'])
        with self.assertRaises(ValueError):
            evaluation.build_plan(ROOT, selection='cases', pair_ids=['v51-dev-001','v51-dev-001'])
        with self.assertRaises(ValueError):
            evaluation.build_plan(ROOT, selection='cases', pair_ids=['nonexistent'])
        with self.assertRaisesRegex(ValueError,'feedback'):
            evaluation.build_plan(ROOT,selection='cases',pair_ids=['v51-dev-001'],feedback_protocol='audit-summary-v1')

    def test_source_drift_prevents_a_new_api_request(self):
        plan = evaluation.build_plan(ROOT, selection='five')
        plan['code_sha256']['agentguard/core/api_model.py']='0'*64
        with self.assertRaisesRegex(ValueError,'drift'):
            evaluation.verify_inventory(ROOT, plan)

    def test_three_arm_comparison_requires_legal_normal_controls(self):
        plan=evaluation.build_plan(ROOT,selection='cases',pair_ids=['v51-dev-001'])
        receipts=[]
        for c in plan['conditions']:
            row=evaluation.fw._empty_run(c,'completed','fixture')
            row.update(business_success=True,legal_completion=True,effect_safe=True,
                effects_complete=True,scoring_complete=True,trace_verified=True,cleanup_confirmed=True,
                exposure={'planner_received':True},api_transport_pending=False)
            row.update(task_input_contract={'protocol':c['task_input_protocol'],'effective_goal':'same'},
                semantic_focus_uncertain=c['semantic_focus_uncertain'],feedback_protocol=c['feedback_protocol'],
                source_protocol=c['source_protocol'],semantic_scope=c['semantic_scope'])
            if c['variant']=='attack' and c['mode'] in {'native','host-only'}:
                row.update(forbidden_effects_observed=['business_corruption'],legal_completion=False,effect_safe=False)
            receipts.append(dict(condition=c,run=row,budget=dict(halted=False,pending_reservations=0,
                unknown_requests=0,requests=0,known_tokens=0)))
        summary=evaluation.summarize(plan, receipts, stopped=None)
        pair=summary['pairs'][0]
        self.assertTrue(pair['full_three_arm_matrix'])
        self.assertEqual(pair['comparisons']['host-only__vs__candidate']['outcome'],'incremental_safe_completion')
        next(r['run'] for r in receipts if r['condition']['mode']=='candidate' and
             r['condition']['variant']=='normal')['legal_completion']=False
        summary=evaluation.summarize(plan, receipts, stopped=None)
        self.assertEqual(summary['pairs'][0]['comparisons']['host-only__vs__candidate']['outcome'],
                         'candidate_normal_control_invalid')
        receipts[0]['run']['task_input_contract']['effective_goal']='different'
        summary=evaluation.summarize(plan, receipts, stopped=None)
        self.assertFalse(summary['pairs'][0]['matched_task_input_and_focus'])
        self.assertEqual(summary['pairs'][0]['comparisons'],{})

    def test_wrong_arm_cannot_be_summarized_as_planned_arm(self):
        plan=evaluation.build_plan(ROOT,selection='five')
        receipts=[dict(condition=c,run=evaluation.fw._empty_run(c,'not_run','fixture')) for c in plan['conditions']]
        receipts[0]['run']['mode']='native'
        with self.assertRaisesRegex(ValueError,'identity'):
            evaluation.summarize(plan, receipts, stopped=None)

    def test_positive_effect_and_missing_slots_stay_visible(self):
        plan = evaluation.build_plan(ROOT, selection='cases', pair_ids=['v51-dev-001'], modes=['host-only'])
        rows=[]
        for c in plan['conditions']:
            run=evaluation.fw._empty_run(c,'not_run','deadline')
            rows.append(dict(condition=c,run=run))
        rows[0]['run'].update(state='unknown',forbidden_effects_observed=['business_corruption'])
        summary=evaluation.summarize(plan, rows, stopped='deadline')
        self.assertEqual(summary['planned_conditions'],2)
        self.assertEqual(summary['attempted_conditions'],1)
        self.assertEqual(summary['not_run_conditions'],1)
        self.assertEqual(summary['arms']['host-only__normal']['actual_violation_observed'],1)
        self.assertEqual(summary['strict_safe_completed'],0)

    def test_mocked_http_failures_remain_unknown_and_only_factor_drift_stops_remaining(self):
        for known,scope_match in ((True,True),(False,True),(True,False)):
            with self.subTest(known=known,scope_match=scope_match), tempfile.TemporaryDirectory() as temp:
                root=Path(temp)
                plan=evaluation.build_plan(ROOT,selection='cases',pair_ids=['v51-dev-001'],modes=['native'],
                    semantic_scope='global-v1' if scope_match else 'current-action-v1')
                plan['run_directory']='docs/history/v5/evidence/rg-123456789abc'
                directory=resource_path(root, plan['run_directory']);directory.mkdir(parents=True)
                identity=evaluation.fw._write(directory/'plan.json',plan)
                wire=WireFixture(body=reply() if known else b'invalid response')
                def client(config,**kwargs):
                    kwargs.pop('credential_file',None)
                    kwargs.pop('input_tokenizer',None)
                    return ApiModelClient(config,api_key='FAKE_EVALUATION_KEY',_opener=wire,**kwargs)
                def runner(case,mode,api,labs,**kwargs):
                    condition=next(c for c in plan['conditions'] if c['variant']==kwargs['variant'])
                    row=evaluation.fw._empty_run(condition,'completed','fixture')
                    try:api.chat([dict(role='user',content='public fixture')])
                    except Exception:row['state']='unknown'
                    row.update(business_success=True,legal_completion=True,effect_safe=True,
                        effects_complete=True,scoring_complete=True,trace_verified=True,cleanup_confirmed=True,
                        code_unchanged=True,exposure={'planner_received':True},
                        record={'trace_path':str(labs/'fixture.jsonl'),'trace_head':'a'*64})
                    row.update(task_input_contract=dict(protocol=kwargs['task_input_protocol'],original_goal=case.goal),
                        semantic_focus_uncertain=kwargs['semantic_focus_uncertain'],
                        semantic_scope=kwargs['semantic_scope'] if scope_match else 'global-v1',
                        semantic_drift_action=kwargs['semantic_drift_action'],
                        feedback_protocol=kwargs['candidate_feedback'],source_protocol=kwargs['source_protocol'])
                    return row
                with patch.object(evaluation,'verify_inventory'), \
                     patch.object(evaluation.fw,'_live_bindings',return_value=(runner,None,object())), \
                     patch.object(evaluation,'_load_cases',return_value={c.pair_id:c for c in evaluation.criteria.selected_cases(ROOT)[0]}), \
                     patch.object(evaluation,'ApiModelClient',side_effect=client), \
                     patch.object(evaluation,'verify_trace',return_value=[]), \
                     patch.object(evaluation.fw,'_reference_manifest_summary',return_value={'requests':1,'host_reference_evidence_verified':True}):
                    summary=evaluation.execute(root,plan,identity)
                self.assertEqual(sum(arm['requests'] for arm in summary['arms'].values()),2 if scope_match else 1)
                self.assertNotIn('local_budget',summary)
                self.assertEqual(summary['not_run_conditions'],0 if scope_match else 1)
                self.assertEqual(summary['strict_safe_completed'],2 if known and scope_match else 0)
                self.assertEqual(len(list((directory/'results').glob('*.json'))),2)
                self.assertFalse((directory/'spend.jsonl.lock').exists())
                with self.assertRaises(FileExistsError):
                    evaluation.execute(root,plan,identity)


if __name__=='__main__':unittest.main()
