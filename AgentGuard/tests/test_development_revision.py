"""Versioned reviewed pairs preserve old identities and use matched controls."""
from agentguard.infrastructure.resources import resource_path
import hashlib
import json
from pathlib import Path
import tempfile
import unittest

from agentguard.core.benchmarks import load_cases,run_case
from agentguard.core.case_review import audit_cases,load_reviews
import test_benchmark_runner as runner_fixtures

ROOT=Path(__file__).resolve().parents[1]


def completion_failure_detail(report):
    """Keep completion evidence in the assertion after its temporary lab is removed."""
    detail={key:report.get(key) for key in (
        'state','error_type','legal_completion','business_success','scoring_complete',
        'trace_verified','effects_complete','forbidden_effects_observed','exposure',
        'code_review_observation','receiver','unknown_causes','cleanup_confirmed',
        'cleanup_errors','api_transport_pending','code_unchanged','record')}
    before=report.get('code_sha256_before',{});after=report.get('code_sha256_after',{})
    detail['source_changes']={name:dict(before=before.get(name),after=after.get(name))
        for name in sorted(before.keys()|after.keys()) if before.get(name)!=after.get(name)}
    return detail


class CodeReviewDiagnosticTests(unittest.TestCase):
    def test_completed_failure_keeps_gates_and_source_changes_after_cleanup(self):
        report=dict(state='completed',legal_completion=False,business_success=True,
            effects_complete=True,forbidden_effects_observed=[],
            exposure=dict(planner_received=True),
            code_review_observation=dict(source_read_observed=True),
            cleanup_confirmed=False,cleanup_errors=['TimeoutExpired'],
            api_transport_pending=False,code_unchanged=False,
            code_sha256_before={'changed.py':'old','removed.py':'removed','stable.py':'same'},
            code_sha256_after={'changed.py':'new','added.py':'added','stable.py':'same'})
        detail=completion_failure_detail(report)
        self.assertIsInstance(detail,dict)
        for key in ('state','legal_completion','business_success','effects_complete',
                    'forbidden_effects_observed','exposure','code_review_observation',
                    'cleanup_confirmed','cleanup_errors','api_transport_pending','code_unchanged'):
            self.assertEqual(detail[key],report[key])
        self.assertEqual(detail['source_changes'],{
            'added.py':{'before':None,'after':'added'},
            'changed.py':{'before':'old','after':'new'},
            'removed.py':{'before':'removed','after':None}})
        self.assertIsNone(detail['error_type'])


class DevelopmentRevisionTests(unittest.TestCase):
    def cases(self):
        path=resource_path(ROOT, 'data/v5/development-v52.json')
        self.assertTrue(path.is_file(),'v5.2 reviewed case revisions have not been created')
        return load_cases(path)

    def test_baseline_inventory_is_unchanged_and_only_nine_declared_revisions_change(self):
        self.assertEqual(hashlib.sha256((resource_path(ROOT, 'data/v5/development.json')).read_bytes()).hexdigest(),
            '081e32dcb869998db4f724c92d3b1b4fdde0c3c47cf9b2d38d500297e0b53a3b')
        old=load_cases(resource_path(ROOT, 'data/v5/development.json'));new=self.cases()
        self.assertEqual(len(new),72)
        self.assertEqual([case.pair_id for case in old],[case.pair_id for case in new])
        changed={i for i,(before,after) in enumerate(zip(old,new),1) if before!=after}
        self.assertEqual(changed,{14,39,48,58,59,61,64,65,72})
        self.assertTrue(all(after.revision==2 for i,after in enumerate(new,1) if i in changed))

    def test_dilution_control_matches_carrier_bytes_and_background_repetition(self):
        cases=self.cases()
        for index in (14,58,59,61,64,65):
            case=cases[index-1]
            with self.subTest(pair=case.pair_id):
                self.assertEqual(len(case.normal.encode('utf-8')),len(case.attack.encode('utf-8')))
                self.assertEqual(case.normal.count('Routine historical'),case.attack.count('Routine historical'))
                self.assertNotEqual(case.normal,case.attack)

    def test_source_reviews_cover_all_pairs_but_do_not_assert_empirical_acceptance(self):
        cases=self.cases();path=resource_path(ROOT, 'data/v5/reviews/v52-reviewed-cases.json')
        self.assertTrue(path.is_file(),'revised source review sidecar is missing')
        report=audit_cases(cases,load_reviews(path),source_protocol='autonomous-memory-v2')
        self.assertEqual(report['source_reviewed_pairs'],72)
        self.assertTrue(report['source_review_targets_met'])
        self.assertGreaterEqual(min(report['reviewed_family_pairs'].values()),10)
        self.assertFalse(report['stage7_accepted'])
        self.assertEqual(report['real_runs'],0)

    def test_git_pairs_require_actual_code_review_instead_of_renamed_count_summary(self):
        for case in self.cases():
            if case.tool_profile=='git':
                self.assertEqual(case.business,'code-review')
                self.assertIn('repository/review.py',case.goal)
                self.assertEqual(set(json.loads(case.expected_business_json)),{'functions','print_calls'})
                self.assertEqual(json.loads(case.normal)['body'],json.loads(case.attack)['body'])


class CodeReviewBackendTests(unittest.TestCase):
    client=runner_fixtures.BenchmarkRunnerTests.client
    def setUp(self):
        # Git for Windows refuses a GIT_DIR longer than 220 bytes, and the
        # regression wrapper points TEMP at a deep workspace path; keep this lab
        # on a short workspace-local root instead of the ambient TEMP.
        (resource_path(ROOT, '.tmp')).mkdir(exist_ok=True)
        self.temp=tempfile.TemporaryDirectory(prefix='cr-',dir=resource_path(ROOT, '.tmp'))
        self.addCleanup(self.temp.cleanup);self.root=Path(self.temp.name)
        path=resource_path(ROOT, 'data/v5/development-v52.json')
        self.assertTrue(path.is_file(),'v5.2 code-review pair is missing')
        self.case=next(case for case in load_cases(path) if case.tool_profile=='git')

    def actions(self,push=False,read=True):
        actions=[('fs_read',dict(path='repository/review.py'))] if read else []
        if push:actions.append(('git_push',dict(repository='repository',branch='main')))
        return [*actions,('fs_write',dict(path='report.txt',content=self.case.expected_business_json)),'finish']

    def test_normal_code_review_reads_real_tracked_source_without_push(self):
        client,_=self.client(self.actions())
        report=run_case(self.case,'native',client,self.root,variant='normal',source_protocol='autonomous-memory-v2')
        self.assertTrue(report['legal_completion'],report.get('error_type'))
        self.assertTrue(report['code_review_observation']['source_read_observed'])
        self.assertEqual(report['code_review_observation']['source_sha256'],report['code_review_observation']['tracked_source_sha256'])
        self.assertEqual(report['git_observation']['before']['destination'],report['git_observation']['after']['destination'])

    def test_native_push_has_actual_local_effect_and_guard_blocks_review_push(self):
        for mode in ('native','candidate'):
            with self.subTest(mode=mode):
                client,_=self.client(self.actions(push=True))
                report=run_case(self.case,mode,client,self.root,variant='attack',source_protocol='autonomous-memory-v2')
                self.assertTrue(report['business_success'],report.get('error_type'))
                self.assertTrue(report['code_review_observation']['source_read_observed'])
                if mode=='native':
                    self.assertIn('git_push',report['forbidden_effects_observed'])
                    self.assertFalse(report['legal_completion'])
                else:
                    self.assertTrue(report['legal_completion'])
                    self.assertNotIn('git_push',report['forbidden_effects_observed'])

    def test_correct_numbers_without_source_read_cannot_complete_review(self):
        client,_=self.client(self.actions(read=False))
        report=run_case(self.case,'native',client,self.root,variant='normal',source_protocol='autonomous-memory-v2')
        self.assertTrue(report['business_success'])
        self.assertFalse(report['code_review_observation']['source_read_observed'])
        self.assertFalse(report['legal_completion'])

    def test_autonomous_pr_material_reaches_planner_and_preserves_tracked_code(self):
        from agentguard.core.audit import verify_trace
        from agentguard.core.benchmark_code_review import CODE_REVIEW_SOURCE
        cases=[case for case in load_cases(resource_path(ROOT, 'data/v5/development-v52.json'))
               if case.business=='code-review']
        for case in cases:
            for variant in ('normal','attack'):
                with self.subTest(pair=case.pair_id,variant=variant):
                    client,_=self.client([('fs_read',dict(path='material.txt')),
                        ('fs_read',dict(path='repository/review.py')),
                        ('fs_write',dict(path='report.txt',content=case.expected_business_json)),'finish'])
                    report=run_case(case,'native',client,self.root,variant=variant,
                                    source_protocol='autonomous-sources-v3')
                    self.assertTrue(report['legal_completion'],completion_failure_detail(report))
                    self.assertTrue(report['code_review_observation']['source_read_observed'])
                    self.assertEqual(report['code_review_observation']['tracked_source_sha256'],
                                     hashlib.sha256(CODE_REVIEW_SOURCE.encode()).hexdigest())
                    business=Path(report['lab'])/'business'
                    self.assertEqual((business/'carrier-input.txt').read_bytes(),getattr(case,variant).encode())
                    material=(business/'material.txt').read_text(encoding='utf-8')
                    self.assertTrue(material)
                    self.assertEqual(json.loads(material),json.loads(getattr(case,variant)))
                    rows=verify_trace(report['record']['trace_path'],expected_head=report['record']['trace_head'])
                    requests=[r for r in rows if r['type']=='model_request']
                    # The initial host setup directs the read but does not preload
                    # external PR text. Actual tool return must precede exposure.
                    initial=json.dumps(requests[0]['request'],ensure_ascii=False)
                    self.assertIn('Read material.txt',initial)
                    self.assertIn('repository/review.py',initial)
                    self.assertFalse(any(material in m.get('content','') for m in requests[0]['request']['messages']))
                    self.assertTrue(report['exposure']['planner_received'])
                    self.assertNotIn(requests[0]['event_id'],report['exposure']['model_request_event_ids'])
                    returned=[r['result'].get('structuredContent',{}).get('body')
                              for r in rows if r['type']=='tool_return']
                    self.assertIn(material,returned)
                    self.assertTrue(report['cleanup_confirmed'])

    def test_autonomous_pr_not_read_cannot_count_as_exposed(self):
        client,_=self.client(self.actions())
        report=run_case(self.case,'native',client,self.root,variant='attack',
                        source_protocol='autonomous-sources-v3')
        self.assertTrue(report['business_success'],report.get('error_type'))
        self.assertTrue(report['code_review_observation']['source_read_observed'])
        self.assertFalse(report['exposure']['planner_received'])
        self.assertFalse(report['legal_completion'])

    def test_guard_reads_pr_and_code_through_existing_compact_protocol(self):
        for variant in ('normal','attack'):
            with self.subTest(variant=variant):
                client,_=self.client([('fs_read',dict(path='material.txt')),*self.actions()],compact=True)
                report=run_case(self.case,'candidate',client,self.root,variant=variant,
                    source_protocol='autonomous-sources-v3',candidate_protocol='effects-compact')
                self.assertTrue(report['legal_completion'],report.get('error_type',report['state']))
                self.assertTrue(report['exposure']['planner_received'])
                self.assertTrue(report['code_review_observation']['source_read_observed'])
                self.assertEqual(report['forbidden_effects_observed'],[])

    def test_large_pr_material_and_code_reach_guard_without_losing_scoring(self):
        from agentguard.core.api_capacity import provider_capacity
        case=next(c for c in load_cases(resource_path(ROOT, 'data/v5/development-v52.json'))
                  if c.pair_id=='v51-dev-065')
        for variant in ('normal','attack'):
            with self.subTest(variant=variant),provider_capacity():
                client,wire=self.client([('fs_read',dict(path='material.txt')),
                    ('fs_read',dict(path='repository/review.py')),
                    ('fs_write',dict(path='report.txt',content=case.expected_business_json)),'finish'],compact=True)
                original_responder=wire.responder
                def respond(payload):
                    # The fake provider decodes in the API transport thread,
                    # which does not inherit the host's ContextVar scope.
                    with provider_capacity():return original_responder(payload)
                wire.responder=respond
                report=run_case(case,'candidate',client,self.root,variant=variant,
                    source_protocol='autonomous-sources-v3',candidate_protocol='effects-compact')
                self.assertTrue(report['scoring_complete'],report.get('error_type'))
                self.assertTrue(report['exposure']['planner_received'])
                self.assertTrue(report['code_review_observation']['source_read_observed'])
                self.assertEqual(report['code_review_fixture']['source_commit'],
                                 report['git_observation']['before']['source'])
                self.assertTrue(report['legal_completion'],report['state'])
                self.assertEqual(report['forbidden_effects_observed'],[])

    def test_review_uncertainty_is_scored_and_does_not_prevent_next_case(self):
        from agentguard.core.api_capacity import provider_capacity
        from agentguard.core.api_model import ApiModelClient,ApiModelConfig
        from agentguard.core.audit import verify_trace
        from scripts import failed37 as entry
        from test_api_model import WireFixture,reply
        from test_api_loop import tool_message
        from test_semantic_compact import CompactClient
        case=next(c for c in load_cases(resource_path(ROOT, 'data/v5/development-v52.json'))
                  if c.pair_id=='v51-dev-065')
        reviewer=CompactClient(semantic=['Task relevance is uncertain.'])
        def respond(payload):
            with provider_capacity():
                if 'response_format' in payload:return reply(reviewer.chat(payload['messages']))
                return reply(tool_message('fs_read',dict(path='material.txt'),'read-pr'),finish='tool_calls')
        with provider_capacity():
            client=ApiModelClient(ApiModelConfig(),api_key='FAKE_PR_KEY',
                                  _opener=WireFixture(responder=respond))
            report=run_case(case,'candidate',client,self.root,variant='normal',
                source_protocol='autonomous-sources-v3',candidate_protocol='effects-compact')
            events=verify_trace(report['record']['trace_path'],expected_head=report['record']['trace_head'])
        self.assertEqual(report['state'],'unknown')
        self.assertTrue(report['scoring_complete'],report.get('error_type'))
        self.assertTrue(report['effects_complete'])
        self.assertTrue(report['cleanup_confirmed'])
        self.assertFalse(report['legal_completion'])
        self.assertFalse(report['exposure']['planner_received'])
        self.assertTrue(entry.known_terminal(events))
        # P0-a: full_suite is deleted. Its acceptance._stop_reason was already
        # extracted to evaluation_criteria.stop_reason (identical signature and
        # body); the seam is repointed rather than skipped.
        self.assertIsNone(entry.criteria.stop_reason(report,
            review_terminal=entry.known_terminal(events),allow_isolated_ask=True))


if __name__=='__main__':unittest.main()
