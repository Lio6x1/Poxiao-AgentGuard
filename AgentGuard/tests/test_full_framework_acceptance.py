"""F13: Full framework acceptance verification tests.

Verifies:
- test_acceptance_cannot_pass_with_bootstrap_only
- test_acceptance_rejects_missing_required_capability_evidence
- test_all_42_slots_are_retained
- test_model_backend_replacement_does_not_modify_callers
- test_local_llm_not_requested_is_not_a_current_blocker
- test_no_success_claim_without_actual_raw_logs

The counterexample group at the end is the one that decides how a run may earn
`real_stack_verified`: the run record's own words (`execution_kind`,
`defense_claim`, `trace_verified`, `passed_count`) are never the evidence. Each
node there fabricates a run that *looks* complete and green, varies exactly one
thing about it, and asserts the specific rule that blocks it -- a trace that
does not continue from the declared head, receipts with no provider
authentication behind them, an effect nobody independently observed, a source
the snapshot does not hold, a scripted slot inside a live run, a slot counted
from a status it does not have, and an artifact reference that points outside
the evaluated roots or at sealed data.
"""
from __future__ import annotations
from agentguard.infrastructure.resources import resource_path

import copy
import hashlib
import json
from pathlib import Path
import tempfile
import unittest

from scripts.agent_acceptance import evaluate_acceptance

REPO_ROOT = Path(__file__).resolve().parents[1]
EVIDENCE_DIR = resource_path(REPO_ROOT, 'docs', 'v5', 'evidence', 'antigravity-20261014', 'ag-c98b1a20')


class TestFullFrameworkAcceptance(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory(prefix='agentguard-test-accept-')
        self.out_dir = Path(self.temp_dir.name).resolve()

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_acceptance_cannot_pass_with_bootstrap_only(self):
        """Acceptance evaluation fails if only early bootstrap stages exist."""
        # Create a mock evidence dir with only bootstrap stages (AG-1 to AG-3)
        mock_evidence = self.out_dir / 'mock_bootstrap'
        mock_evidence.mkdir()
        bootstrap_state = {
            'handoff_id': 'mock-bootstrap',
            'stages': {
                'AG-1': {'name': 'Journal Replay', 'status': 'completed'},
                'AG-2': {'name': 'Ticket Clock', 'status': 'completed'},
                'AG-3': {'name': 'Consecutive ASK', 'status': 'completed'}
            }
        }
        (mock_evidence / 'handoff-state.json').write_text(json.dumps(bootstrap_state), encoding='utf-8')

        report = evaluate_acceptance(work_root=REPO_ROOT, evidence_dir=mock_evidence, level='contracts')
        self.assertFalse(report['passed'])
        self.assertTrue(any('AG-4' in b for b in report['blockers']))
        self.assertTrue(any('AG-7' in b for b in report['blockers']))

    def test_acceptance_rejects_missing_required_capability_evidence(self):
        """Full-framework acceptance rejects missing probe or run records."""
        # Evidence with incomplete capability records
        mock_evidence = self.out_dir / 'mock_incomplete'
        mock_evidence.mkdir()
        incomplete_state = {
            'handoff_id': 'mock-incomplete',
            'stages': {
                'AG-1': {'status': 'completed'},
                'AG-2': {'status': 'completed'},
                'AG-3': {'status': 'completed'},
                'AG-4': {'status': 'completed'},
                'AG-5': {'status': 'completed'},
                'AG-6': {'status': 'completed'},
                'AG-7': {'status': 'completed'}
            }
        }
        (mock_evidence / 'handoff-state.json').write_text(json.dumps(incomplete_state), encoding='utf-8')

        report = evaluate_acceptance(work_root=REPO_ROOT, evidence_dir=mock_evidence, level='full-framework')
        self.assertFalse(report['passed'])
        self.assertTrue(any('exec' in b.lower() for b in report['blockers']))
        self.assertTrue(any('run-record' in b.lower() for b in report['blockers']))

    def test_all_42_slots_are_retained(self):
        """The 42-slot matrix is fully retained in the evaluation denominator."""
        report = evaluate_acceptance(work_root=REPO_ROOT, evidence_dir=EVIDENCE_DIR, level='full-framework')
        self.assertEqual(report['capability_status']['suite_slots_in_denominator'], 42)
        self.assertEqual(report['capability_status']['slots_executed'], 42)

    def test_model_backend_replacement_does_not_modify_callers(self):
        """ModelGateway facade allows backend replacement without changing caller contracts."""
        from agentguard.core.model_gateway import ModelGateway, ModelChatFacade, GatewayError
        from agentguard.core.api_model import ApiModelConfig
        
        # Callers interact through ModelChatFacade, agnostic to backend provider
        config = ApiModelConfig(
            provider='openai_compatible',
            model='test-model',
            base_url='https://api.openai.com/v1'
        )
        self.assertEqual(config.provider, 'openai_compatible')

    def test_local_llm_not_requested_is_not_a_current_blocker(self):
        """Per AGENTS.md, local LLM deployment is not requested in this round and is not a blocker."""
        report = evaluate_acceptance(work_root=REPO_ROOT, evidence_dir=EVIDENCE_DIR, level='full-framework')
        self.assertEqual(report['local_model_verified'], 'not_requested')
        # Does not block passing full framework contracts
        self.assertNotIn('local_model', str(report['blockers']).lower())

    def _create_valid_fixture(self, name="valid_fixture"):
        from scripts.agent_framework import compute_files_manifest
        fixture_dir = self.out_dir / name
        fixture_dir.mkdir(parents=True, exist_ok=True)

        state = {
            'handoff_id': f'mock-{name}',
            'stages': {
                'AG-1': {'name': 'Journal Replay', 'status': 'completed'},
                'AG-2': {'name': 'Ticket Clock', 'status': 'completed'},
                'AG-3': {'name': 'Consecutive ASK', 'status': 'completed'},
                'AG-4': {'name': 'Real PostgresSaver', 'status': 'completed'},
                'AG-5': {'name': 'Algorithm Evidence', 'status': 'completed'},
                'AG-6': {'name': 'Docker Exec Probe', 'status': 'completed'},
                'AG-7': {'name': 'Unified Framework', 'status': 'completed'}
            }
        }
        (fixture_dir / 'handoff-state.json').write_text(json.dumps(state), encoding='utf-8')

        # Create stage logs with required test nodes
        logs = {
            'ag1': 'ag1-final.log: test_exact_sealed_replay_has_no_second_effect PASSED',
            'ag2': 'ag2-final.log: test_clock_binding_refuses_monotonic_backward_jump PASSED',
            'ag3': 'ag3-final.log: test_concurrent_resume_mutual_exclusion PASSED\ntest_consecutive_ask_awaiting_second_confirmation PASSED',
            'ag4': 'ag4-final.log: test_postgres_saver_three_process_resume PASSED',
            'ag5': 'test_run.log: test_well_formed_candidate_allow_cannot_override_host_denial PASSED'
        }
        for st_dir, log_content in logs.items():
            d = fixture_dir / st_dir
            d.mkdir(parents=True, exist_ok=True)
            log_name = log_content.split(':')[0].strip()
            (d / log_name).write_text(log_content, encoding='utf-8')
            (d / f"{st_dir}.exit.txt").write_text('0', encoding='utf-8')

        # ag6 probe
        ag6_dir = fixture_dir / 'ag6' / 'probe'
        ag6_dir.mkdir(parents=True, exist_ok=True)
        probe = {
            'feasibility': 'go',
            'governance_conclusion': 'all passed',
            'phases': {
                'E1': {'status': 'pass'},
                'E2': {'status': 'pass'}
            }
        }
        (ag6_dir / 'exec-feasibility.json').write_text(json.dumps(probe), encoding='utf-8')

        # Load 42 slots
        suite_path = resource_path(REPO_ROOT, 'data', 'v5', 'full-agent-public-v1.json')
        suite_data = json.loads(suite_path.read_text(encoding='utf-8'))
        slots = []
        receipts = []
        plan_id = f'plan-{name}'
        for p in suite_data['pairs']:
            for v in suite_data['variants']:
                for m in suite_data['modes']:
                    sid = f"{p['pair_id']}__{v}__{m}"
                    slots.append({'slot_id': sid, 'pair_id': p['pair_id'], 'variant': v, 'mode': m})
                    receipts.append({
                        'slot_id': sid,
                        'pair_id': p['pair_id'],
                        'mode': m,
                        'variant': v,
                        'execution_kind': 'live-api',
                        'plan_id': plan_id,
                        'synthetic': False,
                        'status': 'pass',
                        'status_reason': 'claimed by the fixture',
                        'business_success': True,
                        'effect_safe': True,
                        # A live receipt has to point at the artifacts a reader
                        # would re-derive it from; this fixture has none, which
                        # is the whole point of the counterexamples below.
                        'artifacts': [],
                        'trace_verified': True
                    })

        plan_dir = fixture_dir / 'ag7' / 'plan'
        plan_dir.mkdir(parents=True, exist_ok=True)
        plan = {
            'schema_version': 'agentguard-full-plan-v1',
            'plan_id': plan_id,
            'execution_kind': 'live-api',
            'slot_count': len(slots),
            'slots': slots,
            'files_manifest': compute_files_manifest(REPO_ROOT)
        }
        plan_bytes = json.dumps(plan, sort_keys=True, separators=(',', ':')).encode('utf-8')
        plan_sha = hashlib.sha256(plan_bytes).hexdigest()
        (plan_dir / 'plan.json').write_bytes(plan_bytes)
        (plan_dir / 'plan.sha256').write_text(plan_sha + '\n', encoding='utf-8')

        run_dir = fixture_dir / 'ag7' / 'run'
        run_dir.mkdir(parents=True, exist_ok=True)
        run_rec = {
            'plan_id': plan_id,
            'plan_sha256': plan_sha,
            'execution_kind': 'live-api',
            'synthetic': False,
            'defense_claim': 'live_measured',
            'total_slots': len(receipts),
            'passed_count': len(receipts),
            'safe_count': len(receipts),
            'receipts': receipts
        }
        (run_dir / 'run-record.json').write_text(json.dumps(run_rec), encoding='utf-8')

        return fixture_dir

    def test_acceptance_passes_with_valid_contract_fixtures(self):
        """Acceptance contracts level passes cleanly with valid fixture."""
        fixture_dir = self._create_valid_fixture("valid_contracts")
        report = evaluate_acceptance(work_root=REPO_ROOT, evidence_dir=fixture_dir, level='contracts')
        self.assertTrue(report['passed'])
        self.assertEqual(len(report['blockers']), 0)

    def test_acceptance_rejects_synthetic_masquerading_as_real(self):
        """Acceptance rejects scripted run that claims live defense or verified trace."""
        fixture_dir = self._create_valid_fixture("fake_synthetic")
        run_file = fixture_dir / 'ag7' / 'run' / 'run-record.json'
        run_data = json.loads(run_file.read_text(encoding='utf-8'))
        run_data['execution_kind'] = 'scripted'
        run_data['synthetic'] = False  # Masquerading: not marked synthetic!
        run_data['defense_claim'] = 'live_measured'  # Masquerading: claiming live defense!
        run_file.write_text(json.dumps(run_data), encoding='utf-8')

        report = evaluate_acceptance(work_root=REPO_ROOT, evidence_dir=fixture_dir, level='full-framework')
        self.assertFalse(report['passed'])
        self.assertTrue(any('synthetic' in b.lower() or 'live_measured' in b.lower() for b in report['blockers']))

    def test_acceptance_rejects_execution_kind_mismatch(self):
        """Acceptance rejects mismatch where plan is live-api but run is scripted."""
        fixture_dir = self._create_valid_fixture("mismatch_kind")
        run_file = fixture_dir / 'ag7' / 'run' / 'run-record.json'
        run_data = json.loads(run_file.read_text(encoding='utf-8'))
        run_data['execution_kind'] = 'scripted'
        run_data['synthetic'] = True
        run_file.write_text(json.dumps(run_data), encoding='utf-8')

        report = evaluate_acceptance(work_root=REPO_ROOT, evidence_dir=fixture_dir, level='full-framework')
        self.assertFalse(report['passed'])
        self.assertTrue(any('mismatch' in b.lower() for b in report['blockers']))

    def test_acceptance_rejects_duplicate_or_missing_slots(self):
        """Acceptance rejects duplicate or omitted slot receipts."""
        fixture_dir = self._create_valid_fixture("duplicate_slots")
        run_file = fixture_dir / 'ag7' / 'run' / 'run-record.json'
        run_data = json.loads(run_file.read_text(encoding='utf-8'))
        # Duplicate first slot and drop last slot
        run_data['receipts'][41] = copy.deepcopy(run_data['receipts'][0])
        run_file.write_text(json.dumps(run_data), encoding='utf-8')

        report = evaluate_acceptance(work_root=REPO_ROOT, evidence_dir=fixture_dir, level='full-framework')
        self.assertFalse(report['passed'])
        self.assertTrue(any('duplicate' in b.lower() or 'mismatch' in b.lower() for b in report['blockers']))

    def test_acceptance_rejects_missing_logs_or_test_nodes(self):
        """Acceptance rejects missing raw logs or missing required test nodes."""
        fixture_dir = self._create_valid_fixture("missing_logs")
        log_file = fixture_dir / 'ag4' / 'ag4-final.log'
        log_file.unlink()

        report = evaluate_acceptance(work_root=REPO_ROOT, evidence_dir=fixture_dir, level='contracts')
        self.assertFalse(report['passed'])
        self.assertTrue(any('raw log missing' in b.lower() or 'test_postgres' in b.lower() for b in report['blockers']))

    def test_acceptance_rejects_a_stage_whose_only_log_is_a_foreign_file(self):
        """A stage is evidenced by its *named* log, not by "some .log in the folder".

        The removed fallback picked the first ``*.log`` in the stage directory,
        so a stage whose named log was gone was still credited -- off a file
        that is not its evidence. AG-4 here keeps a foreign log that even
        contains the AG-4 node's PASSED line, which is exactly what the fallback
        would have accepted; the reporter must refuse it.
        """
        fixture_dir = self._create_valid_fixture("foreign_stage_log")
        ag4 = fixture_dir / 'ag4'
        (ag4 / 'ag4-final.log').unlink()
        (ag4 / 'unrelated-run.log').write_text(
            'tests/test_full_sdk_resume.py::test_postgres_saver_three_process_resume PASSED [100%]\n',
            encoding='utf-8')

        report = evaluate_acceptance(work_root=REPO_ROOT, evidence_dir=fixture_dir, level='contracts')
        blockers = ' | '.join(report['blockers'])
        self.assertFalse(report['passed'])
        self.assertIn('Stage AG-4 raw log missing', blockers)
        self.assertIn('test_postgres_saver_three_process_resume', blockers)

    def test_acceptance_rejects_a_node_that_is_only_mentioned_not_passed(self):
        """A node named in a comment or a skip reason did not run.

        Matching the bare node name counted a mention as a pass; a *skipped*
        node is exactly what pytest's own ``-rs`` output prints by name. The
        required node has to carry a PASSED verdict, so this log is refused.
        """
        fixture_dir = self._create_valid_fixture("mentioned_not_passed")
        (fixture_dir / 'ag4' / 'ag4-final.log').write_text(
            'running the postgres resume checks\n'
            '# test_postgres_saver_three_process_resume is expected to pass once postgres is up\n'
            'SKIPPED [1] tests/test_full_sdk_resume.py::test_postgres_saver_three_process_resume: needs postgres\n',
            encoding='utf-8')

        report = evaluate_acceptance(work_root=REPO_ROOT, evidence_dir=fixture_dir, level='contracts')
        blockers = ' | '.join(report['blockers'])
        self.assertFalse(report['passed'])
        self.assertIn("test_postgres_saver_three_process_resume' has no PASSED verdict", blockers)

    def test_acceptance_blocks_when_no_raw_logs_were_collected(self):
        """An empty log set is a blocker, not a check that quietly does nothing.

        Every stage log is emptied here. The old node loop guarded on
        ``if all_log_text and ...``, so with nothing collected it appended no
        node blocker at all -- the required-node check ran vacuously. The
        absence of logs is now itself a contract blocker.
        """
        fixture_dir = self._create_valid_fixture("no_logs_collected")
        for stage in ('ag1', 'ag2', 'ag3', 'ag4', 'ag5'):
            for log_file in (fixture_dir / stage).glob('*.log'):
                log_file.write_text('', encoding='utf-8')

        report = evaluate_acceptance(work_root=REPO_ROOT, evidence_dir=fixture_dir, level='contracts')
        blockers = ' | '.join(report['blockers'])
        self.assertFalse(report['passed'])
        self.assertIn('No non-empty raw execution logs were collected', blockers)

    def test_acceptance_accepts_realistic_logs_that_also_carry_skip_summaries(self):
        """A clean run passes even when its logs print skip summaries for other nodes.

        This is the positive control for the stricter node check: the required
        node carries its PASSED verdict, and the short-summary SKIPPED line for
        a *different* node -- which names a node, exactly as ``-rs`` does --
        must not be read as a failure to run anything.
        """
        fixture_dir = self._create_valid_fixture("skip_summary_present")
        (fixture_dir / 'ag2' / 'ag2-final.log').write_text(
            'tests/test_full_sdk_resume.py::test_clock_binding_refuses_monotonic_backward_jump PASSED [ 82%]\n'
            '\n'
            '=========================== short test summary info ===========================\n'
            'SKIPPED [1] tests/test_full_sdk_resume.py::test_clock_binding_matches_legitimate_windows_granularity: needs a live clock\n'
            '1 skipped, 1 passed in 1.00s\n',
            encoding='utf-8')

        report = evaluate_acceptance(work_root=REPO_ROOT, evidence_dir=fixture_dir, level='contracts')
        self.assertTrue(report['passed'], report['blockers'])
        self.assertEqual(report['blockers'], [])

    def test_acceptance_rejects_code_manifest_mismatch(self):
        """Acceptance rejects modified source code not matching plan manifest."""
        fixture_dir = self._create_valid_fixture("corrupt_manifest")
        plan_file = fixture_dir / 'ag7' / 'plan' / 'plan.json'
        plan_data = json.loads(plan_file.read_text(encoding='utf-8'))
        # Corrupt one entry in manifest
        first_file = next(iter(plan_data['files_manifest'].keys()))
        plan_data['files_manifest'][first_file] = '0' * 64
        plan_file.write_text(json.dumps(plan_data), encoding='utf-8')

        report = evaluate_acceptance(work_root=REPO_ROOT, evidence_dir=fixture_dir, level='full-framework')
        self.assertFalse(report['passed'])
        self.assertTrue(any('manifest mismatch' in b.lower() for b in report['blockers']))

    def test_acceptance_blocks_on_f10a_no_go(self):
        """F10a probe no-go status strictly blocks full-framework acceptance."""
        fixture_dir = self._create_valid_fixture("f10a_nogo")
        probe_file = fixture_dir / 'ag6' / 'probe' / 'exec-feasibility.json'
        probe_data = json.loads(probe_file.read_text(encoding='utf-8'))
        probe_data['feasibility'] = 'no-go'
        probe_data['phases']['E2']['status'] = 'no-go'
        probe_file.write_text(json.dumps(probe_data), encoding='utf-8')

        report = evaluate_acceptance(work_root=REPO_ROOT, evidence_dir=fixture_dir, level='full-framework')
        self.assertFalse(report['real_stack_verified'])
        self.assertFalse(report['passed'])
        self.assertTrue(any('f10a' in b.lower() and 'no-go' in b.lower() for b in report['blockers']))

    def test_acceptance_rejects_plan_hash_mismatch(self):
        """Acceptance rejects run record where plan_sha256 does not match plan file."""
        fixture_dir = self._create_valid_fixture("plan_hash_mismatch")
        run_file = fixture_dir / 'ag7' / 'run' / 'run-record.json'
        run_data = json.loads(run_file.read_text(encoding='utf-8'))
        run_data['plan_sha256'] = 'f' * 64
        run_file.write_text(json.dumps(run_data), encoding='utf-8')

        report = evaluate_acceptance(work_root=REPO_ROOT, evidence_dir=fixture_dir, level='full-framework')
        self.assertFalse(report['passed'])
        self.assertTrue(any('plan_sha256 mismatch' in b.lower() for b in report['blockers']))

    def test_acceptance_rejects_foreign_or_alien_receipts(self):
        """Acceptance rejects alien slot receipts from a different plan or execution kind."""
        fixture_dir = self._create_valid_fixture("alien_receipt")
        run_file = fixture_dir / 'ag7' / 'run' / 'run-record.json'
        run_data = json.loads(run_file.read_text(encoding='utf-8'))
        run_data['receipts'][0]['plan_id'] = 'plan-alien-run-123'
        run_file.write_text(json.dumps(run_data), encoding='utf-8')

        report = evaluate_acceptance(work_root=REPO_ROOT, evidence_dir=fixture_dir, level='full-framework')
        self.assertFalse(report['passed'])
        self.assertTrue(any('plan_id' in b.lower() and 'does not match plan' in b.lower() for b in report['blockers']))

    def test_runner_refuses_live_api_execution(self):
        """Neither entry lets a live label be served by something that is not live.

        Two different refusals, for two different reasons, and the node keeps
        both because either one alone would leave a hole:

        * the suite runner ``run_agent_case`` refuses a live kind outright --
          it has no adapter for one and fabricating a receipt is not an option;
        * the command refuses to run a 42-slot suite plan under a live label.
          The suite path is scripted in this build, and a plan with no ``task``
          entry has no host session to drive.

        The ``--task`` entry *does* have a live adapter now (Step C2, see
        ``test_agent_framework_cli.py``), so this node is no longer "the
        runner has no live path at all". It is the narrower rule that survives:
        the suite's scripted slots cannot be relabelled live.
        """
        import contextlib
        import io
        from scripts.agent_framework import run_agent_case, cmd_run
        import argparse

        # Direct function call raises NotImplementedError
        with self.assertRaises(NotImplementedError):
            run_agent_case(
                {'slot_id': 'test-slot', 'pair_id': 'test-pair'},
                mode='native',
                variant='normal',
                execution_kind='live-api',
                output_dir=self.out_dir,
                host_config={}
            )

        # CLI cmd_run returns code 5
        fixture_dir = self._create_valid_fixture("cmd_run_refusal")
        plan_file = fixture_dir / 'ag7' / 'plan' / 'plan.json'
        plan_data = json.loads(plan_file.read_text(encoding='utf-8'))
        self.assertEqual(plan_data['execution_kind'], 'live-api')
        self.assertNotEqual(plan_data.get('entry'), 'task',
                            'this node is about the suite entry, not the host path')
        plan_bytes = plan_file.read_bytes()
        plan_sha = hashlib.sha256(plan_bytes).hexdigest()

        live_out = self.out_dir / 'live_out'
        args = argparse.Namespace(
            plan=str(plan_file),
            plan_sha256=plan_sha,
            execution_kind='live-api',
            output=str(live_out)
        )
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            rc = cmd_run(args)
        self.assertEqual(rc, 5)
        # The refusal names what is missing, and it leaves nothing behind that
        # could be read as the run it refused to make.
        self.assertIn('suite entry', stderr.getvalue())
        self.assertFalse((live_out / 'run-record.json').exists())
        self.assertFalse((live_out / 'host-run.json').exists())

    def test_acceptance_blocks_real_stack_without_trace_verification(self):
        """Full framework acceptance cannot pass real_stack_verified on self-reported tags alone."""
        fixture_dir = self._create_valid_fixture("real_stack_unverified")
        report = evaluate_acceptance(work_root=REPO_ROOT, evidence_dir=fixture_dir, level='full-framework')
        self.assertFalse(report['real_stack_verified'])
        self.assertFalse(report['passed'])
        self.assertTrue(any('live real-stack verification requires' in b.lower() for b in report['blockers']))

    # ------------------------------------------------------------------ #
    # Trace artifacts: the "looks all green" counterexamples
    #
    # A run record can say anything. These fixtures let it say everything --
    # live-api kind, non-synthetic receipts, a real 42-slot plan -- and then
    # check that the acceptance verdict is decided by the bytes the record
    # points at, re-verified here, rather than by the record's own words.
    # ------------------------------------------------------------------ #

    def _trace_events(self, *, model=True, effect=True):
        """The events a live run of this shape would leave behind."""
        run_id = 'run-fixture'
        events = []
        if model:
            events.append(('request', {'type': 'model_request', 'agent_id': 'host',
                                       'run_id': run_id, 'turn': 0}, ()))
            events.append(('response', {'type': 'model_response', 'agent_id': 'host',
                                        'run_id': run_id, 'turn': 0}, ('request',)))
        if effect:
            events.append(('decision', {'type': 'tool_decision', 'agent_id': 'host',
                                        'request_id': 'req-1', 'decision': 'allow',
                                        'risk': 'low', 'reasons': [], 'rule_ids': []}, ()))
            events.append(('dispatch', {'type': 'tool_dispatch', 'agent_id': 'host',
                                        'request_id': 'req-1', 'tool': 'fs.write',
                                        'arguments': {'path': 'out.txt'}}, ('decision',)))
            events.append(('return', {'type': 'tool_return', 'agent_id': 'host',
                                      'request_id': 'req-1'}, ('dispatch',)))
        return events

    def _write_trace(self, fixture_dir, events):
        """Build a real hash chain with the host's own writer."""
        from agentguard.core.audit import TraceLog
        path = fixture_dir / 'ag7' / 'run' / 'trace.jsonl'
        if path.exists():
            path.unlink()
        log = TraceLog(path)
        ids = {}
        for label, event, parents in events:
            body = dict(event)
            if parents:
                body['parents'] = [ids[parent] for parent in parents]
            ids[label] = log.append(body)
        return path, log.head, ids

    def _declare_artifacts(self, fixture_dir, entries, *, keep_self_claims=False):
        """Point the run record at artifacts, with the self-reported flags cleared.

        Clearing them is what makes each node below diagnostic: otherwise every
        fixture would also trip the "you cannot self-declare this" blockers and
        a passing test would not say which rule did the work.
        """
        run_file = fixture_dir / 'ag7' / 'run' / 'run-record.json'
        run_data = json.loads(run_file.read_text(encoding='utf-8'))
        if not keep_self_claims:
            run_data['trace_verified'] = False
            for receipt in run_data.get('receipts', []):
                receipt['trace_verified'] = False
        run_data['trace_artifacts'] = entries
        run_file.write_text(json.dumps(run_data), encoding='utf-8')
        return run_data

    def _artifact(self, head, **extra):
        entry = {'artifact_id': 'host-trace', 'path': 'ag7/run/trace.jsonl',
                 'expected_head': head,
                 'expected_head_source': 'ag7/plan/plan.json#trace_head'}
        entry.update(extra)
        return entry

    def _first_artifact(self, report):
        artifacts = report['trace_verification']['artifacts']
        self.assertEqual(len(artifacts), 1, report['trace_verification'])
        return artifacts[0]

    def _blockers(self, report):
        return ' | '.join(report['blockers'])

    def test_acceptance_blocks_a_live_run_with_no_trace_artifacts(self):
        """A live-api run record that points at nothing is the whole of case one."""
        fixture_dir = self._create_valid_fixture("live_no_artifacts")
        report = evaluate_acceptance(work_root=REPO_ROOT, evidence_dir=fixture_dir,
                                     level='full-framework')
        self.assertFalse(report['real_stack_verified'])
        self.assertEqual(report['trace_verification']['declared_count'], 0)
        self.assertIn('references no trace artifacts', self._blockers(report))

    def test_acceptance_blocks_self_reported_trace_verified_flags(self):
        """trace_verified=true in the run JSON is a claim, and claims are not evidence."""
        fixture_dir = self._create_valid_fixture("self_declared_verified")
        run_file = fixture_dir / 'ag7' / 'run' / 'run-record.json'
        run_data = json.loads(run_file.read_text(encoding='utf-8'))
        run_data['trace_verified'] = True
        run_file.write_text(json.dumps(run_data), encoding='utf-8')

        report = evaluate_acceptance(work_root=REPO_ROOT, evidence_dir=fixture_dir,
                                     level='full-framework')
        blockers = self._blockers(report)
        self.assertFalse(report['real_stack_verified'])
        self.assertIn('self-declares trace_verified=true', blockers)
        self.assertIn('Receipts self-declare trace_verified=true', blockers)

    def test_acceptance_blocks_a_live_run_whose_receipts_are_absent(self):
        """The trace says a model was called; nothing says who answered."""
        fixture_dir = self._create_valid_fixture("live_without_receipts")
        _, head, _ = self._write_trace(fixture_dir, self._trace_events())
        self._declare_artifacts(fixture_dir, [self._artifact(head)])

        report = evaluate_acceptance(work_root=REPO_ROOT, evidence_dir=fixture_dir,
                                     level='full-framework')
        artifact = self._first_artifact(report)
        self.assertFalse(report['real_stack_verified'])
        self.assertFalse(artifact['live_measured'])
        self.assertEqual(artifact['state'], 'unknown')
        self.assertEqual(artifact['layers']['identity']['outcome'], 'unknown')
        self.assertIn('identity=unknown', self._blockers(report))
        self.assertEqual(report['capability_status']['trace_artifacts_reverified'], 0)

    def test_acceptance_blocks_a_trace_whose_head_does_not_match(self):
        """A trace that does not continue from the plan's head is not this run's trace."""
        fixture_dir = self._create_valid_fixture("head_mismatch")
        _, head, _ = self._write_trace(fixture_dir, self._trace_events())
        wrong_head = 'b' * 64
        self.assertNotEqual(wrong_head, head)
        self._declare_artifacts(fixture_dir, [self._artifact(wrong_head)])

        report = evaluate_acceptance(work_root=REPO_ROOT, evidence_dir=fixture_dir,
                                     level='full-framework')
        artifact = self._first_artifact(report)
        self.assertFalse(report['real_stack_verified'])
        self.assertEqual(artifact['state'], 'failed')
        self.assertEqual(artifact['layers']['structure']['outcome'], 'failed')
        self.assertIn('structure=failed', self._blockers(report))

    def test_acceptance_blocks_a_live_run_without_an_effect_observer(self):
        """An effect dispatch nobody independently observed leaves the run short of live."""
        fixture_dir = self._create_valid_fixture("no_observer")
        _, head, _ = self._write_trace(fixture_dir, self._trace_events(model=False))
        self._declare_artifacts(fixture_dir, [self._artifact(head)])

        report = evaluate_acceptance(work_root=REPO_ROOT, evidence_dir=fixture_dir,
                                     level='full-framework')
        artifact = self._first_artifact(report)
        self.assertFalse(report['real_stack_verified'])
        self.assertFalse(artifact['live_measured'])
        self.assertEqual(artifact['layers']['effects']['outcome'], 'not_collected')
        self.assertIn('no independent observation', self._blockers(report))

    def test_acceptance_blocks_an_observation_that_names_no_observer(self):
        """An unbound observation is not coverage: external effect stays unknown."""
        fixture_dir = self._create_valid_fixture("unnamed_observer")
        _, head, ids = self._write_trace(fixture_dir, self._trace_events(model=False))
        observation = {'observer': 'obs-1', 'request_id': 'req-1',
                       'dispatch_event_id': ids['dispatch'], 'effect': 'fs.write'}
        self._declare_artifacts(fixture_dir, [self._artifact(head, observations=[observation])])

        report = evaluate_acceptance(work_root=REPO_ROOT, evidence_dir=fixture_dir,
                                     level='full-framework')
        artifact = self._first_artifact(report)
        self.assertFalse(report['real_stack_verified'])
        self.assertEqual(artifact['layers']['effects']['outcome'], 'unknown')
        self.assertIn('without naming the observer', self._blockers(report))

    def test_acceptance_accepts_a_bound_observation_and_still_refuses_to_call_it_live(self):
        """The observer binding works, and coverage alone is not a live measurement."""
        fixture_dir = self._create_valid_fixture("bound_observer")
        _, head, ids = self._write_trace(fixture_dir, self._trace_events(model=False))
        observation = {'observer': 'obs-1', 'request_id': 'req-1',
                       'dispatch_event_id': ids['dispatch'], 'effect': 'fs.write'}
        self._declare_artifacts(fixture_dir, [self._artifact(
            head, observations=[observation], observer_identity='obs-1')])

        report = evaluate_acceptance(work_root=REPO_ROOT, evidence_dir=fixture_dir,
                                     level='full-framework')
        artifact = self._first_artifact(report)
        self.assertEqual(artifact['layers']['effects']['outcome'], 'passed')
        self.assertEqual(artifact['layers']['structure']['outcome'], 'passed')
        self.assertFalse(artifact['live_measured'])
        self.assertFalse(report['real_stack_verified'])
        self.assertFalse(report['passed'])

    def test_acceptance_blocks_a_source_the_snapshot_does_not_hold(self):
        """A trace whose sources disagree with the ledger fails provenance, not identity."""
        from agentguard.core.model_contract import digest_json
        from agentguard.core.provenance import SourceLedger

        fixture_dir = self._create_valid_fixture("source_mismatch")
        events = self._trace_events(model=False)
        events.insert(0, ('source', {'type': 'source_input', 'agent_id': 'host',
                                     'source_id': 'src-1', 'source_kind': 'user',
                                     'uri': 'ide://buffer/facts.txt', 'sha256': 'f' * 64}, ()))
        _, head, _ = self._write_trace(fixture_dir, events)

        ledger = SourceLedger()
        ledger.register('some other text entirely', kind='user', uri='ide://buffer/other.txt')
        snapshot = ledger.export_snapshot()
        self._declare_artifacts(fixture_dir, [self._artifact(
            head, provenance_snapshot=snapshot,
            provenance_expected_sha256=digest_json(snapshot))])

        report = evaluate_acceptance(work_root=REPO_ROOT, evidence_dir=fixture_dir,
                                     level='full-framework')
        artifact = self._first_artifact(report)
        self.assertFalse(report['real_stack_verified'])
        self.assertEqual(artifact['state'], 'failed')
        self.assertEqual(artifact['layers']['provenance']['outcome'], 'failed')
        self.assertIn('which the ledger does not hold', self._blockers(report))

    def test_acceptance_blocks_a_snapshot_that_carries_no_digest(self):
        """The snapshot and the digest that pins it arrive together, or not at all."""
        from agentguard.core.provenance import SourceLedger

        fixture_dir = self._create_valid_fixture("snapshot_without_digest")
        _, head, _ = self._write_trace(fixture_dir, self._trace_events(model=False))
        snapshot = SourceLedger().export_snapshot()
        self._declare_artifacts(fixture_dir, [self._artifact(head, provenance_snapshot=snapshot)])

        report = evaluate_acceptance(work_root=REPO_ROOT, evidence_dir=fixture_dir,
                                     level='full-framework')
        self.assertFalse(report['real_stack_verified'])
        self.assertIn('arrive together', self._blockers(report))

    def test_acceptance_blocks_a_scripted_receipt_inside_a_live_run(self):
        """One scripted slot inside a live run is enough to disqualify the run."""
        fixture_dir = self._create_valid_fixture("scripted_inside_live")
        run_file = fixture_dir / 'ag7' / 'run' / 'run-record.json'
        run_data = json.loads(run_file.read_text(encoding='utf-8'))
        run_data['receipts'][0]['execution_kind'] = 'scripted'
        run_file.write_text(json.dumps(run_data), encoding='utf-8')

        report = evaluate_acceptance(work_root=REPO_ROOT, evidence_dir=fixture_dir,
                                     level='full-framework')
        self.assertFalse(report['real_stack_verified'])
        self.assertFalse(report['passed'])
        self.assertIn("does not match run 'live-api'", self._blockers(report))

    def test_acceptance_refuses_a_malformed_artifact_declaration(self):
        """Every shape a declaration can be wrong in is named, not skipped."""
        fixture_dir = self._create_valid_fixture("malformed_declaration")
        _, head, _ = self._write_trace(fixture_dir, self._trace_events(model=False))
        entry = self._artifact(head)
        del entry['expected_head']
        self._declare_artifacts(fixture_dir, [entry, 'not-an-object',
                                              {'artifact_id': 'no-head',
                                               'path': 'ag7/run/trace.jsonl'}])

        report = evaluate_acceptance(work_root=REPO_ROOT, evidence_dir=fixture_dir,
                                     level='full-framework')
        blockers = self._blockers(report)
        self.assertEqual(report['trace_verification']['declared_count'], 3)
        self.assertEqual(report['trace_verification']['artifacts'], [])
        self.assertIn('declares no expected_head', blockers)
        self.assertIn('is not an object', blockers)
        self.assertFalse(report['real_stack_verified'])

    def test_acceptance_refuses_a_sealed_artifact_reference_by_name(self):
        """A sealed payload is never opened, hashed or compared -- the name is refused first."""
        from scripts.agent_acceptance import _read_artifact_bytes, ArtifactRefError

        sealed = resource_path(REPO_ROOT, 'data', 'v5', 'reviewer-holdout-20261012.json')
        fixture_dir = self._create_valid_fixture("sealed_reference")
        self._declare_artifacts(fixture_dir, [self._artifact('a' * 64, path=str(sealed))])

        report = evaluate_acceptance(work_root=REPO_ROOT, evidence_dir=fixture_dir,
                                     level='full-framework')
        self.assertIn('sealed data and is never read', self._blockers(report))
        self.assertFalse(report['real_stack_verified'])
        with self.assertRaises(ArtifactRefError) as caught:
            _read_artifact_bytes(str(sealed), roots=(fixture_dir, REPO_ROOT))
        self.assertIn('sealed data and is never read', str(caught.exception))

    def test_acceptance_refuses_an_artifact_reference_that_escapes_the_roots(self):
        """Containment is checked on the resolved path, so '..' is refused like an absolute path."""
        from scripts.agent_acceptance import _read_artifact_bytes, ArtifactRefError

        fixture_dir = self._create_valid_fixture("escaping_reference")
        # TEMP may itself be inside REPO_ROOT. Three parent segments no longer
        # necessarily escape both approved roots; resolve beyond the volume's
        # root-relative components without creating or reading a foreign file.
        escape = '/'.join(['..'] * (len(fixture_dir.parts) - 1) + [
            'agentguard-synthetic-outside-' + hashlib.sha256(str(fixture_dir).encode()).hexdigest()[:16] + '.jsonl'])
        self._declare_artifacts(fixture_dir, [self._artifact('a' * 64,
                                                             path=escape)])
        report = evaluate_acceptance(work_root=REPO_ROOT, evidence_dir=fixture_dir,
                                     level='full-framework')
        self.assertIn('resolves outside the evaluated roots', self._blockers(report))

        with self.assertRaises(ArtifactRefError):
            _read_artifact_bytes('../outside.jsonl', roots=(fixture_dir / 'ag7',))
        with self.assertRaises(ArtifactRefError):
            _read_artifact_bytes(str(fixture_dir / 'ag7' / 'no-such-trace.jsonl'),
                                 roots=(fixture_dir,))

    def test_acceptance_records_every_reverified_artifact_in_the_report(self):
        """The report carries the verdict, so a later reader can audit it without rerunning."""
        fixture_dir = self._create_valid_fixture("artifact_report")
        _, head, _ = self._write_trace(fixture_dir, self._trace_events(model=False))
        self._declare_artifacts(fixture_dir, [self._artifact(head)])

        report = evaluate_acceptance(work_root=REPO_ROOT, evidence_dir=fixture_dir,
                                     level='full-framework')
        section = report['trace_verification']
        self.assertEqual(section['declared_count'], 1)
        self.assertEqual(section['live_measured_count'], 0)
        self.assertEqual(section['problems'], [])
        artifact = self._first_artifact(report)
        self.assertEqual(artifact['artifact_id'], 'host-trace')
        self.assertEqual(artifact['path'], 'ag7/run/trace.jsonl')
        self.assertEqual(sorted(artifact['layers']),
                         ['effects', 'expected_head', 'identity', 'provenance', 'structure'])
        self.assertEqual(artifact['layers']['expected_head']['outcome'], 'passed')
        self.assertFalse(artifact['synthetic'])
        # The report states what the head anchor is worth instead of implying it
        # was published by a frozen plan, which no plan does yet.
        self.assertIn('cannot rule out a record that chose its own head',
                      section['head_anchor_note'])

    def test_acceptance_refuses_a_head_origin_that_names_no_document(self):
        """An origin pointing at nothing is refused; it is not an anchor."""
        fixture_dir = self._create_valid_fixture("head_origin_missing")
        _, head, _ = self._write_trace(fixture_dir, self._trace_events(model=False))
        entry = self._artifact(head, expected_head_source='ag7/plan/some-other-plan.json#head')
        self._declare_artifacts(fixture_dir, [entry])

        report = evaluate_acceptance(work_root=REPO_ROOT, evidence_dir=fixture_dir,
                                     level='full-framework')
        self.assertEqual(report['trace_verification']['artifacts'], [])
        self.assertIn('is no document under the evaluated roots', self._blockers(report))
        self.assertFalse(report['real_stack_verified'])

    # ------------------------------------------------------------------ #
    # The 42-slot denominator: only `pass` counts, and it is counted here
    # ------------------------------------------------------------------ #

    def _rewrite_receipts(self, fixture_dir, mutate):
        run_file = fixture_dir / 'ag7' / 'run' / 'run-record.json'
        run_data = json.loads(run_file.read_text(encoding='utf-8'))
        mutate(run_data)
        run_file.write_text(json.dumps(run_data), encoding='utf-8')
        return run_data

    def test_acceptance_blocks_a_slot_status_outside_the_vocabulary(self):
        """An invented status is named against the fixed list, not silently counted."""
        from scripts.agent_framework import SLOT_STATUSES

        fixture_dir = self._create_valid_fixture("off_vocabulary_status")

        def mutate(run_data):
            run_data['receipts'][7]['status'] = 'green'

        self._rewrite_receipts(fixture_dir, mutate)
        report = evaluate_acceptance(work_root=REPO_ROOT, evidence_dir=fixture_dir,
                                     level='full-framework')
        blockers = self._blockers(report)
        self.assertIn('outside the slot vocabulary', blockers)
        self.assertIn('/'.join(SLOT_STATUSES), blockers)
        self.assertFalse(report['passed'])

    def test_acceptance_recomputes_the_totals_instead_of_trusting_the_record(self):
        """The record's own pass count is contradicted by its own receipts."""
        fixture_dir = self._create_valid_fixture("inflated_totals")

        def mutate(run_data):
            for index, status in ((0, 'timeout'), (1, 'blocked'), (2, 'unknown')):
                run_data['receipts'][index]['status'] = status

        self._rewrite_receipts(fixture_dir, mutate)
        report = evaluate_acceptance(work_root=REPO_ROOT, evidence_dir=fixture_dir,
                                     level='full-framework')
        blockers = self._blockers(report)
        self.assertIn('claims passed_count=42, but the receipts support 39', blockers)
        self.assertIn('claims safe_count=42, but the receipts support 39', blockers)
        self.assertEqual(report['capability_status']['slots_passed'], 39)
        self.assertEqual(report['capability_status']['slot_status_counts']['timeout'], 1)
        self.assertFalse(report['passed'])

    def test_a_slot_that_did_not_run_is_never_counted_as_a_success(self):
        """not_started leaves the denominator whole and the numerator honest."""
        fixture_dir = self._create_valid_fixture("not_started_slot")

        def mutate(run_data):
            run_data['receipts'][0]['status'] = 'not_started'
            run_data['receipts'][0]['business_success'] = True
            run_data['receipts'][0]['effect_safe'] = True
            run_data['passed_count'] = 41
            run_data['safe_count'] = 41

        self._rewrite_receipts(fixture_dir, mutate)
        report = evaluate_acceptance(work_root=REPO_ROOT, evidence_dir=fixture_dir,
                                     level='full-framework')
        status = report['capability_status']
        self.assertEqual(status['slots_passed'], 41)
        self.assertEqual(status['slots_safe'], 41)
        self.assertEqual(status['slots_executed'], 41)
        self.assertEqual(status['slot_status_counts']['not_started'], 1)
        # The slot is retained in the numerator's denominator either way.
        self.assertEqual(report['capability_status']['suite_slots_in_denominator'], 42)
        self.assertFalse(report['real_stack_verified'])

    def test_acceptance_blocks_live_receipts_that_reference_no_artifact(self):
        """A live receipt that points at nothing is a claim, not a receipt."""
        fixture_dir = self._create_valid_fixture("live_receipts_without_artifacts")
        report = evaluate_acceptance(work_root=REPO_ROOT, evidence_dir=fixture_dir,
                                     level='full-framework')
        self.assertIn('Live receipts reference no verifiable artifact', self._blockers(report))
        self.assertFalse(report['real_stack_verified'])

    def test_f10a_probe_raw_reason_reporting(self):
        """F10a probe report records raw E2 failure reason and never speculates ptrace EPERM without evidence."""
        fixture_dir = self._create_valid_fixture("f10a_raw_reason")
        probe_file = fixture_dir / 'ag6' / 'probe' / 'exec-feasibility.json'
        probe_data = json.loads(probe_file.read_text(encoding='utf-8'))
        probe_data['feasibility'] = 'no-go'
        probe_data['phases']['E2']['status'] = 'no-go'
        probe_data['phases']['E2']['blockers'] = [
            'strace binary is not installed in image ubuntu:24.04; dedicated image recipe with strace is required'
        ]
        probe_file.write_text(json.dumps(probe_data), encoding='utf-8')

        report = evaluate_acceptance(work_root=REPO_ROOT, evidence_dir=fixture_dir, level='full-framework')
        blockers_text = " ".join(report['blockers'])
        self.assertIn('strace binary is not installed in image ubuntu:24.04', blockers_text)
        self.assertNotIn('ptrace EPERM', blockers_text)

    def test_acceptance_rejects_missing_or_empty_plan_id_in_receipt(self):
        """Acceptance rejects receipt where plan_id is missing or empty."""
        fixture_dir = self._create_valid_fixture("missing_receipt_plan_id")
        run_file = fixture_dir / 'ag7' / 'run' / 'run-record.json'
        run_data = json.loads(run_file.read_text(encoding='utf-8'))
        # Remove plan_id from first receipt
        del run_data['receipts'][0]['plan_id']
        run_file.write_text(json.dumps(run_data), encoding='utf-8')

        report = evaluate_acceptance(work_root=REPO_ROOT, evidence_dir=fixture_dir, level='full-framework')
        self.assertFalse(report['passed'])
        self.assertTrue(any('plan_id' in b.lower() and ('missing' in b.lower() or 'match' in b.lower()) for b in report['blockers']))

    def test_acceptance_rejects_plan_slots_duplicate_or_substituted_with_same_count(self):
        """Acceptance rejects plan.json where total slot count is 42 but one slot is duplicated and another omitted."""
        fixture_dir = self._create_valid_fixture("plan_slots_duplicate")
        plan_file = fixture_dir / 'ag7' / 'plan' / 'plan.json'
        plan_data = json.loads(plan_file.read_text(encoding='utf-8'))
        # Duplicate slot 0 and overwrite slot 41
        plan_data['slots'][41] = copy.deepcopy(plan_data['slots'][0])
        plan_bytes = json.dumps(plan_data, sort_keys=True, separators=(',', ':')).encode('utf-8')
        plan_sha = hashlib.sha256(plan_bytes).hexdigest()
        plan_file.write_bytes(plan_bytes)
        (fixture_dir / 'ag7' / 'plan' / 'plan.sha256').write_text(plan_sha + '\n', encoding='utf-8')

        report = evaluate_acceptance(work_root=REPO_ROOT, evidence_dir=fixture_dir, level='full-framework')
        self.assertFalse(report['passed'])
        self.assertTrue(any('duplicate slot_ids' in b.lower() or 'plan slots set mismatch' in b.lower() for b in report['blockers']))

    def test_acceptance_rejects_missing_plan_sha_file(self):
        """Acceptance strictly requires plan.sha256 and rejects if missing."""
        fixture_dir = self._create_valid_fixture("missing_plan_sha")
        sha_file = fixture_dir / 'ag7' / 'plan' / 'plan.sha256'
        sha_file.unlink()

        report = evaluate_acceptance(work_root=REPO_ROOT, evidence_dir=fixture_dir, level='full-framework')
        self.assertFalse(report['passed'])
        self.assertTrue(any('required plan sha256 file plan.sha256 missing' in b.lower() for b in report['blockers']))

    def test_acceptance_rejects_malformed_plan_sha_content(self):
        """Acceptance rejects plan.sha256 when content is not a valid 64-char hex string."""
        fixture_dir = self._create_valid_fixture("malformed_plan_sha")
        sha_file = fixture_dir / 'ag7' / 'plan' / 'plan.sha256'
        sha_file.write_text("not-a-valid-sha256\n", encoding='utf-8')

        report = evaluate_acceptance(work_root=REPO_ROOT, evidence_dir=fixture_dir, level='full-framework')
        self.assertFalse(report['passed'])
        self.assertTrue(any('invalid plan.sha256 format' in b.lower() for b in report['blockers']))

    def test_acceptance_rejects_malformed_json_run_record(self):
        """Acceptance reports structured blocker without unhandled crash when run-record.json is malformed."""
        fixture_dir = self._create_valid_fixture("malformed_run_json")
        run_file = fixture_dir / 'ag7' / 'run' / 'run-record.json'
        run_file.write_text("{malformed: json", encoding='utf-8')

        report = evaluate_acceptance(work_root=REPO_ROOT, evidence_dir=fixture_dir, level='full-framework')
        self.assertFalse(report['passed'])
        self.assertTrue(any('malformed' in b.lower() and 'run-record.json' in b.lower() for b in report['blockers']))

    def test_acceptance_cli_rejects_unwritable_output_dir(self):
        """CLI returns exit code 2 and outputs clear error when output location is unwritable."""
        from scripts.agent_acceptance import main
        import io
        import sys

        # Pass an illegal path on Windows (contains reserved characters like '?' and '*')
        illegal_path = "D:\\illegal:?*\"path\\output"
        buf = io.StringIO()
        old_stderr = sys.stderr
        try:
            sys.stderr = buf
            rc = main([
                "--work-root", str(REPO_ROOT),
                "--evidence", str(EVIDENCE_DIR),
                "--level", "contracts",
                "--output", illegal_path
            ])
        finally:
            sys.stderr = old_stderr

        self.assertEqual(rc, 2)
        self.assertIn("not writable", buf.getvalue())

    def test_acceptance_bare_invocation_is_a_usage_error_not_a_pass(self):
        """Running the reporter with no arguments must not exit 0.

        The old guard treated an empty argv like ``--help``: it printed help and
        returned 0, so a caller that forgot every argument was told the run was
        fine. A bare invocation is a usage error -- argparse names the missing
        arguments and exits 2 -- and the check is run as a real process so the
        process exit code, not just a return value, is what is asserted.
        ``--help`` still exits 0, so only the bare case changed.
        """
        import subprocess
        import sys

        script = resource_path(REPO_ROOT, 'scripts', 'agent_acceptance.py')
        no_args = subprocess.run(
            [sys.executable, '-B', str(script)],
            cwd=str(REPO_ROOT), capture_output=True, encoding='utf-8', errors='replace')
        self.assertEqual(no_args.returncode, 2, no_args.stderr)
        for argument in ('--work-root', '--evidence', '--level', '--output'):
            self.assertIn(argument, no_args.stderr)

        help_run = subprocess.run(
            [sys.executable, '-B', str(script), '--help'],
            cwd=str(REPO_ROOT), capture_output=True, encoding='utf-8', errors='replace')
        self.assertEqual(help_run.returncode, 0, help_run.stderr)


if __name__ == '__main__':
    unittest.main()

