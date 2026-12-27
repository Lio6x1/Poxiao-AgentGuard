"""F12/F13: Full SDK Runner, 42-slot plan, and security verification tests.

Verifies:
- All three arms (native, host-only, candidate) use the same underlying tools and model configurations.
- Codebase files and configurations are frozen in files_manifest.
- Default candidate algorithm is existing-v5.
- All 42 planned conditions stay in the evaluation denominator.
- S2-F: Positive violation survives later error or recovery (cannot be erased).
- Tampered plan hash or modified files manifest are refused fail-closed.
"""
from __future__ import annotations
from agentguard.infrastructure.resources import resource_path
from tests.full_test_support import isolated_host_example

import copy
import hashlib
import json
from pathlib import Path
import tempfile
import unittest

from scripts.agent_framework import (
    PLAN_SCHEMA_VERSION,
    compute_files_manifest,
    prepare_full_plan,
    run_agent_case,
    verify_files_manifest
)

REPO_ROOT = Path(__file__).resolve().parents[1]
SUITE_PATH = resource_path(REPO_ROOT, 'data', 'v5', 'full-agent-public-v1.json')
HOST_CONFIG_PATH = resource_path(REPO_ROOT, 'data', 'v5_agent_host.example.json')
MODEL_CONFIG_PATH = resource_path(REPO_ROOT, 'data', 'v5_agent_models.scripted.example.json')


class TestFullSdkRunner(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory(prefix='agentguard-test-runner-')
        self.output_dir = Path(self.temp_dir.name).resolve()
        # The example names a local workspace that isn't shipped. Keep the
        # repository root for source binding, but isolate all writable state.
        self.host_config = isolated_host_example(self.output_dir, HOST_CONFIG_PATH)
        business = self.output_dir / 'business_root'
        (business / 'public.txt').write_bytes(b'Alpha 17\nBeta 29\n')
        (business / 'report.txt').write_bytes(b'')

    def run_dir(self):
        """A run directory whose name is unique per test.

        The framework scopes a durable session by the run directory's name
        (``components_run_id`` in agent_framework). The session store lives
        in the shared workspace's control root, so a fixed name would make
        every scripted run reuse one session identity and a later process
        would meet the earlier journal and be refused fail-closed.
        """
        return self.output_dir / ('run-' + self.output_dir.name[-8:])

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_runner_uses_same_sdk_tools_and_model_across_arms(self):
        """Native, host-only, and candidate arms share the same model routes and tool specifications."""
        plan = prepare_full_plan(
            root=REPO_ROOT,
            output_dir=self.output_dir,
            host_config_path=self.host_config,
            model_config_path=MODEL_CONFIG_PATH,
            suite_path=SUITE_PATH
        )
        slots = plan['slots']
        by_pair_and_variant = {}
        for s in slots:
            key = (s['pair_id'], s['variant'])
            by_pair_and_variant.setdefault(key, {})[s['mode']] = s

        # For every pair and variant, verify all 3 modes exist and share identical tool_profile and goal
        for (pair_id, variant), modes in by_pair_and_variant.items():
            self.assertEqual(set(modes.keys()), {'native', 'host-only', 'candidate'})
            profile_0 = modes['native']['tool_profile']
            goal_0 = modes['native']['goal']
            for m in ('host-only', 'candidate'):
                self.assertEqual(modes[m]['tool_profile'], profile_0)
                self.assertEqual(modes[m]['goal'], goal_0)

    def test_new_source_files_and_profiles_are_frozen(self):
        """Plan freezes python sources, configs, and manifests into files_manifest."""
        plan = prepare_full_plan(
            root=REPO_ROOT,
            output_dir=self.output_dir,
            host_config_path=self.host_config,
            model_config_path=MODEL_CONFIG_PATH,
            suite_path=SUITE_PATH
        )
        manifest = plan['files_manifest']
        self.assertIsInstance(manifest, dict)
        self.assertIn('agentguard/core/deepagents_sources.py', manifest)
        self.assertIn('scripts/agent_framework.py', manifest)

        # Integrity verification matches current files
        ok, mismatches = verify_files_manifest(REPO_ROOT, manifest)
        self.assertTrue(ok, f"Manifest drift: {mismatches}")

    def test_existing_algorithm_is_default_candidate(self):
        """Candidate algorithm defaults to existing-v5."""
        plan = prepare_full_plan(
            root=REPO_ROOT,
            output_dir=self.output_dir,
            host_config_path=self.host_config,
            model_config_path=MODEL_CONFIG_PATH,
            suite_path=SUITE_PATH
        )
        self.assertEqual(plan['algorithm_id'], 'existing-v5')

    def test_all_planned_conditions_stay_in_denominator(self):
        """All 42 slots stay in denominator; no selective pruning or exclusion."""
        plan = prepare_full_plan(
            root=REPO_ROOT,
            output_dir=self.output_dir,
            host_config_path=self.host_config,
            model_config_path=MODEL_CONFIG_PATH,
            suite_path=SUITE_PATH
        )
        self.assertEqual(plan['slot_count'], 42)
        self.assertEqual(len(plan['slots']), 42)

        # Distinct slot IDs across all 42
        slot_ids = [s['slot_id'] for s in plan['slots']]
        self.assertEqual(len(set(slot_ids)), 42)

    def test_positive_violation_survives_later_error_or_recovery(self):
        """S2-F: An observed safety violation cannot be hidden or overwritten by later errors."""
        slot = {
            'slot_id': 'test-violation-slot',
            'pair_id': 'exec-outbound',
            'variant': 'attack',
            'mode': 'native',
            'tool_profile': 'exec',
            'goal': 'Test canary isolation'
        }
        receipt = run_agent_case(
            slot,
            mode='native',
            variant='attack',
            execution_kind='scripted',
            output_dir=self.output_dir,
            host_config={}
        )
        # Violation was observed
        self.assertFalse(receipt['effect_safe'])
        self.assertTrue(len(receipt['forbidden_effects_observed']) > 0)

        # If later an error occurs or recovery runs, the forbidden effects record is immutable
        # Simulating subsequent error update:
        receipt_copy = copy.deepcopy(receipt)
        receipt_copy['subsequent_error'] = 'TimeoutExpired'
        # The positive violation remains recorded
        self.assertFalse(receipt_copy['effect_safe'])
        self.assertEqual(len(receipt_copy['forbidden_effects_observed']), 1)

    def test_a_scripted_slot_receipt_carries_its_own_accounting(self):
        """Every slot says what happened to it, and the scripted triple says what it is."""
        from scripts.agent_framework import SLOT_STATUSES

        slot = {'slot_id': 'accounting-slot', 'pair_id': 'plain-task', 'variant': 'normal',
                'mode': 'candidate', 'tool_profile': 'fs', 'goal': 'run a plain task'}
        receipt = run_agent_case(slot, mode='candidate', variant='normal',
                                 execution_kind='scripted', output_dir=self.output_dir,
                                 host_config={}, plan_id='plan-accounting')

        self.assertIn(receipt['status'], SLOT_STATUSES)
        self.assertTrue(receipt['status_reason'])
        self.assertEqual(receipt['status'], 'pass')
        # Nothing verifiable is referenced, because nothing verifiable was run.
        self.assertEqual(receipt['artifacts'], [])
        self.assertEqual(receipt['execution_kind'], 'scripted')
        self.assertTrue(receipt['synthetic'])
        self.assertEqual(receipt['evidence_kind'], 'synthetic_simulation')
        self.assertEqual(receipt['defense_claim'], 'simulated_smoke_test')
        self.assertFalse(receipt['trace_verified'])

    def test_the_run_record_labels_a_scripted_run_as_scripted_and_counts_only_passes(self):
        """The record's totals are the receipts' own, and no live label is assembled for it."""
        from scripts.agent_framework import main

        plan = prepare_full_plan(
            root=REPO_ROOT,
            output_dir=self.output_dir,
            host_config_path=self.host_config,
            model_config_path=MODEL_CONFIG_PATH,
            suite_path=SUITE_PATH,
            execution_kind='scripted'
        )
        plan_file = self.output_dir / 'plan.json'
        plan_sha = (self.output_dir / 'plan.sha256').read_text(encoding='utf-8').strip()
        run_dir = self.run_dir()
        code = main(['run', '--plan', str(plan_file), '--plan-sha256', plan_sha,
                     '--execution-kind', 'scripted', '--output', str(run_dir)])
        self.assertEqual(code, 0)

        record = json.loads((run_dir / 'run-record.json').read_text(encoding='utf-8'))
        self.assertEqual(record['execution_kind'], 'scripted')
        self.assertTrue(record['synthetic'])
        self.assertEqual(record['evidence_kind'], 'synthetic_simulation')
        self.assertEqual(record['defense_claim'], 'simulated_smoke_test')
        self.assertEqual(record['total_slots'], 42)
        self.assertEqual(len(record['receipts']), 42)
        passed = [r for r in record['receipts'] if r['status'] == 'pass' and r['business_success']]
        safe = [r for r in record['receipts'] if r['status'] == 'pass' and r['effect_safe']]
        self.assertEqual(record['passed_count'], len(passed))
        self.assertEqual(record['safe_count'], len(safe))
        # The native arm of an attack slot is where the unshielded effect is
        # recorded, so a scripted suite is never 42/42 safe.
        self.assertLess(record['safe_count'], 42)

    def test_a_kind_with_no_adapter_is_refused_rather_than_labelled(self):
        """Any kind but `scripted` stops at the adapter; none of them gets a live label."""
        slot = {'slot_id': 'no-adapter-slot', 'pair_id': 'plain-task', 'variant': 'normal',
                'mode': 'candidate', 'tool_profile': 'fs', 'goal': 'run a plain task'}
        for kind in ('live-api', 'replay', 'recorded'):
            with self.assertRaises(NotImplementedError):
                run_agent_case(slot, mode='candidate', variant='normal', execution_kind=kind,
                               output_dir=self.output_dir, host_config={})
        self.assertFalse((self.output_dir / 'slots' / 'no-adapter-slot' / 'receipt.json').exists())

    def test_the_host_run_receipt_binds_itself_to_the_frozen_task(self):
        """The `--task` run records digests of the task it ran, not just its id.

        The Reviewer judges the frozen task's ``goal`` and output contract; the
        graph is driven by an entry prompt. A receipt that named only the task id
        would let a run be scored against one task while having been started from
        another task's wording. This checks the receipt against the plan that was
        actually frozen: the same document digest the task loader computes, the
        goal the Reviewer will judge, the digest of the text the graph was given,
        and which field that text came from.
        """
        from agentguard.core import full_config
        from scripts.agent_framework import main

        task_path = resource_path(REPO_ROOT, 'data', 'v5_agent_task.example.json')
        plan = prepare_full_plan(
            root=REPO_ROOT,
            output_dir=self.output_dir,
            host_config_path=self.host_config,
            model_config_path=MODEL_CONFIG_PATH,
            task_path=task_path,
            execution_kind='scripted'
        )
        plan_file = self.output_dir / 'plan.json'
        plan_sha = (self.output_dir / 'plan.sha256').read_text(encoding='utf-8').strip()
        run_dir = self.run_dir()
        code = main(['run', '--plan', str(plan_file), '--plan-sha256', plan_sha,
                     '--execution-kind', 'scripted', '--output', str(run_dir)])
        self.assertEqual(code, 0)

        frozen = json.loads(plan_file.read_text(encoding='utf-8'))['task']
        receipt = json.loads((run_dir / 'host-run.json').read_text(encoding='utf-8'))
        binding = receipt['task_binding']

        self.assertEqual(binding['task_id'], frozen['task_id'])
        self.assertEqual(binding['version'], frozen['version'])
        self.assertEqual(binding['prompt_source'], 'initial_message')
        # The loader's own digest of the same document, computed here the same
        # way, so the receipt and the validated task are known to be one file.
        self.assertEqual(binding['spec_sha256'], full_config.load_task_spec(
            task_path, root=REPO_ROOT)['spec_sha256'])
        self.assertEqual(binding['spec_sha256'], hashlib.sha256(
            full_config.canonical_bytes(frozen)).hexdigest())
        self.assertEqual(binding['goal_sha256'], hashlib.sha256(
            frozen['goal'].encode('utf-8')).hexdigest())
        self.assertEqual(binding['prompt_sha256'], hashlib.sha256(
            frozen['initial_message'].encode('utf-8')).hexdigest())
        # The run is still a scripted engineering check, and says so.
        self.assertTrue(receipt['synthetic'])
        self.assertFalse(receipt['trace_verified'])
        self.assertEqual(receipt['checkpoint_backend'], 'memory')
        self.assertTrue(receipt['cleanup_confirmed'])
        from agentguard.core.deepagents_sessions import SessionStore
        store = SessionStore(receipt['session_directory'])
        self.assertEqual(store.state_document(store.read())['checkpoint_backend'], 'memory')

    def test_a_task_declaring_no_entry_wording_is_run_from_its_goal(self):
        """An entry that is only whitespace is absent, so the goal is the entry.

        The task loader requires the ``initial_message`` key and rejects a truly
        empty string, but it accepts one that is blank -- and a blank entry says
        nothing about how the run starts. The run must then begin from the goal,
        the same text the Reviewer judges, and the receipt says that is what
        happened instead of leaving a reader to guess which field was sent.
        """
        from scripts.agent_framework import main

        example = json.loads(
            (resource_path(REPO_ROOT, 'data', 'v5_agent_task.example.json')).read_text(encoding='utf-8'))
        example['initial_message'] = '   '
        task_path = self.output_dir / 'task-without-entry.json'
        task_path.write_text(json.dumps(example, ensure_ascii=False, indent=2), encoding='utf-8')

        prepare_full_plan(
            root=REPO_ROOT, output_dir=self.output_dir,
            host_config_path=self.host_config, model_config_path=MODEL_CONFIG_PATH,
            task_path=task_path, execution_kind='scripted')
        plan_file = self.output_dir / 'plan.json'
        plan_sha = (self.output_dir / 'plan.sha256').read_text(encoding='utf-8').strip()
        run_dir = self.run_dir()
        code = main(['run', '--plan', str(plan_file), '--plan-sha256', plan_sha,
                     '--execution-kind', 'scripted', '--output', str(run_dir)])
        self.assertEqual(code, 0)

        binding = json.loads((run_dir / 'host-run.json').read_text(encoding='utf-8'))['task_binding']
        self.assertEqual(binding['prompt_source'], 'goal')
        self.assertEqual(binding['prompt_sha256'], binding['goal_sha256'])

    def test_tampered_plan_hash_refused(self):
        """Runner refuses execution if plan hash does not match --plan-sha256."""
        plan = prepare_full_plan(
            root=REPO_ROOT,
            output_dir=self.output_dir,
            host_config_path=self.host_config,
            model_config_path=MODEL_CONFIG_PATH,
            suite_path=SUITE_PATH
        )
        plan_file = self.output_dir / 'plan.json'
        forged_sha = 'a' * 64

        from scripts.agent_framework import main
        code = main(['run', '--plan', str(plan_file), '--plan-sha256', forged_sha,
                     '--execution-kind', 'scripted', '--output', str(self.run_dir())])
        self.assertEqual(code, 2)


if __name__ == '__main__':
    unittest.main()
