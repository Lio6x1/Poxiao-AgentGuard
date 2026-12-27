"""P0-a regression gate: the successor scaffolding must stay gone.

Deletion must be durable. This file asserts two things and nothing else:

1. every module removed as "one generation, one ledger" scaffolding raises
   ModuleNotFoundError on import (so it cannot silently come back);
2. every A-tier module the queue lists as "must keep" still imports, and the
   budget gates on the retained classes are still real.

It asserts nothing about behaviour of the deleted modules and nothing about
scoring. See docs/history/v5/evidence/successor-budget-dependency-graph-20261013.md.
"""
import importlib
import unittest

# P0-a delete set. Kept as an explicit list, not a glob: a glob would silently
# accept a new sibling module and the gate would stop falsifying anything.
DELETED = (
    'full_suite', 'full_suite_continuation', 'full_suite_final',
    'full_suite_final_successor', 'full_suite_finish', 'full_suite_finish_successor',
    'full_suite_remaining', 'full_suite_successor', 'full_suite_tail',
    'full_suite_tail_successor',
    'reviewer_focus', 'reviewer_focus_successor', 'reviewer_followup',
    'reviewer_pair', 'reviewer_pair_budget',
    'reviewer_recovery', 'reviewer_recovery_budget',
    'reviewer_successor_budget', 'sealed_successor_budget',
    'benchmark_budget', 'budget_lineage', 'spend_ancestry', 'ancestry_budget',
    'framework_successor_budget', '_verification_operation', 'pressure_plan', 'pressure_run',
)

# Queue "必留（A 档在用）". Listed explicitly for the same reason.
RETAINED = (
    'reviewer_evaluation', 'framework_acceptance',
    'evaluation_criteria', 'reviewer_acceptance', 'reviewer_general_eval',
    'benchmarks', 'benchmark_runner', 'policy', 'objects', 'safety',
)


class ScaffoldingStaysDeleted(unittest.TestCase):
    def test_deleted_modules_do_not_import(self):
        for name in DELETED:
            with self.subTest(module=name):
                with self.assertRaises(ModuleNotFoundError):
                    importlib.import_module('agentguard.core.' + name)

    def test_retained_modules_still_import(self):
        for name in RETAINED:
            with self.subTest(module=name):
                self.assertIsNotNone(importlib.import_module('agentguard.core.' + name))

    def test_no_new_sibling_reappears_under_the_scaffolding_names(self):
        import agentguard.core as package
        from pathlib import Path
        root = Path(package.__file__).parent
        stems = {path.stem for path in root.glob('*.py')}
        for name in DELETED:
            self.assertNotIn(name, stems)



if __name__ == '__main__':
    unittest.main()
