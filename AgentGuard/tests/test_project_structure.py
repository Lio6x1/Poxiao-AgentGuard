"""Public architecture contracts for the maintained developer project."""
from agentguard.infrastructure.resources import resource_path
import ast
import importlib.util
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


def test_runtime_and_effect_evaluation_have_current_responsibility_names():
    from agentguard.core.runtime import AgentRuntime
    from agentguard.effect_scoring import score_effects
    from agentguard.paired_experiment import run_trial
    assert AgentRuntime.__name__=='AgentRuntime'
    assert callable(score_effects) and callable(run_trial)
    for base,suffix in (('experiment',''),('experiment','_cli'),('evaluation','')):
        name=f'agentguard/{base}_v{3}{suffix}.py'
        assert not (ROOT/name).exists()


def test_executable_validation_helpers_are_current_source_not_evidence_snapshots():
    from scripts.validation import suite_operator,suite_report,sdk_component,sdk_parallel_worker
    assert suite_operator.ROOT==ROOT
    assert suite_report.ROOT==ROOT
    assert sdk_parallel_worker.ROOT==ROOT
    assert sdk_component.AgentRuntime.__name__=='AgentRuntime'


def test_current_entry_points_have_responsibility_names():
    required = ('agentguard.core.runtime', 'agentguard.provenance.source_view',
                'agentguard.lineage.tree_audit', 'agentguard.infrastructure.probe_isolation',
                'scripts.selected_executor', 'scripts.regression')
    missing = []
    for name in required:
        try:
            spec = importlib.util.find_spec(name)
        except ModuleNotFoundError:
            spec = None
        if spec is None:
            missing.append(name)
    assert not missing, missing


def test_production_code_does_not_import_test_support():
    dependencies = []
    for folder in ('agentguard', 'judge_ui'):
        for path in (resource_path(ROOT, folder)).rglob('*.py'):
            tree = ast.parse(path.read_text(encoding='utf-8-sig'))
            for node in ast.walk(tree):
                names = ([x.name for x in node.names] if isinstance(node, ast.Import)
                         else [node.module or ''] if isinstance(node, ast.ImportFrom) and not node.level
                         else [])
                if any(n == 'tests' or n.startswith('tests.') for n in names):
                    dependencies.append((path.relative_to(ROOT).as_posix(), node.lineno))
    assert not dependencies, dependencies


def test_current_worker_module_and_parser_agree():
    try:
        from scripts import selected_executor as executor
    except ImportError:
        raise AssertionError('the current executor must have a responsibility name') from None
    command = executor.worker_command('frozen.json', 'owned-run', finite_exec_profile='sdk-finite-copy')
    assert command[command.index('-m') + 1] == 'scripts.selected_executor'
    parsed = executor.argument_parser().parse_args(command[command.index('-m') + 2:] + ['--slot-id', 'chosen'])
    assert parsed.slot_id == 'chosen'
    assert parsed.finite_exec_profile == 'sdk-finite-copy'
