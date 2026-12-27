"""R7D regressions: parse emitted worker argv, preserve incomplete outcomes.

Only external worker/credential/container seams are substituted. The selected
controller and its actual argparse entry remain real; no live experiment runs.
"""
from agentguard.infrastructure.resources import resource_path
import json
import sys
import threading
import time
from types import SimpleNamespace

import pytest

from test_selected_executor import (MANIFEST, _controller_probe, _memory_tree,
                                        _passing_record)
from test_final_run import (_entry, _executor, _main_summary, _round,
                                _textual_control, _executed_control)


@pytest.mark.parametrize('profile', [None, 'sdk-finite-copy'])
def test_emitted_ordinary_seed_and_memory_argv_reach_the_real_parser(
        tmp_path, monkeypatch, profile):
    import agentguard.core.safety as safety
    from scripts import condition_process as managed
    from scripts import selected_executor as executor

    labels = ['slot-003', 'slot-067', 'slot-133', 'slot-123']
    outcomes = {label: dict(exit_code=0, record=_passing_record(label))
                for label in labels}
    outcomes['slot-123']['seed'] = dict(status='PASS')
    launches, approval, _ = _controller_probe(tmp_path, monkeypatch, outcomes)
    config = json.loads(approval.read_text(encoding='utf-8'))
    config['native_manifest_scenes'] = ['payload:aig-cmb-lang-01']
    if profile is not None:
        config['finite_exec_profile'] = profile
    approval.write_text(json.dumps(config), encoding='utf-8')
    root = _memory_tree(tmp_path)
    run_root = resource_path(root, 'worker-runs')
    monkeypatch.setenv('AGENTGUARD_MEMORY_DSN',
                       'postgresql://synthetic:canary@127.0.0.1:55433/agentguard_codex_test')
    monkeypatch.delenv('AGENTGUARD_REGRESSION_NO_PAID_API', raising=False)
    monkeypatch.setattr(safety, 'capture_capacity', lambda *a, **k:
                        SimpleNamespace(free_memory_bytes=8 * 1024 ** 3,
                                        free_disk_bytes=8 * 1024 ** 3))
    inner = managed.run_child
    parsed = []
    parse_lock = threading.Lock()
    deadline = time.time() + 3600

    def worker(manifest, label, **kwargs):
        parsed.append(dict(seed=False, label=label, manifest=manifest, **kwargs))

    def seed(manifest, label, **kwargs):
        parsed.append(dict(seed=True, label=label, manifest=manifest, **kwargs))

    monkeypatch.setattr(executor, 'worker_slot', worker)
    monkeypatch.setattr(executor, 'seed_slot', seed)

    def parse_then_fake(case, argv, **kwargs):
        # Use the *actual* CLI parser. Serialise sys.argv substitution only;
        # scheduling and the three external-child seams stay as configured.
        offset = argv.index('scripts.selected_executor') + 1
        with parse_lock, monkeypatch.context() as local:
            local.setattr(sys, 'argv', ['selected-executor', *argv[offset:]])
            before = len(parsed)
            executor.main()
            assert len(parsed) == before + 1
            call = parsed[-1]
            assert call['label'] == case.name
            assert call['seed'] == ('--seed' in argv)
            assert call['deadline_epoch'] == deadline
            assert str(call['run_root']) == str(run_root)
            if not call['seed']:
                assert call['finite_exec_profile'] == profile
                assert call['native_manifest'] == ('payload:aig-cmb-lang-01',)
        return inner(case, argv, **kwargs)

    monkeypatch.setattr(managed, 'run_child', parse_then_fake)
    summary = executor.execute_selected(
        MANIFEST,
        authorization_path=approval, root=root, workers=3, batch_cpu_ceiling=6,
        selection=labels, run_root=run_root,
        native_manifest=('payload:aig-cmb-lang-01',),
        finite_exec_profile=profile, deadline_epoch=deadline,
        schedule_mode='arm-balanced')
    assert summary['stopped_reason'] == []
    assert {(c['label'], c['seed']) for c in parsed} == {
        ('slot-003', False), ('slot-067', False), ('slot-133', False),
        ('slot-123', True), ('slot-123', False)}
    assert len(launches) == 5


@pytest.mark.parametrize('incomplete', [
    {'stopped_reason': ['fatal worker failure; no retry']},
    {'partial': True},
    {'blocked': 'credential entry unavailable', 'dispatched': 0},
])
def test_returned_controller_with_incomplete_work_is_not_completed(
        tmp_path, monkeypatch, incomplete):
    final = _entry()
    result = _round(tmp_path, monkeypatch, final,
                    executor=_executor([], summary=_main_summary(**incomplete)),
                    name='incomplete-controller')
    summary = result['summary']
    assert summary['status'] in ('UNKNOWN', 'BLOCKED')
    assert summary['main']['status'] != 'COMPLETED'
    saved = json.loads((result['run'] / 'run-summary.json').read_text(encoding='utf-8'))
    assert saved['status'] == summary['status']
    assert saved['window']['main_started'] is True
    monkeypatch.setattr(final, 'execute_operation', lambda **k: summary)
    assert final.main(['--execute', '--operation', 'unused.json',
                       '--authorization', 'unused-approval.json']) != 0


def test_unclosed_independent_control_cannot_make_the_round_completed(
        tmp_path, monkeypatch):
    final = _entry()
    result = _round(tmp_path, monkeypatch, final, control_results={
        'E-H-N': _textual_control('E-H-N', 'host-only'),
        'E-G-N': _executed_control('E-G-N', 'candidate')})
    # An inconclusive control does not suppress independently useful main work,
    # but its lack of execution evidence cannot become whole-round completion.
    assert len(result['executor_calls']) == 1
    assert result['summary']['status'] == 'UNKNOWN'


def test_boolean_stop_does_not_claim_a_measured_memory_shortage():
    from agentguard.core.model_process import OwnedProcess
    process = object.__new__(OwnedProcess)
    process._stop = SimpleNamespace(wait=lambda timeout: False)
    process._started = time.monotonic()
    process.limits = SimpleNamespace(lifetime_seconds=300)
    process.active_count = lambda: 1
    process._stop_requested = lambda: True
    process.failure = None
    closed = []
    process.close = lambda: closed.append(True)
    process._watch()
    assert process.failure == 'stop requested'
    assert closed == [True]
