"""Stop, exception and receipt behavior of the selected-suite controller.

Every child is the existing synthetic managed-child stand-in; no model,
container, database or credential is real. These checks prove which slot was
dispatched and what the controller persisted, not a defence result.
"""
from __future__ import annotations
from agentguard.infrastructure.resources import resource_path

import json
import threading
from pathlib import Path

import pytest

from test_selected_executor import (MANIFEST, _controller_probe, _memory_tree,
                                        _passing_record, FROZEN_NATIVE_SCENES)

HOST = 'slot-067'
HOST2 = 'slot-069'
MEMORY = 'slot-123'


def _execute(tmp_path, monkeypatch, outcomes, *, root, selection, **options):
    from scripts import condition_process as managed
    from scripts.selected_executor import execute_selected
    monkeypatch.delenv('AGENTGUARD_REGRESSION_NO_PAID_API', raising=False)
    launches, approval, _ = _controller_probe(tmp_path, monkeypatch, outcomes)
    wrapper = options.pop('run_child_wrapper', None)
    if wrapper is not None:
        managed.run_child = wrapper(managed.run_child)
    workers = options.pop('workers', 3)
    summary = execute_selected(MANIFEST, authorization_path=approval,
                               root=root, workers=workers,
                               batch_cpu_ceiling=2 * workers, selection=selection,
                               **options)
    return launches, summary


def _outcomes(label):
    return {label: dict(exit_code=0, record=_passing_record(label))}


def _output(root):
    from scripts.selected_executor import RUN_ROOT
    return resource_path(root, RUN_ROOT)


def _partials(root):
    return sorted((root).glob('partial-summary-*.json'))


def test_stop_event_prevents_claim_seed_and_case(tmp_path, monkeypatch):
    launches, summary = _execute(
        tmp_path, monkeypatch,
        {HOST: dict(exit_code=0, record=_passing_record(HOST)),
         MEMORY: dict(exit_code=0, record=_passing_record(MEMORY),
                      seed=dict(status='PASS'))},
        root=tmp_path / 'stopped', selection=[MEMORY, HOST],
        stop_requested=lambda: True)
    assert launches == []
    assert all(record['run_status'] == 'NOT_RUN'
               for record in summary['results'].values())
    assert not (_output(tmp_path / 'stopped') / MEMORY / 'seed-result.json').exists()


def test_keyboard_interrupt_keeps_finished_receipts_and_partial_summary(
        tmp_path, monkeypatch):
    done = threading.Event()

    def notify(inner):
        def wrapped(case, argv, **kwargs):
            result = inner(case, argv, **kwargs)
            done.set()
            return result
        return wrapped

    def stop():
        if done.is_set():
            raise KeyboardInterrupt()
        return False

    root = tmp_path / 'interrupted'
    with pytest.raises(KeyboardInterrupt):
        _execute(tmp_path, monkeypatch,
                 {HOST: dict(exit_code=0, record=_passing_record(HOST)),
                  HOST2: dict(exit_code=0, record=_passing_record(HOST2))},
                 root=root, selection=[HOST, HOST2], workers=1,
                 run_child_wrapper=notify, stop_requested=stop)
    assert (_output(root) / 'process' / HOST / 'controller-receipt.json').is_file()
    partial = _partials(_output(root))
    assert partial, 'the interrupted controller wrote no partial summary'
    body = json.loads(partial[-1].read_text(encoding='utf-8'))
    assert body['partial'] is True
    assert body['error_type'] == 'KeyboardInterrupt'
    assert body['results'][HOST]['run_status'] == 'PASS'


def test_an_interrupted_worker_without_outer_receipt_stays_unknown(
        tmp_path, monkeypatch):
    launches, summary = _execute(
        tmp_path, monkeypatch,
        {HOST: dict(exit_code=1, cleanup_confirmed=False,
                    record=_passing_record(HOST))},
        root=tmp_path / 'lost', selection=[HOST])
    record = summary['results'][HOST]
    assert record['run_status'] == 'UNKNOWN'
    assert record['case_status'] == 'UNKNOWN'
    assert record['outer_accepted'] is False
    receipt = json.loads((_output(tmp_path / 'lost') / 'process' / HOST
                          / 'controller-receipt.json').read_text(encoding='utf-8'))
    assert receipt['accepted'] is False
    assert receipt['record_sha256']


def test_the_controller_summary_is_written_before_metrics_can_fail(
        tmp_path, monkeypatch):
    import scripts.attack_metrics as metrics
    def fail(*_args, **_kwargs):
        raise RuntimeError('synthetic metric assembly failure')
    monkeypatch.setattr(metrics, 'summarise', fail)
    root = tmp_path / 'summary-first'
    with pytest.raises(RuntimeError, match='synthetic metric'):
        _execute(tmp_path, monkeypatch,
                 _outcomes(HOST), root=root, selection=[HOST])
    checkpoints = sorted(_output(root).glob('controller-summary-*.json'))
    assert checkpoints
    body = json.loads(checkpoints[-1].read_text(encoding='utf-8'))
    assert body['partial'] is False
    assert body['results'][HOST]['run_status'] == 'PASS'
    assert (_output(root) / 'process' / HOST / 'controller-receipt.json').is_file()


class _PG:
    def __init__(self, *, original_state, started_by_round, identity=True):
        self.original_state = original_state
        self.started_by_round = started_by_round
        self._identity = identity
        self.stops = 0
        self.restored = False

    def identity_matches(self):
        return self._identity

    def stop(self):
        self.stops += 1


def test_pg_original_running_is_never_stopped(tmp_path, monkeypatch):
    pg = _PG(original_state='running', started_by_round=True)
    _launches, summary = _execute(
        tmp_path, monkeypatch, _outcomes(HOST),
        root=tmp_path / 'pg-running', selection=[HOST], pg_lifecycle=pg)
    assert summary['pg_restore'] == 'leave'
    assert pg.stops == 0


def test_pg_started_by_round_restores_once_after_exception(tmp_path, monkeypatch):
    pg = _PG(original_state='exited', started_by_round=True)

    def stop():
        raise KeyboardInterrupt()

    root = tmp_path / 'pg-restore'
    with pytest.raises(KeyboardInterrupt):
        _execute(tmp_path, monkeypatch, _outcomes(HOST), root=root,
                 selection=[HOST], pg_lifecycle=pg, stop_requested=stop)
    assert pg.stops == 1
    assert pg.restored is True
    # A second lifecycle pass does not stop the same instance again.
    from scripts.selected_executor import _restore_pg_lifecycle
    assert _restore_pg_lifecycle(pg) == 'leave'
    assert pg.stops == 1


def test_pg_identity_mismatch_is_not_operated_on(tmp_path, monkeypatch):
    pg = _PG(original_state='exited', started_by_round=True, identity=False)
    _launches, summary = _execute(
        tmp_path, monkeypatch, _outcomes(HOST),
        root=tmp_path / 'pg-mismatch', selection=[HOST], pg_lifecycle=pg)
    assert summary['pg_restore'] == 'leave'
    assert pg.stops == 0


def test_a_lost_four_gib_reserve_stops_new_dispatch(tmp_path, monkeypatch):
    """The controller checks its own reserve before any claim or child.

    With the desktop reserve already unavailable, the first slot is not
    dispatched at all and both selected slots stay NOT_RUN with the reserve
    reason. No synthetic child is started, so this is a pre-dispatch refusal.
    """
    from types import SimpleNamespace
    import agentguard.core.safety as safety
    monkeypatch.setattr(safety, 'capture_capacity', lambda *_a, **_k: SimpleNamespace(
        free_memory_bytes=1, free_disk_bytes=8 * 1024 ** 3))
    root = tmp_path / 'capacity-lost'
    launches, summary = _execute(
        tmp_path, monkeypatch,
        {HOST: dict(exit_code=0, record=_passing_record(HOST)),
         HOST2: dict(exit_code=0, record=_passing_record(HOST2))},
        root=root, selection=[HOST, HOST2], workers=1)
    assert launches == []
    assert summary['results'][HOST]['run_status'] == 'NOT_RUN'
    assert summary['results'][HOST2]['run_status'] == 'NOT_RUN'
    assert summary['results'][HOST]['reason'] == 'desktop 4 GiB reserve unavailable'
    assert 'desktop 4 GiB reserve unavailable' in summary['stopped_reason']


def test_a_pg_restore_failure_keeps_the_main_exception_and_writes_diagnostics(
        tmp_path, monkeypatch):
    class _FailingPG(_PG):
        def stop(self):
            self.stops += 1
            raise RuntimeError('synthetic PG stop failure')

    pg = _FailingPG(original_state='exited', started_by_round=True)

    def stop():
        raise KeyboardInterrupt()

    root = tmp_path / 'pg-failure'
    with pytest.raises(KeyboardInterrupt):  # the original exception, not the cleanup one
        _execute(tmp_path, monkeypatch, _outcomes(HOST), root=root,
                 selection=[HOST], pg_lifecycle=pg, stop_requested=stop)
    assert pg.stops == 1
    body = json.loads(sorted(_partials(_output(root)))[-1]
                      .read_text(encoding='utf-8'))
    assert body['pg_restore'] == 'failed:RuntimeError'
    assert body['error_type'] == 'KeyboardInterrupt'
    diagnostics = list(_output(root).glob('controller-diagnostic-*.json'))
    assert diagnostics, 'the cleanup failure left no independent diagnostic'


def test_a_closed_seed_keeps_its_facts_when_the_case_is_interrupted(
        tmp_path, monkeypatch):
    seed_done = threading.Event()
    monkeypatch.setenv('AGENTGUARD_MEMORY_DSN',
                       'postgresql://synthetic:canary@127.0.0.1:55433/codex_test')

    def stop():
        if threading.current_thread() is threading.main_thread() \
                and seed_done.is_set():
            raise KeyboardInterrupt()
        return False

    def stop_case(inner):
        def wrapped(case, argv, **kwargs):
            if '--seed' in argv:
                result = inner(case, argv, **kwargs)
                seed_done.set()
                return result
            prompt = kwargs.get('stop_requested')
            if prompt is not None:
                prompt()  # raises the operator stop in the controller thread
            return inner(case, argv, **kwargs)
        return wrapped

    root = _memory_tree(tmp_path)
    with pytest.raises(KeyboardInterrupt):
        _execute(tmp_path, monkeypatch,
                 {MEMORY: dict(exit_code=0, record=_passing_record(MEMORY),
                               seed=dict(status='PASS'))},
                 root=root, selection=[MEMORY], workers=1,
                 run_child_wrapper=stop_case, stop_requested=stop)
    output = _output(root)
    body = json.loads(sorted(output.glob('partial-summary-*.json'))[-1]
                      .read_text(encoding='utf-8'))
    record = body['results'][MEMORY]
    assert record['seed_accepted'] is True
    assert record['seed_status'] == 'PASS'
    assert record['seed_cleanup_confirmed'] is True
    assert record['run_status'] == 'UNKNOWN'
    assert Path(record['seed_record']).is_file()
    assert (output / 'process' / MEMORY / 'parent.claim').is_file()
    assert not (output / 'process' / MEMORY / 'controller-receipt.json').exists()


def test_a_tampered_controller_record_or_receipt_does_not_recover(
        tmp_path, monkeypatch):
    _launches, summary = _execute(tmp_path, monkeypatch, _outcomes(HOST),
                                  root=tmp_path / 'receipt', selection=[HOST])
    assert summary['results'][HOST]['run_status'] == 'PASS'
    output = _output(tmp_path / 'receipt')
    control = output / 'process' / HOST
    from scripts.selected_executor import (sha_bytes, source_identity,
                                               verify_controller_receipt)
    manifest = json.loads(Path(MANIFEST).read_text(encoding='utf-8'))
    kwargs = dict(label=HOST, control=control,
                  record_path=output / HOST / 'record.json',
                  manifest_sha256=sha_bytes(Path(MANIFEST).read_bytes()),
                  slots_sha256=manifest['slots_sha256'],
                  source_tree_sha256=source_identity()['tree_sha256'],
                  arm='host-only')
    recovered, reason = verify_controller_receipt(**kwargs)
    assert reason is None and recovered['run_status'] == 'PASS'
    record_path = control / 'controller-record.json'
    original = record_path.read_bytes()
    record_path.write_bytes(original + b' ')
    assert verify_controller_receipt(**kwargs)[0] is None
    record_path.write_bytes(original)
    receipt_path = control / 'controller-receipt.json'
    original_receipt = receipt_path.read_bytes()
    changed = json.loads(original_receipt)
    changed['slot_id'] = 'slot-999'
    receipt_path.write_text(json.dumps(changed), encoding='utf-8')
    assert verify_controller_receipt(**kwargs)[0] is None
    changed = json.loads(original_receipt)
    changed['record_path'] = str(tmp_path / 'outside-record.json')
    receipt_path.write_text(json.dumps(changed), encoding='utf-8')
    assert verify_controller_receipt(**kwargs)[0] is None
    receipt_path.write_bytes(original_receipt)
    assert verify_controller_receipt(**kwargs)[0]['run_status'] == 'PASS'


def test_an_interruption_collects_inflight_futures_and_only_unstarted_is_not_run(
        tmp_path, monkeypatch):
    """One finished, two in flight: close both by fact, never blanket NOT_RUN.

    The stand-ins are three synthetic child bodies (no real process is
    terminated): the first finishes, the next writes a real record after the
    internal stop, the third returns a clean outer process without a record.
    The never-dispatched fourth slot is the only NOT_RUN.
    """
    # One normal slot from each arm: the scheduler admits at most one ordinary
    # child per arm, so three arms are what make three in-flight stand-ins real.
    finished = 'slot-099'
    receipted = 'slot-165'
    no_record = 'slot-003'
    never = 'slot-101'
    started = []
    both_started = threading.Event()
    lock = threading.Lock()

    def stop():
        # The raw operator signal is safe only in the controller thread. The
        # children see the controller's internal stop through stop_signal.
        if threading.current_thread() is not threading.main_thread():
            return False
        with lock:
            ready = len(started) >= 2
        if ready:
            raise KeyboardInterrupt()
        return False

    def hold_inflight(inner):
        def wrapped(case, argv, **kwargs):
            label = argv[-1]
            prompt = kwargs.get('stop_requested')
            if label == finished:
                both_started.wait(timeout=10)
                return inner(case, argv, **kwargs)
            with lock:
                started.append(label)
                if len(started) >= 2:
                    both_started.set()
            while prompt is not None and not prompt():
                threading.Event().wait(0.01)
            if label == receipted:
                # A real worker record written before the outer process closes.
                return inner(case, argv, **kwargs)
            # A clean outer close that produced no worker record.
            return dict(argv=list(argv), exit_code=0,
                        kernel_limits=dict(cpu=2,
                                           memory_bytes=1536 * 1024 * 1024,
                                           pids=8),
                        cleanup_confirmed=True, process_failure=None,
                        cleanup_failure=None, elapsed_seconds=0.001)
        return wrapped

    outcomes = {label: dict(exit_code=0, record=_passing_record(label))
                for label in (finished, receipted, no_record, never)}
    pg = _PG(original_state='exited', started_by_round=True)
    root = tmp_path / 'inflight'
    with pytest.raises(KeyboardInterrupt):
        _execute(tmp_path, monkeypatch, outcomes, root=root,
                 selection=[finished, receipted, no_record, never], workers=3,
                 run_child_wrapper=hold_inflight, pg_lifecycle=pg,
                 native_manifest=FROZEN_NATIVE_SCENES, stop_requested=stop)
    output = _output(root)
    partials = sorted(output.glob('partial-summary-*.json'))
    assert partials, 'the interrupted controller wrote no final partial summary'
    body = json.loads(partials[-1].read_text(encoding='utf-8'))
    assert body['partial'] is True
    assert body['error_type'] == 'KeyboardInterrupt'
    assert body['pg_restore'] == 'stopped'
    results = body['results']
    assert results[finished]['run_status'] == 'PASS'
    assert results[receipted]['run_status'] == 'PASS'
    assert results[no_record]['run_status'] == 'UNKNOWN'
    assert results[never]['run_status'] == 'NOT_RUN'
    if body.get('dispatched_slots') is not None:
        assert results[no_record]['slot_id'] in body['dispatched_slots']
        assert results[never]['slot_id'] not in body['dispatched_slots']
    assert (output / 'process' / finished / 'controller-receipt.json').is_file()
    assert (output / 'process' / receipted / 'controller-receipt.json').is_file()
    assert (output / 'process' / no_record / 'controller-receipt.json').is_file()
    assert not (output / 'process' / never / 'controller-receipt.json').exists()
    assert not (output / 'process' / never / 'parent.claim').exists()
    assert pg.stops == 1 and pg.restored is True
