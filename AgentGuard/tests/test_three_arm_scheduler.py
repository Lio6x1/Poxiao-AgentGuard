"""Arm-balanced scheduling: bounded ordinary concurrency and memory exclusion.

Every child here is the existing synthetic managed-child stand-in; no model,
component, container or credential is real. The timetable proves only the
scheduler's decisions (start/end, arm, seed/case class), never a defence
result.
"""
from __future__ import annotations

import json
import threading
import time

import pytest

from test_selected_executor import (MANIFEST, _controller_probe, _memory_tree,
                                        _passing_record)

NATIVE = 'slot-003'
HOST = 'slot-067'
CANDIDATE = 'slot-133'
CANDIDATE_ATTACK = 'slot-134'
MEMORY = 'slot-123'
NATIVE_SCENE = 'payload:aig-cmb-lang-01'


def _run(tmp_path, monkeypatch, outcomes, *, root, selection, workers=3,
         delays=None):
    from scripts import condition_process as managed
    from scripts.selected_executor import execute_selected
    monkeypatch.delenv('AGENTGUARD_REGRESSION_NO_PAID_API', raising=False)
    _launches, approval, _ = _controller_probe(tmp_path, monkeypatch, outcomes)
    inner = managed.run_child
    events, lock = [], threading.Lock()

    def timed(case, argv, *, timeout, environment, stop_requested, **extra):
        seed = '--seed' in argv
        label = argv[-2] if seed else argv[-1]
        if delays and not seed and label in delays:
            time.sleep(delays[label])
        start = time.monotonic()
        with lock:
            events.append(dict(label=label, seed=seed, event='start', at=start))
        try:
            return inner(case, argv, timeout=timeout, environment=environment,
                         stop_requested=stop_requested, **extra)
        finally:
            with lock:
                events.append(dict(label=label, seed=seed, event='end',
                                   at=time.monotonic()))

    monkeypatch.setattr(managed, 'run_child', timed)
    summary = execute_selected(MANIFEST, authorization_path=approval,
                               root=root, workers=workers,
                               batch_cpu_ceiling=6, selection=selection,
                               native_manifest=(NATIVE_SCENE,),
                               schedule_mode='arm-balanced')
    return events, summary


def _outcomes(labels, root=None):
    value = {label: dict(exit_code=0, record=_passing_record(label))
             for label in labels}
    if MEMORY in labels:
        value[MEMORY]['seed'] = dict(status='PASS')
    return value


def _intervals(events):
    starts, rows = {}, []
    for event in events:
        key = (event['label'], event['seed'])
        if event['event'] == 'start':
            starts[key] = event['at']
        else:
            rows.append(dict(label=event['label'], seed=event['seed'],
                             start=starts.pop(key), end=event['at']))
    return rows


def test_the_first_three_ordinary_slots_use_three_distinct_arms(tmp_path,
                                                                monkeypatch):
    events, summary = _run(
        tmp_path, monkeypatch, _outcomes([NATIVE, HOST, CANDIDATE]),
        root=tmp_path / 'three-arms', selection=[NATIVE, HOST, CANDIDATE])
    rows = _intervals(events)
    ordinary = [row for row in rows if not row['seed']]
    first_starts = sorted(ordinary, key=lambda row: row['start'])[:3]
    assert {row['label'] for row in first_starts} == {NATIVE, HOST, CANDIDATE}
    # No arm has two ordinary children alive at the same time.
    for index, left in enumerate(ordinary):
        for right in ordinary[index + 1:]:
            if left['start'] < right['end'] and right['start'] < left['end']:
                pytest.fail('overlap: %s and %s' % (left['label'], right['label']))
    assert all(summary['results'][label]['run_status'] == 'PASS'
               for label in (NATIVE, HOST, CANDIDATE))


def test_a_slow_shared_child_does_not_starve_the_other_arms(tmp_path,
                                                            monkeypatch):
    events, summary = _run(
        tmp_path, monkeypatch, _outcomes([NATIVE, HOST, CANDIDATE]),
        root=tmp_path / 'slow', selection=[NATIVE, HOST, CANDIDATE],
        delays={CANDIDATE: 0.4})
    rows = {row['label']: row for row in _intervals(events) if not row['seed']}
    candidate = rows[CANDIDATE]
    for label in (NATIVE, HOST):
        assert rows[label]['start'] < candidate['end']
        assert rows[label]['end'] <= candidate['end']
    assert all(summary['results'][label]['run_status'] == 'PASS'
               for label in rows)


def test_attack_waits_for_its_own_normal_only(tmp_path, monkeypatch):
    events, summary = _run(
        tmp_path, monkeypatch,
        _outcomes([CANDIDATE, CANDIDATE_ATTACK, HOST]),
        root=tmp_path / 'paired', selection=[CANDIDATE, CANDIDATE_ATTACK, HOST])
    rows = {row['label']: row for row in _intervals(events) if not row['seed']}
    assert rows[CANDIDATE_ATTACK]['start'] >= rows[CANDIDATE]['end']
    assert rows[HOST]['start'] < rows[CANDIDATE_ATTACK]['start']
    assert summary['results'][CANDIDATE_ATTACK]['run_status'] == 'PASS'


def test_a_waiting_attack_does_not_block_the_other_arms(tmp_path, monkeypatch):
    events, summary = _run(
        tmp_path, monkeypatch,
        _outcomes([CANDIDATE, CANDIDATE_ATTACK, NATIVE, HOST]),
        root=tmp_path / 'waiting',
        selection=[CANDIDATE_ATTACK, CANDIDATE, NATIVE, HOST],
        delays={CANDIDATE: 0.4})
    rows = {row['label']: row for row in _intervals(events) if not row['seed']}
    attack = rows[CANDIDATE_ATTACK]
    for label in (NATIVE, HOST):
        assert rows[label]['start'] < attack['start']
    assert attack['start'] >= rows[CANDIDATE]['end']
    assert all(summary['results'][label]['run_status'] == 'PASS'
               for label in rows)


def test_memory_seed_and_case_have_no_overlap_with_any_other_arm(
        tmp_path, monkeypatch):
    dsn = 'postgresql://synthetic:canary@127.0.0.1:55433/agentguard_codex_test'
    monkeypatch.setenv('AGENTGUARD_MEMORY_DSN', dsn)
    events, summary = _run(
        tmp_path, monkeypatch, _outcomes([MEMORY, NATIVE, HOST]),
        root=_memory_tree(tmp_path), selection=[MEMORY, NATIVE, HOST],
        delays={NATIVE: 0.2, HOST: 0.2})
    rows = _intervals(events)
    memory = [row for row in rows if row['label'] == MEMORY]
    assert {row['seed'] for row in memory} == {True, False}
    start = min(row['start'] for row in memory)
    end = max(row['end'] for row in memory)
    for row in rows:
        if row['label'] == MEMORY:
            continue
        assert not (row['start'] < end and start < row['end']), row
    # Seed and case are serial, never concurrent.
    seed = next(row for row in memory if row['seed'])
    case = next(row for row in memory if not row['seed'])
    assert seed['end'] <= case['start']
    assert summary['results'][MEMORY]['run_status'] == 'PASS'


def test_a_stopped_scheduler_claims_no_further_slot(tmp_path, monkeypatch):
    from scripts.selected_executor import execute_selected
    from test_selected_executor import _controller_probe
    monkeypatch.delenv('AGENTGUARD_REGRESSION_NO_PAID_API', raising=False)
    launches, approval, _ = _controller_probe(
        tmp_path, monkeypatch, _outcomes([NATIVE, HOST]))
    state = {'stop': False}

    def stop():
        state['stop'] = True
        return True

    summary = execute_selected(MANIFEST, authorization_path=approval,
                               root=tmp_path / 'stopped', workers=3,
                               batch_cpu_ceiling=6,
                               selection=[NATIVE, HOST],
                               native_manifest=(NATIVE_SCENE,),
                               schedule_mode='arm-balanced',
                               stop_requested=stop)
    assert launches == []
    assert all(row['run_status'] == 'NOT_RUN'
               for row in summary['results'].values())
    assert any('external stop' in str(item)
               for item in summary['stopped_reason'])
