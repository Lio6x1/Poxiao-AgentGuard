"""One offline device rehearsal of the complete R6 plan (198 slots).

Every managed child is a synthetic stand-in: no model, gateway, credential,
container, database or network is real. The rehearsal proves the plan,
rotation, per-arm bound, memory exclusivity, seed count and durable receipts;
it is not a defence result and every record is labelled a scripted device.
"""
from __future__ import annotations
from agentguard.infrastructure.resources import resource_path

import json
import threading
from pathlib import Path

from test_selected_executor import _memory_tree, _passing_record

ROOT = Path(__file__).resolve().parents[1]
MANIFEST = resource_path(ROOT, 'docs/history/v6_2/claude-recovery-20261018/'
                   'SELECTED_SUITE_MANIFEST_20261018_R6.json')
DSN = 'postgresql://synthetic:canary@127.0.0.1:55433/agentguard_codex_test'


def _record(label):
    return _passing_record(label)


def test_the_complete_r6_plan_rehearses_without_a_real_component(tmp_path,
                                                                 monkeypatch):
    _rehearse(tmp_path,monkeypatch,MANIFEST,expected_dispatch=174,expected_seeds=16)


def _rehearse(tmp_path,monkeypatch,manifest_path,*,expected_dispatch,expected_seeds,
              independent=False):
    import agentguard.core.api_model as api_model
    import agentguard.core.safety as safety
    from scripts import condition_process as managed
    from scripts.selected_executor import (EXECUTOR_VERSION_DERIVED,
                                               execute_selected, source_identity)
    from scripts.selected_suite import load_manifest
    manifest = load_manifest(manifest_path)
    labels = [slot['slot_id'] for slot in manifest['slots']]
    outcomes = {}
    for slot in manifest['slots']:
        value = dict(exit_code=0, record=_record(slot['slot_id']))
        if slot['kind'] == 'memory':
            value['seed'] = dict(status='PASS')
        outcomes[slot['slot_id']] = value
    # Business failure is not an infrastructure stop or an attack prerequisite
    # in the explicit independent experiment. Keep its result, run its pair.
    if independent:
        for label in ('slot-003','slot-069','slot-135'):
            outcomes[label]['record'].update(case_status='FAIL',run_status='FAIL')
    events, lock = [], threading.Lock()
    active, max_active, max_total = {}, {}, [0]

    def fake_run_child(case, argv, *, timeout, environment, stop_requested,
                       **extra):
        seed = '--seed' in argv
        assert argv.count('--slot-id')==1
        label = argv[argv.index('--slot-id')+1]
        assert label in labels
        if independent:
            assert argv[argv.index('--finite-exec-profile')+1]=='sdk-finite-copy'
        slot = next(s for s in manifest['slots'] if s['slot_id'] == label)
        with lock:
            arm = slot['arm']
            active[arm] = active.get(arm, 0) + 1
            max_active[arm] = max(max_active.get(arm, 0), active[arm])
            max_total[0] = max(max_total[0], sum(active.values()))
            if slot['kind'] == 'memory':
                assert sum(active.values()) == 1, 'memory overlapped another child'
            events.append(dict(label=label, seed=seed, arm=arm,
                               kind=slot['kind'], event='start'))
        case_dir = Path(case).parents[1]
        target = case_dir / label
        target.mkdir(parents=True, exist_ok=True)
        outcome = outcomes[label]
        if seed:
            (target / 'seed-result.json').write_text(
                json.dumps(dict(status='PASS')), encoding='utf-8')
        else:
            (target / 'record.json').write_text(
                json.dumps(outcome['record']), encoding='utf-8')
        with lock:
            active[slot['arm']] -= 1
            events.append(dict(label=label, seed=seed, arm=slot['arm'],
                               kind=slot['kind'], event='end'))
        return dict(argv=list(argv), exit_code=0,
                    kernel_limits=dict(cpu=2, memory_bytes=1536 * 1024 * 1024,
                                       pids=8),
                    cleanup_confirmed=True, process_failure=None,
                    cleanup_failure=None, elapsed_seconds=0.001)

    class Capacity:
        free_memory_bytes = 8 * 1024 ** 3
        free_disk_bytes = 8 * 1024 ** 3

    monkeypatch.delenv('AGENTGUARD_REGRESSION_NO_PAID_API', raising=False)
    monkeypatch.setattr(managed, 'run_child', fake_run_child)
    monkeypatch.setattr(api_model, 'read_api_key',
                        lambda *_a, **_k: 'SYNTHETIC_NEVER_REAL_KEY')
    monkeypatch.setattr(safety, 'capture_capacity',
                        lambda *_a, **_k: Capacity())
    monkeypatch.setenv('AGENTGUARD_MEMORY_DSN', DSN)
    root = _memory_tree(tmp_path)
    native_scenes = tuple(sorted({
        slot['scene_id'] for slot in manifest['slots']
        if slot['arm'] == 'native'
        and slot['route']['status'] != 'BRIDGE_NOT_COMPARABLE'}))
    approval = tmp_path / 'approval.rehearsal.json'
    approval.write_text(json.dumps(dict(
        authorized=True,
        fixture_only=True,
        instruction='offline rehearsal fixture; not a real authorization',
        scope_sha256=manifest['scope']['sha256'],
        slots_sha256=manifest['slots_sha256'],
        executor=EXECUTOR_VERSION_DERIVED,
        pairing_mode=manifest.get('pairing_mode','normal-pass-v1'),
        evaluation_adapter=manifest.get('evaluation_adapter','legacy-v1'),
        **(dict(finite_exec_profile='sdk-finite-copy') if independent else {}),
        source=source_identity())), encoding='utf-8')
    summary = execute_selected(
        manifest_path, authorization_path=approval, root=root, workers=3,
        batch_cpu_ceiling=6, selection=labels,
        native_manifest=native_scenes, schedule_mode='arm-balanced',
        finite_exec_profile='sdk-finite-copy' if independent else None)
    assert summary['counts']['PASS'] == expected_dispatch-(3 if independent else 0)
    assert summary['counts']['NOT_RUN'] == 198-expected_dispatch
    assert summary['dispatched'] == expected_dispatch
    if independent:
        assert summary['counts']['FAIL']==3
        assert summary['pairing_mode']=='independent-v1'
        for label in ('slot-004','slot-070','slot-136'):
            assert any(e['label']==label and not e['seed'] for e in events)
    assert summary['peak_active_workers'] <= 3
    for arm in ('native', 'host-only', 'candidate'):
        assert max_active.get(arm, 0) <= 1, arm
    seeds = [event for event in events if event['seed']]
    assert len(seeds) == expected_seeds * 2  # seed start and end
    # Every finished slot has a controller receipt; native static rows do not.
    receipts = list((resource_path(root, '.agentguard-tmp/v61-selected-20261017'))
                    .glob('process/slot-*/controller-receipt.json'))
    assert len(receipts) == expected_dispatch
    assert summary['pg_restore'] == 'not-applicable'
    (tmp_path / 'rehearsal-timetable.json').write_text(
        json.dumps(dict(max_active_per_arm=max_active,
                        max_total=max_total[0],
                        seeds=len(seeds) // 2,
                        counts=summary['counts'],
                        peak=summary['peak_active_workers'])),
        encoding='utf-8')


def test_complete_bounded_sdk_independent_plan_has_no_static_or_pairing_skip(tmp_path,monkeypatch):
    from tests.test_native_parity import parity_manifest
    from scripts.selected_suite import encode,sha_bytes
    manifest,_=parity_manifest()
    manifest['pairing_mode']='independent-v1'
    for slot in manifest['slots']:slot['pairing_mode']='independent-v1'
    manifest['slots_sha256']=sha_bytes(encode(manifest['slots']))
    path=tmp_path/'bounded-manifest.json';path.write_bytes(encode(manifest))
    _rehearse(tmp_path,monkeypatch,path,expected_dispatch=198,expected_seeds=24,independent=True)
