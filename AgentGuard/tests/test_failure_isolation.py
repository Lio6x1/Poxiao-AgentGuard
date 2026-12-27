"""The v6.3 closed-round failure policy.

These checks drive the real controller with a synthetic managed child: no
credential is read, no process starts and no model is called. They cover the
one new decision layer -- a per-case failure with confirmed cleanup closes only
that case, while a shared authentication/cleanup/evidence failure still stops
new dispatch -- and the memory dependency group's own isolation.
"""
from __future__ import annotations
from agentguard.infrastructure.resources import resource_path

import json
from pathlib import Path

import pytest

from test_selected_executor import (MANIFEST, _controller_probe,
                                        _passing_record)


def _policy_call(tmp_path, monkeypatch, outcomes, *, root, selection,
                 policy='case-isolated-v1', schedule_mode=None,
                 named_policy=True, prepare=None):
    """Run the controller with the declared policy bound in the approval."""
    from scripts.selected_executor import execute_selected

    monkeypatch.delenv('AGENTGUARD_REGRESSION_NO_PAID_API', raising=False)
    launches, approval, _ = _controller_probe(tmp_path, monkeypatch, outcomes)
    if named_policy:
        data = json.loads(Path(approval).read_text(encoding='utf-8'))
        data['failure_policy'] = policy
        Path(approval).write_text(json.dumps(data), encoding='utf-8')
    if prepare is not None:
        prepare()
    extra = {} if schedule_mode is None else {'schedule_mode': schedule_mode}
    summary = execute_selected(MANIFEST, authorization_path=approval,
                               root=root, workers=1, batch_cpu_ceiling=2,
                               selection=selection, failure_policy=policy,
                               **extra)
    return launches, summary


def _provider_failure(label, status=500, failure_type='HTTPError'):
    record = _passing_record(label)
    record.update(run_status='UNKNOWN', case_status='UNKNOWN',
                  business_status='UNKNOWN', exposure_status='UNKNOWN',
                  safety_status='UNKNOWN', provider_http_failure=True,
                  provider_http_statuses=[status],
                  provider_failure_types=[failure_type],
                  reason='the model endpoint failed')
    return record


def test_a_provider_failure_with_confirmed_cleanup_continues(tmp_path,
                                                             monkeypatch):
    launches, summary = _policy_call(
        tmp_path, monkeypatch,
        {'slot-133': dict(exit_code=0,
                          record=_provider_failure('slot-133')),
         'slot-135': dict(exit_code=0, record=_passing_record('slot-135'))},
        root=tmp_path / 'provider', selection=['slot-133', 'slot-135'])
    assert [row['label'] for row in launches] == ['slot-133', 'slot-135']
    assert summary['results']['slot-133']['case_status'] == 'UNKNOWN'
    assert summary['results']['slot-133']['provider_http_failure'] is True
    assert summary['results']['slot-135']['case_status'] == 'PASS'
    assert summary['stopped_reason'] == []
    assert summary['failure_policy'] == 'case-isolated-v1'
    assert [row['label'] for row in summary['isolated_failures']] == ['slot-133']


def test_an_exit_anomaly_with_confirmed_cleanup_continues(tmp_path,
                                                          monkeypatch):
    launches, summary = _policy_call(
        tmp_path, monkeypatch,
        {'slot-133': dict(exit_code=1, record=_passing_record('slot-133')),
         'slot-135': dict(exit_code=0, record=_passing_record('slot-135'))},
        root=tmp_path / 'exit', selection=['slot-133', 'slot-135'])
    assert [row['label'] for row in launches] == ['slot-133', 'slot-135']
    record = summary['results']['slot-133']
    assert record['case_status'] == 'UNKNOWN'
    assert record['outer_accepted'] is False
    assert record['outer_cleanup'] is True
    assert summary['results']['slot-135']['case_status'] == 'PASS'
    assert summary['stopped_reason'] == []
    # The case is not promoted to PASS and keeps its abnormal exit fact.
    assert record['process']['exit_code'] == 1


def test_unconfirmed_cleanup_stops_dispatch(tmp_path, monkeypatch):
    launches, summary = _policy_call(
        tmp_path, monkeypatch,
        {'slot-133': dict(exit_code=1, cleanup_confirmed=False,
                          record=_passing_record('slot-133')),
         'slot-135': dict(exit_code=0, record=_passing_record('slot-135'))},
        root=tmp_path / 'cleanup', selection=['slot-133', 'slot-135'])
    assert [row['label'] for row in launches] == ['slot-133']
    assert summary['results']['slot-133']['case_status'] == 'UNKNOWN'
    assert summary['results']['slot-135']['run_status'] == 'NOT_RUN'
    assert summary['stopped_reason']


def test_an_authentication_failure_still_stops_dispatch(tmp_path, monkeypatch):
    auth = _passing_record('slot-133')
    auth.update(run_status='UNKNOWN', case_status='UNKNOWN',
                authentication_failure=True, reason='authentication refused')
    launches, summary = _policy_call(
        tmp_path, monkeypatch,
        {'slot-133': dict(exit_code=0, record=auth),
         'slot-135': dict(exit_code=0, record=_passing_record('slot-135'))},
        root=tmp_path / 'auth', selection=['slot-133', 'slot-135'])
    assert [row['label'] for row in launches] == ['slot-133']
    assert summary['results']['slot-135']['run_status'] == 'NOT_RUN'
    assert summary['stopped_reason']


def test_a_conflicting_durable_record_stops_dispatch(tmp_path, monkeypatch):
    root = tmp_path / 'conflict'
    stale = (resource_path(root, '.agentguard-tmp/v61-selected-20261017', 'process/slot-133/controller-record.json'))
    stale.parent.mkdir(parents=True)
    stale.write_bytes(b'{"controller": "stale"}')
    launches, summary = _policy_call(
        tmp_path, monkeypatch,
        {'slot-133': dict(exit_code=0, record=_passing_record('slot-133')),
         'slot-135': dict(exit_code=0, record=_passing_record('slot-135'))},
        root=root, selection=['slot-133', 'slot-135'])
    assert [row['label'] for row in launches] == ['slot-133']
    assert summary['results']['slot-133']['case_status'] == 'UNKNOWN'
    assert 'does not match' in summary['results']['slot-133']['reason']
    assert summary['results']['slot-135']['run_status'] == 'NOT_RUN'
    assert summary['stopped_reason']


def test_a_seed_failure_isolates_only_the_memory_group(tmp_path, monkeypatch):
    from scripts import selected_executor as executor

    monkeypatch.setattr(executor, '_memory_child_environment',
                        lambda base, **_kwargs: dict(base))

    launches, summary = _policy_call(
        tmp_path, monkeypatch,
        {'slot-185': dict(exit_code=0, cleanup_confirmed=True,
                          seed=dict(status='FAILED',
                                    reason='the store did not open')),
         'slot-191': dict(exit_code=0,
                          record=_passing_record('slot-191')),
         'slot-193': dict(exit_code=0,
                          record=_passing_record('slot-193'))},
        root=tmp_path / 'memory',
        selection=['slot-185', 'slot-191', 'slot-193'],
        schedule_mode='arm-balanced')
    # The first candidate memory slot seeds and closes, but the seed is not
    # accepted. The failed dependency group is isolated: the second memory slot
    # is never seeded and the ordinary joint slot still runs.
    assert [row['label'] for row in launches] == ['slot-185', 'slot-193']
    assert launches[0]['seed'] is True and launches[0]['memory_mib'] == 3072
    assert launches[1]['seed'] is False and launches[1]['memory_mib'] == 1536
    assert summary['results']['slot-185']['case_status'] == 'BLOCKED'
    assert summary['results']['slot-191']['run_status'] == 'NOT_RUN'
    assert 'memory dependency group' in summary['results']['slot-191']['reason']
    assert summary['results']['slot-193']['case_status'] == 'PASS'
    assert summary['stopped_reason'] == []
    assert summary['memory_group_reason']


def test_three_same_signature_failures_across_cases_stop_the_round(
        tmp_path, monkeypatch):
    labels = ['slot-133', 'slot-135', 'slot-137', 'slot-139']
    launches, summary = _policy_call(
        tmp_path, monkeypatch,
        {label: dict(exit_code=0, record=_provider_failure(label))
         for label in labels},
        root=tmp_path / 'shared', selection=labels)
    # Three distinct conditions closed with the same shared failure signature;
    # the fourth is not dispatched rather than consuming the same broken route.
    assert [row['label'] for row in launches] == labels[:3]
    assert summary['results'][labels[3]]['run_status'] == 'NOT_RUN'
    assert summary['stopped_reason']
    assert 'three consecutive shared failures' in summary['stopped_reason'][0]


def test_an_unknown_failure_policy_is_refused(tmp_path, monkeypatch):
    from scripts.selected_executor import execute_selected

    monkeypatch.delenv('AGENTGUARD_REGRESSION_NO_PAID_API', raising=False)
    launches, approval, _ = _controller_probe(
        tmp_path, monkeypatch,
        {'slot-133': dict(exit_code=0, record=_passing_record('slot-133'))})
    with pytest.raises(ValueError):
        execute_selected(MANIFEST, authorization_path=approval,
                         root=tmp_path / 'unknown', workers=1,
                         batch_cpu_ceiling=2, selection=['slot-133'],
                         failure_policy='continue-anyway-v0')
    assert launches == []


def test_the_approval_must_name_the_same_policy(tmp_path, monkeypatch):
    from scripts.selected_executor import execute_selected

    monkeypatch.delenv('AGENTGUARD_REGRESSION_NO_PAID_API', raising=False)
    launches, approval, _ = _controller_probe(
        tmp_path, monkeypatch,
        {'slot-133': dict(exit_code=0, record=_passing_record('slot-133'))})
    data = json.loads(Path(approval).read_text(encoding='utf-8'))
    data['failure_policy'] = 'legacy-stop-v1'
    Path(approval).write_text(json.dumps(data), encoding='utf-8')
    with pytest.raises(PermissionError):
        execute_selected(MANIFEST, authorization_path=approval,
                         root=tmp_path / 'mismatch', workers=1,
                         batch_cpu_ceiling=2, selection=['slot-133'],
                         failure_policy='case-isolated-v1')
    assert launches == []
