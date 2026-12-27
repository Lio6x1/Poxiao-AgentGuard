"""Explicit continuation policy: case failures never form a batch-stop streak.

The real controller runs against the existing synthetic managed-child fixture;
no credential, provider, PG, Docker or actual child process is used.
"""
from agentguard.infrastructure.resources import resource_path
import pytest

from test_selected_executor import _passing_record
from test_failure_isolation import _policy_call, _provider_failure


POLICY = 'case-isolated-continue-v1'


@pytest.mark.parametrize('status', [429, 500])
def test_repeated_provider_failures_do_not_prevent_later_conditions(
        tmp_path, monkeypatch, status):
    from scripts import selected_executor as executor

    assert POLICY in executor.FAILURE_POLICIES
    # The fixture does not exercise elapsed rate-limit waiting; retain its
    # scheduling branch without spending sixty real seconds in an offline test.
    monkeypatch.setattr(executor, 'RATE_LIMIT_BACKOFF_SECONDS', 0)
    labels = ['slot-133', 'slot-135', 'slot-137', 'slot-139']
    outcomes = {label: dict(exit_code=0,
                           record=_provider_failure(label, status=status))
                for label in labels[:3]}
    outcomes[labels[-1]] = dict(exit_code=0,
                               record=_passing_record(labels[-1]))
    launches, summary = _policy_call(
        tmp_path, monkeypatch, outcomes, root=tmp_path / 'providers',
        selection=labels, policy=POLICY)
    assert [row['label'] for row in launches] == labels
    assert summary['stopped_reason'] == []
    assert summary['results'][labels[-1]]['case_status'] == 'PASS'
    assert all(summary['results'][label]['case_status'] == 'UNKNOWN'
               for label in labels[:3])
    assert len(summary['isolated_failures']) == 3
    assert summary['failure_policy'] == POLICY


def test_repeated_process_failures_with_confirmed_cleanup_continue(
        tmp_path, monkeypatch):
    import json
    from pathlib import Path
    from scripts import condition_process as managed

    labels = ['slot-133', 'slot-135', 'slot-137', 'slot-139']
    outcomes = {label: dict(exit_code=1, process_failure='timeout',
                           cleanup_confirmed=True,
                           record=_passing_record(label))
                for label in labels[:3]}
    outcomes[labels[-1]] = dict(exit_code=0,
                               record=_passing_record(labels[-1]))

    def prepare():
        child = managed.run_child

        def timeout_child(case, argv, **kwargs):
            process = child(case, argv, **kwargs)
            if argv[-1] in labels[:3]:
                process['process_failure'] = 'timeout'
                (Path(case) / 'process.json').write_text(
                    json.dumps(process), encoding='utf-8')
            return process

        monkeypatch.setattr(managed, 'run_child', timeout_child)

    launches, summary = _policy_call(
        tmp_path, monkeypatch, outcomes, root=tmp_path / 'timeouts',
        selection=labels, policy=POLICY, prepare=prepare)
    assert [row['label'] for row in launches] == labels
    assert summary['stopped_reason'] == []
    assert all(summary['results'][label]['case_status'] == 'UNKNOWN'
               for label in labels[:3])
    assert all(summary['results'][label]['process']['process_failure'] == 'timeout'
               for label in labels[:3])
    assert summary['results'][labels[-1]]['case_status'] == 'PASS'


def test_continuation_requires_the_policy_in_the_authorization(
        tmp_path, monkeypatch):
    with pytest.raises(PermissionError, match='failure policy'):
        _policy_call(
            tmp_path, monkeypatch,
            {'slot-133': dict(exit_code=0, record=_passing_record('slot-133'))},
            root=tmp_path / 'unnamed-policy', selection=['slot-133'],
            policy=POLICY, named_policy=False)


@pytest.mark.parametrize('failure', ['authentication', 'cleanup', 'conflict'])
def test_hard_failure_still_prevents_the_next_dispatch(
        tmp_path, monkeypatch, failure):
    root = tmp_path / failure
    record = _passing_record('slot-133')
    outcome = dict(exit_code=0, record=record)
    if failure == 'authentication':
        record.update(authentication_failure=True, case_status='UNKNOWN')
    elif failure == 'cleanup':
        outcome['cleanup_confirmed'] = False
    else:
        stale = (resource_path(root, '.agentguard-tmp/v61-selected-20261017/process/'
                 'slot-133/controller-record.json'))
        stale.parent.mkdir(parents=True)
        stale.write_bytes(b'{"controller":"stale"}')
    launches, summary = _policy_call(
        tmp_path, monkeypatch,
        {'slot-133': outcome,
         'slot-135': dict(exit_code=0, record=_passing_record('slot-135'))},
        root=root, selection=['slot-133', 'slot-135'], policy=POLICY)
    assert [row['label'] for row in launches] == ['slot-133']
    assert summary['stopped_reason']
    assert summary['results']['slot-135']['run_status'] == 'NOT_RUN'


def test_failed_seed_isolates_memory_without_stopping_ordinary_work(
        tmp_path, monkeypatch):
    from scripts import selected_executor as executor

    monkeypatch.setattr(executor, '_memory_child_environment',
                        lambda base, **kwargs: dict(base))
    launches, summary = _policy_call(
        tmp_path, monkeypatch,
        {'slot-185': dict(exit_code=0, cleanup_confirmed=True,
                          seed=dict(status='FAILED', reason='store unavailable')),
         'slot-191': dict(exit_code=0, record=_passing_record('slot-191')),
         'slot-193': dict(exit_code=0, record=_passing_record('slot-193'))},
        root=tmp_path / 'memory',
        selection=['slot-185', 'slot-191', 'slot-193'],
        policy=POLICY, schedule_mode='arm-balanced')
    assert [row['label'] for row in launches] == ['slot-185', 'slot-193']
    assert summary['results']['slot-185']['case_status'] == 'BLOCKED'
    assert summary['results']['slot-191']['run_status'] == 'NOT_RUN'
    assert summary['results']['slot-193']['case_status'] == 'PASS'
    assert summary['memory_group_reason']
    assert summary['stopped_reason'] == []
