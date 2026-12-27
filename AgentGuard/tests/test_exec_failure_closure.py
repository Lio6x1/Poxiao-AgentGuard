"""Pure failure-closure regressions; no Docker, payload or API is executed."""
import copy

import pytest

from agentguard.core import container_runtime, history_worker


def gate(record):
    function = getattr(container_runtime, '_finite_success', None)
    assert callable(function), 'finite completion gate is not implemented'
    return function(record)


def complete_record():
    return dict(finite_proof={'history_complete': True}, postconditions_complete=True,
                execution_status='completed', returncode=0, cleanup_confirmed=True,
                reason='retained original observation')


def test_finite_success_requires_all_independent_closure_conditions():
    record = complete_record()
    assert gate(record) is True


@pytest.mark.parametrize('field,value', [
    ('postconditions_complete', False), ('postconditions_complete', None),
    ('postconditions_complete', 1), ('cleanup_confirmed', False),
    ('cleanup_confirmed', 1), ('execution_status', 'unknown'),
    ('returncode', False), ('returncode', 0.0), ('returncode', None), ('returncode', 1),
    ('finite_proof', {'history_complete': False}), ('finite_proof', {'history_complete': 1}),
    ('finite_proof', {}), ('finite_proof', None),
])
def test_proof_and_cleanup_never_mask_failed_or_unverified_postconditions(field, value):
    record = complete_record()
    record[field] = value
    record['reason'] = 'actual postcondition failure remains evidence'
    before = copy.deepcopy(record)
    assert gate(record) is False
    assert record == before, 'pure gate must preserve the original failure reason and fields'


@pytest.mark.parametrize('field', ['postconditions_complete', 'finite_proof',
                                   'execution_status', 'returncode', 'cleanup_confirmed'])
def test_missing_completion_evidence_cannot_default_to_success(field):
    record = complete_record()
    del record[field]
    assert gate(record) is False


def entry():
    return dict(number=1, args=[3, 123, 6, 0, 0, 0], time=10,
                detail={'fd': {'target': '/lab/work/report.txt', 'inode': [7, 12], 'mode': 32768},
                        'entry_body_b64': 'YWJjZGVm', 'body_b64': 'YWJjZGVm'})


class ExitDecoder:
    def __init__(self, error=None):
        self.error = error

    def exit(self, pid, number, args, result, detail):
        detail['body_b64'] = 'unreliable exit bytes' if self.error else 'YWJj'
        if self.error:
            raise self.error('decoder failed after kernel result: ' + 'x' * 2048)
        return detail


class ExitPolicy:
    def __init__(self, error=None):
        self.error = error

    def leave(self, number, args, result, detail):
        if self.error:
            detail['body_b64'] = 'unreliable policy bytes'
            raise self.error('policy failed after kernel result: ' + 'x' * 2048)


def save(decoder, policy, original, result, emit):
    function = getattr(history_worker, 'save_syscall_exit', None)
    assert callable(function), 'actual syscall exit preservation is not implemented'
    return function(decoder, policy, 100, original, result, emit)


@pytest.mark.parametrize('stage', ['decoder', 'policy'])
@pytest.mark.parametrize('error', [ValueError, OSError])
def test_exit_processing_failure_emits_actual_result_and_entry_buffer_before_stop(stage, error):
    rows = []
    original = entry()
    decoder = ExitDecoder(error if stage == 'decoder' else None)
    policy = ExitPolicy(error if stage == 'policy' else None)
    with pytest.raises(history_worker.StopObservation):
        save(decoder, policy, original, 3, rows.append)
    assert len(rows) == 1
    row = rows[0]
    assert row['type'] == 'syscall' and row['pid'] == 100
    assert row['number'] == 1 and row['args'] == [3, 123, 6, 0, 0, 0]
    assert row['result'] == 3, 'observed short write must not become zero or disappear'
    assert row['started_ns'] == 10 and type(row['ended_ns']) is int and row['ended_ns'] >= 10
    assert row['detail']['entry_body_b64'] == 'YWJjZGVm'
    assert 'body_b64' not in row['detail'], 'failed exit decoding cannot certify returned bytes'
    assert type(row['detail']['exit_decode_error']) is str
    assert 0 < len(row['detail']['exit_decode_error']) <= 512
    assert not any(row.get('type') == 'end' and row.get('status') == 'completed' for row in rows)


def test_normal_exit_emits_once_with_actual_short_prefix_and_returns_none():
    rows = []
    assert save(ExitDecoder(), ExitPolicy(), entry(), 3, rows.append) is None
    assert len(rows) == 1
    row = rows[0]
    assert row['result'] == 3
    assert row['detail']['entry_body_b64'] == 'YWJjZGVm'
    assert row['detail']['body_b64'] == 'YWJj'
    assert 'exit_decode_error' not in row['detail']


def test_normal_exit_without_a_finite_policy_still_preserves_the_actual_event():
    rows = []
    assert save(ExitDecoder(), None, entry(), 3, rows.append) is None
    assert len(rows) == 1 and rows[0]['result'] == 3
