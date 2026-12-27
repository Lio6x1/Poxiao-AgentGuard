"""PG final-state evidence for an instance the round did not start.

The original-running branch never stops or starts anything: it only reads the
exact container back. "We did not issue a stop" is not evidence that the
instance is still running, so the final state and identity are recorded, and a
changed state is an explicit anomaly rather than a silent leave.
"""
from __future__ import annotations
from agentguard.infrastructure.resources import resource_path

import json

from scripts import final_run

CONTRACT = dict(container_id='a' * 64,
                container_name='agentguard-v5-codex-test',
                round='owned-test', image='agentguard-test:local',
                owner_nonce='nonce')


def _lifecycle(**extra):
    value = dict(resource_contract=CONTRACT, cid=CONTRACT['container_id'],
                 container_name=CONTRACT['container_name'],
                 ownership_verified=True, original_state='running',
                 started_by_round=False, start_attempted=False,
                 identity='OK', attempts=[])
    value.update(extra)
    return value


def _proof(running, status='running'):
    return dict(Id=CONTRACT['container_id'],
                State=dict(Running=running, Status=status))


def _no_docker():
    calls = []

    def fake_docker(argv, **_kwargs):
        calls.append(list(argv))
        raise AssertionError('the original-running branch must not run docker')

    return calls, fake_docker


def test_original_running_is_confirmed_by_a_read_back(tmp_path, monkeypatch):
    calls, docker = _no_docker()
    monkeypatch.setattr(final_run, '_docker', docker)
    monkeypatch.setattr(final_run, '_pg_inspect',
                        lambda contract: _proof(True))
    monkeypatch.setattr(final_run, '_pg_full_identity',
                        lambda contract, proof: True)
    run_root = tmp_path / 'run'
    result = final_run._pg_finalize(_lifecycle(), root=tmp_path,
                                        run_root=run_root)
    assert result['action'] == 'leave'
    assert result['restore'] == 'original-running'
    assert result['actual_state'] == 'running'
    assert result['final_identity'] == 'OK'
    assert result['original_state_preserved'] is True
    assert calls == []
    saved = json.loads((resource_path(run_root, 'pg/final.json')).read_text(encoding='utf-8'))
    assert saved['original_state_preserved'] is True
    assert saved['actual_state'] == 'running'


def test_a_running_instance_stopped_mid_round_is_reported_not_restarted(
        tmp_path, monkeypatch):
    calls, docker = _no_docker()
    monkeypatch.setattr(final_run, '_docker', docker)
    monkeypatch.setattr(final_run, '_pg_inspect',
                        lambda contract: _proof(False, 'exited'))
    monkeypatch.setattr(final_run, '_pg_stopped_identity',
                        lambda contract, proof: True)
    result = final_run._pg_finalize(_lifecycle(), root=tmp_path,
                                        run_root=tmp_path / 'run')
    assert result['restore'] == 'original-state-changed'
    assert result['actual_state'] == 'exited'
    assert result['final_identity'] == 'OK'
    assert result['original_state_preserved'] is False
    assert calls == []


def test_a_changed_original_identity_is_not_accepted(tmp_path, monkeypatch):
    calls, docker = _no_docker()
    monkeypatch.setattr(final_run, '_docker', docker)
    monkeypatch.setattr(final_run, '_pg_inspect',
                        lambda contract: _proof(True))
    monkeypatch.setattr(final_run, '_pg_full_identity',
                        lambda contract, proof: False)
    result = final_run._pg_finalize(_lifecycle(), root=tmp_path,
                                        run_root=tmp_path / 'run')
    assert result['restore'] == 'original-state-changed'
    assert result['actual_state'] == 'running'
    assert result['final_identity'] == 'MISMATCH'
    assert result['original_state_preserved'] is False
    assert calls == []


def test_an_unreadable_final_state_is_unknown_evidence(tmp_path, monkeypatch):
    calls, docker = _no_docker()

    def broken(contract):
        raise RuntimeError('owned Docker inspection unavailable')

    monkeypatch.setattr(final_run, '_docker', docker)
    monkeypatch.setattr(final_run, '_pg_inspect', broken)
    result = final_run._pg_finalize(_lifecycle(), root=tmp_path,
                                        run_root=tmp_path / 'run')
    assert result['restore'] == 'original-state-changed'
    assert result['actual_state'] == 'unknown'
    assert result['final_identity'] == 'UNKNOWN'
    assert result['original_state_preserved'] is False
    assert result['inspection_failure'] == 'RuntimeError'
    assert calls == []


def test_an_instance_the_round_never_started_is_left_alone(tmp_path,
                                                           monkeypatch):
    calls, docker = _no_docker()
    monkeypatch.setattr(final_run, '_docker', docker)
    monkeypatch.setattr(final_run, '_pg_inspect',
                        lambda contract: _proof(False, 'exited'))
    result = final_run._pg_finalize(
        _lifecycle(original_state='exited', identity=None), root=tmp_path,
        run_root=tmp_path / 'run')
    assert result['action'] == 'leave'
    assert result['restore'] == 'not-started'
    assert result['restored'] is False
    assert calls == []
