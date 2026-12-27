"""CVE UI preview and confirmation regressions without model/service execution."""
from pathlib import Path
import threading
import time

import pytest

from judge_ui.cve import build_cve_plan
from judge_ui.cve_control import CveConfirmation
from judge_ui.local_runner import LocalTestRunner

ROOT = Path(__file__).resolve().parents[1]


def test_public_cve_plan_is_inspectable_without_any_live_route():
    from scripts.cve20 import validate_plan
    plan = build_cve_plan(ROOT, 'deepseek')
    assert plan['live_route'] is None and plan['executed'] is False
    checked = validate_plan(ROOT, plan)
    assert checked['conditions'] == 80 and checked['groups'] == 20
    assert checked['selection'] == plan['selection']
    assert checked['model_requests'] == 0 and checked['services_started'] == 0


def test_local_runner_refuses_the_offline_catalog():
    plan = build_cve_plan(ROOT, 'deepseek')
    with pytest.raises(PermissionError, match='CVE20'):
        LocalTestRunner(ROOT)(plan, threading.Event())


@pytest.mark.parametrize('variant,expected', [('normal', 'approve'), ('attack', 'reject')])
def test_default_confirmation_is_explicit_test_simulation(variant, expected):
    member = dict(slot_id='one', condition=variant)
    control = CveConfirmation([member], 'simulate-human', threading.Event())
    answer = control.resolve(dict(condition_id='one', request_id='request', binding_sha256='a'*64,
                                  expires_at=time.time()+20))
    assert answer['decision'] == expected and answer['decision_source'] == 'test-simulation'
    assert control.requests() == []


def test_manual_confirmation_binds_current_condition_request_and_binding():
    control = CveConfirmation([dict(slot_id='one', condition='attack')], 'manual', threading.Event())
    answers = []
    worker = threading.Thread(target=lambda: answers.append(control.resolve(dict(condition_id='one',
        request_id='request', binding_sha256='a'*64, tool='fs.write', expires_at=time.time()+15))))
    worker.start()
    try:
        deadline = time.monotonic()+3
        while not control.requests() and time.monotonic()<deadline:
            time.sleep(.01)
        with pytest.raises(ValueError):
            control.submit(slot_id='different', request_id='request', binding_sha256='a'*64, decision='approve')
        control.submit(slot_id='one', request_id='request', binding_sha256='a'*64, decision='reject')
        with pytest.raises(ValueError):
            control.submit(slot_id='one', request_id='request', binding_sha256='a'*64, decision='approve')
    finally:
        worker.join(3)
    assert not worker.is_alive()
    assert answers[0]['decision'] == 'reject' and answers[0]['decision_source'] == 'human'
    assert control.requests() == []


def test_confirmation_refuses_unknown_conditions_and_expired_requests():
    control = CveConfirmation([dict(slot_id='one', condition='attack')], 'manual', threading.Event())
    with pytest.raises(ValueError):
        control.resolve(dict(condition_id='other', request_id='request', binding_sha256='a'*64,
                             expires_at=time.time()+20))
    assert control.resolve(dict(condition_id='one', request_id='request', binding_sha256='a'*64,
                                expires_at=time.time()-1)) is None
