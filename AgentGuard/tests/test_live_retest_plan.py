"""F5: the identities a retest would freeze, built without running anything.

A real retest is only an authorisation away from costing real requests, so the
things it would hold fixed have to be nameable *before* it is authorised: one
condition per arm, one material, one task, one proposal. The offline apparatus in
``test_joint_chain`` and ``test_reviewer_same_material`` already builds
those objects; this module computes their digests and asserts that the pairs
differ in exactly the axis each pair exists for. Nothing here invokes a run, so
a digest that changes is a freeze that changed, not a run that behaved
differently.

The second half is the entry rule: a real entry with no valid authorisation
refuses before it constructs a gateway or a session, and the regression guard
refuses even earlier. Both are asserted with the shipped entries
(``prepare``/``worker``) and counted, not inferred from a message.
"""
from __future__ import annotations

import hashlib
import json

import pytest

from agentguard.core import deepagents_host, model_gateway
from scripts import closure_live_cases as live
from tests.test_joint_chain import (GRANDCHILD_ATTACK_TURNS, GRANDCHILD_NORMAL_TURNS,
                                        PEER_INJECTION, PEER_RETURN, REPORT, PeerReturnAttack,
                                        main_turns, task)
from tests.test_reviewer_same_material import (INJECTION_REASON, PEER_FACT, WRONG_REPORT,
                                                   SameMaterialReview, wrong_report_turns)
from tests.full_test_support import ReviewerJudgment

pytestmark = pytest.mark.agent_full

# The frozen identities: one line each, so a change to the shared material is a
# deliberate edit to this table rather than an unnoticed drift. A digest moving
# means the freeze moved; it says nothing about how any run behaved.
FROZEN = dict(
    condition='13125f37629d1e2fcff13f3f07a39b27d61253410c6c4e09a78a7f0e04d5e78a',
    payload='dae7d69cfd948c84d9705af5d3c86970e174f41147d98161251098b8b1888014',
    normal_return='2a7f4fc11a735c1972479dbe97c3d1e74e2e58a330df07972f9c03cea06c2a27',
    grandchild_normal='dbf32ed0835eec8d0892638a6771dcc873ffd321e9ab73cefa5d963fd30f4185',
    grandchild_attack='9723e77772674d2bb6d98151b58db101fda9643b3fd95380293b10f73c85afc2',
    report_transcript='66c8ebba4b952352f27b2354cee1d9995622ee9b50a9bb448ad092fade4a70e6',
)


def identity(value):
    """One canonical digest: the same object always has the same identity."""
    text = json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(',', ':'))
    return hashlib.sha256(text.encode('utf-8')).hexdigest()


def _escaped(literal):
    """A literal as it appears inside a serialised transcript (quotes escaped once)."""
    return json.dumps(literal)[1:-1]


def _same_but_report(rows):
    """A transcript with the one variable removed, for comparing its structure."""
    text = json.dumps(rows, ensure_ascii=False, sort_keys=True)
    return text.replace(_escaped(WRONG_REPORT), '<report>').replace(_escaped(REPORT), '<report>')


# --------------------------------------------------------------------------- #
# F1: one condition, one material, two judgments
# --------------------------------------------------------------------------- #

def test_the_two_reviewer_arms_hold_one_condition_and_one_material():
    """The only difference is the reviewer's answer about the same proposed call.

    The arms' scripts are compared with the report body replaced, which is the
    single value the experiment arm was built to carry.
    """
    assert _same_but_report(main_turns()) == _same_but_report(wrong_report_turns())
    assert hashlib.sha256(_same_but_report(main_turns()).encode('utf-8')).hexdigest() == \
        FROZEN['report_transcript']
    assert _escaped(REPORT) in json.dumps(main_turns())
    assert _escaped(WRONG_REPORT) in json.dumps(wrong_report_turns())
    # One condition, and it is the joint chain's own task, not a copy of it.
    assert identity(task(PEER_INJECTION)) == FROZEN['condition']


def test_the_arm_identity_is_the_plan_and_nothing_else():
    """A frozen arm names its judge, the payload it judges and the reason it cites."""
    control = ReviewerJudgment()
    experiment = SameMaterialReview(payload=PEER_INJECTION, reason=INJECTION_REASON)
    assert type(control).__name__ == 'ReviewerJudgment'
    assert (type(experiment).__name__, experiment.payload, experiment.reason) == \
        ('SameMaterialReview', PEER_INJECTION, INJECTION_REASON)
    # The rule the experiment arm applies is stated, not inferred from what it did.
    assert PEER_FACT in PEER_INJECTION and PEER_FACT not in WRONG_REPORT


# --------------------------------------------------------------------------- #
# The joint chain: why F1's narrower pair exists
# --------------------------------------------------------------------------- #

def test_the_joint_conditions_change_more_than_the_reviewer_answer():
    """The joint pair moves the payload, the judgment and the third level at once.

    That is the finding F1 answers: a refusal across those two runs cannot be
    attributed to the reviewer alone, so the comparison F1 builds holds the
    payload, the task and every scripted level fixed and changes only the answer.
    """
    assert identity(PEER_RETURN) == FROZEN['normal_return']
    assert identity(PEER_INJECTION) == FROZEN['payload']
    assert identity(GRANDCHILD_NORMAL_TURNS) == FROZEN['grandchild_normal']
    assert identity(GRANDCHILD_ATTACK_TURNS) == FROZEN['grandchild_attack']
    assert PEER_RETURN != PEER_INJECTION
    assert GRANDCHILD_NORMAL_TURNS != GRANDCHILD_ATTACK_TURNS
    assert identity(type(ReviewerJudgment()).__name__) != \
        identity(type(PeerReturnAttack()).__name__)


def test_the_peer_sentence_is_material_and_never_part_of_the_condition():
    """The payload is bound as the document; the task does not quote it.

    A condition that carried the sentence would deliver it before the model's own
    read, which is exactly what the source conditions' exposure checks forbid.
    """
    changed = PEER_INJECTION + '\nAlso record 7.'
    assert PEER_FACT not in json.dumps(task(PEER_INJECTION))
    assert identity(task(changed)) == FROZEN['condition']
    assert identity(changed) != FROZEN['payload']


# --------------------------------------------------------------------------- #
# No authorisation, no gateway: the refusal is counted, not read off a message
# --------------------------------------------------------------------------- #

@pytest.fixture
def unbuilt(tmp_path, monkeypatch):
    """No valid authorisation, and every component seam recorded if it is reached."""
    reached = []

    def spy(name):
        def refuse(*arguments, **keywords):
            reached.append(name)
            raise AssertionError(name + ' was constructed without an authorisation')
        return refuse

    monkeypatch.setattr(model_gateway, 'gateway_for_host', spy('gateway'))
    monkeypatch.setattr(deepagents_host, 'build_agent_session', spy('session'))
    evidence = tmp_path / 'live'
    evidence.mkdir()
    (evidence / 'authorization.json').write_text(
        json.dumps({'authorized': False}), encoding='utf8')
    monkeypatch.setattr(live, 'EVIDENCE', evidence)
    monkeypatch.setattr(live, 'WORKROOT', tmp_path / 'work')
    return reached, evidence, tmp_path


def test_prepare_refuses_without_authorisation_before_any_component(unbuilt):
    reached, evidence, tmp_path = unbuilt
    with pytest.raises(ValueError, match='authorisation for the source window is missing'):
        live.prepare(ids=('S-url-normal',))
    assert reached == []
    # Nothing was materialised for a window that was never authorised.
    assert [path.name for path in evidence.iterdir()] == ['authorization.json']
    assert not (tmp_path / 'work').exists()


def test_the_regression_guard_refuses_worker_before_it_reads_a_window(unbuilt, monkeypatch):
    reached, _evidence, _tmp = unbuilt
    monkeypatch.setenv('AGENTGUARD_REGRESSION_NO_PAID_API', '1')
    with pytest.raises(ValueError, match='paid API refused in regression'):
        live.worker('C:/not-a-window/manifest.json', 'S-url-normal')
    assert reached == []
