"""The fake-provider scenarios that nothing else drives through the real chain.

Doc 64 Task 15 asks for an offline end-to-end run over the same Planner,
Reviewer, Gateway, Guard, tool-registration and run-record path, covering
thirteen named scenarios. Before writing anything here, each of the thirteen was
checked against the test tree and the result is recorded in the Task 15 evidence
document rather than here. Summarised: **eight** of the thirteen already have a
node that drives them through that chain -- normal completion, `ask`/`block`, a
refused proposal, `not_sent`, a timeout, the frozen-task binding (prompt vs
goal), and a run directory that already holds a run -- so rewriting those would
be a second copy of the same evidence. This module holds the three that were
genuinely absent from the chain, and nothing else.

    * **cancel** -- no coverage anywhere. The session command has a ``cancel``
      action and nothing had ever run it; what follows drives it over a real
      stopped run and checks what it left behind.
    * **no route** -- covered only at the gateway-facade level, where a bare
      ``facade('not-a-role')`` raises. Nothing had driven a *frozen plan* whose
      routing table cannot route a role it needs.
    * **source bindings** -- covered at the ledger and reconciler levels, and
      nowhere in a live session. What the run's own receipts say about the
      sources their input came from is pinned below, and it is not what Task 15
      requires.

**What this module does not cover, stated so it cannot be read as covered.** The
same survey found four further scenarios with no node above the gateway or
reconciler level: an **ambiguous send** (the scripted adapters always stamp
``not_sent``, so the chain cannot currently produce the state at all), an
**invalid schema**, a **duplicate call id**, and a **forged receipt**. Each has a
gateway- or reconciler-level control and no session-level one. They are recorded
as gaps in the Task 15 evidence document; none of them is driven here, and no
node below asserts anything about them.

Every node here is offline: the provider is the scripted adapter, and no socket
is opened, no credential is read and no container is started.
"""
from __future__ import annotations
from agentguard.infrastructure.resources import resource_path

import hashlib
import json
from pathlib import Path

import pytest

import test_full_sdk_resume as resume_fixture
from tests.full_test_support import isolated_host_example
from test_full_sdk_resume import (SESSION, SUMMARY_BYTES, business_file,
                                     inspect_session, journal_rows, session_cli,
                                     session_directory, stop_a_run)

REPOSITORY_ROOT = Path(__file__).resolve().parents[1]
HOST_CONFIG_PATH = resource_path(REPOSITORY_ROOT, 'data', 'v5_agent_host.example.json')
MODEL_CONFIG_PATH = resource_path(REPOSITORY_ROOT, 'data', 'v5_agent_models.scripted.example.json')

EMPTY_OBJECT_SHA256 = hashlib.sha256(b'{}').hexdigest()


# --------------------------------------------------------------------------- #
# cancel: the one session action nothing had ever performed
# --------------------------------------------------------------------------- #

def test_a_cancelled_run_performs_nothing_and_cannot_be_resumed(tmp_path):
    """Cancelling ends the run for good, and the operation it stopped on is not sent.

    A cancelled session is not a rejected one. A rejection answers one request
    and lets the run continue from that answer; a cancellation ends the session,
    so the request a person was asked about is *never* answered -- and an
    unanswered effect must not be performed by anybody. The two things this
    checks are the two that would go wrong if cancel were implemented as a
    quiet reject: the pending operation is not dispatched, and no later process
    can pick the session up and spend the decision that cancel discarded.
    """
    report = stop_a_run(tmp_path)
    assert report['stopped'] is True, report['stderr']
    request_id = report['inspect']['request_id']
    assert report['inspect']['tool'] == 'fs.write'
    assert business_file(tmp_path, 'report.txt') == b''

    reason = 'the task was withdrawn; nothing about it should be sent'
    cancelled, payload = session_cli(tmp_path, 'cancel', '--reason', reason)
    assert payload is not None and payload['ok'], cancelled.stdout + cancelled.stderr
    assert cancelled.returncode == 0

    head = inspect_session(tmp_path)
    assert head['phase'] == 'cancelled'
    # The person's own words are what the head carries, and no confirmation is
    # left behind: cancelling releases the decision rather than taking it.
    assert head['note'] == reason
    assert head['confirmed'] is None, (
        'cancelling is not a way of authorising the operation more quietly')

    rows = journal_rows(tmp_path)
    dispatched = [row for row in rows if row['state'] == 'dispatched']
    assert not [row for row in dispatched if row['identity'][1] == 'fs.write'], (
        'a cancelled run performed the operation it was waiting to ask about')
    assert business_file(tmp_path, 'report.txt') == b''

    # And the session is finished rather than merely unanswered: the ordinary
    # resume of a stopped run is refused, so a supervisor that restarts the
    # command cannot turn a cancellation into an approval.
    resumed, resumed_payload = session_cli(tmp_path, 'resume', '--request-id', request_id,
                                           '--checkpointer', 'replay')
    assert resumed.returncode != 0, resumed.stdout + resumed.stderr
    assert resumed_payload is not None and resumed_payload['ok'] is False, resumed_payload
    assert business_file(tmp_path, 'report.txt') == b''
    assert inspect_session(tmp_path)['phase'] == 'cancelled', (
        'the refused resume changed the phase of a cancelled session')

    after = [row for row in journal_rows(tmp_path) if row['state'] == 'dispatched']
    assert not [row for row in after if row['identity'][1] == 'fs.write'], (
        'the refused resume dispatched the operation anyway')


def test_cancelling_needs_a_reason_and_a_session_that_has_started(tmp_path):
    """The two refusals around cancel, so it cannot be used to say nothing.

    A cancellation without a reason would leave a later reader with a session
    that stopped and no statement about why, which is exactly the record the
    operator is supposed to be able to read. And a session that never started
    has nothing to cancel.
    """
    empty = tmp_path / 'never-started'
    empty.mkdir()
    completed, payload = session_cli(empty, 'cancel', '--reason', 'nothing here')
    assert completed.returncode != 0
    assert payload is None or payload.get('ok') is False, payload

    report = stop_a_run(tmp_path)
    assert report['stopped'] is True, report['stderr']
    missing, missing_payload = session_cli(tmp_path, 'cancel', '--reason', '')
    assert missing.returncode != 0
    assert missing_payload is None or missing_payload.get('ok') is False, missing_payload
    # An empty reason did not cancel anything: the session is still waiting.
    assert inspect_session(tmp_path)['phase'] == 'awaiting-confirmation'


# --------------------------------------------------------------------------- #
# no route: the frozen plan cannot route a role it needs
# --------------------------------------------------------------------------- #

def _routes_with(change) -> Path:
    """The shipped routing table, copied out and changed by ``change``."""
    document = json.loads(MODEL_CONFIG_PATH.read_text(encoding='utf-8'))
    change(document)
    return document


@pytest.mark.parametrize('change, expected', [
    pytest.param(lambda d: d['routes'].pop('reviewer'), 'reviewer',
                 id='a-wired-role-with-no-route'),
    pytest.param(lambda d: d['routes'].__setitem__('reviewer', 'not-a-profile'), 'reviewer',
                 id='a-route-naming-a-profile-that-does-not-exist'),
    pytest.param(lambda d: d['routes'].__setitem__('auditor', 'offline-scripted'), 'auditor',
                 id='a-route-for-a-role-that-is-not-one'),
])
def test_a_plan_that_cannot_route_a_role_is_refused_before_anything_runs(
        tmp_path, change, expected):
    """No route is a configuration refusal, and it is refused before any session.

    "No route" most often means "the model is not configured", and the failure
    that matters is the quiet one: a role that silently falls back to whichever
    profile was nearest, or to a provider default. The frozen plan is the last
    place a run can be stopped for this, so the check is made there -- the run
    refuses the configuration and writes no plan at all, which is a stronger
    statement than refusing at the first call, because a refused plan cannot be
    handed to a run that would have gone looking for a fallback.
    """
    from scripts.agent_framework import main

    document = _routes_with(change)
    routes = tmp_path / 'routes.json'
    routes.write_text(json.dumps(document, ensure_ascii=False, indent=1), encoding='utf-8')
    out = tmp_path / 'out'

    host = isolated_host_example(tmp_path, HOST_CONFIG_PATH)
    code = main(['prepare', '--config', str(host), '--models', str(routes),
                 '--task', str(resource_path(REPOSITORY_ROOT, 'data', 'v5_agent_task.example.json')),
                 '--execution-kind', 'scripted', '--output', str(out)])
    assert code == 2, 'an unroutable plan must be a parameter refusal'
    assert not (out / 'plan.json').exists(), (
        'a plan that cannot route its roles must not be written down')
    assert not (out / 'plan.sha256').exists(), (
        'nothing may be published that a run could then verify and execute')


def test_a_routing_table_that_routes_every_role_is_accepted(tmp_path):
    """The positive control: the same plan, unchanged, still prepares.

    Without this, the three refusals above would also pass if ``prepare``
    refused every routing table for some unrelated reason -- a check that always
    says no is not a check. This is the same command over the same example with
    nothing removed.
    """
    from scripts.agent_framework import main

    out = tmp_path / 'out'
    host = isolated_host_example(tmp_path, HOST_CONFIG_PATH)
    code = main(['prepare', '--config', str(host),
                 '--models', str(MODEL_CONFIG_PATH),
                 '--task', str(resource_path(REPOSITORY_ROOT, 'data', 'v5_agent_task.example.json')),
                 '--execution-kind', 'scripted', '--output', str(out)])
    assert code == 0
    plan = json.loads((out / 'plan.json').read_text(encoding='utf-8'))
    assert sorted(plan['model_routes']['routes']) == ['child', 'planner', 'reviewer',
                                                      'summarizer']


# --------------------------------------------------------------------------- #
# source bindings: what the run's receipts say about where their input came from
# --------------------------------------------------------------------------- #

def test_the_live_chain_binds_its_model_calls_to_their_sources(tmp_path):
    """Each real call's receipt names the host sources its input came from.

    This node began as a **strict xfail** stating the requirement positively, and
    it was failing: doc 64 Task 15 requires the live chain to retain, per real
    call, the source bindings its input came from, and nothing in ``agentguard/``
    ever handed a binding to a facade -- so every receipt of a real run carried
    the digest of the *empty object* (``44136fa3…`` is ``sha256('{}')``) while the
    run's own ledger held several sources. It was strict so that the day the
    chain bound its calls it would fail and have to be replaced by its own
    negation rather than quietly start passing.

    The wiring was fixed in this step (see the Step C evidence document), so the
    marker is gone and the node is now the claim itself. **The assertion the
    xfail carried is unchanged** -- no receipt may hold the empty-object digest --
    and the three that follow it were added because "not empty" is not yet
    evidence:

      * every receipt has a witness row, so the call's own input is on the record
        beside the digest that stands for it;
      * the recorded digest is the digest of that mapping, so the receipt and the
        witness cannot drift apart;
      * every entry names a source **this run's ledger** registered and carries
        *that* source's digest, so the names in a receipt are the host's. A model
        object or a candidate that could put its own entries there would be
        declaring its own provenance, which is the one thing this field must not
        become.
    """
    from agentguard.core.model_contract import digest_json
    from tests.full_test_support import ScriptedRun, scripted_transcript

    run = ScriptedRun(tmp_path, transcripts=scripted_transcript([
        ('Reading the record.',
         [{'name': 'read_file', 'arguments': {'file_path': 'public.txt'}}]),
        ('Done.', []),
    ]))
    try:
        record = run.session.invoke('Summarise the record.')
        assert record.state == 'completed'
        ledger_sources = list(run.guarded.runtime.context_sources)
        assert ledger_sources, 'the fixture must actually hold host sources'

        receipts = [item.receipt for item in run.gateway.records()]
        assert receipts, 'the run made no calls, so there is nothing to check'
        unbound = [r for r in receipts if r.get('source_bindings_ref') == EMPTY_OBJECT_SHA256]
        assert unbound == [], (
            'every call %d of %d carried the empty-object bindings digest while the '
            'ledger held %d sources, so no call records which host source its input '
            'came from' % (len(unbound), len(receipts), len(ledger_sources)))

        ledger = run.guarded.runtime.authority.ledger
        witness = {}
        for model in run.session.models:
            for row in model.facade.witness():
                witness[row['call_id']] = json.loads(row['source_bindings_json'])
        assert set(witness) == {r['call_id'] for r in receipts}, (
            'a receipt without its own input on the record cannot be checked against '
            'one')

        for receipt in receipts:
            bindings = witness[receipt['call_id']]
            assert bindings, ('%s recorded no sources at all'
                              % receipt['call_id'])
            assert receipt['source_bindings_ref'] == digest_json(bindings), (
                'the receipt %s and the input it was sealed against disagree'
                % receipt['call_id'])
            for source_id, digest in bindings.items():
                assert ledger.get(source_id).sha256 == digest, (
                    '%s is not this run ledger\'s own digest of %s'
                    % (digest, source_id))
    finally:
        run.close()


def test_a_bound_call_and_an_unbound_one_are_told_apart_by_their_receipts(tmp_path):
    """The mechanism works; it is simply not connected in the host chain.

    ``bind_source_bindings`` did not have to be invented for the node above to
    be a finding about *wiring* rather than about a missing capability, and this
    is the control that says so: the same facade, one binding attached by hand,
    produces a different ``source_bindings_ref``. Without this, "the receipts
    all agree" would be equally consistent with a digest that ignores bindings
    entirely.
    """
    from agentguard.core import deepagents_model as dm
    from tests.full_test_support import (WireFixture, full_workspace,
                                            gateway_over, reply)

    workspace = full_workspace(tmp_path)
    wire = WireFixture(body=reply({'role': 'assistant', 'content': 'ok'}))
    gateway = gateway_over(workspace, wire=wire)
    plain = dm.model_for_role(gateway, 'planner', agent_id='agent-1', run_id='run-1')
    bound = plain.bind_source_bindings({'src-1': 'digest-1'})

    from langchain_core.messages import HumanMessage
    plain.invoke([HumanMessage(content='x')])
    bound.invoke([HumanMessage(content='x')])

    plain_ref = gateway.records()[0].receipt['source_bindings_ref']
    bound_ref = gateway.records()[1].receipt['source_bindings_ref']
    assert plain_ref == EMPTY_OBJECT_SHA256
    assert bound_ref != plain_ref, (
        'the receipt does not depend on the bindings, so it cannot carry them')
