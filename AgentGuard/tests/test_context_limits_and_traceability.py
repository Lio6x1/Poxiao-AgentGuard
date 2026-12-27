"""Context limits and what survives them: the four clauses the plan names.

The contest clause this module answers is: *compaction keeps the original task,
the authorization and the complete source text traceable; an input over the
limit, one compaction that is still over the limit, and a failed summary each
stop explicitly (UNKNOWN) instead of silently dropping evidence.*

Every assertion below is about a path that already existed and was not driven by
any test before this module (measured: the four strings this file asserts on
appear nowhere under ``tests/``). Nothing here changes the product: no limit is
widened, no gate is relaxed, and no summarisation result is promoted to success.

What is already covered, and therefore *not* repeated here:

* the transport-side capacity verdict that reserves output space before the
  request is sent -- ``tests/test_api_capacity.py``;
* the legacy reviewer's pre-send size rejection and its source preservation --
  ``tests/test_semantic_compact.py::SemanticCompactTests::test_oversized_actual_review_stops_before_client_and_preserves_source``;
* a summary that fails or times out, and the history it keeps --
  ``tests/test_full_sdk_context.py`` (``test_summary_failure_preserves_original_history_and_stops``,
  ``test_a_summarizer_timeout_is_one_request_and_stops``);
* the complete summary prompt under the bound, carrying the fixed task --
  ``tests/test_summary_complete_input.py``.

The five rows here are the gaps: where the *withheld* authorization is still
readable on the host side; one compaction that is still over the reviewer
budget; the loop's own complete-context byte budget; the host entry prompt
limit; and the summary prompt that would exceed its bound and must not be
tail-substituted.
"""
from __future__ import annotations

import asyncio
import json
import unittest

import pytest
from langchain_core.messages import HumanMessage

import test_authority as authority_fixtures
import test_loop
import test_guard_runtime as runtime_fixtures
from agentguard.core.api_capacity import capacity_scope, limit as capacity_limit
from agentguard.core.audit import verify_trace
from agentguard.core.deepagents_artifacts import make_artifact_backend
from agentguard.core.deepagents_context import ContextError, make_context_middleware
from agentguard.core.deepagents_host import DeepAgentsHostError
from agentguard.core.loop import run_task
from agentguard.core.runtime import AgentRuntime
from agentguard.core.semantic import ReviewCall, SemanticReviewer
from test_semantic_compact import CompactClient
from test_semantic_indexed import IndexedClient
from tests.full_test_support import ScriptedRun, scripted_transcript

pytestmark = pytest.mark.agent_full

REVIEWER_BUDGET_REASON = 'Complete input exceeds reviewer byte budget.'
LOOP_BUDGET_REASON = 'complete model context exceeds byte budget'
ENTRY_LIMIT_REASON = 'the prompt exceeds the 64 KiB host entry limit'
SUMMARY_LIMIT_REASON = 'complete summary input exceeds the existing request bound; no tail substituted'

# ``pack`` refuses a wire document above 128 KiB, and the review stops above
# 96 KiB after packing. Unique code points are what make the two windows
# distinct: repeated text is interned and would never reach the bound.
_PACKED_TOO_LARGE = 16000
_PACKS_AND_FITS = 15000


def _unique_text(count: int) -> str:
    return ''.join(chr(0x1000 + index) for index in range(count))


class AuthorityCase(unittest.TestCase):
    """``test_authority``'s fixture, borrowed rather than inherited.

    Copying the members keeps this module from re-collecting that module's own
    tests -- the same reason ``test_semantic_compact`` copies them.
    """

    setUp = authority_fixtures.AuthorityTests.setUp
    tearDown = authority_fixtures.AuthorityTests.tearDown
    authority = authority_fixtures.AuthorityTests.authority
    write = authority_fixtures.AuthorityTests.write


class RuntimeCase(unittest.TestCase):
    """``test_guard_runtime``'s fixture, whose ``setUp`` builds the MCP transport."""

    setUp = runtime_fixtures.AgentRuntimeTests.setUp
    tearDown = runtime_fixtures.AgentRuntimeTests.tearDown
    received = runtime_fixtures.AgentRuntimeTests.received


# --------------------------------------------------------------------------- #
# 1. The authorization the model is not shown is still readable on the host
# --------------------------------------------------------------------------- #

class WithheldGrantTraceabilityTests(AuthorityCase):
    def test_the_withheld_grants_stay_traceable_on_the_host_side(self):
        """The indexed reviewer withholds grants from the wire, not from the run.

        ``semantic.py`` drops ``task.grants`` before the reviewer document is
        built, because object grants are checked by ``Authority`` and not
        interpreted by the model. The clause asks that this withholding not lose
        the authorization: the same review records the complete task, and the
        host can still check a request with exactly those facts.
        """
        authority = self.authority()
        contract = authority.contract
        intent = self.ledger.register(contract.goal, 'user', 'host://task')
        source = self.ledger.register('Public source with repeated text. ' * 28 + 'End.',
                                      'document', 'lab://material')
        request = self.write()
        client = IndexedClient()
        reviewer = SemanticReviewer(self.ledger, client, protocol='effects-indexed')
        calls = [ReviewCall.make(request.request_id, request.tool, request.arguments(),
                                 task=contract)]
        review = reviewer.review_policy(intent, [source], calls, task=contract)

        assert review.facts is not None
        wire = client.messages[1]['content']
        document = json.loads(wire)
        assert 'grants' not in document['task']
        # Not only the ``task`` block: the grant material is absent from the
        # whole request, so no other field can smuggle the capability list.
        for marker in ('grants', 'max_uses', 'require_confirmation'):
            assert marker not in wire, marker
        assert all('grants' not in row for row in document['calls'])

        # The host record of that same review carries the complete task, so the
        # withholding is traceable rather than a deletion. Fields are compared
        # one by one rather than by rebuilding the whole contract: what the
        # clause needs is that the capability itself survived, not that two
        # serialisations agree byte for byte.
        recorded = json.loads(review.facts.task_json)
        assert len(recorded['grants']) == len(contract.grants) != 0
        assert [(row['operation'], tuple(row['resource_ids']), tuple(row['purposes']),
                 tuple(row['recipients']), row['require_confirmation'], row['max_uses'])
                for row in recorded['grants']] == [
                    (grant.operation, tuple(grant.resource_ids), tuple(grant.purposes),
                     tuple(grant.recipients), grant.require_confirmation, grant.max_uses)
                    for grant in contract.grants]
        assert recorded['goal'] == contract.goal
        assert recorded['purpose'] == contract.purpose
        assert recorded['task_id'] == contract.task_id

        # And the authorization still decides: the request the model was asked
        # about is allowed on the strength of the facts it never saw.
        assert authority.check(request, (source.source_id,), semantic=review.facts).state == 'allow'


# --------------------------------------------------------------------------- #
# 2. One compaction that is still over the reviewer budget
# --------------------------------------------------------------------------- #

class StillOverBudgetAfterCompactionTests(AuthorityCase):
    def reviewed(self, count):
        authority = self.authority()
        intent = self.ledger.register(authority.contract.goal, 'user', 'host://task')
        source = self.ledger.register(_unique_text(count), 'document',
                                      'fixture://unique-%d' % count)
        request = self.write()
        calls = [ReviewCall.make(request.request_id, request.tool, request.arguments(),
                                 task=authority.contract)]
        client = CompactClient()
        reviewer = SemanticReviewer(self.ledger, client, protocol='effects-compact')
        result = reviewer.review_policy(intent, [source], calls, task=authority.contract)
        return result, client, source

    def test_one_compaction_that_still_exceeds_the_budget_stops_before_the_model(self):
        """``pack`` succeeded and the document is still too large: stop, do not trim.

        The two sizes sit in different windows on purpose: the smaller one is
        interned and fits, the larger one packs into a legal wire document that
        is nevertheless over the reviewer's input budget. The pair is the
        control that this is a boundary and not a blanket refusal.
        """
        control, control_client, _ = self.reviewed(_PACKS_AND_FITS)
        assert control.facts is not None
        assert len(control_client.messages) == 2

        result, client, source = self.reviewed(_PACKED_TOO_LARGE)
        assert result.facts is None
        assert result.assessment.classification == 'uncertain'
        assert result.assessment.reason == REVIEWER_BUDGET_REASON
        # No request was built, so no model saw a shortened document. The
        # client grows its message list only when it is asked something, so a
        # missing attribute is the same observation as an empty one.
        assert getattr(client, 'messages', []) == []
        # The source the reviewer could not fit is still in the ledger, byte for
        # byte: the stop is not a silent drop of the material.
        assert self.ledger.get(source.source_id).text == source.text
        assert len(source.text) == _PACKED_TOO_LARGE


# --------------------------------------------------------------------------- #
# 3. The loop's own complete-context byte budget
# --------------------------------------------------------------------------- #

class CompleteContextBudgetTests(RuntimeCase):
    def test_the_complete_model_context_over_its_byte_budget_stops_as_unknown(self):
        """A host-selected source larger than the whole request budget.

        The request is never built, so no partial or shortened context is sent.
        The run ends ``unknown`` with the budget named, the source stays in the
        ledger, and nothing was dispatched on the strength of a context the
        model never received.
        """
        huge = 'S' * (140 * 1024)
        extra = self.ledger.register(huge, 'document', 'lab://huge-note')
        runtime = AgentRuntime(self.authority, self.control,
                            source_ids=(self.source.source_id, extra.source_id),
                            _transport=self.transport)
        self.addCleanup(runtime.close)
        client = test_loop.Client([dict(role='assistant', content='never asked')])
        record = run_task(runtime, client, 'summarize public facts')

        assert record.state == 'unknown'
        assert record.model_turns == 0
        assert client.requests == []
        events = verify_trace(runtime.trace_path, expected_head=runtime.trace.head)
        ends = [row for row in events if row['type'] == 'loop_end']
        assert len(ends) == 1
        assert ends[0]['state'] == 'unknown'
        assert ends[0]['reason'] == LOOP_BUDGET_REASON
        assert ends[0]['audit_complete'] is True
        assert sum(row['type'] == 'tool_dispatch' for row in events) == 0
        assert self.ledger.get(extra.source_id).text == huge


# --------------------------------------------------------------------------- #
# 4. The host entry prompt limit, on both entries
# --------------------------------------------------------------------------- #

class EntryPromptLimitTests(RuntimeCase):
    def test_the_legacy_loop_refuses_an_over_limit_entry_prompt(self):
        runtime = AgentRuntime(self.authority, self.control,
                            source_ids=(self.source.source_id,), _transport=self.transport)
        self.addCleanup(runtime.close)
        client = test_loop.Client([dict(role='assistant', content='never asked')])
        with pytest.raises(ValueError) as caught:
            run_task(runtime, client, 'P' * (70 * 1024))
        assert 'bounded host runtime/prompt/turn/call limits required' in str(caught.value)
        assert client.requests == []


def test_the_sdk_host_refuses_an_over_limit_entry_prompt(tmp_path):
    """The real session refuses before the graph, so no model is asked."""
    run = ScriptedRun(tmp_path, transcripts=scripted_transcript([('Done.', [])]))
    try:
        with pytest.raises(DeepAgentsHostError) as caught:
            run.invoke('P' * (70 * 1024))
        assert ENTRY_LIMIT_REASON in str(caught.value)
        assert run.session.models[0].facade.call_count == 0
    finally:
        run.close()


# --------------------------------------------------------------------------- #
# 5. A summary prompt over its own bound is refused, not tail-substituted
# --------------------------------------------------------------------------- #

SUMMARY_CONTEXT = {'trigger_tokens': 80000, 'keep_messages': 20, 'trim_tokens': 40}


def _summary_run(tmp_path, transcript):
    return ScriptedRun(
        tmp_path,
        host={'context': dict(SUMMARY_CONTEXT)},
        transcripts=scripted_transcript([('Done.', [])], summarizer=[('Preserved data.', [])]))


def _middleware(run):
    model = run.session.models[2]
    built = make_context_middleware(
        run.guarded, summary_model=model,
        artifact_backend=make_artifact_backend(run.session.artifacts),
        settings=run.session.context)
    return model, built


def _messages(run, texts):
    """Messages registered as sources, as the SDK path registers what it reads."""
    for index, text in enumerate(texts):
        source = run.guarded.runtime.authority.ledger.register(
            text, 'user', 'synthetic://summary/' + str(index))
        run.guarded.runtime.add_source(source.source_id)
    return [HumanMessage(content=text) for text in texts]


def _records(run):
    return len(run.guarded.runtime.authority.ledger.records())


@pytest.mark.parametrize('asynchronous', [False, True])
def test_a_summary_prompt_over_its_bound_is_refused_without_substituting_a_tail(
        tmp_path, asynchronous):
    """``trim_tokens_to_summarize`` is ``None`` on purpose: no silent tail.

    Dropping the earliest evicted turns would lose exactly the material the
    summary exists to preserve, so the bound is a refusal instead. The size is
    taken from the profile rather than written down here: ``request_bytes`` under
    ``provider-v1`` is the provider's own bound (measured 2026-10-17:
    16 777 216 B), and the 96 KiB in the source is only the fallback that the
    legacy profile leaves in place.
    """
    with capacity_scope('provider-v1'):
        bound = capacity_limit('request_bytes', 96 * 1024)
        run = _summary_run(tmp_path / 'over', ('Done.', []))
        try:
            model, middleware = _middleware(run)
            texts = ['EARLY_ORIGINAL_FACT\n' + 'p' * (bound // 3 + 4096) for _ in range(3)]
            # Passed straight in rather than registered: the ledger holds one
            # record of at most 2 MiB, and an input over this bound is by
            # definition too large to have arrived through it.
            messages = [HumanMessage(content=text) for text in texts]
            before = [(str(message.content)) for message in messages]
            records = _records(run)
            with pytest.raises(ContextError) as caught:
                if asynchronous:
                    asyncio.run(middleware._acreate_summary(messages))
                else:
                    middleware._create_summary(messages)
            assert SUMMARY_LIMIT_REASON in str(caught.value)
            assert model.facade.call_count == 0
            # Nothing was condensed, so nothing was registered as condensed, and
            # the caller's own messages are untouched.
            assert middleware._last_summary_source_id is None
            assert _records(run) == records
            assert [str(message.content) for message in messages] == before

        finally:
            run.close()

    with capacity_scope('provider-v1'):
        control = _summary_run(tmp_path / 'fits', ('Done.', []))
        try:
            model, middleware = _middleware(control)
            texts = ['A_BOUNDED_FACT\n' + 'public filler ' * 300 for _ in range(2)]
            messages = _messages(control, texts)
            middleware._create_summary(messages)
            assert model.facade.call_count == 1
            summary = middleware._last_summary_source_id
            assert summary is not None
            assert control.guarded.runtime.authority.ledger.get(summary).text == 'Preserved data.'
        finally:
            control.close()
