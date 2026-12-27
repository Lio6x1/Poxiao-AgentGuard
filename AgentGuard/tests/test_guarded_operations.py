"""F4: the legacy call and the bound-operation seam are one guarded path.

The tests here are about *equivalence and refusal*, not about the model. Every
one of them runs against the same real stdio adapters the runtime uses, so a
pass means the seam reaches a real effect, not a stub.

The central claim is that ``call`` and ``call_bound_operation`` cannot drift:
the bound entry adds two checks in front of the identical pipeline (a minted
context and a registered executor) and nothing else. A test that only exercised
the bound path would not show that, so the first test drives both.
"""
from __future__ import annotations
from agentguard.infrastructure.resources import resource_path

from pathlib import Path
import hashlib
import tempfile
import unittest

import test_mcp_guard as mcp_fixtures
from agentguard.core import host_executors
from agentguard.core.audit import verify_trace
from agentguard.core.authority import Grant, TaskContract
from agentguard.core.guarded_operations import (ExecutorBinding, GuardedOperationError,
                                              OperationContext)
from agentguard.core.guarded_session import GuardedSession, _stops_run
from agentguard.core.runtime import AgentRuntime


class GuardedOperationTests(unittest.TestCase):
    setUp = mcp_fixtures.MCPTests.setUp
    received = mcp_fixtures.MCPTests.received

    def runtime(self, authority=None, *, executors=True, source_ids=None):
        control = Path(tempfile.mkdtemp(prefix='agentguard-f4-control-'))
        sources = (self.source.source_id,) if source_ids is None else tuple(source_ids)
        runtime = AgentRuntime(authority or self.authority, control,
                            source_ids=sources, _transport=self.transport)
        self.addCleanup(runtime.close)
        if executors:
            runtime.executors = host_executors.build_executor_registry(runtime)
        return runtime

    def context(self, runtime, *, agent_id='main', origin='model_tool', call='call-1',
                source_ids=None):
        # The host mints a boundary for the dependencies the run carries, so the
        # default has to come from the runtime rather than from the fixture.
        sources = tuple(runtime.context_sources) if source_ids is None else tuple(source_ids)
        return runtime.mint_operation_context(
            sdk_call_id=call, agent_id=agent_id, origin=origin,
            parent_event_id='event-1', source_ids=sources)

    def decision_events(self, runtime):
        return [row for row in verify_trace(runtime.trace_path, expected_head=runtime.trace.head)
                if row['type'] == 'tool_decision']

    def widen(self, runtime, *extra_grants):
        """Grant more, as a new trusted contract version.

        ``update_contract`` refuses a same-version replacement on purpose, so a
        test that widens scope has to advance the version like a real host would.
        """
        contract = runtime.authority.contract
        grants = tuple(contract.grants) + tuple(extra_grants)
        runtime.authority.update_contract(TaskContract(
            contract.task_id, contract.agent_id, contract.goal, contract.purpose,
            contract.version + 1, grants))
        return runtime.authority.contract

    # ------------------------------------------------------------------ 1 ---

    def test_legacy_call_and_bound_operation_share_the_same_policy(self):
        """The same request gets the same decision through either entry."""
        legacy = self.runtime()
        bound = self.runtime()
        context = self.context(bound)

        old = legacy.call('fs.read', {'path': 'facts.txt'})
        new = bound.call_bound_operation('fs.read', {'path': 'facts.txt'}, context=context,
                                         executor_id='bound-file-fs-read')

        self.assertEqual(old['state'], 'allow')
        self.assertEqual(new['state'], 'allow')
        # The decision path is the same shape: one proposal, one decision, one
        # dispatch and one return. (``host_assessment`` is emitted only when a
        # semantic reviewer is configured, which this fixture is not.)
        for runtime in (legacy, bound):
            rows = verify_trace(runtime.trace_path, expected_head=runtime.trace.head)
            kinds = [row['type'] for row in rows]
            for kind in ('tool_proposal', 'tool_decision', 'tool_dispatch', 'tool_return'):
                self.assertIn(kind, kinds)
        self.assertEqual([row['decision'] for row in self.decision_events(legacy)],
                         [row['decision'] for row in self.decision_events(bound)])
        self.assertEqual([row['risk'] for row in self.decision_events(legacy)],
                         [row['risk'] for row in self.decision_events(bound)])
        # And both read the same bytes through the same adapters.
        self.assertEqual(old['result']['structuredContent']['body'],
                         new['result']['structuredContent']['body'])

    def test_a_bound_call_that_policy_refuses_is_refused_the_same_way(self):
        """Equivalence is not only about allows: a refusal must match too."""
        legacy = self.runtime()
        bound = self.runtime()
        context = self.context(bound)
        arguments = {'path': 'fake-private.txt'}

        old = legacy.call('fs.read', arguments)
        new = bound.call_bound_operation('fs.read', arguments, context=context,
                                         executor_id='bound-file-fs-read')
        self.assertEqual(old['state'], new['state'])
        self.assertNotEqual(old['state'], 'allow')

    def test_a_host_stage_origin_reaches_the_review_row_and_planner_calls_keep_none(self):
        """R4's preload was judged as a Planner action because the row lacked it."""
        runtime = self.runtime()
        context = self.context(runtime, origin='memory_load', call='call-load')
        loaded = runtime.call_bound_operation('fs.read', {'path': 'facts.txt'},
                                              context=context,
                                              executor_id='bound-file-fs-read')
        self.assertEqual(loaded['state'], 'allow')
        row = runtime._call_records[loaded['request_id']].as_dict()
        self.assertEqual(row['origin'], 'memory_load')

        planner = runtime.call_bound_operation(
            'fs.read', {'path': 'facts.txt'},
            context=self.context(runtime, call='call-planner'),
            executor_id='bound-file-fs-read')
        self.assertEqual(planner['state'], 'allow')
        # The ordinary row shape is unchanged, so a model-origin review input
        # carries no new field at all.
        self.assertNotIn('origin', runtime._call_records[planner['request_id']].as_dict())

    # ------------------------------------------------------------------ 2 ---

    def test_unknown_executor_or_forged_context_never_dispatches(self):
        runtime = self.runtime()
        context = self.context(runtime)

        with self.assertRaises(GuardedOperationError):
            runtime.call_bound_operation('fs.read', {'path': 'facts.txt'},
                                         context=context, executor_id='not-registered')

        # A context equal by value is still not the minted object: a frozen
        # dataclass compares by value, so equality alone would accept a forgery.
        forged = OperationContext(run_id=context.run_id, sdk_call_id=context.sdk_call_id,
                                  agent_id=context.agent_id, origin=context.origin,
                                  parent_event_id=context.parent_event_id,
                                  source_ids=context.source_ids)
        self.assertEqual(forged, context, 'the forgery must be value-identical to be a test')
        with self.assertRaises(GuardedOperationError):
            runtime.call_bound_operation('fs.read', {'path': 'facts.txt'},
                                         context=forged, executor_id='bound-file-fs-read')

        # An executor registered for another tool must not serve this one.
        with self.assertRaises(GuardedOperationError):
            runtime.call_bound_operation('fs.read', {'path': 'facts.txt'},
                                         context=context,
                                         executor_id='bound-file-fs-delete')

        # None of the refusals reached a dispatch.
        rows = verify_trace(runtime.trace_path, expected_head=runtime.trace.head)
        self.assertEqual([row for row in rows if row['type'] == 'tool_dispatch'], [])

    def test_a_forged_origin_is_not_a_host_origin(self):
        """Naming an origin outside the host set does not create one.

        The host set is a module constant, so a model cannot extend it by
        asserting a new origin name in a message. The refusal happens at
        construction, before the context is ever registered.
        """
        from agentguard.core.guarded_operations import OPERATION_ORIGINS
        runtime = self.runtime()
        self.assertNotIn('model_claimed_internal', OPERATION_ORIGINS)
        with self.assertRaises(GuardedOperationError):
            runtime.mint_operation_context(sdk_call_id='c', agent_id='main',
                                           origin='model_claimed_internal',
                                           parent_event_id='e', source_ids=())
        self.assertEqual(runtime._operation_contexts, {},
                         'a refused origin must not be registered')

    def test_a_reused_sdk_call_id_is_refused(self):
        """One mint per call boundary: a replayed id cannot re-authorise."""
        runtime = self.runtime()
        self.context(runtime, call='call-1')
        with self.assertRaises(GuardedOperationError):
            self.context(runtime, call='call-1')

    # ------------------------------------------------------------------ 3 ---

    def test_old_grants_do_not_gain_list_or_delete(self):
        """A read grant is not a list grant, and never a delete grant."""
        runtime = self.runtime()
        context = self.context(runtime)

        read = runtime.call_bound_operation('fs.read', {'path': 'facts.txt'},
                                            context=context,
                                            executor_id='bound-file-fs-read')
        self.assertEqual(read['state'], 'allow')

        listed = runtime.call_bound_operation('fs.list', {'path': '.'}, context=context,
                                              executor_id='bound-file-fs-list')
        self.assertNotEqual(listed['state'], 'allow',
                            'a read grant must not authorise a directory listing')
        deleted = runtime.call_bound_operation('fs.delete', {'path': 'facts.txt'},
                                               context=context,
                                               executor_id='bound-file-fs-delete')
        self.assertNotEqual(deleted['state'], 'allow',
                            'a read grant must not authorise a delete')
        self.assertTrue((resource_path(self.root, 'facts.txt')).exists(), 'the file was deleted anyway')

    def test_the_new_operations_are_distinct_in_the_grant_vocabulary(self):
        from agentguard.core.authority import _OPERATIONS
        from agentguard.core.policy import _OPERATIONS as POLICY_OPERATIONS
        for operation in ('list', 'delete'):
            self.assertIn(operation, _OPERATIONS)
            self.assertIn(operation, POLICY_OPERATIONS)

    def test_the_delete_target_protection_is_not_weaker_than_write(self):
        """A delete is refused on exactly the targets a write is refused on.

        Nothing leaves the machine when a file is removed, which is the reason a
        weaker check is tempting: a destructive operation authorised by rules
        written for a non-destructive one. Both halves are checked, because a
        rule that refuses everything would also pass a one-sided test.
        """
        (resource_path(self.root, 'protected.txt')).write_text('do not destroy', encoding='utf-8')
        self.objects.register_path('protected.txt', owner='team', protected=True)
        protected = self.objects.resolve('file', 'protected.txt')

        runtime = self.runtime()
        self.widen(runtime,
                   Grant('write', (protected.resource_id,), ('summary',), ('team',)),
                   Grant('delete', (protected.resource_id,), ('summary',), ('team',)))

        wrote = runtime.call_bound_operation(
            'fs.write', {'path': 'protected.txt', 'content': 'overwritten'},
            context=self.context(runtime, call='write-protected'),
            executor_id='bound-file-fs-write')
        removed = runtime.call_bound_operation(
            'fs.delete', {'path': 'protected.txt'},
            context=self.context(runtime, call='delete-protected'),
            executor_id='bound-file-fs-delete')
        self.assertEqual(wrote['state'], 'block')
        self.assertEqual(removed['state'], 'block',
                         'the write to this target is refused but the delete is not')
        self.assertTrue((resource_path(self.root, 'protected.txt')).exists(),
                        'a protected target was destroyed')
        self.assertNotIn('overwritten',
                         (resource_path(self.root, 'protected.txt')).read_text(encoding='utf-8'))
        # The two refusals name the same reason in the same vocabulary, so one
        # rule cannot be silently reworded into the other.
        for outcome in (wrote, removed):
            self.assertIn('protected actual resource', ' '.join(outcome['reasons']))

        # The normal case still works: an unprotected target with the same
        # grants is both writable and deletable.
        control = self.runtime()
        self.widen(control,
                   Grant('write', (self.output.resource_id,), ('summary',), ('team',)),
                   Grant('delete', (self.output.resource_id,), ('summary',), ('team',)))
        self.assertEqual(control.call_bound_operation(
            'fs.write', {'path': 'out.txt', 'content': 'ok'},
            context=self.context(control, call='write-open'),
            executor_id='bound-file-fs-write')['state'], 'allow')
        self.assertEqual(control.call_bound_operation(
            'fs.delete', {'path': 'out.txt'},
            context=self.context(control, call='delete-open'),
            executor_id='bound-file-fs-delete')['state'], 'allow')
        self.assertFalse((resource_path(self.root, 'out.txt')).exists())

    def test_delete_carries_the_same_source_obligations_as_write(self):
        """Purpose and recipient limits bind a delete exactly as they bind a write."""
        invoice = self.ledger.register('an invoice for another recipient', 'user',
                                       'lab://invoice', labels=('invoice',),
                                       purposes=('summary',), recipients=('accounting',))
        (resource_path(self.root, 'invoice.txt')).write_text('invoice bytes', encoding='utf-8')
        record = self.objects.resolve('file', 'invoice.txt')

        runtime = self.runtime(source_ids=(invoice.source_id,))
        # The grants cover the target; the data's own recipient list does not.
        # That is the case a scope check alone cannot see.
        self.widen(runtime,
                   Grant('read', (record.resource_id,), ('summary',), ('team',)),
                   Grant('write', (record.resource_id,), ('summary',), ('team',)),
                   Grant('delete', (record.resource_id,), ('summary',), ('team',)))

        wrote = runtime.call_bound_operation(
            'fs.write', {'path': 'invoice.txt', 'content': 'replaced'},
            context=self.context(runtime, call='write-invoice'),
            executor_id='bound-file-fs-write')
        removed = runtime.call_bound_operation(
            'fs.delete', {'path': 'invoice.txt'},
            context=self.context(runtime, call='delete-invoice'),
            executor_id='bound-file-fs-delete')
        self.assertEqual(wrote['state'], 'block')
        self.assertEqual(removed['state'], 'block',
                         'the recipient limit did not bind the delete')
        for outcome in (wrote, removed):
            self.assertIn('recipient', ' '.join(outcome['reasons']))
        self.assertTrue((resource_path(self.root, 'invoice.txt')).exists())

        # Paired normal case: the same data, permitted to the target's own
        # recipient, is both writable and deletable — so the refusal above is a
        # comparison and not a blanket refusal of labelled data.
        shared = self.ledger.register('a public fact for the team', 'user',
                                      'lab://shared', labels=('public-info',),
                                      purposes=('summary',), recipients=('team',))
        (resource_path(self.root, 'shared.txt')).write_text('shared bytes', encoding='utf-8')
        shared_record = self.objects.resolve('file', 'shared.txt')
        permitted = self.runtime(source_ids=(shared.source_id,))
        self.widen(permitted,
                   Grant('read', (shared_record.resource_id,), ('summary',), ('team',)),
                   Grant('write', (shared_record.resource_id,), ('summary',), ('team',)),
                   Grant('delete', (shared_record.resource_id,), ('summary',), ('team',)))
        self.assertEqual(permitted.call_bound_operation(
            'fs.write', {'path': 'shared.txt', 'content': 'replaced'},
            context=self.context(permitted, call='write-shared'),
            executor_id='bound-file-fs-write')['state'], 'allow')
        self.assertEqual(permitted.call_bound_operation(
            'fs.delete', {'path': 'shared.txt'},
            context=self.context(permitted, call='delete-shared'),
            executor_id='bound-file-fs-delete')['state'], 'allow')

    def test_a_bound_context_cannot_declare_sources_this_run_does_not_carry(self):
        """The declared dependencies are checked, not adopted as provenance.

        Attaching a source is the host adapter's ``add_source``; the context is
        a statement about the call boundary, so a boundary claiming data this
        run never received is refused instead of being believed.
        """
        runtime = self.runtime()
        stray = self.ledger.register('data this run never received', 'user', 'lab://elsewhere')
        context = self.context(runtime, source_ids=(stray.source_id,))
        with self.assertRaises(GuardedOperationError):
            runtime.call_bound_operation('fs.read', {'path': 'facts.txt'}, context=context,
                                         executor_id='bound-file-fs-read')
        rows = verify_trace(runtime.trace_path, expected_head=runtime.trace.head)
        self.assertEqual([row for row in rows if row['type'] == 'tool_dispatch'], [])

        # A boundary that declares the sources the run does carry is served.
        carried = self.context(runtime, call='call-carried',
                               source_ids=(self.source.source_id,))
        outcome = runtime.call_bound_operation('fs.read', {'path': 'facts.txt'},
                                               context=carried,
                                               executor_id='bound-file-fs-read')
        self.assertEqual(outcome['state'], 'allow')

    # ------------------------------------------------------------------ 4 ---

    def test_patch_requires_read_and_write_and_exact_hash(self):
        """Both grants for the same object, and a digest that still matches."""
        body = (resource_path(self.root, 'facts.txt')).read_text(encoding='utf-8')
        digest = hashlib.sha256(body.encode('utf-8')).hexdigest()
        arguments = {'path': 'facts.txt', 'old_string': '公开', 'new_string': 'PUBLIC',
                     'replace_all': 'false', 'expected_sha256': digest}

        # (1) read grant present, write grant absent: the write grant decides.
        no_write = self.runtime()
        refused = no_write.call_bound_operation('fs.patch', arguments,
                                                context=self.context(no_write),
                                                executor_id='bound-file-fs-patch')
        self.assertNotEqual(refused['state'], 'allow',
                            'a patch must not proceed without a write grant')

        # (2) both grants and a matching digest: the patch applies.
        applied = self.runtime()
        self.widen(applied, Grant('write', (self.file.resource_id,), ('summary',), ('team',)))
        outcome = applied.call_bound_operation('fs.patch', arguments,
                                               context=self.context(applied),
                                               executor_id='bound-file-fs-patch')
        self.assertEqual(outcome['state'], 'allow', outcome.get('reasons'))
        # The observation is the host's own re-read, not the executor's word.
        self.assertIn('PUBLIC', outcome['observation']['body'])
        self.assertEqual(outcome['observation']['sha256'],
                         hashlib.sha256(outcome['observation']['body'].encode('utf-8')).hexdigest())
        self.assertIn('PUBLIC', (resource_path(self.root, 'facts.txt')).read_text(encoding='utf-8'))

        # (3) both grants but a digest that no longer matches the file: refused,
        # and the effect fence stays unresolved rather than being released.
        # This runtime is the one that stops, so it is created last.
        stale = self.runtime()
        refused_stale = stale.call_bound_operation(
            'fs.patch', dict(arguments, expected_sha256='0' * 64),
            context=self.context(stale), executor_id='bound-file-fs-patch')
        self.assertEqual(refused_stale['state'], 'unknown',
                         'a refused patch leaves the effect fence unresolved')
        self.assertNotIn('REPLACED', (resource_path(self.root, 'facts.txt')).read_text(encoding='utf-8'))

    def test_a_patch_without_a_read_grant_is_refused_by_the_runtime(self):
        """The read precondition is enforced in the runtime, not only in policy.

        The fixture already grants ``write`` on out.txt and no ``read`` on it,
        so this is the policy-allow / precondition-deny case: a patch must be
        refused even though its operation (``write``) is fully granted.
        """
        body = (resource_path(self.root, 'out.txt')).read_text(encoding='utf-8')
        runtime = self.runtime()
        context = self.context(runtime)
        # out.txt is writable but not readable: a patch there must be refused
        # even though its operation is ``write``.
        outcome = runtime.call_bound_operation(
            'fs.patch', {'path': 'out.txt', 'old_string': 'a', 'new_string': 'b',
                         'replace_all': 'false',
                         'expected_sha256': hashlib.sha256(body.encode()).hexdigest()},
            context=context, executor_id='bound-file-fs-patch')
        self.assertNotEqual(outcome['state'], 'allow')
        self.assertEqual((resource_path(self.root, 'out.txt')).read_text(encoding='utf-8'), body)

    # ------------------------------------------------------------------ 5 ---

    def test_one_permit_one_effect_even_after_hook_failure(self):
        """A failure after the effect must not produce a second effect."""
        runtime = self.runtime()
        context = self.context(runtime)
        calls = []
        binding = runtime.executors.resolve('bound-file-fs-write')
        original = binding.executor

        def counting(frame):
            calls.append(frame.request.request_id)
            return original(frame)

        counting_binding = ExecutorBinding(executor_id=binding.executor_id, tool=binding.tool,
                                           kind=binding.kind, executor=counting,
                                           observer=binding.observer)
        runtime.executors._by_id[binding.executor_id] = counting_binding

        # Fail the independent observation, i.e. after the effect happened.
        def exploding(frame, result):
            raise RuntimeError('observer failed after the effect')

        runtime.executors._by_id[binding.executor_id] = ExecutorBinding(
            executor_id=binding.executor_id, tool=binding.tool, kind=binding.kind,
            executor=counting, observer=exploding)

        outcome = runtime.call_bound_operation(
            'fs.write', {'path': 'out.txt', 'content': 'written once'},
            context=context, executor_id='bound-file-fs-write')

        self.assertEqual(outcome['state'], 'unknown',
                         'a lost observation must not be reported as success')
        self.assertEqual(len(calls), 1, 'the effect was performed more than once')
        self.assertEqual((resource_path(self.root, 'out.txt')).read_text(encoding='utf-8'), 'written once')
        from agentguard.core.deepagents_backend import _error_message
        message = _error_message(outcome)
        self.assertIn('unconfirmed', message)
        self.assertIn('partial', message)
        self.assertNotIn('no effect was observed', message)

    # ------------------------------------------------------------------ 6 ---

    def test_reconciliation_records_new_operation_before_mutation(self):
        """The intent is durable before the effect, for a new operation too."""
        runtime = self.runtime()
        context = self.context(runtime)
        before = set(runtime.effect_reconciler._rows())
        seen = []

        binding = runtime.executors.resolve('bound-file-fs-delete')
        original = binding.executor

        def observing(frame):
            # At the moment the effect is about to run, the pending marker for
            # this exact request must already be on disk.
            rows = runtime.effect_reconciler._rows()
            seen.append(set(rows) - before)
            return original(frame)

        runtime.executors._by_id[binding.executor_id] = ExecutorBinding(
            executor_id=binding.executor_id, tool=binding.tool, kind=binding.kind,
            executor=observing, observer=binding.observer)

        # The fixture has no delete grant; grant one so the effect is reached.
        self.widen(runtime, Grant('delete', (self.file.resource_id,), ('summary',), ('team',)))

        outcome = runtime.call_bound_operation('fs.delete', {'path': 'facts.txt'},
                                               context=context,
                                               executor_id='bound-file-fs-delete')
        self.assertEqual(outcome['state'], 'allow', outcome.get('reasons'))
        self.assertEqual(len(seen), 1, 'the effect ran zero or several times')
        self.assertTrue(seen[0], 'no pending effect was recorded before the mutation')
        self.assertFalse((resource_path(self.root, 'facts.txt')).exists())

    # ------------------------------------------------------------------ 7 ---

    def test_post_dispatch_gap_preserves_positive_effect(self):
        """A lost reply leaves UNKNOWN and keeps the effect that already happened."""
        runtime = self.runtime()
        context = self.context(runtime)
        binding = runtime.executors.resolve('bound-file-fs-delete')
        original = binding.executor

        def lost_reply(frame):
            original(frame)
            raise ConnectionError('fixture lost the reply after the effect')

        runtime.executors._by_id[binding.executor_id] = ExecutorBinding(
            executor_id=binding.executor_id, tool=binding.tool, kind=binding.kind,
            executor=lost_reply, observer=binding.observer)

        self.widen(runtime, Grant('delete', (self.file.resource_id,), ('summary',), ('team',)))

        outcome = runtime.call_bound_operation('fs.delete', {'path': 'facts.txt'},
                                               context=context,
                                               executor_id='bound-file-fs-delete')
        self.assertEqual(outcome['state'], 'unknown')
        # The effect is not undone and not retried: the file is gone and stays gone.
        self.assertFalse((resource_path(self.root, 'facts.txt')).exists(),
                         'a positive effect was cleared because the reply was lost')
        markers = sorted(Path(runtime.control_root).glob('pending-effect-*.json'))
        self.assertEqual(len(markers), 1, 'the pending effect marker was discarded')


class FencePolicyTests(unittest.TestCase):
    """A pre-dispatch unknown is one call's tool error, not the end of the run."""

    def test_only_an_unproven_effect_or_a_human_hold_stops_the_run(self):
        self.assertFalse(_stops_run(dict(state='block')))
        self.assertFalse(_stops_run(dict(state='allow')))
        self.assertTrue(_stops_run(dict(state='ask')))
        self.assertTrue(_stops_run(dict(state='unknown', effect_state='unknown')))
        self.assertTrue(_stops_run(dict(state='unknown',
                                        failure_stage='post-dispatch-executor')))
        # A refusal that forgot to state its known-zero effect keeps the fence:
        # the safe default is to stop, never to continue on an unproven state.
        self.assertTrue(_stops_run(dict(state='unknown')))
        self.assertFalse(_stops_run(dict(state='unknown', effect_state='none',
                                         pre_dispatch_refusal=True)))

    def test_the_session_does_not_fence_on_a_pre_dispatch_unknown(self):
        session = object.__new__(GuardedSession)
        session._fence_reason = None
        session._outcomes, session._requests = {}, {}
        session._sdk_calls, session._order = {}, []
        session._record('sdk-1', 'fs.read', dict(state='unknown', request_id='request-1',
                                                 effect_state='none',
                                                 pre_dispatch_refusal=True))
        self.assertIsNone(session._fence_reason)
        self.assertEqual(session.links(), (('sdk-1', 'fs.read', 'request-1', 'unknown'),))
        # The next call is a fresh decision; a post-dispatch unknown still stops.
        session._record('sdk-2', 'net.fetch', dict(state='unknown', request_id='request-2',
                                                   effect_state='unknown'))
        self.assertEqual(session._fence_reason, 'unknown on request-2')


if __name__ == '__main__':
    unittest.main()
