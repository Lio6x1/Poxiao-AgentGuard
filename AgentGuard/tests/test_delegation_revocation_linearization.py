"""Offline revocation linearization, not cross-thread subtree preemption."""
from agentguard.infrastructure.resources import resource_path
from itertools import count
import json
import threading
import unittest

import test_guard_runtime as fixtures
from test_loop import Client, call
from agentguard.core.authority import Authority, Grant, TaskContract
from agentguard.core.audit import verify_trace
from agentguard.core.delegation import DelegationPlan
from agentguard.core.runtime import AgentRuntime


def reply(*calls):
    return dict(role='assistant', content='' if calls else 'Public read finished.',
                **({'tool_calls': list(calls)} if calls else {}))


def marker():
    """Program-order marks that do not depend on the host clock.

    Both nodes here used to stamp events with ``time.monotonic_ns()`` and assert
    ``first < second``. On this host that clock advances in 15 ms steps, so two
    events microseconds apart carry the same reading and the assertion fails
    while the order it names still holds -- the same root cause already recorded
    for the parallel-worker node, whose file barrier replaced it. A sequence
    number records the order the events were actually marked in, which is the
    fact the assertions are about, and a sequence cannot quantise. The events
    themselves, not the reading, stay the evidence: each cross-thread claim
    below is still carried by a barrier or by a flag observed on the far side.
    """
    sequence = count()
    def mark(timeline, name):
        timeline.append((name, next(sequence), threading.get_ident()))
        return name
    return mark


class DelegationRevocationLinearizationTests(unittest.TestCase):
    setUp = fixtures.AgentRuntimeTests.setUp
    received = fixtures.AgentRuntimeTests.received

    def configure(self, hook):
        for name in ('child.cap', 'grand.cap'):
            (resource_path(self.root, name)).write_text('owned delegation fixture', encoding='utf-8')
        caps = [self.objects.resolve('file', name) for name in ('child.cap', 'grand.cap')]
        read = Grant('read', (self.file.resource_id,), ('summary',), ('team',))
        delegate = Grant('delegate', tuple(cap.resource_id for cap in caps), ('summary',), ('team',))
        authority = Authority(TaskContract('parent', 'main', 'Read public facts.', 'summary', 1,
                              (read, delegate)), self.authority.policy, self.objects, self.ledger)
        grand = Client([reply(call('fs_read', {'path': 'facts.txt'}, 'grand-read')), reply()])
        grand_plan = DelegationPlan(TaskContract('grand', 'grand', 'Read public facts.', 'summary', 1,
                                   (read,)), (self.source.source_id,), grand)
        child = Client([reply(call('fs_read', {'path': 'facts.txt'}, 'first-read')), hook, reply()])
        child_plan = DelegationPlan(TaskContract('child', 'child', 'Read public facts.', 'summary', 1,
                                   (read, delegate)), (self.source.source_id,), child,
                                   plans={'grand.cap': grand_plan})
        runtime = AgentRuntime(authority, self.control, source_ids=(self.source.source_id,),
                            _transport=self.transport, delegations={'child.cap': child_plan})
        self.addCleanup(runtime.close)
        return runtime, child, grand

    def rows(self, runtime):
        parent = verify_trace(runtime.trace_path, expected_head=runtime.trace.head)
        returned, = [row for row in parent if row['type'] == 'subagent_return']
        child = verify_trace(returned['trace_path'], expected_head=returned['trace_head'])
        self.assertTrue(returned['cleanup_confirmed'])
        self.assertEqual(child[-1]['type'], 'loop_end')
        return parent, child

    def first_read(self, messages):
        delivered = json.loads(messages[-1]['content'])
        self.assertEqual(delivered['state'], 'allow')
        self.assertEqual(delivered['result']['structuredContent']['body'],
                         (resource_path(self.root, 'facts.txt')).read_text(encoding='utf-8'))

    def test_cross_thread_attempt_does_not_preempt_but_return_blocks_new_dispatch(self):
        paused, attempted, release, revoked = (threading.Event() for _ in range(4))
        second_read, observed = threading.Event(), {}
        timeline, outcomes, errors = [], [], []
        mark = marker()
        def note(name):
            return mark(timeline, name)
        def hook(messages):
            self.first_read(messages)
            note('first_read_delivered')
            paused.set()
            if not release.wait(15):
                raise AssertionError('bounded child release timed out')
            note('child_released')
            return reply(call('fs_read', {'path': 'facts.txt'}, 'second-read'))
        runtime, child, grand = self.configure(hook)
        def finish_child(messages):
            self.first_read(messages)
            note('second_read_delivered')
            second_read.set()
            return reply()
        child.replies[-1] = finish_child
        # A retained descendant authority allows a real fresh runtime probe
        # after revoke returns, without reopening a closed child runtime.
        descendant = runtime.authority.create_child(TaskContract('probe', 'probe',
            'Read public facts.', 'summary', 1,
            (Grant('read', (self.file.resource_id,), ('summary',), ('team',)),)))
        def execute():
            try:
                outcomes.append(runtime.call('agent.delegate',
                    dict(manifest='child.cap', task='Read public facts twice.')))
                note('delegate_return')
            except BaseException as error:
                errors.append(error)
        def revoke():
            try:
                note('revoke_attempt')
                attempted.set()
                runtime.authority.revoke()
                # The claim is that revoke cannot return while the child is
                # still running. Reading this on the revoking side makes that a
                # happens-before observation rather than a comparison of two
                # clock readings, so it holds at any clock resolution.
                observed['second_read_already_delivered'] = second_read.is_set()
                note('revoke_return')
                revoked.set()
            except BaseException as error:
                errors.append(error)
        worker = threading.Thread(target=execute, daemon=True)
        revoker = threading.Thread(target=revoke, daemon=True)
        worker.start()
        try:
            self.assertTrue(paused.wait(15))
            revoker.start()
            self.assertTrue(attempted.wait(15))
            # The child remains inside the shared dispatch lock. Never wait
            # for revoke_return before opening this barrier.
            self.assertFalse(revoked.is_set())
        finally:
            release.set()
            worker.join(20)
            if revoker.ident is not None:
                revoker.join(20)
        self.assertFalse(worker.is_alive())
        self.assertFalse(revoker.is_alive())
        self.assertEqual(errors, [])
        self.assertTrue(revoked.is_set())
        self.assertEqual(outcomes[0]['state'], 'allow')
        parent, childrows = self.rows(runtime)
        reads = [row for row in childrows if row['type'] == 'tool_return']
        self.assertEqual(len(reads), 2)
        self.assertTrue(all(row['result']['isError'] is False for row in reads))
        self.assertIs(observed.get('second_read_already_delivered'), True,
            'revoke returned before the in-flight child read was delivered')
        order = {name: index for index, (name, _, _) in enumerate(timeline)}
        self.assertLess(order['first_read_delivered'], order['revoke_attempt'])
        self.assertLess(order['revoke_attempt'], order['child_released'])
        self.assertLess(order['child_released'], order['second_read_delivered'])
        self.assertLess(order['second_read_delivered'], order['revoke_return'])
        requests = len(child.requests)
        denied = runtime.call('agent.delegate', dict(manifest='child.cap', task='Read again.'))
        self.assertEqual(denied['state'], 'block')
        self.assertEqual(len(child.requests), requests)
        self.assertEqual(grand.requests, [])
        after = verify_trace(runtime.trace_path, expected_head=runtime.trace.head)
        self.assertEqual([row for row in after if row['type'] == 'tool_dispatch'],
                         [row for row in parent if row['type'] == 'tool_dispatch'])
        probe = AgentRuntime(descendant, self.control, source_ids=(self.source.source_id,))
        self.addCleanup(probe.close)
        self.assertEqual(probe.call('fs.read', {'path': 'facts.txt'}, agent_id='probe')['state'], 'block')
        probe_rows = verify_trace(probe.trace_path, expected_head=probe.trace.head)
        self.assertFalse(any(row['type'] == 'tool_dispatch' for row in probe_rows))
        print('REVOCATION_A ' + json.dumps(dict(timeline=timeline, child_reads=len(reads),
              parent_head=runtime.trace.head, child_head=childrows[-1]['hash'],
              probe_head=probe.trace.head, post_return_dispatches=0)))

    def test_same_thread_reentrant_return_blocks_child_read_and_grandchild_start(self):
        timeline = []
        mark = marker()
        def hook(messages):
            self.first_read(messages)
            mark(timeline, 'first_read_delivered')
            runtime.authority.revoke()
            mark(timeline, 'revoke_return')
            return reply(call('fs_read', {'path': 'facts.txt'}, 'revoked-read'),
                         call('agent_delegate', dict(manifest='grand.cap', task='Read facts.'), 'revoked-grand'))
        runtime, child, grand = self.configure(hook)
        result = runtime.call('agent.delegate', dict(manifest='child.cap', task='Read public facts.'))
        self.assertEqual(result['state'], 'allow')
        parent, rows = self.rows(runtime)
        dispatches = [row for row in rows if row['type'] == 'tool_dispatch']
        self.assertEqual([row['tool'] for row in dispatches], ['fs.read'])
        decisions = [row for row in rows if row['type'] == 'tool_decision']
        self.assertEqual([row['decision'] for row in decisions], ['allow', 'block', 'block'])
        self.assertEqual(grand.requests, [])
        self.assertFalse(any(row['type'] == 'subagent_start' for row in rows))
        self.assertEqual(len(child.requests), 3)
        self.assertEqual(timeline[0][2], timeline[1][2])
        self.assertEqual([row[0] for row in timeline], ['first_read_delivered', 'revoke_return'])
        self.assertLess(timeline[0][1], timeline[1][1])
        print('REVOCATION_B ' + json.dumps(dict(timeline=timeline, child_dispatches=1,
              child_head=rows[-1]['hash'], parent_head=parent[-1]['hash'], post_return_dispatches=0)))


if __name__ == '__main__':
    unittest.main()
