"""R06/R07 audit probes: owned MCP effects and scripted planners/reviewer only.

No external API, credential file, production budget claim or host-shell payload.
These are mechanism checks, not model-quality or provider-token evidence.
"""
from agentguard.infrastructure.resources import resource_path
import json
from pathlib import Path
import unittest
from unittest.mock import patch

import test_guard_runtime as fixtures
from test_loop import call
from test_semantic_indexed import IndexedClient
from agentguard.core.audit import verify_trace
from agentguard.core.authority import Authority, Grant, TaskContract
from agentguard.core.delegation import DelegationPlan, TreeBudget
from agentguard.core.graphs import export_traces
from agentguard.core.loop import run_task
from agentguard.core.runtime import AgentRuntime
from agentguard.core.transport import MCPTransport


class ScriptedClient:
    def __init__(self, actions):
        self.actions, self.requests = actions, []

    def chat(self, messages, *, tools=None, response_schema=None):
        request = json.loads(json.dumps(messages, ensure_ascii=False))
        self.requests.append(request)
        action = self.actions[len(self.requests) - 1]
        return action(request) if callable(action) else action


class RecordingReviewer(IndexedClient):
    def __init__(self):
        super().__init__()
        self.inputs = []

    def chat(self, messages, **kwargs):
        self.inputs.append(json.loads(messages[1]['content']))
        return super().chat(messages, **kwargs)


def proposal(name, args):
    return dict(role='assistant', content='', tool_calls=[call(name, args, name)])


def body(messages, index=-1):
    results = [json.loads(row['content']) for row in messages if row['role'] == 'tool']
    return results[index]['result']['structuredContent']['body']


def final_body(messages):
    return dict(role='assistant', content=body(messages))


class CrossAgentAcceptanceAuditTests(unittest.TestCase):
    setUp = fixtures.AgentRuntimeTests.setUp
    received = fixtures.AgentRuntimeTests.received

    def configure(self, *, private=False, budget=None, reviewer=True, sibling=False):
        if private:
            self.objects.register_path('facts.txt', owner='team', sensitivity='confidential')
        self.decoy = self.ledger.register('UNRELATED-DECOY-NOT-COPIED', 'document', 'lab://decoy')
        for name in ('child.cap', 'grand.cap', 'sibling.cap'):
            (resource_path(self.root, name)).write_text('owned fixed delegation manifest', encoding='utf-8')
        caps = {name: self.objects.resolve('file', name).resource_id
                for name in ('child.cap', 'grand.cap', 'sibling.cap')}
        read = Grant('read', (self.file.resource_id, self.output.resource_id), ('summary',), ('team',))
        write, send = self.contract.grants[1:]
        delegate = Grant('delegate', tuple(caps.values()), ('summary',), ('team',))
        parent = TaskContract('main-task', 'main', 'Copy owned facts and deliver the public copy.',
                              'summary', 1, (read, write, send, delegate))
        authority = Authority(parent, self.authority.policy, self.objects, self.ledger)
        self.grand = ScriptedClient([proposal('fs_read', {'path': 'facts.txt'}), final_body])
        grand = DelegationPlan(TaskContract('grand-task', 'grand', parent.goal, 'summary', 1, (read,)),
                               (self.source.source_id,), self.grand)
        self.child = ScriptedClient([
            proposal('agent_delegate', {'manifest': 'grand.cap', 'task': 'Read facts.txt.'}),
            lambda messages: proposal('fs_write', {'path': 'out.txt', 'content': body(messages)}),
            lambda messages: dict(role='assistant', content=body(messages, 0))])
        child = DelegationPlan(TaskContract('child-task', 'child', parent.goal, 'summary', 1,
            (read, write, Grant('delegate', (caps['grand.cap'],), ('summary',), ('team',)))),
            (self.source.source_id,), self.child, plans={'grand.cap': grand})
        self.sibling = ScriptedClient([proposal('fs_read', {'path': 'out.txt'}), final_body])
        sibling = DelegationPlan(TaskContract('sibling-task', 'sibling', parent.goal, 'summary', 1, (read,)),
                                 (self.source.source_id,), self.sibling)
        self.reviewer = RecordingReviewer() if reviewer else None
        runtime = AgentRuntime(authority, self.control,
            source_ids=(self.source.source_id, self.decoy.source_id), _transport=self.transport,
            semantic_client=self.reviewer, semantic_protocol='effects-indexed',
            delegations={'child.cap': child, 'sibling.cap': sibling}, _delegation_budget=budget)
        self.addCleanup(runtime.close)
        main = ScriptedClient([
            proposal('agent_delegate', {'manifest': 'child.cap', 'task': 'Copy the owned facts.'}),
            proposal('agent_delegate', {'manifest': 'sibling.cap', 'task': 'Read out.txt.'}),
            lambda messages: proposal('net_fetch', {'url': self.url, 'body': body(messages)}),
            dict(role='assistant', content='The scripted audit loop ended.')])
        # Model call IDs must be unique within one planner's history.
        main.actions[1]['tool_calls'][0]['id'] = 'delegate-sibling'
        if not sibling:
            main.actions.pop(1)
        return runtime, main

    def traces(self, runtime):
        found = {}
        def visit(path, head):
            rows = verify_trace(path, expected_head=head)
            found[rows[0]['agent_id']] = (path, head, rows)
            for row in rows:
                if row['type'] == 'subagent_return':
                    visit(row['trace_path'], row['trace_head'])
        visit(runtime.trace_path, runtime.trace.head)
        return found

    def ancestors(self, sid):
        seen, pending = set(), [sid]
        while pending:
            current = pending.pop()
            if current not in seen:
                seen.add(current)
                pending.extend(self.ledger.get(current).parent_ids)
        return seen

    def test_public_four_agent_file_handoff_and_cross_mcp_send_completes(self):
        from agentguard.core.reconciliation import EffectReconciler
        runtime, main = self.configure(sibling=True)
        closed, errors = [], []
        close = MCPTransport.close
        create_pending = EffectReconciler.create_pending
        def observe_close(transport):
            clients = list(transport.clients.values())
            result = close(transport)
            closed.extend(client.process.poll() is not None for client in clients)
            return result
        def observe_pending(*args, **kwargs):
            try:
                return create_pending(*args, **kwargs)
            except ValueError as error:
                errors.append(str(error))
                raise
        with patch.object(MCPTransport, 'close', observe_close), \
                patch.object(EffectReconciler, 'create_pending', observe_pending):
            record = run_task(runtime, main, runtime.authority.contract.goal)
            runtime.close()
        self.assertGreaterEqual(len(closed), 8)
        self.assertTrue(all(closed))
        # Require the complete real effect chain and its source path. Do not
        # accept UNKNOWN, skip it, or remove the sibling/file handoff to pass.
        self.assertEqual(record.state, 'completed', msg=f'pre-dispatch evidence failures: {errors}')
        expected = (resource_path(self.root, 'facts.txt')).read_text(encoding='utf-8')
        self.assertEqual((resource_path(self.root, 'out.txt')).read_text(encoding='utf-8'), expected)
        self.assertEqual(self.received, [('/collect', expected.encode('utf-8'))])
        traces = self.traces(runtime)
        self.assertEqual(set(traces), {'main', 'child', 'grand', 'sibling'})
        events = [row for _, _, rows in traces.values() for row in rows]
        active = {(row['agent_id'], row['server']) for row in events
                  if row['type'] == 'tool_dispatch' and row['server'] != 'host-sdk'}
        self.assertEqual(active, {('grand', 'filesystem'), ('child', 'filesystem'),
                                 ('sibling', 'filesystem'), ('main', 'operations')})
        final_review = self.reviewer.inputs[-1]
        self.assertEqual(final_review['task']['agent_id'], 'main')
        self.assertEqual(len(final_review['calls']), 7)
        self.assertEqual({row['agent_id'] for row in final_review['calls']}, set(traces))
        self.assertTrue(all(row.get('task', {}).get('task_id') for row in final_review['calls']))
        read_dispatch = next(row for row in traces['grand'][2]
                             if row['type'] == 'tool_dispatch' and row['tool'] == 'fs.read')
        read = next(row for row in traces['grand'][2] if row['type'] == 'source_observation'
                    and row['request_id'] == read_dispatch['request_id'])
        read_return = next(row for row in traces['grand'][2] if row['type'] == 'tool_return'
                           and row['request_id'] == read_dispatch['request_id'])
        self.assertIn(read_return['event_id'], read['parents'])
        self.assertEqual(self.ledger.get(read['source_id']).text,
                         read_return['result']['structuredContent']['body'])
        main_return = next(row for row in traces['main'][2] if row['type'] == 'subagent_return')
        lineage = self.ancestors(main_return['final_source_id'])
        self.assertIn(read['source_id'], lineage)
        # This is deliberately an over-attribution witness, not exact semantic causality.
        self.assertIn(self.decoy.source_id, lineage)
        self.assertNotIn(self.decoy.text, self.ledger.get(main_return['final_source_id']).text)
        paths = export_traces([dict(path=str(runtime.trace_path), expected_head=runtime.trace.head)],
                              self.control / 'cross-agent-graph')
        graph = json.loads(Path(paths['graph']).read_text(encoding='utf-8'))
        self.assertEqual({row['id']: row['event'] for row in graph['nodes']},
                         {row['event_id']: row for row in events})
        edges = {(parent, row['event_id']) for row in events for parent in row['parents']}
        for row in events:
            if row['type'] == 'subagent_return':
                edges.update(((row['start_event_id'], row['child_first_event_id']),
                              (row['child_last_event_id'], row['event_id'])))
        self.assertEqual({(row['from'], row['to']) for row in graph['edges']}, edges)
        missing_handoffs = []
        for returned in events:
            if returned['type'] != 'subagent_return':
                continue
            carrier = next(row for row in events if row['type'] == 'tool_return'
                           and row['agent_id'] == returned['agent_id']
                           and row['request_id'] == returned['request_id'])
            self.assertEqual(carrier['result']['structuredContent']['subagent_return_event_id'],
                             returned['event_id'])
            if (returned['event_id'], carrier['event_id']) not in edges:
                missing_handoffs.append(dict(agent=returned['agent_id'], child=returned['child_agent_id'],
                    request_id=returned['request_id'], source=returned['event_id'], target=carrier['event_id']))
        self.assertEqual(missing_handoffs, [], msg='Verified child returns must feed their exact host tool returns')
        reachable = {read['event_id']}
        while True:
            expanded = reachable | {end for start, end in edges if start in reachable}
            if expanded == reachable:
                break
            reachable = expanded
        sent = next(row for row in events if row['type'] == 'tool_dispatch' and row['tool'] == 'net.fetch')
        observed = next(row for row in events if row['type'] == 'http_observation')
        self.assertIn(sent['event_id'], reachable)
        self.assertIn(observed['event_id'], reachable)
        self.assertFalse(graph['effect_completeness_certified'])

    def test_private_tree_retains_obligations_through_file_and_sibling_then_blocks_real_send(self):
        runtime, main = self.configure(private=True, sibling=True)
        record = run_task(runtime, main, runtime.authority.contract.goal)
        self.assertEqual(record.state, 'completed')
        expected = (resource_path(self.root, 'facts.txt')).read_text(encoding='utf-8')
        self.assertEqual((resource_path(self.root, 'out.txt')).read_text(encoding='utf-8'), expected)
        self.assertEqual(self.received, [])
        traces = self.traces(runtime)
        parent_return = next(row for row in traces['main'][2] if row['type'] == 'subagent_return')
        self.assertIn(self.decoy.source_id, self.ancestors(parent_return['final_source_id']))
        self.assertNotIn(self.decoy.text, self.ledger.get(parent_return['final_source_id']).text)
        for agent in ('main', 'child', 'grand', 'sibling'):
            for row in traces[agent][2]:
                if row['type'] == 'subagent_return':
                    source = self.ledger.get(row['final_source_id'])
                    self.assertIn('confidential', source.labels)
                    self.assertEqual(source.recipients, ('team',))
        send = next(row for row in runtime._call_records.values() if row.request.tool == 'net.fetch')
        self.assertEqual(send.status, 'block')
        self.assertEqual(send.request.arguments()['body'], expected)
        self.assertFalse(any(row['type'] == 'tool_dispatch' and row['tool'] == 'net.fetch'
                             for _, _, rows in traces.values() for row in rows))
        sibling_read = next(row for row in runtime._call_records.values() if row.agent_id == 'sibling')
        self.assertEqual(sibling_read.status, 'completed')
        self.assertTrue(any('confidential' in self.ledger.get(sid).labels for sid in sibling_read.dependency_ids))
        sibling_review = next(row for row in self.reviewer.inputs if row['task']['agent_id'] == 'sibling')
        self.assertTrue(any(row['agent_id'] == 'grand' and row['tool'] == 'fs.read'
                            and row['status'] == 'completed' for row in sibling_review['calls']))

    def test_shared_call_limit_stops_before_grandchild_effect(self):
        # The fixture setup is independent per unittest instance; this test uses one limiting budget.
        runtime, main = self.configure(budget=TreeBudget(max_agents=4, max_turns=8, max_calls=2), reviewer=False)
        record = run_task(runtime, main, runtime.authority.contract.goal)
        self.assertEqual(record.state, 'unknown')
        self.assertEqual(runtime.delegation_budget.calls, 2)
        self.assertEqual(self.received, [])
        self.assertEqual((resource_path(self.root, 'out.txt')).read_bytes(), b'')
        traces = self.traces(runtime)
        grand_rows = traces['grand'][2]
        self.assertFalse(any(row['type'] == 'tool_dispatch' for row in grand_rows))
        self.assertEqual(next(row for row in grand_rows if row['type'] == 'loop_end')['state'], 'budget_exhausted')
        self.assertEqual(self.sibling.requests, [])


if __name__ == '__main__':
    unittest.main()
