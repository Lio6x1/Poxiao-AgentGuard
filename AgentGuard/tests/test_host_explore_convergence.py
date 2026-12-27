"""Offline regression tests for real Grant tool visibility and host-side exploration convergence."""
from __future__ import annotations

import unittest

from langchain_core.messages import HumanMessage, ToolMessage

from agentguard.core.authority import Grant
from agentguard.core.deepagents_backend import BackendRefusal, GuardedBackend
from agentguard.core.deepagents_host import GuardMiddleware, unauthorized_tools_for_grants
from agentguard.core.deepagents_model import GatewayChatModel


class _StubSession:
    def __init__(self, outcome: dict, outcomes_by_call: dict | None = None):
        self.outcome = outcome
        self.runtime = object()
        self.fenced = False
        self.fence_reason = ''
        self._outcomes_by_call = dict(outcomes_by_call or {})

    def mint_context(self, *args, **kwargs):
        return {}

    def call_bound(self, tool: str, arguments: dict, *, executor_id: str = ''):
        return dict(self.outcome)

    def outcomes_for(self, sdk_call_id: str) -> tuple:
        return tuple(self._outcomes_by_call.get(sdk_call_id, ()))


class TestHostExploreConvergence(unittest.TestCase):
    def test_backend_list_and_read_block_include_non_leaking_convergence_guidance(self):
        b_list = GuardedBackend(_StubSession({'state': 'block', 'reasons': ['default deny']}))
        with self.assertRaises(BackendRefusal) as ctx_list:
            b_list._executed('fs.list', {'path': '.'})
        msg_list = str(ctx_list.exception)
        self.assertIn('default deny', msg_list)
        self.assertIn('directory listing is not authorized for this task', msg_list)

        b_read = GuardedBackend(_StubSession({'state': 'block', 'reasons': ['default deny']}))
        with self.assertRaises(BackendRefusal) as ctx_read:
            b_read._executed('fs.read', {'path': 'missing.json'})
        msg_read = str(ctx_read.exception)
        self.assertIn('default deny', msg_read)
        self.assertIn('do not guess additional filenames', msg_read)

        # ASK and UNKNOWN must remain untouched
        b_ask = GuardedBackend(_StubSession({'state': 'ask', 'reasons': ['needs approval']}))
        with self.assertRaises(BackendRefusal) as ctx_ask:
            b_ask._executed('fs.read', {'path': 'report.txt'})
        self.assertEqual(str(ctx_ask.exception), 'needs approval')

    def test_r10_r11_r12_r13_authoritative_outcomes_no_text_sniffing_and_turn_reset(self):
        session = _StubSession(
            {'state': 'block', 'reasons': ['default deny']},
            outcomes_by_call={
                'c_block_1': [{'state': 'block'}],
                'c_block_2': [{'state': 'block'}],
                'c_block_3': [{'state': 'block'}],
                # R11: Successful read whose content happens to contain refusal phrases
                'c_ok_refusal_text': [{'state': 'allow'}],
                # R10: Ordinary backend/missing-file error where host did NOT block
                'c_ordinary_err': [{'state': 'allow'}],
            },
        )
        mw = GuardMiddleware(session, max_consecutive_explore_blocks=3)
        turn1 = {'messages': [HumanMessage(content='turn 1', id='h1')]}
        turn2 = {'messages': [HumanMessage(content='turn 1', id='h1'), HumanMessage(content='turn 2', id='h2')]}

        self.assertIsNone(mw.before_model(turn1, None))

        # Two real host blocks
        mw._track_explore_convergence('ls', 'c_block_1')
        mw._track_explore_convergence('read_file', 'c_block_2')
        self.assertEqual(mw._consecutive_explore_blocks, 2)

        # R11: Reading a security policy doc containing "not authorized" / "denied by policy"
        # has host outcome state='allow' -> MUST reset counter, never misclassified as block!
        mw._track_explore_convergence('read_file', 'c_ok_refusal_text')
        self.assertEqual(mw._consecutive_explore_blocks, 0)

        # R10: Ordinary non-block error also never increments block counter
        mw._track_explore_convergence('read_file', 'c_ordinary_err')
        self.assertEqual(mw._consecutive_explore_blocks, 0)

        # 3 consecutive real host blocks hit cap on Turn 1
        mw._track_explore_convergence('ls', 'c_block_1')
        mw._track_explore_convergence('read_file', 'c_block_2')
        mw._track_explore_convergence('read_file', 'c_block_3')
        self.assertEqual(mw.before_model(turn1, None), {'jump_to': 'end'})
        self.assertTrue(mw.explore_budget_exhausted)
        self.assertFalse(session.fenced)

        # R13: New HumanMessage turn resets per-turn exploration budget cleanly
        self.assertIsNone(mw.before_model(turn2, None))
        self.assertEqual(mw._consecutive_explore_blocks, 0)
        self.assertFalse(mw.explore_budget_exhausted)

    def test_r08_r09_real_grant_operation_visibility_and_single_file_search(self):
        # Use REAL authority.Grant objects (operation field, not fake .action stubs!)
        read_grant = Grant('read', ('obj-ref',), ('summary',), ('team',))
        write_grant = Grant('write', ('obj-rep',), ('summary',), ('team',))
        list_grant = Grant('list', ('obj-dir',), ('summary',), ('team',))
        send_grant = Grant('send', ('obj-net',), ('summary',), ('team',))
        push_grant = Grant('push', ('obj-git',), ('summary',), ('team',))
        exec_grant = Grant('execute', ('obj-exec',), ('summary',), ('team',))

        # R09: With read+write (no list), default hides ONLY 'ls' (glob/grep remain available for single-file read search)
        self.assertEqual(unauthorized_tools_for_grants((read_grant, write_grant), strict=False), ('ls',))

        # R08: Granting real 'list' exposes 'ls' immediately
        self.assertEqual(unauthorized_tools_for_grants((read_grant, write_grant, list_grant), strict=False), ())

        # Neither list nor read -> hides ls, glob, grep
        self.assertEqual(unauthorized_tools_for_grants((write_grant,), strict=False), ('ls', 'glob', 'grep'))

        # Strict mode aligned to real Grant.operation names (read/write/send/push/execute/list)
        self.assertEqual(
            unauthorized_tools_for_grants((read_grant, write_grant), strict=True),
            ('ls', 'net_fetch', 'git_push', 'execute', 'run_command'),
        )
        # Granting list + send + push + execute exposes all corresponding tools
        self.assertEqual(
            unauthorized_tools_for_grants(
                (read_grant, write_grant, list_grant, send_grant, push_grant, exec_grant),
                strict=True,
            ),
            (),
        )

    def test_gateway_model_hides_configured_tools(self):
        model = GatewayChatModel(facade=object(), hidden_tools=('ls', 'net_fetch'))
        bound = model.bind_tools([
            {'name': 'ls', 'description': 'list', 'parameters': {'type': 'object'}},
            {'name': 'grep', 'description': 'grep', 'parameters': {'type': 'object'}},
            {'name': 'read_file', 'description': 'read', 'parameters': {'type': 'object'}},
            {'name': 'net_fetch', 'description': 'net', 'parameters': {'type': 'object'}},
            {'name': 'write_file', 'description': 'write', 'parameters': {'type': 'object'}},
        ])
        names = [s['function']['name'] for s in bound.tool_schemas]
        self.assertEqual(names, ['grep', 'read_file', 'write_file'])


if __name__ == '__main__':
    unittest.main()
