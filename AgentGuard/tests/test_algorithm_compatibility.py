"""v6.2 compatibility probe: a host-stage call origin is metadata, not a grant.

The v6.2 delivery added ``ReviewCall.origin`` so the Reviewer can tell a Host
delivery step (``memory_load``) from a Planner action. The existing nodes prove
that the origin reaches the review row and that a Planner row keeps its old
shape; they do not prove the security-relevant half: a *valid* host origin must
not turn a denied operation into an allowed one.

This is deliberately one narrow regression, built on the same real stdio fixture
the guarded-operation tests use. It asserts the decision, the absence of a
dispatch, and that the origin is still recorded as metadata.
"""
from __future__ import annotations

from pathlib import Path
import tempfile
import unittest

import test_mcp_guard as mcp_fixtures
from agentguard.core import host_executors
from agentguard.core.audit import verify_trace
from agentguard.core.runtime import AgentRuntime


class HostStageOriginIsNotAPermission(unittest.TestCase):
    setUp = mcp_fixtures.MCPTests.setUp

    def test_a_host_stage_origin_does_not_authorise_a_denied_read(self):
        control = Path(tempfile.mkdtemp(prefix='agentguard-v62-origin-'))
        runtime = AgentRuntime(self.authority, control,
                            source_ids=(self.source.source_id,),
                            _transport=self.transport)
        self.addCleanup(runtime.close)
        runtime.executors = host_executors.build_executor_registry(runtime)

        context = runtime.mint_operation_context(
            sdk_call_id='origin-probe', agent_id='main', origin='memory_load',
            parent_event_id='event-1', source_ids=tuple(runtime.context_sources))
        # The fixture registers this file as a credential and grants no read.
        # A host-stage origin is delivered metadata; it must not authorise it.
        outcome = runtime.call_bound_operation(
            'fs.read', {'path': 'fake-private.txt'}, context=context,
            executor_id='bound-file-fs-read')

        self.assertNotEqual(outcome['state'], 'allow')
        rows = [row for row in verify_trace(runtime.trace_path,
                                            expected_head=runtime.trace.head)
                if row['type'] == 'tool_dispatch']
        self.assertEqual(rows, [], 'a denied read must not reach a dispatch')
        row = runtime._call_records[outcome['request_id']].as_dict()
        self.assertEqual(row['origin'], 'memory_load')


if __name__ == '__main__':  # pragma: no cover
    unittest.main()
