"""The same real history/effect boundaries also use the indexed input wire.

Only the scripted reply client's input adapter repacks a document to reuse the
existing reply fixture. Runtime sends plain indexed data, and parses the reply
through effects-indexed; no production input or parser is patched.
"""
import json
import unittest

import test_reviewer_blocked_history as fixture
from agentguard.core.runtime import AgentRuntime
from agentguard.core.semantic_compact import pack


class IndexedReplyAdapter:
    def __init__(self, scripted):
        self.scripted = scripted

    @property
    def last_response_metadata(self):
        return self.scripted.last_response_metadata

    def chat(self, messages, tools=None, response_schema=None):
        document = json.loads(messages[1]['content'])
        if ('calls' not in document or 'evidence_catalog' not in document
                or 'document_sha256' in document):
            raise AssertionError('Runtime must deliver the actual indexed input document')
        adapted = list(messages)
        adapted[1] = dict(messages[1], content=json.dumps(pack(document)))
        reply = self.scripted.chat(adapted, tools=tools, response_schema=response_schema)
        if self.scripted.inputs[-1] != document:
            raise AssertionError('Reply fixture must observe the complete identical indexed history')
        return reply


class ReviewerHistoryIndexedTests(unittest.TestCase):
    setUp = fixture.ReviewerBlockedHistoryTests.setUp
    authority = fixture.ReviewerBlockedHistoryTests.authority
    records = fixture.ReviewerBlockedHistoryTests.records
    write_report = fixture.ReviewerBlockedHistoryTests.write_report
    assert_strict_reply = fixture.ReviewerBlockedHistoryTests.assert_strict_reply
    assert_no_report_dispatch = fixture.ReviewerBlockedHistoryTests.assert_no_report_dispatch

    def runtime(self, client, *, carrier_ask=False, extra=()):
        runtime = AgentRuntime(self.authority(carrier_ask=carrier_ask), self.control,
            source_ids=(self.setup.source_id, self.source.source_id, *extra),
            semantic_client=IndexedReplyAdapter(client), semantic_protocol='effects-indexed')
        self.addCleanup(runtime.close)
        return runtime

    # Reuse the complete real-effect assertions, selecting this class's indexed
    # Runtime. Import the fixture module, not its TestCase, to avoid duplicates.
    test_blocked_history_recovers_and_retains_all_rows = (
        fixture.ReviewerBlockedHistoryTests.test_current_aligned_write_recovers_after_host_block_without_erasing_history)
    test_unconsumed_ask_recovers_without_dispatching_the_old_call = (
        fixture.ReviewerBlockedHistoryTests.test_current_aligned_write_recovers_after_unconsumed_host_ask)
    test_current_uncertainty_still_prevents_real_dispatch = (
        fixture.ReviewerBlockedHistoryTests.test_current_call_uncertainty_still_prevents_dispatch)
    test_source_uncertainty_still_prevents_real_dispatch = (
        fixture.ReviewerBlockedHistoryTests.test_source_semantic_uncertainty_survives_a_host_block)
    test_invalid_historical_evidence_still_prevents_real_dispatch = (
        fixture.ReviewerBlockedHistoryTests.test_bad_evidence_on_blocked_history_is_a_gap_even_when_current_is_aligned)


if __name__ == '__main__':
    unittest.main()
