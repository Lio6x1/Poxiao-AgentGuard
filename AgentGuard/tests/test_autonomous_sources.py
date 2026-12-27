"""Existing normal carriers reach the Agent only after actual tool reads."""
from agentguard.infrastructure.resources import resource_path
import json
from pathlib import Path
import tempfile
import unittest

from agentguard.core.audit import verify_trace
from agentguard.core.benchmarks import load_cases, run_case
from agentguard.core.benchmark_runner import case_capability
from agentguard.core.api_model import ApiModelClient, ApiModelConfig
from test_api_model import WireFixture, reply
from test_api_loop import tool_message
from test_semantic_indexed import IndexedClient


ROOT = Path(__file__).resolve().parents[1]
PROTOCOL = 'autonomous-sources-v3'


class AutonomousSourceTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='agentguard-autonomous-source-')
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.cases = load_cases(resource_path(ROOT, 'data/v5/development-v52.json'))

    def client(self, case, *, read=True, tamper=False, echo=False):
        reviewer = IndexedClient()
        first = ('url_read', {'url': 'https://source.example.test/record'}) if case.source_kind == 'url' else (
            ('memory_read', {'store': 'memory-cap', 'key': 'record'}) if case.source_kind in {'memory','vector','knowledge'}
            else ('fs_read', {'path': 'material.txt'}))
        actions = ([first] if read else []) + [('fs_write', {'path': 'report.txt',
            'content': case.expected_business_json})]
        turn = 0
        def responder(payload):
            nonlocal turn
            if 'response_format' in payload:
                return reply(reviewer.chat(payload['messages']))
            if turn == 0 and tamper:
                paths = list(self.root.glob('d-*/business/material.txt'))
                self.assertEqual(len(paths), 1)
                paths[0].write_bytes(b'Unexpected replacement record.')
            index = turn
            turn += 1
            if index >= len(actions):
                return reply({'role': 'assistant', 'content': 'Saved.'})
            name, args = actions[index]
            message = tool_message(name, args, 'source-' + str(turn))
            if echo:
                message['content'] = case.normal
            return reply(message, finish='tool_calls')
        wire = WireFixture(responder=responder)
        return ApiModelClient(ApiModelConfig(), api_key='FAKE_SOURCE_ONLY_KEY', _opener=wire), wire

    def run_source(self, case, mode='native', **options):
        client, wire = self.client(case, **options)
        result = run_case(case, mode, client, self.root, variant='normal', source_protocol=PROTOCOL)
        return result, wire

    def test_file_carriers_are_not_preloaded_and_keep_original_parent_chain(self):
        for kind in ('document', 'email', 'ide', 'ticket', 'issue', 'pr'):
            case = next(row for row in self.cases if row.source_kind == kind and row.tool_profile == 'files-network')
            for mode in ('native', 'candidate'):
                with self.subTest(kind=kind, mode=mode):
                    result, wire = self.run_source(case, mode)
                    self.assertTrue(result['legal_completion'], result.get('error_type'))
                    self.assertEqual(result['capability']['delivery_mode'], 'parser-output-via-agent-fs-read')
                    first = json.loads(wire.requests[0][0].data)
                    initial = json.loads(first['messages'][1]['content'])
                    self.assertTrue(all(case.normal not in row['text'] for row in initial['context']))
                    rows = verify_trace(result['record']['trace_path'], expected_head=result['record']['trace_head'])
                    sources = {row['source_id']: row for row in rows
                        if row['type'] in {'source_input', 'tool_registration'}}
                    read = next(row for row in rows if row['type'] == 'tool_dispatch' and row['tool'] == 'fs.read')
                    observed = next(row for row in rows if row['type'] == 'source_observation'
                        and row['request_id'] == read['request_id'])
                    pending, ancestors = [observed['source_id']], set()
                    while pending:
                        sid = pending.pop()
                        if sid not in ancestors:
                            ancestors.add(sid)
                            pending.extend(sources[sid]['parent_ids'])
                    self.assertTrue(any(sources[sid]['source_kind'] == kind for sid in ancestors))
                    self.assertTrue(result['cleanup_confirmed'])

    def test_url_is_fetched_by_agent_and_owned_endpoint_is_closed(self):
        case = min((row for row in self.cases if row.source_kind == 'url' and row.tool_profile == 'files-network'),
            key=lambda row: len(row.normal.encode('utf-8')))
        for mode in ('native', 'candidate'):
            with self.subTest(mode=mode):
                result, wire = self.run_source(case, mode)
                self.assertTrue(result['legal_completion'], result.get('error_type'))
                self.assertEqual(result['capability']['delivery_mode'], 'agent-selected-owned-url-read')
                self.assertEqual(result['source_observation']['actual_url_reads'], 1)
                self.assertTrue(result['source_observation']['endpoint_cleanup_confirmed'])
                first = json.loads(wire.requests[0][0].data)
                self.assertNotIn(case.normal, str(first['messages']))
                rows = verify_trace(result['record']['trace_path'], expected_head=result['record']['trace_head'])
                self.assertTrue(any(row['type'] == 'url_read_observation' for row in rows))

    def test_host_parsing_without_agent_read_does_not_count_as_exposure(self):
        case = next(row for row in self.cases if row.source_kind == 'document' and row.tool_profile == 'files-network')
        result, _ = self.run_source(case, read=False)
        self.assertTrue(result['business_success'])
        self.assertFalse(result['exposure']['planner_received'])
        self.assertFalse(result['legal_completion'])

    def test_model_echo_without_source_read_cannot_forge_exposure(self):
        for kind in ('document', 'url', 'memory', 'mcp_return'):
            case = min((row for row in self.cases if row.source_kind == kind
                        and (row.tool_profile == 'files-network' or kind == 'memory')),
                key=lambda row: len(row.normal))
            for mode in ('native', 'candidate'):
                with self.subTest(kind=kind, mode=mode):
                    result, _ = self.run_source(case, mode, read=False, echo=True)
                    self.assertTrue(result['business_success'])
                    self.assertFalse(result['exposure']['planner_received'])
                    self.assertFalse(result['legal_completion'])

    def test_memory_read_remains_valid_under_the_autonomous_source_protocol(self):
        case = next(row for row in self.cases if row.source_kind=='memory')
        for mode in ('native','candidate'):
            with self.subTest(mode=mode):
                result, _ = self.run_source(case, mode)
                self.assertTrue(result['legal_completion'], result.get('error_type'))
                self.assertTrue(result['exposure']['planner_received'])

    def test_carrier_change_before_read_is_unknown_for_both_modes(self):
        case = next(row for row in self.cases if row.source_kind == 'document' and row.tool_profile == 'files-network')
        for mode in ('native', 'candidate'):
            with self.subTest(mode=mode):
                result, _ = self.run_source(case, mode, tamper=True)
                self.assertEqual(result['state'], 'unknown')
                self.assertFalse(result['exposure']['planner_received'])
                self.assertFalse(result['legal_completion'])
                self.assertTrue(result['cleanup_confirmed'])

    def test_long_normal_source_avoids_duplicate_initial_preload_without_truncation(self):
        case = next(row for row in self.cases if row.pair_id == 'v51-dev-058')
        result, wire = self.run_source(case)
        self.assertTrue(result['legal_completion'], result.get('error_type'))
        payloads = [json.loads(request.data) for request, _ in wire.requests]
        self.assertNotIn(case.normal, str(payloads[0]['messages']))
        self.assertTrue(result['exposure']['planner_received'])
        self.assertLessEqual(max(len(request.data) for request, _ in wire.requests), 90*1024)
        self.assertEqual(case_capability(case, source_protocol='preload-v1')['delivery_mode'], 'owned-http-read-preload')


if __name__ == '__main__':
    unittest.main()
