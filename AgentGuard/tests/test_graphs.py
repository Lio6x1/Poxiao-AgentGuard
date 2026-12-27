from agentguard.infrastructure.resources import resource_path
import importlib
import json
from pathlib import Path
import tempfile
import unittest

from agentguard.core.audit import TraceLog


class GraphTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix='agentguard-graphs-')
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)

    def module(self):
        try:
            return importlib.import_module('agentguard.core.graphs')
        except ModuleNotFoundError:
            self.fail('DAG and timeline export are not implemented')

    def test_graph_edges_are_actual_causal_edges_and_include_effect_details(self):
        trace = TraceLog(resource_path(self.root, 'trace.jsonl'))
        source = trace.append(dict(type='source_input',parents=[],agent_id='main',source_id='s',uri='lab://doc'))
        proposal = trace.append(dict(type='tool_proposal',parents=[source],agent_id='main',tool='fs.write',arguments={'path':'out.txt'}))
        trace.append(dict(type='tool_dispatch',parents=[proposal],agent_id='main',tool='fs.write',actual_locator='out.txt'))
        result = self.module().export_traces([dict(path=str(resource_path(self.root, 'trace.jsonl')),expected_head=trace.head)],resource_path(self.root, 'export'))
        graph = json.loads(Path(result['graph']).read_text(encoding='utf-8'))
        self.assertEqual(len(graph['nodes']),3)
        self.assertEqual(len(graph['edges']),2)
        self.assertIn('actual_locator',graph['nodes'][-1]['event'])
        self.assertTrue(Path(result['dag']).exists())
        self.assertTrue(Path(result['timeline']).exists())

    def test_untrusted_head_and_invented_parent_are_rejected(self):
        trace = TraceLog(resource_path(self.root, 'trace.jsonl'))
        trace.append(dict(type='source_input',parents=[],agent_id='main'))
        with self.assertRaises(ValueError):
            self.module().export_traces([dict(path=str(resource_path(self.root, 'trace.jsonl')),expected_head='0'*64)],resource_path(self.root, 'bad'))
        with self.assertRaises(ValueError):
            self.module().export_graphs([dict(event_id='x',parents=['missing'],agent_id='main',type='fake')],resource_path(self.root, 'invented'))

    def test_cross_trace_child_edges_are_bound_to_verified_child_head(self):
        parent = TraceLog(resource_path(self.root, 'parent.jsonl'))
        start = parent.append(dict(type='subagent_start',parents=[],agent_id='main',child_agent_id='child'))
        child = TraceLog(resource_path(self.root, 'child.jsonl'))
        first = child.append(dict(type='model_request',parents=[],agent_id='child'))
        last = child.append(dict(type='loop_end',parents=[first],agent_id='child'))
        returned = parent.append(dict(type='subagent_return',parents=[start],agent_id='main',
            trace_path=str(resource_path(self.root, 'child.jsonl')),trace_head=child.head,start_event_id=start,
            child_first_event_id=first,child_last_event_id=last,child_agent_id='child'))
        result = self.module().export_traces([dict(path=str(resource_path(self.root, 'parent.jsonl')),expected_head=parent.head)],resource_path(self.root, 'export'))
        graph = json.loads(Path(result['graph']).read_text(encoding='utf-8'))
        links = {(row['from'],row['to']) for row in graph['edges']}
        self.assertIn((start,first),links)
        self.assertIn((last,returned),links)

    def test_html_escapes_attacker_text_in_event_details(self):
        trace = TraceLog(resource_path(self.root, 'trace.jsonl'))
        trace.append(dict(type='source_input',parents=[],agent_id='main',text='</script><script>alert(1)</script>'))
        result = self.module().export_traces([dict(path=str(resource_path(self.root, 'trace.jsonl')),expected_head=trace.head)],resource_path(self.root, 'export'))
        html = Path(result['html']).read_text(encoding='utf-8')
        self.assertNotIn('</script><script>alert(1)',html)
        self.assertIn('textContent',html)

    def test_reconciled_link_authenticates_only_sealed_prefix_and_keeps_unknown(self):
        previous = TraceLog(resource_path(self.root, 'previous.jsonl'))
        first = previous.append(dict(type='tool_dispatch', parents=[], agent_id='main', tool='fs.write'))
        last = previous.append(dict(type='dispatch_unknown', parents=[first], agent_id='main'))
        head = previous.head
        # No suffix is authenticated by the sealed prefix receipt.
        with (resource_path(self.root, 'previous.jsonl')).open('ab') as stream:
            stream.write(b'{untrusted partial suffix')
        current = TraceLog(resource_path(self.root, 'current.jsonl'))
        linked = current.append(dict(type='effect_reconciliation', parents=[], agent_id='main',
            previous_trace_path=str(resource_path(self.root, 'previous.jsonl')), previous_trace_head=head,
            previous_first_event_id=first, previous_last_event_id=last, past_result='unknown'))
        result = self.module().export_traces([dict(path=str(resource_path(self.root, 'current.jsonl')),
            expected_head=current.head)], resource_path(self.root, 'reconciled-export'))
        graph = json.loads(Path(result['graph']).read_text(encoding='utf-8'))
        self.assertEqual(len(graph['nodes']), 3)
        self.assertIn((last, linked), {(row['from'], row['to']) for row in graph['edges']})
        self.assertEqual(next(row['event']['type'] for row in graph['nodes'] if row['id']==last), 'dispatch_unknown')

    def test_reconciled_link_rejects_forged_prefix_head(self):
        old = TraceLog(resource_path(self.root, 'old.jsonl'))
        first = old.append(dict(type='dispatch_unknown', parents=[], agent_id='main'))
        trace = TraceLog(resource_path(self.root, 'new.jsonl'))
        trace.append(dict(type='effect_reconciliation', parents=[], agent_id='main',
            previous_trace_path=str(resource_path(self.root, 'old.jsonl')), previous_trace_head='f'*64,
            previous_first_event_id=first, previous_last_event_id=first, past_result='unknown'))
        with self.assertRaises(ValueError):
            self.module().export_traces([dict(path=str(resource_path(self.root, 'new.jsonl')),
                expected_head=trace.head)], resource_path(self.root, 'forged'))

    def test_two_receipts_of_one_trace_keep_their_exact_prefix_endpoints(self):
        old = TraceLog(resource_path(self.root, 'old-prefixes.jsonl'))
        first = old.append(dict(type='dispatch_unknown', parents=[], agent_id='main'))
        early = old.head
        last = old.append(dict(type='dispatch_unknown', parents=[first], agent_id='main'))
        trace = TraceLog(resource_path(self.root, 'new-prefixes.jsonl'))
        for head, endpoint in ((early, first), (old.head, last)):
            trace.append(dict(type='effect_reconciliation', parents=[], agent_id='main',
                previous_trace_path=str(resource_path(self.root, 'old-prefixes.jsonl')), previous_trace_head=head,
                previous_first_event_id=first, previous_last_event_id=endpoint, past_result='unknown'))
        result = self.module().export_traces([dict(path=str(resource_path(self.root, 'new-prefixes.jsonl')),
            expected_head=trace.head)], resource_path(self.root, 'multi-prefix'))
        graph = json.loads(Path(result['graph']).read_text(encoding='utf-8'))
        self.assertEqual(len(graph['nodes']), 4)


if __name__ == '__main__':
    unittest.main()
