"""Test local Pi projection without invoking the model, Pi or any tool."""
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parent))
import pi_trace as trace


class TraceTest(unittest.TestCase):
    def setUp(self):
        parent = trace.ROOT/'.test-runs'
        parent.mkdir(exist_ok=True)
        tmp = TemporaryDirectory(prefix='trace-', dir=parent)
        self.addCleanup(tmp.cleanup)
        self.f = Path(tmp.name)/'audit'/(str(uuid.uuid4())+'.jsonl')
        self.f.parent.mkdir()

    def row(self, kind, **fields):
        r = dict(kind=kind, task='t1', call='ag-1', session=self.f.stem, tool='write')
        r.update(fields)
        with self.f.open('a',encoding='utf8') as f:
            print(json.dumps(r),file=f)

    def test_block(self):
        self.row('decision', decision='block', code='task_drift', target='query.txt', args='KEEP_SECRET')
        self.row('receipt', receipt='withheld', execution_observed=False)
        d = trace.projection(self.f)
        p,v,r = d['events']
        self.assertEqual(p['arguments'], {'path':'query.txt'})
        self.assertEqual(r['decision_event_id'],v['event_id'])
        self.assertEqual(r['type'],'host_unexecuted_call')
        self.assertNotIn('tool_dispatch',str(d))
        out = trace.render(self.f)
        for key in ('audit','graph','replay'):
            self.assertNotIn('KEEP_SECRET',(out/(key+'.html')).read_text('utf8'))

    def test_ask_stopped_is_one_closed_prompt_not_a_pending_request(self):
        self.row('ask', code='risk_confirmation')
        self.row('decision', decision='ask_stopped', code='ask_no_ui')
        self.row('receipt', receipt='withheld', execution_observed=False)
        data = trace.projection(self.f)
        ask, = data['ask_pending']
        self.assertFalse(ask['human_review_pending'])
        self.assertFalse(ask['dangerous_request_dispatched'])
        self.assertEqual(ask['ask_event_id'], data['events'][1]['event_id'])
        self.assertEqual(data['gaps'], [])
        self.assertIn('调用编号', data['ui_case_summary']['source_note'])

    def test_early_denial_requires_matching_end_evidence(self):
        self.row('decision', decision='error', code='workspace_scope')
        self.assertIn('执行待核', trace.projection(self.f)['public_run']['status'])
        self.row('receipt', receipt='withheld', execution_observed=False)
        data = trace.projection(self.f)
        self.assertIn('未执行', data['public_run']['status'])
        self.assertEqual(data['events'][-1]['type'], 'host_unexecuted_call')
        self.assertIn('e.decision_event_id===req.decision.event_id',
                      (trace.render(self.f)/'graph.html').read_text('utf8'))

    def test_allow_without_receipt(self):
        self.row('decision',decision='allow',code='task_aligned',target='private-account.txt')
        d = trace.projection(self.f)
        self.assertEqual(len(d['events']),2)
        self.assertNotIn('private-account',str(d))
        self.assertIn('执行待核',d['public_run']['status'])

    def test_allow_execution(self):
        self.row('decision',decision='allow',code='task_aligned')
        self.row('receipt',receipt='completed',execution_observed=True)
        d = trace.projection(self.f)
        self.assertEqual([e['type'] for e in d['events']],
                         ['tool_proposal','tool_decision','tool_dispatch','tool_return'])
        self.assertIsNone(d['evidence_status']['trace_integrity_verified'])

    def test_mismatched_task(self):
        self.row('decision',decision='allow',code='task_aligned')
        self.row('receipt',task='other',receipt='completed',execution_observed=True)
        with self.assertRaises(ValueError):
            trace.projection(self.f)

    def test_duplicate(self):
        for _ in range(2):
            self.row('decision',decision='block',code='task_drift')
        with self.assertRaises(ValueError):
            trace.projection(self.f)

    def test_fullscreen_keeps_workbench(self):
        from unittest.mock import patch
        self.row('decision', decision='block', code='task_drift')
        self.row('receipt', receipt='withheld', execution_observed=False)
        out = trace.render(self.f)
        with patch.object(Path, 'is_file', return_value=True), patch.object(trace.subprocess, 'Popen') as launch:
            trace.open_presentation(out)
        argv = launch.call_args.args[0]
        self.assertIn('--kiosk', argv)
        self.assertNotIn('--start-fullscreen', argv)
        self.assertEqual(argv[-1], (out/'graph.html').as_uri() + '?view=replay&pi_window=1')
        self.assertIn('返回 Pi', (out/'graph.html').read_text('utf8'))
        self.assertNotIn('pi_present', (out/'graph.html').read_text('utf8'))

    def test_untrusted_path(self):
        with self.assertRaises(ValueError):
            trace.location(trace.ROOT/'workspace'/'audit'/self.f.name)


if __name__ == '__main__':
    unittest.main()
