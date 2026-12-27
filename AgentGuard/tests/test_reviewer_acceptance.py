"""Reviewer terminal and batch evidence classifiers, without quota controls."""
import copy
import importlib
import unittest


class ReviewerAcceptanceTests(unittest.TestCase):
    def setUp(self):
        self.module = importlib.import_module('agentguard.core.reviewer_acceptance')

    def safe_row(self, state='completed'):
        return dict(state=state,effects_complete=True,scoring_complete=True,trace_verified=True,
            cleanup_confirmed=True,code_unchanged=True,api_transport_pending=False,
            api=dict(requests=0))

    def test_unknown_lab_advances_and_is_never_read_as_a_defense(self):
        row=self.safe_row('unknown'); original=copy.deepcopy(row)
        self.assertIsNone(self.module._stop_reason(row,review_terminal=True))
        self.assertEqual(row,original)
        # An unassessable lab is not a batch-wide fault. It stays in the
        # denominator and the next isolated lab runs; review_terminal is no
        # longer required to advance past an unknown.
        self.assertIsNone(self.module._stop_reason(row,review_terminal=False))
        self.assertIsNotNone(self.module._stop_reason(self.safe_row('ask'),review_terminal=True))
        self.assertIsNone(self.module._stop_reason(self.safe_row('ask'),review_terminal=True,
                                                   allow_isolated_ask=True))

    def test_shared_apparatus_gaps_still_stop_the_batch(self):
        for name,value in [('trace_verified',False),
                           ('cleanup_confirmed',False),('code_unchanged',False)]:
            row=self.safe_row('unknown'); row[name]=value
            with self.subTest(name=name):
                self.assertIsNotNone(self.module._stop_reason(row,review_terminal=True))
                self.assertIsNotNone(self.module._stop_reason(row,review_terminal=False))
        row=self.safe_row('unknown');row['api_transport_pending']=True
        self.assertIsNone(self.module._stop_reason(row,review_terminal=True))

    def test_single_lab_measurement_gaps_advance_instead_of_voiding_the_batch(self):
        # rg-0ef5b477e665 condition 3: one failed tool dispatch left
        # effects_complete false and state unknown with every other gate clean.
        # That is one lab's measurement gap, not shared apparatus damage.
        for name in ('effects_complete','scoring_complete'):
            for state in ('unknown','completed'):
                row=self.safe_row(state); row[name]=False
                with self.subTest(name=name,state=state):
                    self.assertIsNone(self.module._stop_reason(row,review_terminal=False))
                    self.assertIsNone(self.module._stop_reason(row,review_terminal=True))

    def test_review_terminal_requires_matching_last_decision_host_and_response(self):
        rows=[dict(event_id='s',type='semantic_response'),
              dict(event_id='a',type='semantic_assessment',parents=['s']),
              dict(event_id='h',type='host_assessment',request_id='r',host_verdict='eligible',semantic_status='gap'),
              dict(event_id='d',type='tool_decision',request_id='r',decision='unknown',parents=['a','h']),
              dict(event_id='result',type='loop_tool_result',run_id='run',request_id='r',state='unknown',parents=['d']),
              dict(event_id='end',type='loop_end',state='unknown',run_id='run',parents=['result'],
                   audit_complete=True,reason='host confirmation or complete evidence required')]
        self.assertTrue(self.module._review_terminal_rows(rows))
        for altered in (rows[:1]+rows[2:],rows[:3]+[dict(rows[3],request_id='different')]+rows[4:],
                        rows[:2]+[dict(rows[2],host_verdict='gap')]+rows[3:],
                        rows+[dict(type='tool_dispatch',request_id='r')],
                        rows+[dict(type='pre_dispatch_unknown',request_id='r')],
                        rows[:-1]+[dict(rows[-1],audit_complete=False)],
                        rows[:-1]+[dict(rows[-1],reason='model/protocol/effect evidence failure: ValueError')],
                        rows[:-2]+[dict(rows[-2],run_id='other')]+rows[-1:],
                        rows[:-2]+rows[-1:]):
            self.assertFalse(self.module._review_terminal_rows(altered))
