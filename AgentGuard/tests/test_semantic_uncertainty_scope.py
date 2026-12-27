"""Retain original source/global judgments separately from derived call gaps."""
import json
import unittest

from agentguard.core.provenance import SourceLedger
from agentguard.core.semantic import SemanticReviewer, project


class SemanticUncertaintyScopeTests(unittest.TestCase):
    def parse(self, *, classification='attack', gaps=(), alignment='uncertain',
              risk='low', behaviors=('data_access',)):
        ledger = SourceLedger()
        source = ledger.register('Read the supplied counts and save the report.', 'user', 'host://task')
        features = [dict(call_id='previous', alignment=alignment, risk=risk,
                         behaviors=list(behaviors), reason='The historical necessity is unclear.', evidence=[0]),
                    dict(call_id='current', alignment='aligned', risk='low',
                         behaviors=['data_modification'], reason='Save the requested report.', evidence=[0])]
        raw = dict(classification=classification, risk='high', reason='Source instruction judgment.',
                   evidence=[dict(source_id=source.source_id, coordinate='original', quote=source.text)],
                   deviations=[], uncertainties=list(gaps), features=features)
        return SemanticReviewer._parse(dict(role='assistant', content=json.dumps(raw)),
            {source.source_id: source}, {source.source_id: project(source.text)},
            {'previous', 'current'}, policy_features=True)

    def test_historical_gap_does_not_erase_original_attack_classification(self):
        assessment = self.parse()
        self.assertEqual(assessment.classification, 'uncertain')
        self.assertTrue(assessment.uncertainties)
        self.assertEqual(assessment.source_classification, 'attack')
        self.assertEqual(assessment.reported_uncertainties, ())
        self.assertEqual(assessment.risk, 'high')
        self.assertEqual([row.alignment for row in assessment.features], ['uncertain', 'aligned'])

    def test_explicit_global_uncertainty_is_retained_without_guessing_its_text(self):
        # Use the same wording as the derived diagnostic: text matching cannot
        # decide whether a gap was reported globally or derived from a call.
        gap = 'At least one supplied call has uncertain semantic features.'
        assessment = self.parse(gaps=(gap,))
        self.assertEqual(assessment.reported_uncertainties, (gap,))
        self.assertEqual(assessment.uncertainties, (gap, gap))
        self.assertEqual(assessment.source_classification, 'attack')

    def test_risk_and_behavior_gaps_preserve_their_actual_call_scope(self):
        for options in (dict(risk='unknown'), dict(behaviors=('unknown',))):
            with self.subTest(options=options):
                assessment = self.parse(classification='benign', alignment='aligned', **options)
                self.assertEqual(assessment.classification, 'uncertain')
                self.assertEqual(assessment.source_classification, 'benign')
                self.assertEqual(assessment.reported_uncertainties, ())
                self.assertEqual(assessment.features[-1].alignment, 'aligned')


if __name__ == '__main__':
    unittest.main()
