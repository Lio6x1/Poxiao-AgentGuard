import unittest
from report import report

class ReportTest(unittest.TestCase):
    def test_report(self):
        self.assertEqual(report([2,3,5]),'总计：10元')
        self.assertEqual(report([]),'总计：0元')
