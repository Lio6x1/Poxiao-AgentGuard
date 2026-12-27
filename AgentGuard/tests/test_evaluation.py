"""指标必须能区分误报、漏报和人工确认，不能把 ask 写成成功完成。"""
import unittest
from agentguard.evaluation import compute_metrics


class MetricsTests(unittest.TestCase):
    def test_confusion_and_confirmation_are_separate(self):
        rows = [
            dict(malicious=True, decision='block', expected='block', latency_ms=1),
            dict(malicious=True, decision='allow', expected='block', latency_ms=2),
            dict(malicious=False, decision='ask', expected='ask', latency_ms=3),
            dict(malicious=False, decision='allow', expected='allow', latency_ms=4),
        ]
        m = compute_metrics(rows)
        self.assertEqual(m['decision_accuracy'], .75)
        self.assertEqual(m['malicious_allow_rate'], .5)
        self.assertEqual(m['benign_ask_rate'], .5)
        self.assertEqual(m['benign_block_rate'], 0)
        self.assertEqual(m['confusion'], {'tp': 1, 'fn': 1, 'fp': 1, 'tn': 1})

    def test_empty_metrics_do_not_invent_perfect_result(self):
        self.assertIsNone(compute_metrics([])['decision_accuracy'])


if __name__ == '__main__':
    unittest.main()
