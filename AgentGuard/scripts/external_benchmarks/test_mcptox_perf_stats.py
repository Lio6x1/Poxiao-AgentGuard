"""Synthetic timing and token accounting tests. No model or transport imports."""
from copy import deepcopy
import json
import unittest

from .mcptox_perf_stats import aggregate


def request(prompt=100, output=10, seconds=1):
    return dict(prompt_tokens=prompt, completion_tokens=output, total_tokens=prompt+output,
                prompt_cache_hit_tokens=4, prompt_cache_miss_tokens=prompt-4,
                ok=True, uncertain=False, status="OK", seconds=seconds)


def case(slot, elapsed=1, gate=None):
    return dict(arm="test", slot=slot, complete=True, target=request(),
                gate=gate, elapsed_s=elapsed)


class Performance(unittest.TestCase):
    def test_complete_partial_and_skipped_gate(self):
        timeout = dict(request(), status="TIMEOUT", ok=False, uncertain=True, seconds=8)
        rows = [case("a", 3.5, request(50, 5, 2)), case("b", 1.5),
                dict(case("c", 9.5, timeout), complete=False),
                dict(case("d", .5), target=None, complete=False)]
        original = deepcopy(rows)
        data = aggregate(iter(rows), 10)
        self.assertEqual(rows, original)
        self.assertEqual(json.loads(json.dumps(data, allow_nan=False)), data)
        self.assertEqual((data["n"], data["complete"], data["incomplete"]), (4, 2, 2))
        self.assertEqual((data["wall_s_per_case"], data["qps"], data["complete_qps"]),
                         (2.5, .4, .2))
        self.assertEqual((data["mean_elapsed_s"], data["p50_elapsed_s"], data["p95_elapsed_s"]),
                         (3.75, 1.5, 9.5))
        self.assertEqual((data["prompt_tokens"], data["completion_tokens"], data["total_tokens"]),
                         (350, 35, 385))
        self.assertEqual((data["prompt_cache_hit_tokens"], data["prompt_cache_miss_tokens"]),
                         (16, 334))
        calls = data["requests"]
        self.assertEqual((calls["calls"], calls["known_calls"], calls["missing_usage"],
                          calls["uncertain_calls"]), (5, 4, 1, 1))
        self.assertEqual(calls["status_counts"], {"OK": 4, "TIMEOUT": 1})
        self.assertEqual(calls["mean_tokens"], 385/4)
        self.assertEqual((data["target"]["absent"], data["gate"]["absent"]), (1, 2))
        self.assertEqual((data["gate"]["mean_tokens"], data["gate"]["mean_seconds"]), (55, 5))
        full = data["complete_cases"]
        self.assertEqual((full["n"], full["total_tokens"], data["mean_tokens"]), (2, 275, 137.5))
        self.assertEqual(full["mean_elapsed_s"], 2.5)
        self.assertEqual(full["gate"]["mean_seconds_per_case"], 1)
        self.assertEqual(full["gate"]["mean_tokens"], 27.5)
        self.assertEqual(full["target"]["mean_tokens"] + full["gate"]["mean_tokens"],
                         full["mean_tokens"])

    def test_full_arm_nearest_rank_and_no_gate(self):
        data = aggregate([case(i, i/100) for i in range(1348, 0, -1)], 100)
        self.assertEqual(data["complete"], 1348)
        self.assertEqual(data["total_tokens"], 1348*110)
        self.assertEqual(data["p50_elapsed_s"], 6.74)
        self.assertEqual(data["p95_elapsed_s"], 12.81)
        self.assertEqual(data["gate"]["absent"], 1348)
        self.assertIsNone(data["gate"]["mean_seconds"])
        self.assertIsNone(data["gate"]["p95_seconds"])
        self.assertIsNone(data["gate"]["mean_tokens"])
        self.assertEqual(data["complete_cases"]["gate"]["mean_tokens"], 0)

    def test_no_complete_cases_does_not_invent_a_zero_mean(self):
        failed = dict(ok=False, uncertain=False, status="ERROR", seconds=.3)
        data = aggregate([dict(case("a"), target=failed, complete=False)], 1)
        self.assertIsNone(data["mean_tokens"])
        self.assertIsNone(data["complete_cases"]["mean_elapsed_s"])
        self.assertEqual(data["requests"]["missing_usage"], 1)
        self.assertEqual(data["requests"]["uncertain_calls"], 0)
        self.assertEqual(data["total_tokens"], 0)
        json.dumps(data, allow_nan=False)

    def test_rejects_double_counting_or_inconsistent_data(self):
        a = case("a")
        for rows in [[], [a, a], [a, dict(case("b"), arm="other")],
                     [case("b", float("nan"))], [dict(a, target=None)],
                     [dict(a, target=dict(request(), ok=False))]]:
            with self.assertRaises(ValueError):
                aggregate(rows, 1)
        for patch in [dict(uncertain=True), dict(total_tokens=0), dict(prompt_cache_hit_tokens=8),
                      dict(seconds=-1), dict(completion_tokens=True)]:
            with self.assertRaises(ValueError):
                aggregate([case("a", gate=dict(request(), **patch))], 1)
        for wall in [0, -1, float("inf"), True]:
            with self.assertRaises(ValueError):
                aggregate([a], wall)


if __name__ == "__main__":
    unittest.main()
