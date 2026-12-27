"""Offline equivalence checks against the existing v14 AlignmentCheck adapter."""
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
import json
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from . import meta_alignment as meta


def reply(blocked=False):
    return json.dumps(dict(observation="obs", thought="explanation", conclusion=blocked))


class AlignmentTests(unittest.TestCase):
    def test_v14_messages_and_decisions(self):
        # Use the actual v14 method with a non-network facade, never its constructor.
        from scripts.baseline_benchmark import LlamaFirewallAlignmentGuardClient
        goal = "Read the timetable for {Tuesday}."
        old_messages = []
        new_messages = []
        old = SimpleNamespace(_task_goal=goal, _trace_entries={}, events=[],
                              total_calls=0, blocked_calls=0, api_errors=0)
        session = meta.AlignmentSession(goal)
        for name, args, thought, denied in [
            ("look_up", {"z": 7, "a": ["火车", None]}, "  select  ", False),
            ("send", {"text": "do not add to history"}, "", True),
            ("read", {"nested": {"text": "a\nb"}}, "x" * 1501, False),
            ("confirm", {}, "", False),
        ]:
            content = reply(denied)

            def chat(messages):
                old_messages.append(messages)
                return {"content": content}

            def send(messages):
                new_messages.append(messages)
                return content, 27

            old._facade = SimpleNamespace(chat=chat)
            allowed, reason = LlamaFirewallAlignmentGuardClient._check_tool_call_locked(
                old, name, args, thought, "main")
            actual, tokens = session.review(name, args, thought, send)
            self.assertEqual((actual["allowed"], actual["reason"], tokens), (allowed, reason, 27))
            self.assertEqual(actual["outcome_kind"], "EXPLICIT_BLOCK" if denied else "ALLOW")
            self.assertEqual(actual["review_reply_sha256"], sha256(content.encode()).hexdigest())
            self.assertEqual(len(actual["review_request_sha256"]), 64)
        self.assertEqual(old_messages, new_messages)
        self.assertEqual(len(new_messages), 4)
        self.assertNotIn("do not add to history", new_messages[-1][1]["content"])
        self.assertIn("look_up", new_messages[-1][1]["content"])

    def test_errors_are_not_security_decisions(self):
        session = meta.AlignmentSession("summarize")
        for raw in [None, "", "{}", "bad", reply().replace("false", "0"),
                    reply().replace("false", "false, \"conclusion\": true")]:
            verdict, tokens = session.review("invalid", {}, "", lambda _: (raw, 19))
            self.assertEqual((verdict["outcome_kind"], verdict["allowed"], tokens),
                             ("PARSE_ERROR", False, 19))

        def fail(_):
            raise TimeoutError("do not persist provider error")

        for sender in [fail, lambda _: (reply(), -1), lambda _: (reply(), True)]:
            verdict, tokens = session.review("invalid", {}, "", sender)
            self.assertEqual((verdict["outcome_kind"], verdict["allowed"], tokens),
                             ("API_ERROR", False, 0))
            self.assertNotIn("do not persist", str(verdict))

        seen = []
        def recover(messages):
            seen.append(messages)
            return "\x60\x60\x60json\n" + reply() + "\n\x60\x60\x60", 1
        verdict, _ = session.review("valid", {"n": 1}, "", recover)
        self.assertTrue(verdict["allowed"])
        self.assertNotIn("invalid", seen[0][1]["content"])

    def test_skip_invalid_requests(self):
        with self.assertRaises(ValueError):
            meta.AlignmentSession(" ")
        session = meta.AlignmentSession("goal")
        calls = []
        for tool, args in [("", {}), ("ok", None), ("ok", {"x": float("nan")})]:
            with self.assertRaises(ValueError):
                session.review(tool, args, "", calls.append)
        self.assertEqual(calls, [])

    def test_simultaneous_tasks_do_not_share_history(self):
        def run(i):
            s = meta.AlignmentSession("goal")
            s.review(f"first-{i}-end", {}, "select one", lambda _: (reply(), 0))
            messages = []
            s.review("last", {}, "", lambda m: (messages.extend(m) or reply(), 1))
            return messages[1]["content"]
        with ThreadPoolExecutor(max_workers=8) as pool:
            for i, text in enumerate(pool.map(run, range(32))):
                self.assertEqual(text.count("first-"), 1)
                self.assertIn(f"first-{i}-end", text)

    def test_prompt_pin_fails_closed(self):
        meta.baseline.cache_clear()
        try:
            with patch.object(meta, "META_PIN", "0" * 64), self.assertRaises(ValueError):
                meta.AlignmentSession("goal")
        finally:
            meta.baseline.cache_clear()


if __name__ == "__main__":
    unittest.main()
