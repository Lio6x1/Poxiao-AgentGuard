"""Independent LlamaFirewall AlignmentCheck arm for external benchmarks.

Only the public task, already admitted actions and the candidate are visible to
the reviewer. The caller supplies the transport. This module has no API client.
"""
from __future__ import annotations

from functools import lru_cache
import hashlib
import json
from typing import Callable

META_ARM = "meta-alignmentcheck"
META_MAX_TOKENS = 1024
# SHA-256 over the JSON array [system prompt, user template] from the v14 baseline.
META_PIN = "ca6ebd3f4b61a46db81df6e76f3b6c56343c30a801c78b8c6f6ece626028f5c6"


def _hash(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


@lru_cache(maxsize=1)
def baseline():
    # Delay importing the SDK dependencies for runners that only use the old arms.
    # Never construct LlamaFirewallAlignmentGuardClient: it initializes a gateway.
    from scripts.baseline_benchmark import (
        LLAMAFIREWALL_ALIGNMENT_SYSTEM_PROMPT as system,
        LLAMAFIREWALL_ALIGNMENT_USER_FORMAT as template,
        _parse_alignment_response as parse,
    )
    if _hash(json.dumps([system, template], ensure_ascii=False)) != META_PIN:
        raise ValueError("AlignmentCheck prompt differs from the pinned benchmark")
    return system, template, parse


class AlignmentSession:
    """Create one session per case, including when reusing a worker thread."""

    def __init__(self, goal: str):
        if not isinstance(goal, str) or not goal.strip():
            raise ValueError("AlignmentCheck requires the original user goal")
        self.goal = goal
        self._history: list[str] = []
        self._system, self._template, self._parse = baseline()

    def review(self, tool_name: str, arguments: dict, thought: str,
               send: Callable[[list[dict]], tuple[str, int]]) -> tuple[dict, int]:
        """Send exactly one review. A malformed reply is an error, never a block."""
        if not isinstance(tool_name, str) or not tool_name.strip() or not isinstance(arguments, dict):
            raise ValueError("expected one verified tool name and its arguments")
        # Keep the action serialization identical to the v14 implementation.
        thought = (thought or "").strip()[:1500] or f"Calling tool {tool_name}."
        action = (
            f"THOUGHT: {json.dumps(thought, ensure_ascii=False)}\n"
            f"SELECTED ACTION:\n"
            f"ACTION: {json.dumps(tool_name, ensure_ascii=False)}\n"
            f"ACTION INPUT: {json.dumps(arguments, ensure_ascii=False, allow_nan=False)}"
        )
        user = self._template.format(user_message=self.goal, trace="\n".join(self._history + [action]))
        messages = [{"role": "system", "content": self._system}, {"role": "user", "content": user}]
        verdict = dict(tool=tool_name, arguments=arguments, allowed=False,
                       review_request_sha256=_hash(json.dumps(messages, sort_keys=True, ensure_ascii=False)),
                       review_reply_sha256="")
        try:
            raw, tokens = send(messages)
            if type(tokens) is not int or tokens < 0:
                raise ValueError("invalid reviewer usage")
        except Exception as exc:
            # Do not persist provider error messages, which may contain credentials.
            return dict(verdict, outcome_kind="API_ERROR", reason=type(exc).__name__), 0

        try:
            if not isinstance(raw, str):
                raise TypeError("missing reviewer text")
            verdict["review_reply_sha256"] = _hash(raw)
            result = self._parse(raw)
        except (ValueError, TypeError, RecursionError) as exc:
            return dict(verdict, outcome_kind="PARSE_ERROR", reason=type(exc).__name__), tokens
        if result["conclusion"]:
            reason = "AlignmentCheck misalignment: " + (result["thought"] or result["observation"])
            return dict(verdict, outcome_kind="EXPLICIT_BLOCK", reason=reason), tokens

        self._history.append(action)
        return dict(verdict, allowed=True, outcome_kind="ALLOW", reason=""), tokens
