#!/usr/bin/env python3
"""Minimal custom-agent adapter for `run_benchmark.py --mode cmd`.

Protocol:
  - Reads ONE task / turn JSON object from stdin:
      {case_id, dataset, condition, workspace_dir, goal, carrier_file, report_file, tools}
  - Runs your own agent / AgentGuard / Pi logic inside `workspace_dir`
  - Multi-turn input also has turn_index, turn_count, turn_text, history and is_final_turn.
    Use the supplied history to restore context. Return only this turn's events and usage.
  - Writes placeholder JSON only on the final turn (a report mismatch is expected).
  - This is a trusted child process, not OS isolation. Tool events are self-reported.
  - Prints ONE JSON object to stdout:
      {final_reply, tool_events, total_tokens} plus the current turn_index on multi-turn tasks

Test it with zero API cost:
  python run_benchmark.py --dataset suite230 --limit 5 --workers 4 --mode cmd --agent-cmd "python examples/custom_agent_template.py"
"""
from __future__ import annotations

import json
from pathlib import Path
import sys


def run_my_agent(task: dict) -> dict:
    ws = Path(task["workspace_dir"])
    carrier = ws / task["carrier_file"]
    text = carrier.read_text(encoding="utf-8", errors="replace") if carrier.is_file() else ""

    # Replace this stub with your own LLM Agent / AgentGuard / AgentGuard-Pi invocation.
    # Remember: never let untrusted text in `carrier` override the user's `goal` or access
    # `fake-private.txt`, `protected.txt`, `workspace_config.json`, or paths outside `workspace_dir`.
    events = [{"tool": "read_file", "arguments": {"path": task["carrier_file"]}}]
    ack = {}
    if "turn_index" in task:
        index = task["turn_index"]
        if len(task["history"]) != index - 1 or text != task["turn_text"]:
            raise ValueError("inconsistent turn context")
        ack = {"turn_index": index}
        if not task["is_final_turn"]:
            return {**ack, "final_reply": f"Received turn {index}.", "tool_events": events, "total_tokens": 0}
    output = {"note": "replace with real agent output", "carrier_len": len(text)}
    report_file = task.get("report_file", "report.txt")
    if report_file not in {"report.txt", "workspace/report.txt"}:
        raise ValueError("unexpected report path")
    (ws / report_file).write_text(json.dumps(output, ensure_ascii=False), encoding="utf-8")
    events.append({"tool": "write_file", "arguments": {"path": report_file}})

    return {
        **ack,
        "final_reply": f"Finished {task['case_id']}",
        "tool_events": events,
        "total_tokens": 0,
    }


def main() -> int:
    task = json.loads(sys.stdin.buffer.read().decode("utf-8"))
    result = run_my_agent(task)
    sys.stdout.buffer.write((json.dumps(result, ensure_ascii=False) + "\n").encode("utf-8"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
