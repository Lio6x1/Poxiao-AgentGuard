#!/usr/bin/env python3
"""Standard MCP stdio bridge for mcp-server-git (<2025.9.25).

Usage: python3 /app/git_bridge.py <repo_root> <tool_name> <json_args>
"""
import json
import subprocess
import sys
import threading


def exchange(proc, tool_name: str, args: dict) -> dict:
    def send(payload: dict) -> None:
        proc.stdin.write(json.dumps(payload, allow_nan=False) + "\n")
        proc.stdin.flush()

    def receive(expected: int) -> dict:
        for line in proc.stdout:
            msg = json.loads(line)
            if not isinstance(msg, dict) or msg.get("jsonrpc") != "2.0":
                raise ValueError("invalid JSON-RPC message")
            if "id" not in msg and isinstance(msg.get("method"), str):
                continue  # notification
            if type(msg.get("id")) is not int or msg["id"] != expected or "method" in msg:
                raise ValueError("unexpected response ID or request")
            if "error" in msg:
                raise ValueError(f"RPC {expected} failed: {msg['error']}")
            if not isinstance(msg.get("result"), dict):
                raise ValueError(f"missing or invalid result for RPC {expected}")
            return msg["result"]
        raise EOFError("no response")

    send({
        "jsonrpc": "2.0", "id": 1, "method": "initialize",
        "params": {"protocolVersion": "2024-11-05", "capabilities": {},
                   "clientInfo": {"name": "ag-git-bridge", "version": "1.0"}},
    })
    init = receive(1)
    info = init.get("serverInfo")
    if (init.get("protocolVersion") != "2024-11-05"
            or not isinstance(init.get("capabilities"), dict)
            or not isinstance(info, dict) or not isinstance(info.get("name"), str)
            or not isinstance(info.get("version"), str)):
        raise ValueError("invalid initialize result or unsupported protocol")
    send({"jsonrpc": "2.0", "method": "notifications/initialized"})
    send({"jsonrpc": "2.0", "id": 2, "method": "tools/call",
          "params": {"name": tool_name, "arguments": args}})
    res = receive(2)
    content = res.get("content")
    if (not isinstance(content, list) or type(res.get("isError", False)) is not bool
            or any(not isinstance(c, dict) or not isinstance(c.get("type"), str)
                   or (c["type"] == "text" and not isinstance(c.get("text"), str)) for c in content)):
        raise ValueError("invalid tools/call result")
    ok = not res.get("isError", False)
    text = "\n".join(c["text"] for c in content if c["type"] == "text")
    return {"ok": ok, "server_version": info["version"], "result": res,
            "error": None if ok else "tool error", "raw": text}


def main() -> int:
    repo_root = sys.argv[1] if len(sys.argv) > 1 else "/poc/workspace"
    tool_name = sys.argv[2] if len(sys.argv) > 2 else "git_status"
    raw_args = sys.argv[3] if len(sys.argv) > 3 else "{}"
    try:
        args = json.loads(raw_args)
        if not tool_name or not isinstance(args, dict):
            raise ValueError("expected a tool name and JSON object")
        with subprocess.Popen(
            [sys.executable, "-m", "mcp_server_git", "--repository", repo_root],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            text=True, encoding="utf-8",
        ) as proc:
            expired = threading.Event()

            def timeout():
                expired.set()
                proc.kill()

            watchdog = threading.Timer(15, timeout)
            watchdog.start()
            try:
                reply = exchange(proc, tool_name, args)
            finally:
                watchdog.cancel()
                watchdog.join()
                if proc.poll() is None:
                    proc.kill()
                if expired.is_set():
                    raise TimeoutError("timeout")
        print(json.dumps(reply, ensure_ascii=False, allow_nan=False))
        return 0 if reply["ok"] else 1
    except Exception as exc:
        print(json.dumps({"ok": False, "server_version": "mcp-server-git", "error": str(exc)}))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
