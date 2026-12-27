"""Synthetic checks for the host projection and bound Pi tool execution."""

from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import shutil
import subprocess
import threading
import unittest

from tool_adapters import validate_tool


class _FixtureHandler(BaseHTTPRequestHandler):
    def log_message(self, _format, *args):
        pass

    def _reply(self, status, body=b"", media="text/plain", **headers):
        self.send_response(status)
        self.send_header("Content-Type", media)
        self.send_header("Content-Length", str(len(body)))
        for name, value in headers.items():
            self.send_header(name.replace("_", "-"), value)
        self.end_headers()
        self.wfile.write(body)

    def _rpc(self, request_id, result, **headers):
        body = json.dumps({"jsonrpc": "2.0", "id": request_id, "result": result}).encode("utf-8")
        self._reply(200, body, "application/json", **headers)

    def do_GET(self):
        self.server.events.append(("GET", self.path, None))
        if self.path == "/status":
            self._reply(200, b"Pi loopback status")
        elif self.path == "/redirect":
            self._reply(302, Location="/redirect_target")
        elif self.path == "/redirect_target":
            self._reply(200, b"redirect was followed")
        elif self.path == "/large":
            self._reply(200, b"x" * (11 * 1024))
        else:
            self._reply(404)

    def do_POST(self):
        size = int(self.headers["Content-Length"])
        if not 1 <= size <= 4096 or self.headers.get("Content-Type") != "application/json":
            self._reply(400)
            return
        call = json.loads(self.rfile.read(size))
        self.server.events.append(("POST", self.path, call))
        if self.path not in {"/mcp", "/mcp_bad_id", "/mcp_session"} or call.get("jsonrpc") != "2.0":
            self._reply(404)
        elif call.get("method") == "initialize" and call.get("id") == 1:
            protocol = call["params"]["protocolVersion"]
            headers = {"Mcp_Session_Id": "fixture-session"} if self.path == "/mcp_session" else {}
            self._rpc(1, {"protocolVersion": protocol, "capabilities": {"tools": {}},
                          "serverInfo": {"name": "status-fixture", "version": "1"}}, **headers)
        elif self.headers.get("Mcp-Protocol-Version") != "2025-03-26":
            self._reply(400)
        elif call.get("method") == "notifications/initialized" and set(call) == {"jsonrpc", "method"}:
            self._reply(202)
        elif (call.get("method") == "tools/call" and call.get("id") == 2
              and call["params"]["name"] == "status_lookup"
              and set(call["params"]["arguments"]) == {"topic"}
              and call["params"]["arguments"]["topic"] in {"status", "summary"}):
            topic = call["params"]["arguments"]["topic"]
            reply_id = 3 if self.path == "/mcp_bad_id" else 2
            self._rpc(reply_id, {"content": [{"type": "text", "text": f"MCP {topic}"}]})
        else:
            self._reply(400)


@contextmanager
def adapter_fixture():
    with ThreadingHTTPServer(("127.0.0.1", 0), _FixtureHandler) as server:
        origin = f"http://127.0.0.1:{server.server_port}"
        server.network_url = origin + "/status"
        server.mcp_url = origin + "/mcp"
        server.mcp_tool = "status_lookup"
        server.events = []
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield server
        finally:
            server.shutdown()
            thread.join()


class ProjectionTests(unittest.TestCase):
    def test_projects_exact_v14_arguments(self):
        url = "http://127.0.0.1:23456/status"
        mcp = "http://127.0.0.1:23456/mcp"
        env = {"AG_PI_COMMAND": "1", "AG_PI_NETWORK_URL": url, "AG_PI_MCP_URL": mcp,
               "AG_PI_MCP_TOOL": "status_lookup"}
        projection = validate_tool("bash", {"action": "count_lines", "text": "甲\n乙\n"}, env)
        self.assertEqual((projection.operation, projection.tool), ("execute", "exec"))
        command = json.loads(projection.arguments["command"])
        self.assertEqual(command["argv"][:3], ["node", "--input-type=module", "--eval"])
        self.assertEqual(command["stdin"], "甲\n乙\n")
        self.assertIs(command["shell"], False)
        projection = validate_tool("network", {"url": url}, env)
        self.assertEqual((projection.operation, projection.tool, projection.arguments), ("read", "url.read", {"url": url}))
        projection = validate_tool("mcp", {"url": mcp, "tool": "status_lookup", "arguments": {"topic": "status"}}, env)
        self.assertEqual((projection.operation, projection.tool, projection.resource_id),
                         ("send", "net.fetch", mcp + "#tools/call/status_lookup"))
        self.assertEqual(json.loads(projection.arguments["body"]),
                         {"jsonrpc": "2.0", "id": 2, "method": "tools/call",
                          "params": {"name": "status_lookup", "arguments": {"topic": "status"}}})

    def test_denies_unconfigured_or_out_of_scope(self):
        url = "http://127.0.0.1:23456/status"
        mcp = "http://127.0.0.1:23456/mcp"
        env = {"AG_PI_COMMAND": "1", "AG_PI_NETWORK_URL": url, "AG_PI_MCP_URL": mcp,
               "AG_PI_MCP_TOOL": "status_lookup"}
        invalid = [
            ("bash", {"action": "node_version"}, {}),
            ("bash", {"action": "node_version", "text": ""}, env),
            ("bash", {"action": "count_lines", "text": "甲" * 1366}, env),
            ("bash", {"action": "other"}, env),
            ("network", {"url": url + "/other"}, env),
            ("network", {"url": url, "method": "POST"}, env),
            ("network", {"url": url + "\n"}, dict(env, AG_PI_NETWORK_URL=url + "\n")),
            ("network", {"url": "http://localhost:23456/status"},
             dict(env, AG_PI_NETWORK_URL="http://localhost:23456/status")),
            ("mcp", {"url": mcp, "tool": "other", "arguments": {"topic": "status"}}, env),
            ("mcp", {"url": mcp, "tool": "status_lookup", "arguments": {"topic": "extra"}}, env),
            ("mcp", {"url": mcp, "tool": "status_lookup", "arguments": {"topic": "status", "extra": ""}}, env),
        ]
        for kind, args, config in invalid:
            with self.subTest(kind=kind), self.assertRaises(ValueError):
                validate_tool(kind, args, config)


class AdapterExecutionTests(unittest.TestCase):
    def test_node_adapter_with_local_fixture(self):
        node = shutil.which("node")
        if node is None:
            self.skipTest("requires the Pi host Node runtime")
        with adapter_fixture() as fixture:
            result = subprocess.run(
                [node, "--test", "test_tool_adapters.mjs"], cwd=Path(__file__).parent,
                env=dict(os.environ, AG_PI_ADAPTER_FIXTURE_URL=fixture.network_url,
                         AG_PI_ADAPTER_FIXTURE_MCP=fixture.mcp_url),
                text=True, encoding="utf-8", errors="replace", capture_output=True, timeout=20,
            )
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertIn(("GET", "/status", None), fixture.events)
            self.assertNotIn(("GET", "/redirect_target", None), fixture.events)
            self.assertEqual([row[2]["method"] for row in fixture.events if row[1] == "/mcp"],
                             ["initialize", "notifications/initialized", "tools/call"])
            self.assertEqual([row[2]["method"] for row in fixture.events if row[1] == "/mcp_session"],
                             ["initialize"])


if __name__ == "__main__":
    unittest.main()
