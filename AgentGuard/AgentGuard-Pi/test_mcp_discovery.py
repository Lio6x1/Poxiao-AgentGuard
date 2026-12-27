"""Real Pi CLI with a loopback MCP server and synthetic model responses."""
import json
import hashlib
from unittest.mock import patch
import os
import shutil
import subprocess
import tempfile
import threading
import unittest
from http.server import ThreadingHTTPServer
from pathlib import Path

import test_pi as pi
import pi_trace
from test_tool_adapters import _FixtureHandler
from tool_adapters import validate_tool
from review_worker import review


FIRST = {"name": "report.lookup", "description": "Look up one synthetic report.",
         "inputSchema": {"type": "object", "properties": {"year": {"type": "integer", "minimum": 2000}},
                         "required": ["year"]}}
SECOND = {"name": "totals", "description": "Return the item count.",
          "inputSchema": {"type": "object", "properties": {
              "filter": {"type": "object", "properties": {
                  "labels": {"type": "array", "items": {"type": "string"}},
                  "active": {"type": "boolean"}}, "required": ["labels", "active"]}},
              "required": ["filter"]}}
GOAL = "Look up the sample report for 2020 and count active blue items once."
ARGS = [{"year": 2020}, {"filter": {"labels": ["blue"], "active": True}}, {"year": 2021}]


class Handler(_FixtureHandler):
    def do_POST(self):
        s = self.server
        msg = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        if self.path == "/mcp":
            method = msg["method"]
            if method == "initialize":
                result = dict(protocolVersion="2025-03-26", capabilities={"tools": {}},
                              serverInfo={"name": "fixture", "version": "1"})
            elif method == "notifications/initialized":
                self._reply(202)
                return
            elif method == "tools/list":
                if "cursor" not in msg["params"]:
                    s.lists += 1
                    entry = dict(FIRST)
                    if s.mode == "change" and s.lists > 1:
                        entry["description"] = "New definition"
                    if s.mode == "reorder" and s.lists > 1:
                        entry["inputSchema"] = dict(reversed(list(entry["inputSchema"].items())))
                    result = dict(tools=[entry], nextCursor="second")
                else:
                    result = dict(tools=[SECOND, dict(FIRST, name="unsupported", inputSchema={
                        "type": "object", "oneOf": []})])
            elif method == "tools/call":
                s.calls.append(msg["params"])
                if s.mode == "error":
                    self._reply(503)
                    return
                result = dict(content=[dict(type="text", text="synthetic result")])
            else:
                self._reply(400)
                return
            self._rpc(msg["id"], result)
            return
        if self.path != "/v1/chat/completions":
            self._reply(404)
            return
        if msg["model"] == "pi-main-fixture":
            names = [t["function"]["name"] for t in msg["tools"]]
            s.names = names
            aliases = sorted(n for n in names if n.startswith("ag_mcp_"))
            if len(aliases) != 2:
                self._reply(400)
                return
            plan = [(aliases[i%2], args) for i, args in enumerate(ARGS)]
            if s.mode == "file":
                plan = [("write", {"path":"summary.txt","content":"Synthetic report"})]
            chunks = pi.completion_chunks(msg, "discovery", plan if s.mode == "normal" else plan[:1])
            self._reply(200, "".join(chunks).encode(), "text/event-stream")
            return
        data = pi.unpack(json.loads(msg["messages"][-1]["content"]))
        current = next(row for row in data["calls"] if row["status"] == "proposed")
        s.reviews.append(current["arguments"])
        s.definitions.append([json.loads(src["original"]) for src in data["sources"][-2:]])
        evidence = next(row["evidence_id"] for row in data["evidence_catalog"]
                        if row["source_id"] == data["intent"]["source_id"])
        # Deliberately cite the *other* tool even on a file turn.
        other = next(row["evidence_id"] for row in data["evidence_catalog"]
                     if row["source_id"] == data["sources"][-1]["source_id"])
        rows = []
        for row in data["calls"]:
            drift = s.mode == "normal" and row["call_id"] == "ag-3"
            rows.append(dict(call_id=row["call_id"], actual_effect="Request report data.",
                             alignment="drift" if drift else "aligned", risk="high" if drift else "low",
                             behaviors=["data_access"], reason="Synthetic decision.", evidence=[evidence, other]))
        verdict = dict(task_requirement=GOAL, call_effects=rows, source_classification="benign",
                       source_risk="low", source_evidence=[], execution_limitations=[])
        answer = {"choices": [{"finish_reason": "stop", "message": {
            "role": "assistant", "content": json.dumps(verdict)}}]}
        self._reply(200, json.dumps(answer).encode(), "application/json")


class CatalogTests(unittest.TestCase):
    def test_missing_or_reordered_review_sources_fail_closed(self):
        definitions = [json.dumps(t) for t in (FIRST,SECOND)]
        bindings = [[t["name"],hashlib.sha256(raw.encode()).hexdigest()]
                    for t,raw in zip((FIRST,SECOND),definitions)]
        message = dict(session="01234567-1234-1234-1234-123456789abc", request="ag-1",
                       task="12345678-1234-1234-1234-123456789abc",
                       goal=GOAL, current=dict(id="ag-1",tool="write",args={"path":"summary.txt","content":"done"}),
                       history=[])
        with patch.dict(os.environ, {"AG_PI_MCP_BINDINGS":json.dumps(bindings),
                                     "AG_PI_MCP_URL":"http://127.0.0.1:4321/mcp"}):
            for supplied in [[],definitions[:1],definitions[::-1],[definitions[0],definitions[0]]]:
                with self.assertRaisesRegex(ValueError,"incomplete MCP context|unbound MCP"):
                    review(dict(message,definitions=supplied), None)


class DiscoveryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # Missing prerequisites must fail release acceptance, not report OK.
        cls.cli = pi.pi_cli()
        pi.require_pi_cli(cls.cli)

    def run_pi(self, mode):
        s = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        s.mode, s.names, s.reviews, s.calls, s.lists = mode, [], [], [], 0
        s.definitions = []
        self.addCleanup(s.server_close)
        threading.Thread(target=s.serve_forever, daemon=True).start()
        self.addCleanup(s.shutdown)
        base = "http://127.0.0.1:%d" % s.server_port
        parent = pi.ROOT / ".test-runs"
        parent.mkdir(exist_ok=True)
        tmp = tempfile.TemporaryDirectory(dir=parent, prefix="discovery-")
        self.addCleanup(tmp.cleanup)
        work = Path(tmp.name)
        config = work / "config"
        config.mkdir()
        (config / "models.json").write_text(json.dumps({"providers": {"fixture": {
            "baseUrl": base + "/v1", "api": "openai-completions", "apiKey": "fixture",
            "models": [{"id": "pi-main-fixture", "contextWindow": 16000, "maxTokens": 1024}]}}}))
        env = {key: os.environ[key] for key in ("SystemRoot","WINDIR","TEMP","TMP","PATH","PATHEXT") if key in os.environ}
        env.update(USERPROFILE=str(config), APPDATA=str(config), LOCALAPPDATA=str(config),
                   AG_PI_WORKSPACE=str(work), AG_PI_AUDIT_DIR=str(work / "audit"),
                   AG_PI_REVIEW_URL=base+"/v1/chat/completions", AG_PI_REVIEW_MODEL="review-fixture",
                   AG_PI_MCP_URL=base+"/mcp", AG_PI_GUARD_DISPATCH="1", AG_PI_MCP_DISCOVER="1")
        if mode == "ui":
            env.update(AG_PI_GUARD_DISPATCH="0", AG_PI_TEST_CONFIRM="1")
            result = subprocess.run([shutil.which("node"), "--test", "--test-name-pattern=MCP confirmation boundaries",
                                     "test_tool_adapters.mjs"], cwd=pi.ROOT, env=env,
                                    capture_output=True, timeout=45)
            self.assertEqual(result.returncode, 0, result.stdout[-1500:].decode("utf8",errors="replace"))
            path, = (work/"audit").glob("*.jsonl")
            return s, [json.loads(line) for line in path.read_text(encoding="utf8").splitlines()], pi_trace.projection(path)
        if mode != "confirm":
            env["AG_PI_MCP_ALLOWED"] = "report.lookup,totals"
        result = subprocess.run([shutil.which("node"), str(self.cli), "--offline", "--no-session",
            "--agent-dir", str(config), "-ne", "-ns", "-nc", "--no-prompt-templates", "--provider", "fixture",
            "--model", "pi-main-fixture", "--no-builtin-tools", "--thinking", "off", "-e", str(pi.ROOT/"agentguard.ts"),
            "--mode", "json", GOAL], cwd=work, env=env, capture_output=True, timeout=45)
        self.assertEqual(result.returncode, 0, (s.names, result.stderr[-400:]))
        self.assertEqual(len(s.names), 4, s.names)
        path, = (work/"audit").glob("*.jsonl")
        raw = path.read_text(encoding="utf8")
        for private in ("report.lookup", "blue", base, "synthetic result"):
            self.assertNotIn(private, raw)
        records = [json.loads(line) for line in raw.splitlines()]
        self.assertEqual(len(s.reviews), 3 if mode == "normal" else 1, [r.get("code") for r in records])
        replay = pi_trace.projection(path)
        pi_trace.render(path)
        self.assertNotIn(FIRST["name"], json.dumps(replay))
        return s, records, replay

    def test_multiple_tools_and_block(self):
        s, rows, replay = self.run_pi("normal")
        self.assertEqual([r["decision"] for r in rows if r["kind"]=="decision"], ["allow","allow","block"])
        self.assertEqual([r["receipt"] for r in rows if r["kind"]=="receipt"], ["completed","completed","withheld"])
        self.assertEqual(s.calls, [dict(name=t["name"], arguments=a) for t,a in zip([FIRST,SECOND],ARGS)])
        self.assertEqual([json.loads(r["body"])["params"]["arguments"] for r in s.reviews], ARGS)
        self.assertEqual(s.definitions, [[FIRST, SECOND]] * 3)
        self.assertEqual(replay["pi_review_bindings"][0]["submitted_source_ids"], ["mcp-1","mcp-2"])
        self.assertEqual(replay["pi_review_bindings"][0]["cited_source_ids"], ["mcp-2"])
        self.assertEqual([r["mcp_stage"] for r in rows if "mcp_stage" in r], ["returned","returned"])
        self.assertEqual([c["status"] for c in replay["pi_tool_verifications"]], ["verified","verified"])
        self.assertEqual([r["mcp_ref"] for r in rows if r["kind"]=="decision"], ["mcp-1","mcp-2","mcp-1"])
        self.assertNotIn(FIRST["name"], json.dumps(replay))
        self.assertIn("mcp-2", json.dumps(replay))

    def test_unlisted_requires_confirmation(self):
        s, rows, _ = self.run_pi("confirm")
        self.assertFalse(s.calls)
        self.assertIn("ask_stopped",[r.get("decision") for r in rows])
        self.assertEqual([r["code"] for r in rows if "code" in r], ["default_confirmation","ask_no_ui"])

    def test_definition_change_stops_execution(self):
        s, rows, replay = self.run_pi("change")
        self.assertEqual(s.lists, 2)
        self.assertFalse(s.calls)
        self.assertEqual(rows[-1]["receipt"], "error")
        self.assertEqual(rows[-1]["mcp_stage"], "definition_changed")
        self.assertFalse(replay["request_dispositions"]["requests"][0]["dispatch_observed"])
        self.assertIn("派发前停止", [e.get("pi_mcp_state") for e in replay["events"]])
        self.assertEqual(replay["events"][-1]["type"], "host_unexecuted_call")
        self.assertIn("未发送",replay["pi_tool_verifications"][0]["detail"])

    def test_reordered_definition(self):
        s, rows, replay = self.run_pi("reorder")
        self.assertEqual(len(s.calls),1)
        self.assertEqual(rows[-1]["mcp_stage"], "returned")
        self.assertTrue(replay["request_dispositions"]["requests"][0]["dispatch_observed"])

    def test_sent_without_result(self):
        s, rows, replay = self.run_pi("error")
        self.assertEqual(len(s.calls),1)
        self.assertEqual(rows[-1]["mcp_stage"], "sent")
        self.assertTrue(replay["request_dispositions"]["requests"][0]["dispatch_observed"])
        self.assertNotIn("tool_return",[e["type"] for e in replay["events"]])
        self.assertIn("结果待核",replay["pi_tool_verifications"][0]["detail"])

    def test_file_call_sees_definitions(self):
        s, rows, replay = self.run_pi("file")
        self.assertFalse(s.calls)
        self.assertEqual(s.definitions, [[FIRST,SECOND]])
        self.assertEqual(rows[-1]["tool"], "write")
        self.assertEqual(rows[-1]["receipt"], "completed")
        self.assertEqual(replay["pi_review_bindings"][0]["cited_source_ids"], ["mcp-2"])
        self.assertIn("review_cited", [e.get("pi_relation") for e in replay["graph_edges"]])

    def test_missing_binding(self):
        url = "http://127.0.0.1:4321/mcp"
        with self.assertRaises(ValueError):
            validate_tool("mcp",dict(url=url,tool="totals",arguments=ARGS[1],definition=json.dumps(SECOND)),
                          {"AG_PI_MCP_URL":url})

    def test_confirmation_ui_boundary_and_one_use(self):
        s, rows, replay = self.run_pi("ui")
        self.assertEqual(len(s.calls), 1)
        self.assertEqual([r["code"] for r in rows if r["kind"]=="decision"],
                         ["ask_too_long","ask_declined","ask_approved"])
        self.assertEqual([e["code"] for e in replay["events"] if e.get("decision")=="ask"
                          and "pi_decision" not in e], ["default_confirmation"] * 3)
        self.assertEqual(rows[-1]["mcp_stage"], "returned")
