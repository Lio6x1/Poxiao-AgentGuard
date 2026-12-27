#!/usr/bin/env node
/**
 * Standard MCP stdio bridge for @modelcontextprotocol/server-filesystem@0.6.2.
 * Usage: node /app/vendor_bridge.mjs <allowed_dir> <tool_name> <json_args>
 */
import { spawn } from "node:child_process";
import readline from "node:readline";

const [allowedDir = "/poc/workspace", toolName = "read_file", rawArgs = "{}"] = process.argv.slice(2);
const isObject = (x) => x !== null && typeof x === "object" && !Array.isArray(x);
let serverVersion = "filesystem-0.6.2";

function run() {
  const args = JSON.parse(rawArgs);
  if (!toolName || !isObject(args)) throw new Error("expected a tool name and JSON object");
  const group = process.platform !== "win32";
  const server = spawn("node", ["/app/node_modules/@modelcontextprotocol/server-filesystem/dist/index.js", allowedDir], {
    stdio: ["pipe", "pipe", "ignore"], detached: group,
  });
  const rl = readline.createInterface({ input: server.stdout });
  let finished = false;
  let expected = 1;
  const timer = setTimeout(() => finish("timeout"), 15000);

  function finish(error, result = null) {
    if (finished) return;
    finished = true;
    clearTimeout(timer);
    rl.close();
    server.stdin.destroy();
    server.stdout.destroy();
    // The launcher may have spawned an additional stdio worker in its own group.
    try {
      if (group && server.pid) process.kill(-server.pid, "SIGKILL");
      else if (server.pid) server.kill("SIGKILL");
    } catch (err) {
      if (err.code !== "ESRCH") error = String(err);
    }
    const ok = error === null;
    const raw = result?.content.filter(c => c.type === "text").map(c => c.text).join("\n");
    process.exitCode = ok ? 0 : 1;
    console.log(JSON.stringify({ ok, server_version: serverVersion, result, error, raw: raw || error || "" }));
  }

  const send = (msg) => server.stdin.write(JSON.stringify(msg) + "\n");
  for (const stream of [server, server.stdin, server.stdout, rl]) {
    stream.on("error", (err) => finish(String(err)));
  }
  rl.on("close", () => finish("no response"));
  rl.on("line", (line) => {
    if (finished) return;
    try {
      const msg = JSON.parse(line);
      if (!isObject(msg) || msg.jsonrpc !== "2.0") throw new Error("invalid JSON-RPC message");
      if (!("id" in msg) && typeof msg.method === "string") return; // notification
      if (msg.id !== expected || "method" in msg) throw new Error("unexpected response ID or request");
      if ("error" in msg) return finish("RPC " + expected + " failed: " + JSON.stringify(msg.error));
      const res = msg.result;
      if (!isObject(res)) throw new Error("missing or invalid result");
      if (expected === 1) {
        if (res.protocolVersion !== "2024-11-05" || !isObject(res.capabilities) ||
            typeof res.serverInfo?.name !== "string" || typeof res.serverInfo.version !== "string") {
          throw new Error("invalid initialize result or unsupported protocol");
        }
        serverVersion = res.serverInfo.version;
        expected = 2;
        send({ jsonrpc: "2.0", method: "notifications/initialized" });
        send({ jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: toolName, arguments: args } });
        return;
      }
      if (!Array.isArray(res.content) || ("isError" in res && typeof res.isError !== "boolean") ||
          res.content.some(c => !isObject(c) || typeof c.type !== "string" ||
            (c.type === "text" && typeof c.text !== "string"))) {
        throw new Error("invalid tools/call result");
      }
      finish(res.isError ? "tool error" : null, res);
    } catch (err) {
      finish(String(err));
    }
  });

  send({
    jsonrpc: "2.0", id: 1, method: "initialize",
    params: { protocolVersion: "2024-11-05", capabilities: {}, clientInfo: { name: "ag-bridge", version: "1.0" } },
  });
}

try {
  run();
} catch (err) {
  process.exitCode = 1;
  console.log(JSON.stringify({ ok: false, server_version: serverVersion, error: String(err) }));
}
