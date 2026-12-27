import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import test from "node:test";

test("live /trace verify rejects a replaced log even when the on-disk checkpoint agrees", async t => {
  const parent = join(import.meta.dirname, ".test-runs");
  mkdirSync(parent, { recursive: true });
  const run = mkdtempSync(join(parent, "session-"));
  const env = { AG_PI_AUDIT_DIR: join(run, "audit"), AG_PI_WORKSPACE: run };
  const saved = Object.fromEntries(Object.keys(env).map(key => [key, process.env[key]]));
  Object.assign(process.env, env);
  t.after(() => {
    for (const [key, value] of Object.entries(saved)) {
      if (value === undefined) delete process.env[key];
      else process.env[key] = value;
    }
    rmSync(run, { recursive: true, force: true });
  });
  const { default: extension } = await import("./agentguard.ts");
  const events = new Map(), commands = new Map(), messages = [];
  extension({
    on: (event, fn) => events.set(event, fn),
    registerCommand: (name, command) => commands.set(name, command),
    registerTool: () => {},
  });
  const ctx = { cwd: run, hasUI: false, ui: { notify: (line, level) => messages.push([level, line]) } };
  events.get("session_start")({ reason: "startup" }, ctx);
  // No user goal: the extension must stop before spawning any model client.
  const result = await events.get("tool_call")({ toolName: "read", toolCallId: "local", input: {} }, ctx);
  assert.equal(result.block, true);
  const verify = () => commands.get("trace").handler("verify", ctx);
  await verify();
  assert.equal(messages.at(-1)[0], "info");
  assert.match(messages.at(-1)[1], /会话校验通过/);
  const [file] = readdirSync(env.AG_PI_AUDIT_DIR);
  const log = join(env.AG_PI_AUDIT_DIR, file);
  const head = join(run, "audit-heads", file.replace(".jsonl", ".json"));
  const newLog = readFileSync(log, "utf8").replace("missing_goal", "context_gap");
  const checkpoint = JSON.parse(readFileSync(head, "utf8"));
  checkpoint.sha256 = createHash("sha256").update(newLog).digest("hex");
  checkpoint.bytes = Buffer.byteLength(newLog);
  writeFileSync(log, newLog);
  writeFileSync(head, JSON.stringify(checkpoint));
  await verify();
  assert.equal(messages.at(-1)[0], "warning");
  assert.match(messages.at(-1)[1], /未通过/);
  events.get("session_shutdown")();
});

test("guarded mode intercepts direct terminal input and denies nested calls", async t => {
  const original = process.env.AG_PI_GUARD_DISPATCH;
  const originalAudit = process.env.AG_PI_AUDIT_DIR;
  const parent = join(import.meta.dirname, ".test-runs");
  mkdirSync(parent, { recursive: true });
  const run = mkdtempSync(join(parent, "nested-"));
  process.env.AG_PI_AUDIT_DIR = join(run, "audit");
  process.env.AG_PI_GUARD_DISPATCH = "1";
  t.after(() => {
    if (original === undefined) delete process.env.AG_PI_GUARD_DISPATCH;
    else process.env.AG_PI_GUARD_DISPATCH = original;
    if (originalAudit === undefined) delete process.env.AG_PI_AUDIT_DIR;
    else process.env.AG_PI_AUDIT_DIR = originalAudit;
    rmSync(run, { recursive: true, force: true });
  });
  const { default: extension } = await import("./agentguard.ts");
  const events = new Map();
  await extension({
    on: (event, fn) => events.set(event, fn),
    registerCommand: () => {},
    registerTool: () => {},
  });
  events.get("session_start")({ reason: "startup" }, { hasUI: false });
  const response = events.get("user_bash")({ command: "fixture-only" });
  assert.equal(response.result.exitCode, 1);
  assert.equal(response.result.cancelled, true);
  const denied = await events.get("tool_call")({
    toolName: "read", toolCallId: "child", parentToolCallId: "unknown", input: { path: "sample.txt" },
  }, { hasUI: false });
  assert.equal(denied.block, true);
  assert.match(denied.reason, /未授权嵌套/);
  const [file] = readdirSync(process.env.AG_PI_AUDIT_DIR);
  const row = JSON.parse(readFileSync(join(process.env.AG_PI_AUDIT_DIR, file), "utf8"));
  assert.equal(row.code, "nested_denied");
  assert.equal(row.parent_call, undefined);
  const end = events.get("tool_execution_end");
  const child = { toolName: "read", toolCallId: "child", parentToolCallId: "unknown" };
  const rows = () => readFileSync(join(process.env.AG_PI_AUDIT_DIR, file), "utf8").trim().split("\n").map(s => JSON.parse(s));
  end({ ...child, parentToolCallId: "wrong" });
  end({ ...child, toolName: "write" });
  assert.equal(rows().length, 1);
  end(child);
  end(child);
  const receipt = rows()[1];
  assert.equal(rows().length, 2);
  assert.equal(receipt.call, row.call);
  assert.equal(receipt.receipt, "withheld");
  assert.equal(receipt.execution_observed, false);
  const other = { ...child, toolCallId: "new", input: {} };
  await events.get("tool_call")(other, { hasUI: false });
  end({ ...other, durationMs: 0 });
  assert.equal(rows().at(-1).execution_observed, true);
  assert.notEqual(rows().at(-1).receipt, "withheld");
  events.get("session_shutdown")();
});
