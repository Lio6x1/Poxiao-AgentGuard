import assert from "node:assert/strict";
import { copyFileSync, existsSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { basename, dirname, isAbsolute, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import test from "node:test";
import { registerFileDispatch } from "./file_dispatch.ts";

function sdkPath(cli, home) {
  if (cli) {
    if (!isAbsolute(cli)) throw new Error("AG_PI_CLI must be an absolute path to Pi's dist/bundle/cli.js");
    return join(dirname(dirname(cli)), "index.js");
  }
  return join(home, ".pi", "agent", "install", "releases", "1.10.0", "node_modules",
    "@earendil-works", "pi-coding-agent", "dist", "index.js");
}

const piSdk = sdkPath(process.env.AG_PI_CLI, homedir());
const nativeTest = { skip: !existsSync(piSdk) && "Install Pi 1.10.0 and set AG_PI_CLI to its dist/bundle/cli.js" };
const loadSdk = () => import(pathToFileURL(piSdk).href);

function fixture(t) {
  const base = realpathSync.native(tmpdir());
  const prefix = "ag-pi-dispatch-";
  const cwd = mkdtempSync(join(base, prefix));
  assert.equal(dirname(cwd), base);
  assert.ok(basename(cwd).startsWith(prefix));
  t.after(() => rmSync(cwd, { recursive: true, force: true }));
  return cwd;
}

function harness() {
  const tools = new Map();
  return { tools, pi: { registerTool: definition => tools.set(definition.name, definition) } };
}

function context(cwd) {
  return { cwd, executeTool() { assert.fail("the wrapper must call the native implementation directly"); } };
}

test("SDK follows the chosen CLI installation, with the standard release as default", () => {
  const home = tmpdir();
  const dist = join("node_modules", "@earendil-works", "pi-coding-agent", "dist");
  const custom = join(home, "自定义 Pi", dist);
  assert.equal(sdkPath(join(custom, "bundle", "cli.js"), home), join(custom, "index.js"));
  assert.equal(sdkPath(undefined, home),
    join(home, ".pi", "agent", "install", "releases", "1.10.0", dist, "index.js"));
  assert.throws(() => sdkPath("cli.js", home), /absolute path/);
});

test("disabled mode never loads the SDK or registers a tool", async t => {
  const cwd = fixture(t);
  const { tools, pi } = harness();
  const state = registerFileDispatch(pi, () => false, {
    workspace: cwd, enabled: false, loadSdk: () => assert.fail("SDK loaded while disabled"),
  });
  assert.equal(state.enabled, false);
  assert.equal(await state.ready, false);
  assert.equal(tools.size, 0);
});

test("missing SDK reports the requested mode unavailable without registering a fallback", async t => {
  const cwd = fixture(t);
  const { tools, pi } = harness();
  const state = registerFileDispatch(pi, () => false, {
    workspace: cwd, enabled: true, loadSdk: async () => { throw new Error("missing SDK"); },
  });
  assert.equal(state.enabled, true);
  assert.equal(await state.ready, false);
  assert.equal(tools.size, 0);
});

test("same-name native tools preserve definitions and dispatch under exact one-use permits", nativeTest, async t => {
  const cwd = fixture(t);
  const { tools, pi } = harness();
  const path = "sample.txt";
  const content = "\uFEFF\u7532\r\nsecond\n";
  const writeArgs = { path, content };
  const readArgs = { path };
  const permits = new Map([["read-once", { tool: "read", args: readArgs }], ["write-once", { tool: "write", args: writeArgs }]]);
  const state = registerFileDispatch(pi, (id, tool, args, boundary) => {
    const permit = permits.get(id);
    if (!permit || permit.tool !== tool || boundary !== cwd || JSON.stringify(args) !== JSON.stringify(permit.args)) return false;
    return permits.delete(id);
  }, { workspace: cwd, enabled: true, loadSdk });
  assert.equal(await state.ready, true);
  const { createReadToolDefinition, createWriteToolDefinition } = await loadSdk();
  const nativeRead = createReadToolDefinition(cwd);
  const nativeWrite = createWriteToolDefinition(cwd);
  const read = tools.get("read");
  const write = tools.get("write");
  for (const [actual, native] of [[read, nativeRead], [write, nativeWrite]]) {
    assert.notEqual(actual.execute, native.execute);
    assert.deepEqual(actual.parameters, native.parameters);
    assert.deepEqual(actual.outputSchema, native.outputSchema);
    assert.deepEqual(actual.promptGuidelines, native.promptGuidelines);
    assert.equal(actual.renderCall, native.renderCall);
    assert.equal(actual.renderResult, native.renderResult);
  }

  const ctx = context(cwd);
  const execute = (tool, id, args, signal, executionCtx = ctx) => tool.execute(id, args, signal, undefined, executionCtx);
  const rejected = /一次性许可/;
  await assert.rejects(execute(write, "direct-call", writeArgs), rejected);
  await assert.rejects(execute(write, "write-once", { path, content: "substituted" }), rejected);
  await assert.rejects(execute(write, "write-once", { path: "different.txt", content }), rejected);
  await assert.rejects(execute(write, "read-once", writeArgs), rejected);
  await assert.rejects(execute(write, "write-once", writeArgs, undefined, { cwd }), rejected);
  await assert.rejects(execute(write, "write-once", writeArgs, undefined, context(dirname(cwd))), rejected);
  await assert.rejects(execute(write, "write-once", writeArgs, AbortSignal.abort()), rejected);
  assert.equal(existsSync(join(cwd, path)), false);

  const writeResult = await execute(write, "write-once", { content, path });
  assert.deepEqual(writeResult.content, [{ type: "text", text: `Successfully wrote to ${path}` }]);
  assert.equal(readFileSync(join(cwd, path), "utf8"), content);
  await assert.rejects(execute(write, "write-once", writeArgs), rejected);
  await assert.rejects(execute(read, "read-once", { path, offset: 2 }), rejected);
  assert.deepEqual(await execute(read, "read-once", readArgs), await nativeRead.execute("native", readArgs));
  await assert.rejects(execute(read, "read-once", readArgs), rejected);
});

test("a partial Pi registration refuses even when its permission callback would allow", nativeTest, async t => {
  const cwd = fixture(t);
  let surviving;
  const pi = { registerTool(definition) {
    if (surviving) throw new Error("failed to register the second tool");
    surviving = definition;
  } };
  const state = registerFileDispatch(pi, () => assert.fail("partial installation consumed a permit"), {
    workspace: cwd, enabled: true, loadSdk,
  });
  assert.equal(await state.ready, false);
  assert.equal(surviving.name, "read");
  await assert.rejects(surviving.execute("id", { path: "sample.txt" }, undefined, undefined, context(cwd)), /一次性许可/);
});

test("Pi's loader activates both native-rendered wrappers with built-ins disabled by default", nativeTest, async t => {
  const cwd = fixture(t);
  const extensionPath = join(cwd, "entry.ts");
  copyFileSync(fileURLToPath(new URL("./file_dispatch.ts", import.meta.url)), join(cwd, "file_dispatch.ts"));
  writeFileSync(extensionPath, `
    import { registerFileDispatch } from "./file_dispatch.ts";
    export default async function (pi) {
      const state = registerFileDispatch(pi, () => false, { workspace: ${JSON.stringify(cwd)}, enabled: true });
      if (!await state.ready) throw new Error("native dispatch unavailable");
    }
  `);
  const loader = join(dirname(piSdk), "core", "extensions", "loader.js");
  const { loadExtensions } = await import(pathToFileURL(loader).href);
  const loaded = await loadExtensions([extensionPath], cwd);
  const { extensions, errors } = loaded;
  assert.deepEqual(errors, []);
  assert.equal(extensions.length, 1);
  assert.deepEqual([...extensions[0].tools.keys()], ["read", "write"]);
  for (const tool of extensions[0].tools.values()) {
    assert.equal(typeof tool.definition.renderCall, "function");
    assert.equal(typeof tool.definition.renderResult, "function");
  }

  const { createAgentSession, SessionManager, SettingsManager } = await loadSdk();
  const { session } = await createAgentSession({
    cwd, agentDir: cwd, noTools: "builtin",
    modelRuntime: { getAvailableSnapshot: () => [] },
    sessionManager: SessionManager.inMemory(cwd),
    settingsManager: SettingsManager.inMemory(),
    resourceLoader: {
      getExtensions: () => loaded,
      getSystemPrompt: () => undefined,
      getAppendSystemPrompt: () => [],
      getSkills: () => ({ skills: [] }),
      getAgentsFiles: () => ({ agentsFiles: [] }),
    },
  });
  t.after(() => session.dispose());
  await session.bindExtensions({ mode: "print" });
  assert.deepEqual(session.getActiveToolNames().sort(), ["read", "write"]);
});
