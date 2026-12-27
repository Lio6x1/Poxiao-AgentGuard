import assert from "node:assert/strict";
import test from "node:test";
import { adapterNames, createToolAdapters } from "./tool_adapters.ts";
import { describeTool } from "./mcp_catalog.ts";

test("MCP definition identity sorts nested keys but preserves array order and constraints", () => {
  const make = field => describeTool({name:"sample", inputSchema:{type:"object",properties:{field}}}).definition;
  const original = make({type:"string",enum:["a","b"]});
  assert.equal(original, make({enum:["a","b"],type:"string"}));
  assert.notEqual(original, make({type:"string",enum:["b","a"]}));
  assert.notEqual(original, make({type:"string",enum:["a","b"],minLength:1}));
});

// Started in an isolated process by test_mcp_discovery.py with its loopback fixtures.
if (process.env.AG_PI_TEST_CONFIRM === "1") test("MCP confirmation boundaries", async () => {
  const missing = createToolAdapters({...process.env,AG_PI_MCP_ALLOWED:"totals,missing"});
  const names = [];
  await missing.register({registerTool:t=>names.push(t.name)},()=>false);
  assert.equal(names.length,0);
  assert.match(missing.summary(),/MCP 未启用/);
  const { default: extension } = await import("./agentguard.ts");
  const events = new Map(), tools = new Map();
  await extension({ on: (k,f) => events.set(k,f), registerCommand() {},
    registerTool: t => tools.set(t.name,t) });
  const target = [...tools.values()].find(t => t.name.startsWith("ag_mcp_totals_"));
  assert.ok(target);
  const input = {filter:{labels:[""],active:true}};
  const envelope = {url:process.env.AG_PI_MCP_URL,tool:"totals",arguments:input};
  const size = 768 - JSON.stringify(envelope).length;
  let prompts = 0;
  const ctx = {cwd:process.env.AG_PI_WORKSPACE, hasUI:true, ui:{
    notify(){}, setWidget(){}, setStatus(){},
    async confirm(title, body) {
      prompts++;
      assert.match(body,/按默认设置逐次确认/);
      assert.equal(body.split("\n").at(-1).length,768);
      return prompts === 2;
    }
  }};
  try {
    events.get("session_start")({reason:"startup"},ctx);
    const prompt = "Count active sample items.";
    events.get("input")({source:"interactive",text:prompt});
    events.get("before_agent_start")({messageType:"user",prompt},ctx);
    for (const i of [1,2,3]) {
      input.filter.labels[0] = "x".repeat(size + Number(i===1));
      const event = {toolCallId:"confirm-"+i, toolName:target.name, input:structuredClone(input)};
      const result = await events.get("tool_call")(event,ctx);
      if (i < 3) {
        assert.equal(result.block,true);
        await assert.rejects(target.execute(event.toolCallId,event.input),/精确调用许可/);
        events.get("tool_execution_end")(event);
      } else {
        assert.equal(result,undefined);
        const out = await target.execute(event.toolCallId,event.input);
        await assert.rejects(target.execute(event.toolCallId,event.input),/精确调用许可/);
        events.get("tool_result")({...event,...out,isError:false},ctx);
        events.get("tool_execution_end")({...event,durationMs:1});
      }
    }
    assert.equal(prompts,2);
  } finally {
    events.get("session_shutdown")();
  }
});

test("discovered schemas enforce nested fields and types without defaulting arguments", () => {
  const spec = describeTool({ name: "catalog.search", inputSchema: {
    type: "object", required: ["items"], properties: {
      items: { type: "array", maxItems: 2, items: {type:"object", required:["id"], properties:{
        id: {type:"integer", minimum:1}, format:{type:"string", enum:["text","json"]}
      }}}, notify:{type:"boolean", default:true}
    }
  }});
  const valid = {items:[{id:2, format:"text"}]};
  assert.ok(spec.accepts(valid));
  assert.ok(!("notify" in valid));
  for (const bad of [{}, {...valid, extra:1}, {items:[{id:0}]}, {items:[{id:"2"}]},
    {items:[{id:2, format:"xml"}]}, {items:[{id:1},{id:2},{id:3}]}]) assert.equal(spec.accepts(bad), false);
  assert.notEqual(spec.alias, describeTool({name:"catalog_search",inputSchema: {type:"object"}}).alias);
});

test("unsupported MCP schema constraints cannot silently grant a broader interface", () => {
  for (const s of [{oneOf:[]}, {additionalProperties:true}, {properties:{name:{type:"string", pattern:"x"}}},
    {properties:{field:{$ref:"other"}}}, {required:["missing"]}]) {
    assert.throws(() => describeTool({name:"fixture",inputSchema:{type:"object", ...s}}));
  }
});

function registry(adapters, authorize) {
  const tools = new Map();
  adapters.register({ registerTool: tool => tools.set(tool.name, tool) }, authorize);
  return tools;
}

function bound(adapters, toolKind, input) {
  const toolName = adapterNames[toolKind];
  const expected = adapters.argumentsFor(toolName, input);
  assert.ok(expected);
  let unused = true;
  const tools = registry(adapters, (id, kind, args) => {
    if (id !== "synthetic-1" || kind !== toolKind || JSON.stringify(args) !== JSON.stringify(expected) || !unused) {
      return false;
    }
    unused = false;
    return true;
  });
  const tool = tools.get(toolName);
  return (params = input, id = "synthetic-1") => tool.execute(id, params);
}

test("disabled adapters register no tools and the raw shell has no adapter", () => {
  const disabled = createToolAdapters({});
  assert.equal(registry(disabled, () => true).size, 0);
  assert.equal(disabled.kind("bash"), undefined);
  assert.equal(disabled.argumentsFor(adapterNames.bash, { action: "node_version" }), undefined);
  for (const url of [
    "http://localhost:23456/status",
    "http://127.0.0.1:23456/status?view=1",
    "http://127.0.0.1:23456/status\n",
    "http://127.0.0.1:23456/../status",
    "http://127.0.0.1:80/status",
  ]) {
    assert.equal(registry(createToolAdapters({ AG_PI_NETWORK_URL: url }), () => true).size, 0);
  }
});

test("executes a fixed child command only after matching the one-use permit", async () => {
  const adapters = createToolAdapters({ AG_PI_COMMAND: "1" });
  const version = bound(adapters, "bash", { action: "node_version" });
  await assert.rejects(version({ action: "node_version" }, "synthetic-other"), /许可/u);
  await assert.rejects(version({ action: "node_version", text: "" }), /许可/u);
  assert.equal((await version()).content[0].text.trim(), process.version);
  await assert.rejects(version(), /许可/u);
  const count = bound(adapters, "bash", { action: "count_lines", text: "甲\r\n乙\n\n" });
  await assert.rejects(count({ action: "count_lines", text: "新内容" }), /许可/u);
  assert.equal((await count()).content[0].text, "3");
});

test("GET uses the exact configured loopback route without redirecting", {
  skip: !process.env.AG_PI_ADAPTER_FIXTURE_URL && "Run python -m unittest test_tool_adapters for the loopback fixture",
}, async () => {
  const url = process.env.AG_PI_ADAPTER_FIXTURE_URL;
  assert.ok(url);
  const adapters = createToolAdapters({ AG_PI_NETWORK_URL: url });
  const get = bound(adapters, "network", { url });
  await assert.rejects(get({ url: url + "?view=1" }), /许可/u);
  assert.equal((await get()).content[0].text, "Pi loopback status");
  for (const path of ["/redirect", "/large"]) {
    const endpoint = new URL(path, url).href;
    const read = bound(createToolAdapters({ AG_PI_NETWORK_URL: endpoint }), "network", { url: endpoint });
    await assert.rejects(read(), /回环|文本/u);
  }
});

test("MCP binds the endpoint, tool, arguments and response IDs", {
  skip: !process.env.AG_PI_ADAPTER_FIXTURE_MCP && "Run python -m unittest test_tool_adapters for the loopback fixture",
}, async () => {
  const url = process.env.AG_PI_ADAPTER_FIXTURE_MCP;
  assert.ok(url);
  const tool = "status_lookup";
  const input = { url, tool, arguments: { topic: "status" } };
  const adapters = createToolAdapters({ AG_PI_MCP_URL: url, AG_PI_MCP_TOOL: tool });
  const invoke = bound(adapters, "mcp", input);
  await assert.rejects(invoke({ ...input, tool: "other_tool" }), /许可/u);
  await assert.rejects(invoke({ ...input, arguments: { topic: "summary" } }), /许可/u);
  assert.equal((await invoke()).content[0].text, "MCP status");
  for (const [path, rejection] of [["/mcp_bad_id", /关联/u], ["/mcp_session", /无会话/u]]) {
    const endpoint = new URL(path, url).href;
    const mcp = createToolAdapters({ AG_PI_MCP_URL: endpoint, AG_PI_MCP_TOOL: tool });
    await assert.rejects(bound(mcp, "mcp", { ...input, url: endpoint })(), rejection);
  }
});
