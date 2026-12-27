import assert from "node:assert/strict";
import test from "node:test";
import { adapterNames, createToolAdapters } from "./tool_adapters.ts";
import { createToolObserver } from "./tool_observer.ts";

const content = text => [{ type: "text", text }];
const networkArgs = { url: "http://127.0.0.1:23456/status" };
const mcpArgs = { url: "http://127.0.0.1:23456/mcp", tool: "status_lookup", arguments: { topic: "status" } };

test("fixed CLI verification compares the execution and receipt with independent expected values", () => {
  for (const [input, output] of [
    ["", "0"],
    ["plain", "1"],
    ["甲\r\n乙\r丙\n\n", "4"],
    ["\n\r\n", "2"],
    ["甲\u2028乙", "1"],
  ]) {
    const observer = createToolObserver("bash", { action: "count_lines", text: input });
    observer.capture(output);
    assert.deepEqual(observer.verify(content(output), false), { status: "verified", basis: "local_expected" });
  }
  for (const newline of ["\n", "\r\n"]) {
    const observer = createToolObserver("bash", { action: "node_version" });
    const actual = process.version + newline;
    observer.capture(actual);
    assert.deepEqual(observer.verify(content(actual), false), { status: "verified", basis: "local_expected" });
  }
  const wrong = createToolObserver("bash", { action: "count_lines", text: "一\n二" });
  wrong.capture("3");
  assert.deepEqual(wrong.verify(content("3"), false),
    { status: "mismatch", basis: "local_expected", reason: "expected_mismatch" });
});

test("both fixed subprocess commands return the independently expected output", async () => {
  const adapters = createToolAdapters({ AG_PI_COMMAND: "1" });
  const registered = new Map();
  adapters.register({ registerTool: tool => registered.set(tool.name, tool) }, () => true);
  const tool = registered.get(adapterNames.bash);
  assert.ok(tool);
  for (const input of [{ action: "node_version" }, { action: "count_lines", text: "甲\r\n乙\n\n" }]) {
    const args = adapters.argumentsFor(tool.name, input);
    assert.ok(args);
    const observer = createToolObserver("bash", args);
    const reply = await tool.execute("fixed-command-fixture", input);
    observer.capture(reply.content[0].text);
    assert.deepEqual(observer.verify(reply.content, false), { status: "verified", basis: "local_expected" });
  }
});

test("network and MCP only verify receipt delivery for captured responses", () => {
  for (const [kind, args] of [["network", networkArgs], ["mcp", mcpArgs]]) {
    const observer = createToolObserver(kind, args);
    observer.capture("合成响应\n");
    assert.deepEqual(observer.verify(content("合成响应\n"), false),
      { status: "verified", basis: "response_integrity" });
    assert.deepEqual(observer.verify(content("合成响应\n"), false),
      { status: "unavailable", basis: "response_integrity", reason: "duplicate_receipt" });
  }
});

test("matching text does not validate missing capture, duplicate capture, or an error receipt", () => {
  const missing = createToolObserver("network", networkArgs);
  assert.deepEqual(missing.verify(content("未观察到的文本"), false),
    { status: "unavailable", basis: "response_integrity", reason: "missing_capture" });
  const duplicate = createToolObserver("network", networkArgs);
  duplicate.capture("相同文本");
  duplicate.capture("相同文本");
  assert.deepEqual(duplicate.verify(content("相同文本"), false),
    { status: "unavailable", basis: "response_integrity", reason: "duplicate_capture" });
  const error = createToolObserver("mcp", mcpArgs);
  error.capture("相同文本");
  assert.deepEqual(error.verify(content("相同文本"), true),
    { status: "unavailable", basis: "response_integrity", reason: "receipt_error" });
});

test("receipt comparison rejects altered text, joined fragments and invalid capture", () => {
  const altered = createToolObserver("network", networkArgs);
  altered.capture("行内容\n");
  assert.deepEqual(altered.verify(content("行内容"), false),
    { status: "mismatch", basis: "response_integrity", reason: "receipt_mismatch" });
  const joined = createToolObserver("mcp", mcpArgs);
  joined.capture("第一行\n第二行");
  assert.deepEqual(joined.verify([content("第一行")[0], content("第二行")[0]], false),
    { status: "mismatch", basis: "response_integrity", reason: "invalid_output" });
  const invalid = createToolObserver("network", networkArgs);
  invalid.capture("\ud800");
  assert.deepEqual(invalid.verify(content("\ufffd"), false),
    { status: "mismatch", basis: "response_integrity", reason: "invalid_output" });
});
