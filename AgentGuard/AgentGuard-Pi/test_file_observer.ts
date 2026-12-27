import assert from "node:assert/strict";
import {
  existsSync, linkSync, mkdirSync, mkdtempSync, realpathSync, renameSync, rmSync, symlinkSync, utimesSync, writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { basename, dirname, join } from "node:path";
import test, { type TestContext } from "node:test";
import { auditFileKey, prepareFileObservation, type FileObservation, type FileToolReceipt } from "./file_observer.ts";

const readReceipt = (text: string): FileToolReceipt => ({
  isError: false, content: [{ type: "text", text }], structuredContent: text,
});

const writeReceipt = (path: string): FileToolReceipt => ({
  isError: false, content: [{ type: "text", text: `Successfully wrote to ${path}` }],
});

function fixture(t: TestContext) {
  const temp = realpathSync.native(tmpdir());
  const prefix = "ag-pi-observer-";
  const sandbox = mkdtempSync(join(temp, prefix));
  assert.equal(dirname(sandbox), temp);
  assert.ok(basename(sandbox).startsWith(prefix));
  t.after(() => rmSync(sandbox, { recursive: true, force: true }));
  const workspace = join(sandbox, "workspace");
  mkdirSync(workspace);
  return { sandbox, workspace, target: join(workspace, "sample.txt") };
}

function admitted(plan: FileObservation) {
  assert.equal(plan.ok, true);
  return plan.observe;
}

test("file references follow the actual workspace spelling without merging distinct files", t => {
  const { workspace, target } = fixture(t);
  const first = auditFileKey(workspace, "sample.txt");
  writeFileSync(target, "one");
  assert.equal(auditFileKey(workspace, "sample.txt"), first);
  const upper = join(workspace, "SAMPLE.TXT");

  if (existsSync(upper)) {
    assert.equal(auditFileKey(workspace, "SAMPLE.TXT"), first);
  } else {
    writeFileSync(upper, "two");
    assert.notEqual(auditFileKey(workspace, "SAMPLE.TXT"), first);
  }
  assert.notEqual(auditFileKey(workspace, "different.txt"), first);
});

test("matches a full read with BOM, mixed newlines, multibyte text and a trailing newline", (t) => {
  const { workspace, target } = fixture(t);
  const content = "\uFEFF甲\r\nsecond\nthird\r\n";
  writeFileSync(target, content);
  const observe = admitted(prepareFileObservation(workspace, "read", { path: "sample.txt" }));
  assert.deepEqual(observe(readReceipt(content)), { effect_status: "matched", effect_code: "read_verified" });
});

test("matches an empty file and a file containing ordinary text resembling a truncation notice", (t) => {
  const { workspace, target } = fixture(t);
  for (const content of ["", "[Showing lines 1-2 of 5. Use offset=3 to continue.]\n"]) {
    writeFileSync(target, content);
    const observe = admitted(prepareFileObservation(workspace, "read", { path: "sample.txt" }));
    assert.equal(observe(readReceipt(content)).effect_code, "read_verified");
  }
});

test("recognizes changed read text or a conflicting structured receipt", (t) => {
  const { workspace, target } = fixture(t);
  writeFileSync(target, "first\r\nsecond\r\n");
  const proposal = { path: "sample.txt" };
  const normalized = admitted(prepareFileObservation(workspace, "read", proposal));
  assert.equal(normalized(readReceipt("first\nsecond\n")).effect_code, "read_receipt_mismatch");
  const altered = admitted(prepareFileObservation(workspace, "read", proposal));
  const receipt = { ...readReceipt("first\r\nsecond\r\n"), structuredContent: "first" };
  assert.equal(altered(receipt).effect_code, "read_receipt_mismatch");
});

test("keeps truncation, unsupported receipt, invalid UTF-8, and the local size limit unknown", (t) => {
  const { workspace, target } = fixture(t);
  const proposal = { path: "sample.txt" };
  writeFileSync(target, "x\n".repeat(2001));
  let observe = admitted(prepareFileObservation(workspace, "read", proposal));
  assert.deepEqual(observe(readReceipt("x\n".repeat(2000))), {
    effect_status: "unknown", effect_code: "read_truncated",
  });
  writeFileSync(target, "text");
  observe = admitted(prepareFileObservation(workspace, "read", proposal));
  assert.equal(observe({ ...readReceipt("text"), details: { truncation: {} } }).effect_code, "read_truncated");
  observe = admitted(prepareFileObservation(workspace, "read", proposal));
  assert.equal(observe({ isError: false, content: [{ type: "image" }] }).effect_code, "unsupported_receipt");
  writeFileSync(target, Buffer.from([0xc3, 0x28]));
  observe = admitted(prepareFileObservation(workspace, "read", proposal));
  assert.equal(observe(readReceipt("\uFFFD(")).effect_code, "read_not_utf8");
  writeFileSync(target, "a".repeat(12 * 1024 + 1));
  assert.deepEqual(prepareFileObservation(workspace, "read", proposal), {
    ok: false, evidence: { effect_status: "unknown", effect_code: "size_limit" },
  });
});

test("matches new and overwritten file bytes while keeping the evidence free of paths and text", (t) => {
  const { workspace, target } = fixture(t);
  const path = "sample.txt";
  const content = "\uFEFF甲\r\nβ\n";
  const create = admitted(prepareFileObservation(workspace, "write", { path, content }, { createOnly: true }));
  writeFileSync(target, content);
  const evidence = { effect_status: "matched", effect_code: "write_verified" };
  assert.deepEqual(create(writeReceipt(path)), evidence);
  assert.equal(JSON.stringify(create), undefined);

  const overwrite = admitted(prepareFileObservation(workspace, "write", { path, content: "replacement\n" }));
  writeFileSync(target, "replacement\n");
  assert.deepEqual(overwrite(writeReceipt(path)), evidence);
});

test("keeps unchanged same-content writes unknown while allowing observed same-content rewrites", (t) => {
  const { workspace, target } = fixture(t);
  const path = "sample.txt";
  const content = "same";
  writeFileSync(target, content);
  const past = new Date(2020, 0, 1);
  utimesSync(target, past, past);
  const proposal = { path, content };
  const unchanged = admitted(prepareFileObservation(workspace, "write", proposal));
  assert.deepEqual(unchanged(writeReceipt(path)), { effect_status: "unknown", effect_code: "write_no_change" });
  const rewrite = admitted(prepareFileObservation(workspace, "write", proposal));
  writeFileSync(target, content);
  assert.equal(rewrite(writeReceipt(path)).effect_code, "write_verified");
});

test("distinguishes a missing write, mismatched bytes or receipt, and an error receipt", (t) => {
  const { workspace, target } = fixture(t);
  const path = "sample.txt";
  const proposal = { path, content: "abc\n" };
  const missing = admitted(prepareFileObservation(workspace, "write", proposal));
  assert.deepEqual(missing(writeReceipt(path)), { effect_status: "mismatch", effect_code: "write_missing" });
  const failed = admitted(prepareFileObservation(workspace, "write", proposal));
  assert.equal(failed({ isError: true, content: [] }).effect_code, "tool_error");
  const wrongBytes = admitted(prepareFileObservation(workspace, "write", proposal));
  writeFileSync(target, "abd\n");
  assert.deepEqual(wrongBytes(writeReceipt(path)), { effect_status: "mismatch", effect_code: "write_content_mismatch" });
  const wrongReceipt = admitted(prepareFileObservation(workspace, "write", proposal));
  writeFileSync(target, proposal.content);
  assert.equal(wrongReceipt(writeReceipt("other.txt")).effect_code, "write_receipt_mismatch");
});

test("keeps changed file revisions, replaced objects and replaced workspace roots unknown", (t) => {
  const { workspace, target, sandbox } = fixture(t);
  const proposal = { path: "sample.txt" };
  writeFileSync(target, "one");
  const changed = admitted(prepareFileObservation(workspace, "read", proposal));
  writeFileSync(target, "second");
  assert.equal(changed(readReceipt("second")).effect_code, "object_changed");
  const replaced = admitted(prepareFileObservation(workspace, "read", proposal));
  renameSync(target, join(workspace, "previous.txt"));
  writeFileSync(target, "second");
  assert.equal(replaced(readReceipt("second")).effect_code, "object_changed");
  const moved = admitted(prepareFileObservation(workspace, "write", { ...proposal, content: "second" }));
  renameSync(workspace, join(sandbox, "previous-workspace"));
  mkdirSync(workspace);
  writeFileSync(target, "second");
  assert.equal(moved(writeReceipt(proposal.path)).effect_code, "object_changed");
});

test("restricts admission to one ordinary file in the validated workspace", (t) => {
  const { workspace, target, sandbox } = fixture(t);
  const proposal = { path: "sample.txt", content: "any" };
  for (const path of ["../sample.txt", "dir/sample.txt", "sample.txt:note", "sample.txt.", "@sample.txt",
    "sample.txt\n", "NUL.txt", "LPT².txt", target]) {
    assert.deepEqual(prepareFileObservation(workspace, "write", { ...proposal, path }), {
      ok: false, evidence: { effect_status: "unknown", effect_code: "invalid_path" },
    });
  }

  assert.deepEqual(prepareFileObservation(workspace, "write", { ...proposal, content: "\uD800" }), {
    ok: false, evidence: { effect_status: "unknown", effect_code: "invalid_proposal" },
  });
  assert.deepEqual(prepareFileObservation(workspace, "write", { ...proposal, content: "x".repeat(32 * 1024 + 1) }), {
    ok: false, evidence: { effect_status: "unknown", effect_code: "size_limit" },
  });
  writeFileSync(target, "existing");
  assert.deepEqual(prepareFileObservation(workspace, "write", proposal, { createOnly: true }), {
    ok: false, evidence: { effect_status: "unknown", effect_code: "protected_existing" },
  });
  const beforeLink = admitted(prepareFileObservation(workspace, "read", proposal));
  linkSync(target, join(sandbox, "linked.txt"));
  assert.equal(beforeLink(readReceipt("existing")).effect_code, "unsafe_object");
  assert.deepEqual(prepareFileObservation(workspace, "read", proposal), {
    ok: false, evidence: { effect_status: "unknown", effect_code: "unsafe_object" },
  });

  const linkedDirectory = join(sandbox, "linked-workspace");
  symlinkSync(workspace, linkedDirectory, process.platform === "win32" ? "junction" : "dir");
  assert.deepEqual(prepareFileObservation(linkedDirectory, "read", proposal), {
    ok: false, evidence: { effect_status: "unknown", effect_code: "unsafe_object" },
  });
});
