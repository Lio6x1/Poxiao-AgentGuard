import { createHash } from "node:crypto";
import type { AdapterArgs, AdapterKind } from "./tool_adapters.ts";

type Basis = "local_expected" | "response_integrity";
type Reason = "receipt_error" | "missing_capture" | "duplicate_capture" | "invalid_output" |
  "expected_mismatch" | "receipt_mismatch" | "duplicate_receipt";
export type ToolVerification =
  | { status: "verified"; basis: Basis }
  | { status: "mismatch" | "unavailable"; basis: Basis; reason: Reason };

const MAX_TEXT = 12 * 1024;

function allowedText(value: unknown): value is string {
  return typeof value === "string" && Buffer.byteLength(value) <= MAX_TEXT && !/\p{Surrogate}/u.test(value);
}

function hash(text: string) {
  return createHash("sha256").update(text, "utf8").digest("hex");
}

function lineCount(text: string) {
  let lines = 0;
  let previous = "";
  for (const character of text) {
    if (character === "\r" || (character === "\n" && previous !== "\r")) lines++;
    previous = character;
  }
  return lines + Number(previous !== "" && previous !== "\r" && previous !== "\n");
}

function expectedHashes(args: AdapterArgs) {
  if (!("action" in args)) return [];
  if (args.action === "node_version") return [hash(process.version + "\n"), hash(process.version + "\r\n")];
  return [hash(String(lineCount(args.text)))];
}

function textBlock(content: unknown): unknown {
  if (!Array.isArray(content) || content.length !== 1) return;
  const block: unknown = content[0];
  if (block && typeof block === "object" && "type" in block && block.type === "text" && "text" in block) {
    return block.text;
  }
}

export function createToolObserver(kind: AdapterKind, args: AdapterArgs) {
  const basis: Basis = kind === "bash" ? "local_expected" : "response_integrity";
  const expected = kind === "bash" ? expectedHashes(args) : undefined;
  let witness: string | undefined;
  let captureFailure: "duplicate_capture" | "invalid_output" | "expected_mismatch" | undefined;
  let captured = false;
  let verified = false;
  const fail = (status: "mismatch" | "unavailable", reason: Reason): ToolVerification =>
    ({ status, basis, reason });

  function capture(text: unknown): void {
    if (captured || verified) {
      witness = undefined;
      captureFailure = "duplicate_capture";
      return;
    }
    captured = true;
    if (!allowedText(text)) {
      captureFailure = "invalid_output";
      return;
    }
    const actual = hash(text);
    if (expected && !expected.includes(actual)) {
      captureFailure = "expected_mismatch";
      return;
    }
    witness = actual;
  }

  function verify(content: unknown, isError: boolean): ToolVerification {
    if (verified) return fail("unavailable", "duplicate_receipt");
    verified = true;
    const recorded = witness;
    witness = undefined;
    if (isError !== false) return fail("unavailable", "receipt_error");
    if (captureFailure === "duplicate_capture") return fail("unavailable", captureFailure);
    if (captureFailure) return fail("mismatch", captureFailure);
    if (!recorded) return fail("unavailable", "missing_capture");
    const text = textBlock(content);
    if (!allowedText(text)) return fail("mismatch", "invalid_output");
    if (recorded !== hash(text)) return fail("mismatch", "receipt_mismatch");
    return { status: "verified", basis };
  }

  return { capture, verify };
}
