import {
  closeSync, constants, fstatSync, lstatSync, openSync, readSync, realpathSync,
  type BigIntStats,
} from "node:fs";
import { basename, dirname, isAbsolute, join, parse, resolve } from "node:path";
import { TextDecoder } from "node:util";

type FileTool = "read" | "write";
type FileProposal = { path: string; content?: string };

export type FileToolReceipt = {
  isError: boolean;
  content: readonly unknown[];
  details?: unknown;
  structuredContent?: unknown;
};

type UnknownCode = "invalid_path" | "invalid_proposal" | "unsafe_object" | "object_missing" |
  "size_limit" | "protected_existing" | "object_changed" | "io_error" | "read_truncated" |
  "read_not_utf8" | "unsupported_receipt" | "tool_error" | "write_no_change";

export type FileEffectEvidence =
  | { effect_status: "matched"; effect_code: "read_verified" | "write_verified" }
  | { effect_status: "mismatch"; effect_code: "read_receipt_mismatch" | "write_receipt_mismatch" |
      "write_content_mismatch" | "write_missing" }
  | { effect_status: "unknown"; effect_code: UnknownCode };

export type FileObservation =
  | { ok: true; observe: (receipt: FileToolReceipt) => FileEffectEvidence }
  | { ok: false; evidence: Extract<FileEffectEvidence, { effect_status: "unknown" }> };

const MAX_READ_BYTES = 12 * 1024;
const MAX_WRITE_BYTES = 32 * 1024;
const PI_READ_LINES = 2000;
const FILE_NAME = /^[\p{L}\p{N}_-][\p{L}\p{N}_.-]{0,179}(?![\s\S])/u;
const RESERVED_NAME = /^(?:con|prn|aux|nul|(?:com|lpt)[1-9¹²³])$/i;
const READ_FLAGS = constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0) | (constants.O_NONBLOCK ?? 0);

class ObservationFailure extends Error {
  readonly code: UnknownCode;

  constructor(code: UnknownCode) {
    super(code);
    this.code = code;
  }
}

function unknown(code: UnknownCode): Extract<FileEffectEvidence, { effect_status: "unknown" }> {
  return { effect_status: "unknown", effect_code: code };
}

function failedObservation(error: unknown) {
  return unknown(error instanceof ObservationFailure ? error.code : "io_error");
}

function missing(error: unknown): boolean {
  return typeof error === "object" && error !== null && "code" in error && error.code === "ENOENT";
}

function sameObject(a: BigIntStats, b: BigIntStats): boolean {
  return a.ino !== 0n && a.dev === b.dev && a.ino === b.ino && a.birthtimeNs === b.birthtimeNs;
}

function sameRevision(a: BigIntStats, b: BigIntStats): boolean {
  return sameObject(a, b) && a.mode === b.mode && a.nlink === b.nlink && a.size === b.size &&
    a.mtimeNs === b.mtimeNs && a.ctimeNs === b.ctimeNs;
}

function pathEquals(a: string, b: string): boolean {
  return process.platform === "win32" ? a.toLowerCase() === b.toLowerCase() : a === b;
}

function workspaceState(workspace: string): BigIntStats {
  const stats = lstatSync(workspace, { bigint: true });
  if (!stats.isDirectory() || stats.ino === 0n || !pathEquals(realpathSync.native(workspace), workspace)) {
    throw new ObservationFailure("unsafe_object");
  }
  return stats;
}

function fileState(target: string): BigIntStats | undefined {
  try {
    return lstatSync(target, { bigint: true });
  } catch (error) {
    if (!missing(error)) throw error;
  }
}

function inspect(workspace: string, target: string, initialDirectory: BigIntStats): BigIntStats | undefined {
  if (!sameObject(initialDirectory, workspaceState(workspace))) throw new ObservationFailure("object_changed");
  const stats = fileState(target);
  if (stats) {
    if (!stats.isFile() || stats.nlink !== 1n || stats.ino === 0n || stats.dev !== initialDirectory.dev ||
        !pathEquals(realpathSync.native(target), target)) {
      throw new ObservationFailure("unsafe_object");
    }
    const current = fileState(target);
    if (!current || !sameRevision(stats, current)) throw new ObservationFailure("object_changed");
  }
  if (!sameObject(initialDirectory, workspaceState(workspace))) throw new ObservationFailure("object_changed");
  return stats;
}

function readStableFile(workspace: string, target: string, directory: BigIntStats, file: BigIntStats): Buffer {
  const fd = openSync(target, READ_FLAGS);
  try {
    if (!sameRevision(file, fstatSync(fd, { bigint: true }))) throw new ObservationFailure("object_changed");
    // Callers bound the snapshot size. One additional byte detects growth past the snapshot.
    const size = Number(file.size);
    const bytes = Buffer.alloc(size + 1);
    let length = 0;
    while (length < bytes.length) {
      const count = readSync(fd, bytes, length, bytes.length - length, length);
      if (!count) break;
      length += count;
    }
    const current = inspect(workspace, target, directory);
    if (length !== size || !current || !sameRevision(file, current) ||
        !sameRevision(file, fstatSync(fd, { bigint: true }))) {
      throw new ObservationFailure("object_changed");
    }
    return bytes.subarray(0, size);
  } finally {
    closeSync(fd);
  }
}

function singleText(receipt: FileToolReceipt): string | undefined {
  if (receipt.content.length !== 1) return;
  const block = receipt.content[0];
  if (typeof block === "object" && block !== null && "type" in block && block.type === "text" &&
      "text" in block && typeof block.text === "string") return block.text;
}

function readEvidence(bytes: Buffer, receipt: FileToolReceipt): FileEffectEvidence {
  const details = receipt.details;
  if (typeof details === "object" && details !== null && "truncation" in details && details.truncation != null) {
    return unknown("read_truncated");
  }
  let text: string;
  try {
    // Pi decodes UTF-8 and preserves a leading BOM and all original newline characters.
    text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes);
  } catch {
    return unknown("read_not_utf8");
  }
  const lines = text ? text.split("\n").length - Number(text.endsWith("\n")) : 0;
  if (lines > PI_READ_LINES) return unknown("read_truncated");
  const actual = singleText(receipt);
  if (actual === undefined) return unknown("unsupported_receipt");
  if (actual !== text || (receipt.structuredContent != null && receipt.structuredContent !== text)) {
    return { effect_status: "mismatch", effect_code: "read_receipt_mismatch" };
  }
  return { effect_status: "matched", effect_code: "read_verified" };
}

// Session-local display identity only. Keep the proposed spelling for review,
// dispatch and receipt matching. Windows directories may also be case sensitive.
export function auditFileKey(workspace: string, name: string): string {
  if (process.platform !== "win32" || !isAbsolute(workspace) || !FILE_NAME.test(name) ||
      name.endsWith(".") || RESERVED_NAME.test(name.split(".", 1)[0])) return name;
  try {
    const root = resolve(workspace);
    const target = join(root, name);
    if (inspect(root, target, workspaceState(root))) {
      const canonical = realpathSync.native(target);
      if (pathEquals(canonical, target)) return basename(canonical);
    }
  } catch {
    // Unresolved proposals keep their literal label and gain no authorization.
  }
  return name;
}

/** Bind a validated, top-level workspace file immediately before letting Pi run the original tool. */
export function prepareFileObservation(
  workspace: string, tool: FileTool, args: FileProposal, options: { createOnly?: boolean } = {},
): FileObservation {
  if (!isAbsolute(workspace) || (process.platform === "win32" && !/^[a-z]:\\$/i.test(parse(workspace).root)) ||
      !FILE_NAME.test(args.path) || args.path.endsWith(".") || RESERVED_NAME.test(args.path.split(".", 1)[0])) {
    return { ok: false, evidence: unknown("invalid_path") };
  }

  let expected: Buffer | undefined;
  if (tool === "write") {
    if (typeof args.content !== "string") return { ok: false, evidence: unknown("invalid_proposal") };
    if (Buffer.byteLength(args.content, "utf8") > MAX_WRITE_BYTES) {
      return { ok: false, evidence: unknown("size_limit") };
    }
    expected = Buffer.from(args.content, "utf8");
    if (expected.toString("utf8") !== args.content) return { ok: false, evidence: unknown("invalid_proposal") };
  }

  try {
    const root = resolve(workspace);
    const name = args.path;
    const target = join(root, name);
    if (dirname(target) !== root) return { ok: false, evidence: unknown("invalid_path") };
    const directory = workspaceState(root);
    const before = inspect(root, target, directory);
    if (tool === "read" && !before) return { ok: false, evidence: unknown("object_missing") };
    if (tool === "read" && before && before.size > MAX_READ_BYTES) {
      return { ok: false, evidence: unknown("size_limit") };
    }
    if (tool === "write" && options.createOnly && before) {
      return { ok: false, evidence: unknown("protected_existing") };
    }

    return { ok: true, observe(receipt): FileEffectEvidence {
      try {
        const after = inspect(root, target, directory);
        if (before && (!after || !sameObject(before, after))) return unknown("object_changed");
        if (receipt.isError) return unknown("tool_error");
        if (!after) return { effect_status: "mismatch", effect_code: "write_missing" };

        if (expected === undefined) {
          if (!before || !sameRevision(before, after)) return unknown("object_changed");
          return readEvidence(readStableFile(root, target, directory, after), receipt);
        }

        if (after.size !== BigInt(expected.length) || !readStableFile(root, target, directory, after).equals(expected)) {
          return { effect_status: "mismatch", effect_code: "write_content_mismatch" };
        }
        if (singleText(receipt) !== `Successfully wrote to ${name}` || receipt.structuredContent != null) {
          return { effect_status: "mismatch", effect_code: "write_receipt_mismatch" };
        }
        if (before && sameRevision(before, after)) return unknown("write_no_change");
        return { effect_status: "matched", effect_code: "write_verified" };
      } catch (error) {
        return failedObservation(error);
      }
    } };
  } catch (error) {
    return { ok: false, evidence: failedObservation(error) };
  }
}
