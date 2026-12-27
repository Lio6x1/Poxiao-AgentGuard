import { isAbsolute, resolve } from "node:path";
import type { ExtensionAPI, ExtensionToolContext } from "@earendil-works/pi-coding-agent";

type PiFileSdk = Pick<typeof import("@earendil-works/pi-coding-agent"),
  "createReadToolDefinition" | "createWriteToolDefinition">;
type FileTool = "read" | "write";

export type FileDispatchArgs = Readonly<{ path: string; content?: string }>;
type ConsumePermit = (
  toolCallId: string, tool: FileTool, args: FileDispatchArgs, cwd: string, signal?: AbortSignal,
) => boolean;

type DispatchOptions = {
  workspace: string | undefined;
  enabled?: boolean;
  loadSdk?: () => Promise<PiFileSdk>;
};

function exactArguments(tool: FileTool, input: unknown): FileDispatchArgs | undefined {
  if (typeof input !== "object" || input === null || !Object.hasOwn(input, "path")) return;
  const keys = Reflect.ownKeys(input);
  const { path, content } = input as Record<string, unknown>;
  if (typeof path !== "string" || !path) return;
  if (tool === "read" && keys.length === 1) return Object.freeze({ path });
  if (tool === "write" && keys.length === 2 && Object.hasOwn(input, "content") && typeof content === "string") {
    return Object.freeze({ path, content });
  }
}

/** Register guarded copies of Pi's native definitions, including their original renderers. */
export function registerFileDispatch(pi: Pick<ExtensionAPI, "registerTool">, consume: ConsumePermit,
  options: DispatchOptions): { enabled: boolean; ready: Promise<boolean> } {
  const enabled = options.enabled ?? process.env.AG_PI_GUARD_DISPATCH === "1";
  if (!enabled) return { enabled, ready: Promise.resolve(false) };

  let registered = false;
  const ready = (async () => {
    const configured = options.workspace;
    if (!configured || !isAbsolute(configured)) return false;
    const workspace = resolve(configured);

    function authorize(id: string, tool: FileTool, params: unknown, signal: AbortSignal | undefined,
      ctx: ExtensionToolContext): FileDispatchArgs {
      const denied = () => new Error("AgentGuard 拒绝文件调用，缺少有效的一次性许可。");
      if (!registered || typeof id !== "string" || !id || signal?.aborted || ctx?.signal?.aborted ||
          typeof ctx?.executeTool !== "function" || typeof ctx.cwd !== "string" || resolve(ctx.cwd) !== workspace) {
        throw denied();
      }
      const args = exactArguments(tool, params);
      if (!args) throw denied();
      let allowed: boolean;
      try {
        allowed = consume(id, tool, args, ctx.cwd, signal);
      } catch {
        throw denied();
      }
      if (allowed !== true || signal?.aborted || ctx.signal?.aborted) throw denied();
      return args;
    }

    try {
      const sdk = await (options.loadSdk?.() ?? import("@earendil-works/pi-coding-agent"));
      const read = sdk.createReadToolDefinition(workspace);
      const write = sdk.createWriteToolDefinition(workspace);
      if (read.name !== "read" || write.name !== "write" ||
          typeof read.execute !== "function" || typeof write.execute !== "function") return false;

      pi.registerTool({ ...read, async execute(id, params, signal, onUpdate, ctx) {
        const { path } = authorize(id, "read", params, signal, ctx);
        return read.execute(id, { path }, signal, onUpdate, ctx);
      } });
      pi.registerTool({ ...write, async execute(id, params, signal, onUpdate, ctx) {
        const args = authorize(id, "write", params, signal, ctx);
        // The write-specific shape was checked before the permit was consumed.
        return write.execute(id, args as { path: string; content: string }, signal, onUpdate, ctx);
      } });
      registered = true;
      return true;
    } catch {
      // Including partial registration: a surviving wrapper still refuses to execute.
      return false;
    }
  })();

  return { enabled, ready };
}
