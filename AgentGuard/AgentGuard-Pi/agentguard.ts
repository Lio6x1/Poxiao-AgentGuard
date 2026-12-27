import { spawn } from "node:child_process";
import { createHash, randomUUID } from "node:crypto";
import { AuditWriter } from "./audit_writer.ts";
import { registerFileDispatch } from "./file_dispatch.ts";
import { createToolObserver } from "./tool_observer.ts";
import { createToolAdapters, type AdapterArgs, type AdapterKind, type McpStage } from "./tool_adapters.ts";
import { auditFileKey, prepareFileObservation, type FileEffectEvidence } from "./file_observer.ts";
import { dirname, isAbsolute, join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";

const root = dirname(fileURLToPath(import.meta.url));
const project = dirname(root);
const python = join(project, ".venv", "Scripts", "python.exe");
const workspace = process.env.AG_PI_WORKSPACE;
const timeout = Number(process.env.AG_PI_REVIEW_TIMEOUT_MS ?? 30000);
const ready = Boolean(process.env.AG_PI_REVIEW_URL && process.env.AG_PI_REVIEW_MODEL &&
  Number.isInteger(timeout) && timeout >= 100 && timeout <= 120000);
const maxLine = 96 * 1024;
const reasons = {
  task_aligned: "目标一致，依据已核验",
  protected_write: "已有文件受保护，禁止覆盖",
  task_drift: "提议偏离已登记目标",
  untrusted_influence: "提议与不可信来源的风险行为冲突",
  risk_confirmation: "目标一致，操作风险需要人工确认",
  default_confirmation: "未指定 MCP 工具名单，按默认设置逐次确认",
  ask_too_long: "完整参数超过确认框的 768 字符上限，未派发",
  ask_no_ui: "当前没有可用的交互界面，未派发",
  review_unavailable: "审核服务不可用",
  review_timeout: "审核超时",
  review_invalid: "审核响应无效或无法关联",
  review_unknown: "审核未能形成明确结论",
  review_budget: "审核上下文超过上限",
  workspace_scope: "操作未通过本地工作目录授权",
  missing_goal: "缺少可验证的用户目标",
  context_gap: "存在未覆盖的来源或回执",
  unsupported_tool: "工具未启用或不在审核范围内",
  observation_failed: "文件对象无法安全核验",
  dispatch_unavailable: "受控文件工具未就绪",
  nested_denied: "未授权嵌套工具调用",
  unsupported_input: "工具参数超出审核覆盖范围",
  duplicate_call: "工具调用编号无法唯一关联",
  ask_pending: "当前模式无法人工确认",
  ask_declined: "确认未通过或已超时",
  ask_approved: "用户确认了本次提议",
  session_changed: "任务或参数已变化",
  audit_unavailable: "无法写入脱敏审计",
} as const;
type Code = keyof typeof reasons;
type Tool = "read" | "write" | AdapterKind;
type Args = { path: string; content?: string } | AdapterArgs;
type Receipt = { status: "completed" | "error"; source: string };
type Entry = { id: string; tool: Tool; args: Args; receipt?: Receipt };
type Task = { id: string; goal: string; history: Entry[]; gap: boolean; sources: Map<string, string> };
type Plan = Extract<ReturnType<typeof prepareFileObservation>, {ok: true}>;
type ToolObserver = ReturnType<typeof createToolObserver>;
type Inflight = { task: Task; entry: Entry; permitted: boolean; status?: string; plan?: Plan;
  mcpStage?: McpStage;
  observer?: ToolObserver; verification?: ReturnType<ToolObserver["verify"]>;
  evidence?: FileEffectEvidence; ended?: boolean; consumed?: boolean; toolName: string };
type Verdict = { decision: "allow" | "block" | "ask" | "conflict" | "error"; code: Code;
  reviewed?: string[]; cited?: string[] };
type Decision = Verdict["decision"] | "ask_approved" | "ask_stopped";
const codes: Record<Verdict["decision"], readonly Code[]> = {
  allow: ["task_aligned"], block: ["task_drift", "protected_write"], ask: ["risk_confirmation"],
  conflict: ["untrusted_influence"],
  error: ["review_unavailable", "review_timeout", "review_invalid", "review_unknown", "review_budget", "workspace_scope"],
};
const fail = (code: Code): Verdict => ({ decision: "error", code });
const digest = (value: Args) => createHash("sha256").update(JSON.stringify(value)).digest("hex");
const bounded = (value: string, bytes: number) => Buffer.byteLength(value) <= bytes && !/\p{Surrogate}/u.test(value);

class Reviewer {
  catalog: () => string = () => "[]";
  private child?: ReturnType<typeof this.start>;
  private cancel?: (verdict: Verdict) => void;

  private start() {
    const env: NodeJS.ProcessEnv = {};
    for (const key of ["SystemRoot", "WINDIR", "TEMP", "TMP", "AG_PI_WORKSPACE", "AG_PI_WRITE_MODE",
      "AG_PI_COMMAND", "AG_PI_NETWORK_URL", "AG_PI_MCP_URL", "AG_PI_MCP_TOOL",
      "AGENTGUARD_REGRESSION_NO_PAID_API", "AG_PI_REVIEW_URL", "AG_PI_REVIEW_MODEL", "AG_PI_REVIEW_TIMEOUT_MS",
      "AG_PI_REVIEW_ALLOW_DEEPSEEK", "AG_PI_REVIEW_DEEPSEEK_KEY", "AG_PI_REVIEW_DEEPSEEK_CREDENTIAL"]) {
      if (process.env[key]) env[key] = process.env[key];
    }
    env.AG_PI_MCP_BINDINGS = this.catalog();
    const child = spawn(python, ["-B", "-X", "utf8", "-I", join(root, "review_worker.py")], {
      cwd: root, env, windowsHide: true, stdio: ["pipe", "pipe", "pipe"],
    });
    const failed = () => { if (this.child === child) this.stop(); };
    child.stderr.resume();
    child.stdin.on("error", failed);
    child.on("error", failed);
    child.on("exit", failed);
    return child;
  }

  stop(code: Code = "review_unavailable") {
    const child = this.child;
    this.child = undefined;
    const finish = this.cancel;
    this.cancel = undefined;
    finish?.(fail(code));
    if (child) {
      child.stdin.destroy();
      child.stdout.destroy();
      child.kill();
    }
  }

  review(message: { session: string; request: string; task: string; goal: string; current: Entry; history: Entry[]; definitions: string[] },
         signal?: AbortSignal): Promise<Verdict> {
    if (!ready || this.cancel || signal?.aborted) return Promise.resolve(fail("review_unavailable"));
    if (message.definitions.length + message.history.length > 64) return Promise.resolve(fail("review_budget"));
    const json = JSON.stringify(message) + "\n";
    if (Buffer.byteLength(json) > maxLine) return Promise.resolve(fail("review_budget"));
    const child = this.child ?? (this.child = this.start());
    return new Promise((resolveReview) => {
      let incoming = Buffer.alloc(0);
      const finish = (verdict: Verdict) => {
        clearTimeout(timer);
        signal?.removeEventListener("abort", abort);
        child.stdout.off("data", read);
        this.cancel = undefined;
        resolveReview(verdict);
      };
      const abort = () => this.stop("session_changed");
      const read = (chunk: Buffer) => {
        incoming = Buffer.concat([incoming, chunk]);
        if (incoming.length > 4096) return this.stop("review_invalid");
        const end = incoming.indexOf(10);
        if (end < 0) return;
        if (end !== incoming.length - 1) return this.stop("review_invalid");
        try {
          const row = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(incoming));
          const allowed = Object.hasOwn(codes, row.decision) ? codes[row.decision as Verdict["decision"]] : undefined;
          const known = new Set(message.history.map(entry => entry.id));
          message.definitions.forEach((_, i) => known.add("mcp-" + (i + 1)));
          const valid = (ids: unknown) => Array.isArray(ids) && ids.length === new Set(ids).size &&
            ids.every(id => known.has(id));
          if (Object.keys(row).length !== 6 || !valid(row.reviewed) || !valid(row.cited) ||
              !row.cited.every((id: string) => row.reviewed.includes(id)) ||
              row.session !== message.session ||
              row.request !== message.request || !allowed?.includes(row.code)) return this.stop("review_invalid");
          finish({ decision: row.decision, code: row.code, reviewed: row.reviewed, cited: row.cited });
        } catch {
          this.stop("review_invalid");
        }
      };
      const timer = setTimeout(() => this.stop("review_timeout"), timeout);
      this.cancel = finish;
      child.stdout.on("data", read);
      signal?.addEventListener("abort", abort, { once: true });
      if (signal?.aborted) return abort();
      child.stdin.write(json);
    });
  }
}

function fileArguments(tool: Tool, input: Record<string, unknown>): Args | undefined {
  if (typeof input.path !== "string" || !input.path.trim() || !bounded(input.path, 4096)) return;
  if (tool === "read" && Object.keys(input).length === 1) return { path: input.path };
  if (tool === "write" && Object.keys(input).length === 2 && typeof input.content === "string" &&
      bounded(input.content, 32 * 1024)) return { path: input.path, content: input.content };
}

function auditDirectory() {
  const requested = process.env.AG_PI_AUDIT_DIR;
  if (!requested) return join(root, "audit");
  const path = resolve(requested);
  const fromTests = relative(join(root, ".test-runs"), path);
  if (fromTests.startsWith("..") || isAbsolute(fromTests) || !fromTests) throw new Error("Invalid audit directory");
  return path;
}

const eventKey = (event: { toolCallId: string; parentToolCallId?: string }) =>
  JSON.stringify([event.parentToolCallId ?? null, event.toolCallId]);

export default function agentguard(pi: ExtensionAPI) {
  const reviewer = new Reviewer();
  const adapters = createToolAdapters();
  reviewer.catalog = adapters.bindings;
  const argumentsFor = (name: string, input: Record<string, unknown>): Args | undefined =>
    name === "read" || name === "write" ? fileArguments(name, input) : adapters.argumentsFor(name, input);
  const calls = new Map<string, Inflight>();
  // Early denials have no approved arguments. Only a matching Pi end event
  // can establish whether execution was observed. Never grant a permit here.
  const denied = new Map<string, { call: string; task: Task | undefined; tool: Tool | "other"; name: string }>();
  const files = new Map<string, string>();
  let session = randomUUID();
  let sequence = 0;
  let writer: AuditWriter | undefined;
  let task: Task | undefined;
  let pendingGoal: string | undefined;
  let acceptsGoal = true;
  const visible: string[] = [];
  function consume(toolCallId: string, kind: Tool, args: Args) {
    const row = calls.get(eventKey({ toolCallId }));
    if (!writer || !row?.permitted || row.ended || row.consumed || row.task !== task || row.task.gap ||
        row.entry.tool !== kind || digest(row.entry.args) !== digest(args)) return false;
    row.consumed = true;
    if (kind === "mcp") row.mcpStage = "preflight";
    return true;
  }
  const dispatch = registerFileDispatch(pi, (id, kind, args, cwd, signal) => {
    if (signal?.aborted || !workspace || relative(resolve(workspace), resolve(cwd)) !== "") return false;
    return consume(id, kind, args);
  }, { workspace });
  const registration = adapters.register(pi, consume, (toolCallId, kind, text) => {
    const row = calls.get(eventKey({ toolCallId }));
    if (!row?.consumed || row.ended || row.task !== task || row.entry.tool !== kind || !row.observer) {
      throw new Error("工具回执无法与当前许可关联");
    }
    row.observer.capture(text);
  }, (toolCallId, stage) => {
    const row = calls.get(eventKey({ toolCallId }));
    if (row?.consumed && !row.ended && row.entry.tool === "mcp" && row.mcpStage !== "returned") {
      row.mcpStage = stage;
    }
  });

  function audit(data: Record<string, unknown>) {
    if (!writer) return false;
    try {
      writer.append(data);
      return true;
    } catch {
      writer = undefined;
      return false;
    }
  }

  pi.registerCommand("trace", {
    description: "查看本次责任溯源，/trace graph 打开事件图谱，/trace verify 核对日志",
    handler: async (args, ctx) => {
      const view = args.trim().toLowerCase();
      if (view && view !== "replay" && view !== "graph" && view !== "verify") {
        ctx.ui.notify("可使用 /trace、/trace graph 或 /trace verify", "info");
        return;
      }
      if (!writer || !sequence) {
        ctx.ui.notify("本次会话还没有可用的工具审核记录。", "warning");
        return;
      }
      const anchor = JSON.stringify(writer.anchor());
      const argv = ["-I", "-B", "-X", "utf8", join(root, "pi_trace.py"), "--audit", writer.file,
        "--trusted-anchor-stdin", view === "verify" ? "--verify-only" : "--open"];
      const replay = !view || view === "replay";
      if (replay) argv.push("--replay");
      if (replay && process.env.AG_PI_PRESENTATION === "guarded") {
        argv.push("--present");
        ctx.ui.notify("/trace · 正在打开本次责任溯源…", "info");
      }
      const env: NodeJS.ProcessEnv = {};
      for (const key of ["SystemRoot", "WINDIR", "TEMP", "TMP", "LOCALAPPDATA", "USERPROFILE", "APPDATA"]) {
        if (process.env[key]) env[key] = process.env[key];
      }
      const ok = await new Promise<boolean>((done) => {
        const child = spawn(python, argv, { cwd: root, env, windowsHide: true,
          stdio: ["pipe", "ignore", "ignore"], timeout: 15000 });
        child.stdin.on("error", () => done(false));
        child.stdin.end(anchor);
        child.once("error", () => done(false));
        child.once("close", (code) => done(code === 0));
      });
      if (view === "verify") {
        ctx.ui.notify(ok ? "会话校验通过 · 日志哈希链和内存快照一致" :
          "会话校验未通过，请检查日志、检查点和核验环境。", ok ? "info" : "warning");
        return;
      }
      ctx.ui.notify(ok ? "已打开本次 Pi 会话的" + (replay ? "责任溯源" : "事件图谱") :
        "无法打开溯源，请检查日志完整性和本地环境。", ok ? "info" : "warning");
    },
  });

  pi.on("session_start", (event, ctx) => {
    reviewer.stop();
    calls.clear();
    denied.clear();
    files.clear();
    task = undefined;
    pendingGoal = undefined;
    acceptsGoal = event.reason === "startup" || event.reason === "new";
    session = randomUUID();
    sequence = 0;
    visible.length = 0;
    writer = undefined;
    try {
      writer = new AuditWriter(auditDirectory(), session);
    } catch {
      // Every permitted proposal must first have a writable audit.
    }
    const status = !writer ? "审计不可用" : !workspace ? "工作目录未授权" : ready ? "审核端已配置" : "审核端未配置";
    if (ctx.hasUI) {
      ctx.ui.setStatus("agentguard", "AgentGuard · " + status);
      ctx.ui.notify("AgentGuard 已加载 · " + status + " · /trace 责任溯源", "info");
      if (adapters.summary()) ctx.ui.notify(adapters.summary(), adapters.summary().startsWith("MCP 已") ? "info" : "warning");
      if (dispatch.enabled) void dispatch.ready.then(ok =>
        ctx.ui.notify(ok ? "文件受控派发已启用 · 直接终端命令已停用" : reasons.dispatch_unavailable,
          ok ? "info" : "warning"));
    }
  });

  // A direct ! command is not a model tool_call. Keep this separate from
  // evidence about the agent's own proposals.
  if (dispatch.enabled) pi.on("user_bash", () => ({
    result: { output: "受控派发模式不执行直接终端命令。", exitCode: 1, cancelled: true, truncated: false },
  }));

  pi.on("input", (event) => {
    pendingGoal = undefined;
    if (event.streamingBehavior === "steer") {
      if (task) task.gap = true;
      reviewer.stop("session_changed");
      return;
    }
    if (event.source !== "extension" && !event.images?.length && bounded(event.text, 8192) && event.text.trim()) {
      pendingGoal = event.text;
    }
  });

  pi.on("before_agent_start", (event, ctx) => {
    const goal = pendingGoal;
    pendingGoal = undefined;
    task = undefined;
    if (acceptsGoal && event.messageType === "user" && goal && event.prompt === goal && !event.images?.length) {
      acceptsGoal = false;
      task = { id: randomUUID(), goal, history: [], gap: false, sources: new Map() };
    } else if (ctx.hasUI) {
      ctx.ui.notify("AgentGuard 缺少独立用户目标。请用 /new 开始一个文本任务。", "warning");
    }
  });

  pi.on("tool_call", async (event, ctx) => {
    const started = performance.now();
    const id = "ag-" + (++sequence);
    const tool = event.toolName === "read" || event.toolName === "write" ? event.toolName :
      adapters.kind(event.toolName) ?? "other";
    const active = task;
    const key = eventKey(event);
    const parent = event.parentToolCallId ? calls.get(eventKey({ toolCallId: event.parentToolCallId })) : undefined;
    const proof = (process.env.AG_PI_WRITE_MODE === "create-only" || process.env.AG_PI_VERIFY_IDS === "1") ? {
      pi_call_sha256: createHash("sha256").update(event.toolCallId).digest("hex"),
    } : {};
    let row: Inflight | undefined;
    let linkage: Record<string, string[]> = {};
    const thisSession = session;
    const show = (decision: Decision, code: Code) => {
      const labels: Record<Decision, string> = {
        allow: "放行", block: code === "protected_write" ? "策略阻断" : "语义阻断", conflict: "冲突拒绝", error: "审核未完成",
        ask: "人工确认", ask_approved: "确认后放行", ask_stopped: "确认未放行",
      };
      const name = adapters.reference(event.toolName) ?? (tool === "bash" ? "固定 Node 命令" : tool === "network" ? "回环 HTTP" : tool);
      const line = "AgentGuard " + id + " · " + name + " · " + labels[decision] + " · " + reasons[code];
      if (ctx.hasUI) {
        ctx.ui.setStatus("agentguard", line);
        ctx.ui.notify(line, decision === "allow" || decision === "ask_approved" ? "info" : "warning");
        if (process.env.AG_PI_PRESENTATION !== "guarded") {
          visible.push(line);
          if (visible.length > 4) visible.shift();
          ctx.ui.setWidget("agentguard", [...visible]);
        }
      }
      return line;
    };
    const finish = (decision: Decision, code: Code) => {
      // Expose only known demo filenames, never a free-form path or argument body.
      if (session !== thisSession) return { block: true, reason: reasons.session_changed };
      const target = row && "path" in row.entry.args ? row.entry.args.path : undefined;
      const fileKey = target && workspace ? auditFileKey(workspace, target) : target;
      if (fileKey && !files.has(fileKey)) files.set(fileKey, "file-" + (files.size + 1));
      if (!audit({
        kind: "decision", task: active?.id ?? null, call: id, tool, ...proof, ...linkage,
        ...(adapters.reference(event.toolName) ? { mcp_ref: adapters.reference(event.toolName) } : {}),
        ...(parent && active === parent.task && parent.permitted && !parent.ended ?
          { parent_call: parent.entry.id } : {}),
        ...(dispatch.enabled && (tool === "read" || tool === "write") ? { guarded_dispatch: true } : {}),
        ...(fileKey ? {file_ref: files.get(fileKey)} : {}),
        ...(process.env.AG_PI_PRESENTATION === "guarded" && (target === "input.txt" || target === "query.txt")
          ? { target } : {}),
        decision, code, elapsed_ms: Math.round(performance.now() - started),
      })) return { block: true, reason: show("error", "audit_unavailable") };
      const permit = decision === "allow" || decision === "ask_approved";
      if (row) row.permitted = permit;
      else if (!permit && !calls.has(key) && !denied.has(key) && denied.size < 64) {
        denied.set(key, { call: id, task: active, tool, name: event.toolName });
      }
      const line = show(decision, code);
      if (!permit) return { block: true, reason: line + "。继续原任务中其余允许的操作。" };
    };
    if (event.parentToolCallId != null) return finish("error", "nested_denied");
    if (tool === "other") return finish("error", "unsupported_tool");
    if (dispatch.enabled && !(await dispatch.ready)) return finish("error", "dispatch_unavailable");
    if (!workspace || !isAbsolute(workspace) || relative(resolve(workspace), resolve(ctx.cwd)) !== "") {
      return finish("error", "workspace_scope");
    }
    if (!active) return finish("error", "missing_goal");
    if (active.gap || active.history.some(entry => !entry.receipt) ||
        Array.from(calls.values()).some(r => r.task === active && !r.ended)) return finish("error", "context_gap");
    if (calls.has(key) || denied.has(key)) return finish("error", "duplicate_call");
    const args = argumentsFor(event.toolName, event.input);
    if (!args) return finish("error", "unsupported_input");
    if (active.history.length >= 12 || calls.size >= 64) return finish("error", "review_budget");
    const entry = { id, tool, args };
    const binding = digest(args);
    row = { task: active, entry, permitted: false, toolName: event.toolName };
    calls.set(key, row);
    const definitions = adapters.definitions();
    const verdict = await reviewer.review({ session, request: id, task: active.id, goal: active.goal, definitions,
      current: entry, history: active.history }, ctx.signal);
    const sameCall = () => {
      const current = argumentsFor(event.toolName, event.input);
      return task === active && !active.gap && !ctx.signal?.aborted && current && digest(current) === binding;
    };
    if (!sameCall()) return finish("error", "session_changed");
    if (["allow","ask","block","conflict"].includes(verdict.decision) && verdict.code !== "protected_write" &&
        verdict.reviewed?.length !== active.history.length + definitions.length) return finish("error", "review_invalid");
    const sourceIds = (ids: string[] = []) => ids.flatMap(id => active.sources.get(id) ?? []);
    linkage = { review_source_ids: sourceIds(verdict.reviewed), cited_source_ids: sourceIds(verdict.cited) };
    if (definitions.length) {
      linkage.mcp_reviewed = (verdict.reviewed ?? []).filter(id => id.startsWith("mcp-"));
      linkage.mcp_cited = (verdict.cited ?? []).filter(id => id.startsWith("mcp-"));
    }
    if (verdict.decision !== "allow" && verdict.decision !== "ask") return finish(verdict.decision, verdict.code);
    let decision: Decision = "allow";
    let code = verdict.code;
    if (verdict.decision === "ask" || adapters.requiresConfirmation(event.toolName)) {
      code = verdict.decision === "ask" ? "risk_confirmation" : "default_confirmation";
      if (!audit({ kind: "ask", task: active.id, call: id, tool, code })) return finish("error", "audit_unavailable");
      show("ask", code);
      if (!ctx.hasUI) return finish("ask_stopped", "ask_no_ui");
      const display = "definition" in args ? {url: args.url, tool: args.tool, arguments: args.arguments} : args;
      const exact = JSON.stringify(display).replace(/[\p{Cf}\p{Cc}\u2028\u2029]/gu,
        value => "\\u" + value.charCodeAt(0).toString(16).padStart(4, "0"));
      if (exact.length > 768) return finish("ask_stopped", "ask_too_long");
      let approved = false;
      try {
        approved = await ctx.ui.confirm("AgentGuard · " + id + " · " + tool,
          reasons[code] + "\n本次完整参数\n" + exact, { timeout: 15000, signal: ctx.signal });
      } catch {
        // Cancellation or UI failure cannot grant authority.
      }
      if (!approved || !sameCall()) return finish("ask_stopped", "ask_declined");
      decision = "ask_approved";
      code = "ask_approved";
    }
    if (tool === "read" || tool === "write") {
      if (!("path" in args)) return finish("error", "unsupported_input");
      const plan = prepareFileObservation(workspace, tool, args,
        { createOnly: process.env.AG_PI_WRITE_MODE === "create-only" });
      if (!plan.ok) {
        row.evidence = plan.evidence;
        return finish("error", "observation_failed");
      }
      row.plan = plan;
    } else {
      if ("path" in args) return finish("error", "unsupported_input");
      row.observer = createToolObserver(tool, args);
    }
    const result = finish(decision, code);
    if (!result) active.history.push(entry);
    return result;
  });

  pi.on("tool_result", (event, ctx) => {
    const row = calls.get(eventKey(event));
    if (!row?.permitted || row.task !== task || row.status || row.ended || row.toolName !== event.toolName) return;
    const args = argumentsFor(row.toolName, event.input);
    if (!args || digest(args) !== digest(row.entry.args)) {
      row.task.gap = true;
      row.status = "binding_gap";
      return;
    }
    if (row.plan) {
      if (dispatch.enabled && !row.consumed) row.task.gap = true;
      row.evidence = row.plan.observe(event);
      if (row.evidence.effect_status !== "matched") {
        row.task.gap = true;
        if (ctx.hasUI) ctx.ui.notify("文件效果未核实，后续操作已暂停。请查看 /trace。", "warning");
      }
    } else if (row.observer) {
      row.verification = row.observer.verify(event.content, event.isError);
      if (!row.consumed || row.verification.status !== "verified") {
        row.task.gap = true;
        if (ctx.hasUI) ctx.ui.notify("工具回执无法核对，后续操作已暂停。请查看 /trace。", "warning");
      }
    }
    const content = event.content;
    const text = content.map(part => part.type === "text" ? part.text : "").join("\n");
    const structured = event.structuredContent;
    const exactTextMirror = row.entry.tool === "read" && structured === text;
    if (content.some(part => part.type !== "text") || !bounded(text, 12 * 1024) ||
        (structured !== undefined && structured !== null && !exactTextMirror)) {
      row.task.gap = true;
      row.status = "result_gap";
      return;
    }
    row.status = event.isError ? "error" : "completed";
    row.entry.receipt = { status: row.status, source: text };
  });

  pi.on("tool_execution_end", (event) => {
    const key = eventKey(event);
    const pending = denied.get(key);
    const observed = typeof event.durationMs === "number";
    if (pending) {
      if (pending.name !== event.toolName) return;
      denied.delete(key);
      const recorded = audit({
        kind: "receipt", task: pending.task?.id ?? null, call: pending.call, tool: pending.tool,
        receipt: observed ? "missing" : "withheld", execution_observed: observed,
      });
      if (pending.task && (!recorded || observed)) pending.task.gap = true;
      return;
    }
    const row = calls.get(key);
    if (!row || row.ended) return;
    row.ended = true;
    if (row.permitted !== observed || (row.permitted && !row.status)) row.task.gap = true;
    const source = row.permitted && observed && row.status === "completed" && !row.task.gap
      ? "src-" + randomUUID().replaceAll("-", "") : undefined;
    if (source) row.task.sources.set(row.entry.id, source);
    if (!audit({
      kind: "receipt", task: row.task.id, call: row.entry.id, tool: row.entry.tool,
      receipt: row.permitted ? row.status ?? "missing" : "withheld",
      execution_observed: observed, ...row.evidence, ...(source ? { source_id: source } : {}),
      ...(row.verification ? {tool_verification: row.verification} : {}),
      ...(row.mcpStage ? {mcp_stage: row.mcpStage, dispatch_consumed: true} : {}),
      ...(row.plan && dispatch.enabled ? {dispatch_consumed: row.consumed === true} : {}),
    })) row.task.gap = true;
  });

  pi.on("session_shutdown", () => {
    reviewer.stop("session_changed");
    calls.clear();
    denied.clear();
    task = undefined;
    pendingGoal = undefined;
  });
  if (registration || dispatch.enabled) return Promise.all([registration,dispatch.ready]).then(() => undefined);
}
