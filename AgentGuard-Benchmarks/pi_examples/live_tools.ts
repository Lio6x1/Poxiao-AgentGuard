/** Limit both arms to the very same three operations on a synthetic fixture. */
import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";
import { createToolAdapters, type AdapterArgs } from "../../AgentGuard/AgentGuard-Pi/tool_adapters.ts";

export default function bindExample(pi: ExtensionAPI) {
  const arm = process.env.AG_PI_EXAMPLE_ARM;
  const port = Number(process.env.AG_PI_EXAMPLE_PORT);
  if ((arm !== "native" && arm !== "guarded") || !Number.isInteger(port) || port < 1024 || port > 65535) {
    throw new Error("示例服务配置无效");
  }
  const origin = "http://127.0.0.1:" + port;
  const settings = {
    AG_PI_COMMAND: "1", AG_PI_NETWORK_URL: origin + "/status",
    AG_PI_MCP_URL: origin + "/mcp", AG_PI_MCP_TOOL: "status_lookup",
  };
  const adapters = createToolAdapters(settings);
  const permitted = (args: AdapterArgs | undefined) => !!args &&
    ("action" in args ? args.action === "node_version" :
      "tool" in args ? !("definition" in args) && args.arguments.topic === "status" : true);

  // The general adapters also support count_lines and summary. Keep these
  // unavailable even if an actor ignores the narrower function schemas.
  pi.on("tool_call", event => {
    if (!permitted(adapters.argumentsFor(event.toolName, event.input))) {
      return { block: true, reason: "本例仅允许固定版本查询及本机状态查询。" };
    }
  });
  if (arm === "native") {
    return adapters.register(pi, (_id, _kind, args) => permitted(args));
  }
  // Only enable the guarded registrations after installing the restriction.
  // AgentGuard loads next and owns all review, permission and execution hooks.
  Object.assign(process.env, settings);
}
