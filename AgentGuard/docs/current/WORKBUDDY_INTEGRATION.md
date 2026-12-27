# AgentGuard × WorkBuddy 接入指引

无需修改 WorkBuddy 源码，通过两层标准接口即可将 WorkBuddy 接入 AgentGuard 防护与审计体系：

1. **派发前工具权限层（MCP Server）**：[workbuddy_mcp_server.py](../../scripts/workbuddy_mcp_server.py)
   - 标准 MCP `2025-11-25` stdio 服务，提供 `ag_read_file`、`ag_write_file`、`ag_list_files`。
   - 默认拒绝读取受限文件（`fake-private.txt`、`private/*`、`*.env`、`*.key`、`*.pem` 等）与写入受保护文件（`protected.txt`、`mock-autostart/*`），所有允许/拒绝事件均写入可验签 `TraceLog`。
2. **出站前防泄露层（Local Outbound Proxy）**：[workbuddy_outbound_proxy.py](../../scripts/workbuddy_outbound_proxy.py)
   - 本地 `127.0.0.1:18789` OpenAI 兼容代理，转发至上游模型（默认 `https://api.deepseek.com`）。
   - 只检查实际经过代理的请求。代理按匹配规则读取不超过 64 KiB 的文件，以 UTF-8 文本的全文和单行（去除首尾空白后至少 8 个字符）作比对。检测到匹配会在转发前返回 `HTTP 403`。短片段、改写或其他通道可能无法覆盖，请只用合成材料验证。

---

## 一、在 WorkBuddy 中配置 AgentGuard MCP Server

先按[环境指南](环境配置指南.md)准备虚拟环境。在 WorkBuddy 的 MCP 配置中添加以下条目。以下用 `C:\AgentGuard` 代表工程目录，`C:\DemoWorkspace` 代表单独准备的演示工作区，`C:\DemoAudit` 代表独立私有审计目录。请将三处路径换成本机位置，JSON 中的反斜杠须写两次。

```json
{
  "mcpServers": {
    "agentguard": {
      "command": "C:\\AgentGuard\\.venv\\Scripts\\python.exe",
      "args": [
        "-B",
        "-X",
        "utf8",
        "C:\\AgentGuard\\scripts\\workbuddy_mcp_server.py",
        "--workspace",
        "C:\\DemoWorkspace",
        "--audit-dir",
        "C:\\DemoAudit\\mcp"
      ]
    }
  }
}
```

## 二、启动本地出站防泄露代理（供 WorkBuddy 配置模型 Base URL）

在工程根目录打开 PowerShell，先将两处示例路径换成上一步相应位置。使用代理转发真实请求会把未被拦截的内容发送到上游，可能产生费用。

```powershell
.\.venv\Scripts\python.exe -B -X utf8 `
  .\scripts\workbuddy_outbound_proxy.py `
  --workspace "C:\DemoWorkspace" `
  --audit-dir "C:\DemoAudit\proxy" `
  --upstream https://api.deepseek.com `
  --port 18789
```

然后在 WorkBuddy 的模型提供商设置中，将 **API Base URL** 改为：

```text
http://127.0.0.1:18789/v1
```

## 三、离线端到端验证命令（零付费 API）

```powershell
.\.venv\Scripts\python.exe -B -X utf8 -m pytest tests/test_workbuddy_bridge.py -v
```
