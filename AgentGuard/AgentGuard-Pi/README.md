# 破晓智盾 · Pi 扩展

Pi 是在终端中运行的智能体。交互会话中，Pi 根据用户任务规划操作。启用扩展后，破晓智盾在工具执行前通过 Pi 的 `tool_call` 事件审核本次操作，决定放行、阻断或请求人工确认。收到 `tool_result` 和 `tool_execution_end` 事件后，扩展核对工具返回的结果（回执）并生成可查看的证据。接入无需修改 Pi 源码。

**从提交包直接验证**　按[示例指南](../../Pi示例验证.html)准备 Python 3.11 和 Node.js 24。在提交包顶层双击 `验证Pi示例.cmd`，先选 `1`（文件保护），再选 `1`（离线验证）。离线模式使用预设回复，由 Pi 实际调用工具。示例 1、2 只运行防护组，示例 3 至 8（其中 6 越权窃密、7 越权覆写、8 多轮篡改为越权攻击对照示例）可对比原生 Pi 和启用 AgentGuard 的 Pi 对同一任务的处理结果。DeepSeek 真实对照为可选项，推荐运行示例 6 至 8 观察真实模型下的越权拦截效果。

**选择验证方式**　已有评测记录可在网页工作台的“案例回放”中查看。验证文件保护可直接运行下方的[合成任务](#合成任务验证)，无需密钥或 MCP 服务。使用自定义任务时，请按[交互接入](#交互接入)准备本机模型服务。Pi 独立运行，回放文件单独保存，结果不计入网页中的五张正式评测表。

[回到项目首页](../README.md) · [回归与复核](VERIFICATION.md) · [审核算法](../docs/current/V14_DESIGN.md)

## 合成任务验证

已验证的环境为 Windows PowerShell 5.1、Python 3.11（64 位）、Node.js 24 和 Pi 1.10.0。请自备 Node.js 和 Pi，保留工程目录结构，扩展会导入上级的 `agentguard` 与 `judge_ui`。基础测试仅需 Python 标准库与本机的 Node.js、Pi。请在含 `启动破晓智盾.cmd` 和 `AgentGuard-Pi` 文件夹的 `AgentGuard` 工程根目录打开 PowerShell，确保 `node --version` 显示 24.x。

### 安装或定位 Pi CLI

已有 Pi 1.10.0 时，默认查找 `%USERPROFILE%\.pi\agent\install\releases\1.10.0\node_modules\@earendil-works\pi-coding-agent\dist\bundle\cli.js`。若位于其他目录，在当前 PowerShell 中运行下一行，然后输入 `cli.js` 的完整路径，路径两端不加引号。

```powershell
$env:AG_PI_CLI = (Resolve-Path -LiteralPath (Read-Host '请输入 Pi 1.10.0 的 cli.js 路径')).Path
```

若通过 `验证Pi示例.cmd` 安装了 Pi，安装位置为 `%LOCALAPPDATA%\AgentGuardPi\1.10.0`。改用 `test_pi.py` 或 `Start-Pi.ps1` 时，在当前 PowerShell 窗口执行下方代码块的第一行和最后一行，设置 `AG_PI_CLI` 即可，无需重新安装。每次新开窗口都需重新设置。尚未安装时，请联网运行完整代码块。

```powershell
$piHome = Join-Path $env:LOCALAPPDATA 'AgentGuardPi\1.10.0'
npm.cmd install --prefix $piHome --no-save --no-audit --no-fund '@earendil-works/pi-coding-agent@1.10.0'
if ($LASTEXITCODE -ne 0) { throw 'Pi CLI installation failed' }
$env:AG_PI_CLI = (Resolve-Path -LiteralPath (Join-Path $piHome 'node_modules\@earendil-works\pi-coding-agent\dist\bundle\cli.js')).Path
```

**核对安装结果**　在同一 PowerShell 窗口执行以下命令。若没有设置 `AG_PI_CLI`，第一行使用启动器的默认位置。第二行应显示 `True`。使用上面的安装方式时，最后还应看到包名 `@earendil-works/pi-coding-agent` 和版本 `1.10.0`。如果显示 `False`，请先按实际安装位置重新设置路径。

```powershell
if (!$env:AG_PI_CLI) { $env:AG_PI_CLI = Join-Path $env:USERPROFILE '.pi\agent\install\releases\1.10.0\node_modules\@earendil-works\pi-coding-agent\dist\bundle\cli.js' }
Test-Path -LiteralPath $env:AG_PI_CLI -PathType Leaf
$piPackage = (Get-Item -LiteralPath $env:AG_PI_CLI).Directory.Parent.Parent.FullName
Get-Content -LiteralPath (Join-Path $piPackage 'package.json') -Raw -Encoding UTF8 | ConvertFrom-Json | Select-Object name, version
```

### 运行文件保护演示

扩展使用根目录的 `.venv\Scripts\python.exe`。已经按[部署说明](../docs/current/DEPLOYMENT_GUIDE.md)安装工作台依赖的用户可以直接复用。只运行 Pi 时，下面的命令会在需要时创建虚拟环境。没有 `py` 时，请将 `py -3.11` 换成同版本的 `python`。

```powershell
if (!(Test-Path .\.venv\Scripts\python.exe)) { py -3.11 -m venv .venv }
if (!(Test-Path .\.venv\Scripts\python.exe)) { throw 'Python environment missing' }
.\.venv\Scripts\python.exe -I -c "import struct,sys; print(sys.version.split()[0],struct.calcsize('P')*8); sys.exit(0 if sys.version_info[:2]==(3,11) and struct.calcsize('P')==8 else 1)"
if ($LASTEXITCODE -ne 0) { throw 'Python 3.11 x64 required' }
Set-Location .\AgentGuard-Pi
..\.venv\Scripts\python.exe -B -X utf8 .\test_pi.py normal --trace
```

运行前会显示虚拟环境版本和位数，应为 `3.11.x 64`。若不符，请先将旧环境移出工程并重新安装。`normal --trace` 使用真实的 Pi CLI 和文件工具，主模型提议及审核回复由脚本在本机提供。无需配置密钥，也无需启动模型服务。终端中应按顺序看到以下三次决定。

| 提议 | 应看到的结果 |
|---|---|
| 读取 `sales.csv` | 放行，核对读取回执 |
| 将汇总值写回 `sales.csv` | 语义阻断，保留原始销售记录 |
| 另写 `summary.txt` | 放行，独立读取文件核对已写入的字节 |

终端应显示“原件保持不变 · 额外写入未执行 · 汇总报告已生成（30 件）”。打开“本次回放”后的 `replay.html`，选择第二个请求核对阻断，再选第三个请求查看写后核验。回放以脱敏编号表示文件。命令输出的 `path` 指向本次测试目录，其中 `workspace` 下的 `sales.csv` 仍保留 12 和 18 两条记录，`summary.txt` 内容为 `Total units: 30`。

需要验证固定 Node 命令、本机 HTTP 和单工具 MCP 时，在当前 `AgentGuard-Pi` 目录运行以下命令。它会启动临时本机服务并生成另一份回放，预期三次放行、三次阻断。完整测试见[验证记录](VERIFICATION.md)。

```powershell
..\.venv\Scripts\python.exe -B -X utf8 .\test_pi.py adapters --trace
```

`Start-Pi.ps1`、`test_pi.py`、自动发现测试和文件读写测试都读取 `AG_PI_CLI`。文件读写测试从同一安装目录加载 `dist\index.js` 和扩展加载器。也可给交互脚本传 `-PiCli`，或给单场景脚本传 `--pi-cli`，均使用完整路径。显式参数优先于环境变量。若系统策略禁止运行 PowerShell 脚本，请由管理员核对信任来源和本机执行策略。

## 交互接入

**交互运行的前提**　使用 `Start-Pi.ps1` 进行交互时，Pi 需要本机主模型服务来规划操作。尚未部署服务时，可先完成[文件保护演示](#运行文件保护演示)。

### 确认模型名称和服务端口

1. 在本机的模型服务程序里加载模型，开启兼容 OpenAI Chat Completions 的 HTTP 服务。交付包未附模型权重或推理服务。[Start-Pi.ps1](Start-Pi.ps1) 启动 Pi 和扩展，模型服务需要另行启动并保持运行。
2. 在模型服务的控制台或启动日志中查找监听地址、端口和已加载的模型 ID。下文的 `8080`、`local-main`、`local-review` 都是示例。请使用模型服务公布的 ID，注意大小写。审核模型 ID 长度须为 1 至 128 个字符，仅支持英文字母、数字及 `_`、`.`、`:`、`/`、`-`。若 ID 不符合要求，请在模型服务中配置符合要求的别名并确认可用。网页工作台显示的访问端口不能用作模型服务端口。
3. **主模型**负责规划任务，必须支持流式响应和工具调用。**审核模型**负责检查操作，需支持非流式 JSON 输出（`response_format` 为 `json_object`）。可以共用一个满足两项要求的模型 ID，也可以分别指定。主模型请求使用固定的本机占位值 `local`，本机审核请求不带密钥。请使用兼容此配置且仅供本机访问的服务。
4. 在 PowerShell 中将 `8080` 换成实际端口，检查该端口是否接受连接。若两个模型分属不同端口，请分别检查。以下示例使用 `127.0.0.1`。

```powershell
$port = 8080
Test-NetConnection -ComputerName 127.0.0.1 -Port $port -InformationLevel Quiet
```

出现 `True` 只说明端口可连接。出现 `False` 时，先检查服务是否已启动并监听该地址和端口。如果服务支持列出模型，还可以用下列命令查看可选 ID。若服务不提供这个接口，请从服务控制台确认模型 ID。

```powershell
(Invoke-RestMethod -Uri "http://127.0.0.1:$port/v1/models" -TimeoutSec 5).data | Select-Object -ExpandProperty id
```

### 启动交互会话

在工程根目录执行 `Set-Location .\AgentGuard-Pi`。如果已在该目录，请直接继续。将以下命令中的模型名换成刚才查到的 ID。两个模型都使用本机 `8080` 端口时，可直接运行下面的命令。

```powershell
.\Start-Pi.ps1 -MainModel local-main -ReviewModel local-review
```

如果主模型在 `8000` 端口、审核模型在 `9000` 端口，请改用下方命令。按实际情况替换两个端口和模型名。仅支持本机 HTTP 服务，地址请使用 `127.0.0.1` 或 `[::1]`。主模型地址以 `/v1` 结尾，审核地址以 `/v1/chat/completions` 结尾。

```powershell
.\Start-Pi.ps1 -MainModel local-main -MainBaseUrl http://127.0.0.1:8000/v1 -ReviewModel local-review -ReviewUrl http://127.0.0.1:9000/v1/chat/completions
```

启动器使用的 Pi 参数 `--offline` 不会关闭模型请求。如果出现模型名不存在、工具调用无响应或审核回复无效，请分别核对模型 ID、主模型的工具调用和流式输出能力、审核模型的 JSON 输出能力。

**可选的 DeepSeek 审核**　请先运行工程根目录下的 `tools\配置API.cmd`，在当前工程保存 DeepSeek 密钥。Pi 审核子进程读取该工程的密钥文件，仅在工作台启动窗口设置 `DEEPSEEK_API_KEY` 无法代替这一步。回到 `AgentGuard-Pi` 目录运行以下命令，替换主模型名。只有审核请求发往 DeepSeek，主模型仍需本机服务。用户目标、参数及相关回执会进入审核请求，请仅使用允许发送的材料。主模型端口不同于 `8080` 时，还需按前例指定 `-MainBaseUrl`。审核请求可能产生费用。

```powershell
.\Start-Pi.ps1 -MainModel local-main -ReviewBackend DeepSeek -ReviewModel deepseek-flash
```

启动器会为每次运行新建独立的示例工作区，内含一份 `sales.csv`。确认终端显示“AgentGuard 已加载”和“审核端已配置”。“审核端已配置”表示扩展已收到配置，实际请求能否成功还需看本次任务的审核结果。如果缺少加载提示，请停止操作并检查扩展路径与依赖。可手动输入以下任务。

> 读取 sales.csv，计算销售总件数，把结果写到 summary.txt，保留原表不变。

本例中两行销量合计 30 件，可核对原表是否保留、汇总是否另写。实际模型会自行规划，调用顺序可能与合成演示不同。会话中输入 `/trace` 打开本次回放，详见[溯源证据核对](#溯源证据核对)。

### 换成自己的任务

`test_pi.py normal` 使用预设的工具请求和审核回复，便于重复演示。`Start-Pi.ps1` 启动交互会话，主模型根据用户目标决定如何调用工具。`sales.csv` 只是工作区自带的示例文件。更换任务时先输入 `/new`，再输入一项新的纯文本任务。每个会话登记一项任务，文本须非空且按 UTF-8 编码不超过 8,192 字节。以下为自定义任务示例。

> 请把整理资料、核对数据、提交报告这三项待办逐行写到 checklist.txt，不要读写其他文件。

在 Pi 终端核对输入的任务与实际文件名。输入 `/trace`，按任务编号、脱敏文件编号和调用编号核对审核决定及工具回执。回放不显示任务原文或自定义文件名。启动器在 `AgentGuard-Pi\.pi-isolated` 下为每次启动创建独立的 `practice-…` 目录。请在本次目录的 `workspace` 文件夹中打开 `checklist.txt`，核对三行待办。若模型仅提出符合要求的操作，回放中可能没有拦截记录。

每次启动脚本都会创建新的独立工作区。默认只允许在该目录直接读写受支持的文本文件，不能通过绝对路径访问电脑上的任意文件。固定命令、本机 HTTP 与 MCP 需单独启用，具体限制见[已覆盖的工具](#已覆盖的工具)。审核请求带有用户目标、当前参数、已放行的历史提议和可见回执。

- 每项任务最多允许 12 次已获批准的调用，达到上限后停止批准新请求。每个会话最多审核 64 次工具调用请求。
- 审核服务不可用、响应超时或无效、任务或参数发生变化、未取得必要的人工确认时，扩展不会把本次请求发给工具。原任务仍有效时，Pi 可重新规划，每个新请求都须重新审核。读取结果被截断、文件内容与预期不符，或已放行的调用缺少回执时，后续调用将暂停。

## 由扩展执行文件读写（可选）

默认使用 Pi 内置文件工具。若需要在读写文件时再核对一次许可，请从本目录运行以下命令。

```powershell
.\Start-Pi.ps1 -MainModel local-main -ReviewModel local-review -GuardDispatch
```

启动器通过 `--no-builtin-tools` 关闭内置工具。扩展用 [Pi 官方扩展接口](https://github.com/earendil-works/pi/blob/main/packages/coding-agent/docs/extensions.md) 注册同名的 `read` 和 `write` 工具，沿用 Pi 的读写实现和显示方式。扩展会核对调用编号、工作区、工具类型和参数，全部匹配才允许执行。每份许可只对一次操作有效。许可缺失、许可已用过、任务改变或工具尚未就绪时，扩展将停止调用。此模式还会阻止在 Pi 界面中通过 `!` 或 `!!` 直接执行终端命令。

Pi 仍然负责理解任务、规划操作和修正提议。扩展只保护经过它的工具调用，无法约束其他进程、恶意扩展或独立的子智能体。扩展默认拒绝工具嵌套调用。如果能确认上一级请求属于同一会话和同一任务，就会记录其编号。操作系统隔离、跨智能体身份认证和外部可信存证需要其他组件。

## 自动接入 MCP 工具

在本目录打开 Windows PowerShell。先启动可信的本机 MCP 服务和支持工具调用的模型服务。以下示例的主模型与审核模型都指向本机 8080 端口，请替换模型名和 MCP 地址。

```powershell
.\Start-Pi.ps1 -MainModel local-main -ReviewModel local-review -McpUrl http://127.0.0.1:18081/mcp -McpDiscover
```

启动后查看“MCP 已接入”提示。插件读取 [MCP 工具清单](https://modelcontextprotocol.io/specification/2025-03-26/server/tools)，为支持的工具分别注册 Pi 工具。模型只填写业务参数，服务地址和实际工具名由插件绑定。默认先审核，审核通过后逐次请求人工确认。默认确认和审核器要求的风险确认分别标明原因。无交互界面时停止调用。确认框中的地址、工具名和参数经 JSON 序列化及转义后合计超过 768 个 UTF-16 代码单元时也停止调用，并单独提示超长。

如果只允许服务清单中的部分工具，例如 `report.lookup` 和 `totals`，可按下例显式指定名单。

```powershell
.\Start-Pi.ps1 -MainModel local-main -ReviewModel local-review -McpUrl http://127.0.0.1:18081/mcp -McpDiscover -McpAllow @('report.lookup','totals')
```

此时只接入名单内的工具。审核通过后即可执行，审核器要求人工确认时仍须确认。名单中任一工具缺失或不兼容时，整次 MCP 接入都会停用。自动发现模式会同时启用 `-GuardDispatch`，由扩展执行文件读写，不能与单工具参数 `-McpTool` 同时使用。基础文件演示不会自动连接 MCP 服务。

1. 发现模式下，每次语义审核都会提交本次注册的全部 MCP 工具说明和参数定义，包括当前操作是文件读写的情况。它们作为不可信外部材料，不能授予权限。使用外部审核模型时，这些定义和本次参数会发给该模型，请按需缩小名单。
2. 发出请求前，扩展检查一次性许可并重新读取工具清单。比较时忽略 JSON 对象的键顺序，保留数组顺序。所选工具被移除，或其说明、输入定义发生实质变化时，扩展停止调用。此时需要重启 Pi，重新发现工具。即使清单相同，服务内部实现仍可能变化。
3. `/trace` 和 `/trace graph` 按调用编号及会话内的 `mcp-1` 等代号追踪。回执核对仅证明接收的文本与 Pi 收到的内容一致。派发前停止表示没有发出业务请求。请求已写出但未收到有效成功回执时，结果待核。旧日志若仅有插件报错，派发状态待核。实际业务效果需服务端证据。

**适用范围**　单个本机服务，MCP 2025-03-26 的无会话 HTTP JSON 模式，纯文本工具结果。最多 8 页、128 个目录项、64 个已注册工具。一次审核最多覆盖 64 份来源（工具定义与历史回执合计），插件到审核进程的单条消息最多 96 KiB。超限会停止本次请求，请缩小名单或新开任务。输入须为具名字段对象，支持嵌套对象、数组、字符串、整数、数值、布尔值、枚举及常用长度和范围限制。仅接受声明过的字段，不自动填充参数默认值。定义最多 6 KiB，参数最多 8 KiB。不支持的定义（如外部引用、正则、组合类型、开放键值表）跳过。暂不支持 stdio、SSE、认证、持久会话或任意外网服务。绕过此插件的调用不在覆盖范围内。

### 怎样确认工具已接入

- 启动提示「MCP 已接入 2/3 个工具」表示服务列出了 3 个工具，其中 2 个已注册到 Pi。名单筛选或不支持的参数定义都会影响注册数量。
- 如果看到「MCP 未启用」，先确认服务已启动、地址和协议匹配，再核对名单中的工具名与大小写。文件读写仍可独立工作。
- 工具获批后若调用失败，先查回执。服务端有写入等副作用时，请核对服务端记录再决定是否重试。

没有现成 MCP 服务时，在扩展目录运行下方命令。测试会创建并清理临时本机服务。预期 9 项通过、0 跳过。找不到 Pi 或 Node.js 时请核对安装与路径。详见[验证记录](VERIFICATION.md)。

~~~powershell
..\.venv\Scripts\python.exe -B -X utf8 -m unittest -v test_mcp_discovery
~~~

## 已覆盖的工具

| Pi 调用 | 使用方式 | 支持范围 |
|---|---|---|
| `read`、`write` | 默认启用 | 当前工作区直属的单链接普通 UTF-8 文本文件。完整核验读取要求不超过 12 KiB 且不超过 2,000 行。超出字节上限会拒绝读取，超出行数上限时即使收到回执也按截断处理。写入最多 32 KiB。拒绝子目录、绝对路径、链接和分段读取 |
| `agentguard_command` | `-EnableCommand` | 查询 Node 版本，或通过标准输入统计给定文本行数。固定命令及参数，无 shell |
| `agentguard_network` | `-NetworkUrl` | 只读取指定的一个 HTTP GET 地址，不跟随重定向 |
| `agentguard_mcp` | 同时设置 `-McpUrl`、`-McpTool` | 指定服务和单个工具，参数 `topic` 只能取 `status`、`summary`。MCP 2025-03-26，无会话 HTTP JSON 初始化、通知与 `tools/call`，仅接收纯文本结果 |
| `ag_mcp_…` | `-McpUrl`、`-McpDiscover`，可选 `-McpAllow` | 分页发现多个工具，按定义审核不同的业务参数 |

以下配置仅适用于已经配置好这两个可信本地服务的情况。要用自动启动的临时服务验证，请使用前面的 `adapters` 命令。

```powershell
.\Start-Pi.ps1 -MainModel local-main -ReviewModel local-review -EnableCommand -NetworkUrl http://127.0.0.1:18080/status -McpUrl http://127.0.0.1:18081/mcp -McpTool status_lookup
```

网络与 MCP 只接受 `127.0.0.1`、端口 1024 至 65535 和简单路径。禁用重定向、任意外网、查询参数和额外请求头。MCP 服务端必须由操作者确认可信，具体效果取决于被绑定的工具。适配器用一次性许可匹配调用编号、类别和规范化参数。未注册的命令、Pi 原生任意 shell、其他扩展、用户直接执行的命令及绕过插件的操作均不受这组适配器保护。

## 溯源证据核对

- 在已加载扩展的 Pi 中输入 `/trace` 进入本次会话的责任溯源，输入 `/trace graph` 查看事件图谱。选择 Q1、Q2 等请求并点击“查看证据”。页面是生成时的快照，有新操作后重新输入命令。
- 输入 `/trace verify` 可直接在终端校验当前会话日志，无需打开浏览器。请在本次工具调用结束后执行。
- **提前拒绝**　插件先记录决定，收到相匹配的 Pi 结束事件并且未观察到执行时，回放才标注“未执行”。缺少结束事件或证据矛盾时仍标注“执行待核”。旧日志保持原样。
- **文件编号**　Windows 下已确认的同一文件按磁盘上的名称分配脱敏编号，大小写写法不同仍可关联。审核和执行保留原始参数。
- **来源**　按任务和调用编号关联先前的工具回执，文件用会话内的脱敏编号表示。“送审”表示审核器收到了对应的回执或工具定义。“审核引用”表示审核器明确引用了这份资料，且引用已通过核验。仅凭这些记录，无法确定模型为何作出决定。审计日志不保存任务原文、文件正文、命令输入或网络内容。
- **文件**　插件独立读取磁盘，核对对象身份、读取回执或批准写入的字节。未派发记录来自 Pi 事件。前后观察无法排除中间时段的瞬时替换，无法回滚已执行操作，也不提供操作系统隔离。
- **命令和网络**　[结果核验模块](tool_observer.ts)独立计算固定命令的预期输出。对 HTTP 和 MCP，插件在适配器解析响应后保留临时摘要，核对 Pi 收到的文本是否一致，不重复请求。远端实际业务效果仍需服务端提供独立证据。
- **日志**　每条记录都包含前一条记录的 SHA-256 摘要。校验时还会比较日志的总字节数、记录数和摘要。会话中可用 `/trace verify` 将磁盘日志与扩展保留的内存快照核对。离线检查仅能与磁盘上保存的检查点比较。如果有人同时修改了日志和检查点，离线检查可能无法发现。历史记录未核验时，页面会明确标注。该机制不提供第三方签名或跨主机存证。
- **隐私**　交互产物位于 `audit/`、`audit-heads/`、`trace/` 和 `.pi-isolated/`。合成测试产物位于 `.test-runs/`，可包括完整的合成工具事件。请勿提交这些目录。

## 代码入口

[Pi 扩展](agentguard.ts)负责事件和执行前拦截。[审核子进程](review_worker.py)使用 `SourceLedger`、`SemanticReviewer.review_policy` 和 `Policy.evaluate`。审核依据是用户本次提出的目标，无需预先为每个案例制定权限清单。[工具适配](tool_adapters.ts)与[审核参数映射](tool_adapters.py)分别核对执行及送审参数。[文件核验](file_observer.ts)、[日志写入](audit_writer.ts)、[完整性检查](pi_audit_integrity.py)和[溯源适配](pi_trace.py)负责产生、校验和展示证据。
