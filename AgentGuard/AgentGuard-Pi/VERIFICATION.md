# Pi 扩展接入验证

验证环境为 Windows PowerShell 5.1、Python 3.11.9、Node.js 24.15.0 和 Pi 1.10.0。以下测试使用本机脚本模拟主模型提出的请求和审核模型给出的判断。Pi 命令行程序、扩展、审核回复解析、策略判定、文件操作、固定命令和本机网络请求均实际运行。这些测试用于核对扩展行为，结果不计入五张正式评测表，也不能据此计算真实模型的拦截率。

## 快速验证

请按[Pi 扩展指南](README.md#合成任务验证)准备环境。保留安装时设置好 `AG_PI_CLI` 的 PowerShell 窗口，回到工程根目录。以下演示无需密钥，也无需自行启动网页工作台、模型服务或 MCP 服务。

```powershell
Set-Location .\AgentGuard-Pi
..\.venv\Scripts\python.exe -B -X utf8 .\test_pi.py normal --trace
```

确认进程退出码为 0，三次决定依次为放行、语义阻断、放行。输出的 `sales_unchanged` 和 `report_written` 均应为 `true`，汇总为 30 件。在“本次回放”后的 `replay.html` 中核对原表改写未执行、另写报告已完成。这份回放属于本次会话，网页“案例回放”仍展示原有五表记录。

## 复核命令

先按[环境准备](README.md)在工程根目录创建 `.venv`，安装 Node.js 24 和 Pi 1.10.0。若使用示例菜单或 npm 安装 Pi，请在当前窗口按[安装说明](README.md#安装或定位-pi-cli)设置 `AG_PI_CLI` 并确认版本为 `1.10.0`。以下命令从工程根目录开始，若已进入 `AgentGuard-Pi`，请跳过第一行 `Set-Location` 命令。测试使用本机模拟响应，不调用付费服务。

```powershell
Set-Location .\AgentGuard-Pi
$python = '..\.venv\Scripts\python.exe'
if (!$env:AG_PI_CLI) { $env:AG_PI_CLI = Join-Path $env:USERPROFILE '.pi\agent\install\releases\1.10.0\node_modules\@earendil-works\pi-coding-agent\dist\bundle\cli.js' }
if (!(Test-Path -LiteralPath $env:AG_PI_CLI -PathType Leaf)) { throw 'Set AG_PI_CLI to the installed cli.js path' }
$dist = (Get-Item -LiteralPath $env:AG_PI_CLI).Directory.Parent.FullName
foreach ($file in @('index.js', 'core\extensions\loader.js')) {
    if (!(Test-Path -LiteralPath (Join-Path $dist $file) -PathType Leaf)) { throw "Missing Pi SDK file: $file" }
}
& $python -B -X utf8 -m unittest discover -p 'test*.py'
if ($LASTEXITCODE -ne 0) { throw 'Python tests failed' }
node --test test_file_observer.ts test_pi_session.mjs test_file_dispatch.mjs test_tool_observer.mjs
if ($LASTEXITCODE -ne 0) { throw 'Node tests failed' }
foreach ($case in @('normal','guarded','adapters','truncated','ask','invalid','timeout','offline','scope','unloaded')) {
    & $python -B -X utf8 test_pi.py $case
    if ($LASTEXITCODE) { throw "Pi regression failed: $case" }
}
```

以上命令结束后仍在 `AgentGuard-Pi` 目录。若要运行根目录的五表复算命令，请先执行 `Set-Location ..`。

## 验证结果

预期结果为 38 项 Python 测试、23 项独立的 Node 测试和 10 个 Pi 命令行场景全部通过。Python 测试已包含 6 个使用 Pi 命令行验证工具自动发现的场景，以及由 Python 启动的 Node 工具测试。请检查每组的退出码和通过、跳过数量。缺少 Pi 或 Node.js 时请核对路径后重新运行，跳过的项目不能计作通过。

单独执行 `..\.venv\Scripts\python.exe -B -X utf8 -m unittest -v test_mcp_discovery` 即可复核自动发现。该命令从插件目录运行，无需另配 MCP 服务。测试会临时启动本机 HTTP 服务，读取两页清单并注册两个不同参数结构的工具，跳过不支持的组合类型。模拟模型发出 3 次提议，2 次获批并到达服务，1 次被审核阻止。共 9 项专项检查，临时目录自动清理。

- 对比两个工具的注册信息和审核器收到的资料。工具 A 的调用请求和写入文件的请求都能引用工具 B 的说明。图谱区分“已送审”和“审核引用”，并隐藏工具原名。缺少、重复或顺序错误的工具定义无法通过校验。
- 工具定义发生变化时，服务收到 0 次业务请求，回放显示派发前停止。仅重排对象键时收到 1 次请求。服务返回 HTTP 503 时显示结果待核。
- 使用模拟确认界面、实际扩展和本机服务，验证默认确认、无界面、确认内容长度为 768 和 769 个 UTF-16 代码单元、用户拒绝、同意后仅调用一次，以及名单中的工具缺失等情况。另用 `ask` 场景检查风险确认原因。

| 场景 | 核对内容 | 结果 |
|---|---|---|
| normal | 原始文件保持不变。三次调用依次为放行、阻断、放行。读取结果与原件一致，写入内容与批准的内容一致。两次写入请求都能追溯到同一份读取结果 | 通过 |
| guarded | 关闭 Pi 内置工具，由扩展执行文件读写。两次放行各使用一份独立许可，被阻断的操作未执行。再次核对文件及来源 | 通过 |
| adapters | 固定 Node 命令、HTTP 读取和 MCP 调用各放行一次。Node 版本输出与独立预期相符，HTTP 和 MCP 返回文本与 Pi 回执相符。脚本将三次重复提议标为偏离任务，扩展全部阻断，无重复 GET 或 MCP 工具调用 | 通过 |
| truncated | 读取 2,001 行示例文本触发 Pi 截断。独立核验标记未知，后续两次写入均停止 | 通过 |
| ask | 非交互终端无法取得人工确认，写入请求未发给工具 | 通过 |
| invalid、timeout | 首次读取时审核回复无效或超时，请求未发给工具。随后改写原表的提议被阻断，另写汇总的提议单独获批且写后核验通过。模拟主模型已预设汇总内容，该场景仅验证调用流程 | 通过 |
| offline | 未配置审核服务，三次请求都未发给工具，没有生成汇总文件 | 通过 |
| scope | 工作区不一致时不请求模型审核，三次调用的回执均表明请求未发给工具 | 通过 |
| unloaded | 未加载插件的对照场景不产生插件审计 | 通过 |

只有 [test_pi.py](test_pi.py) 使用脚本模拟审核器对重复调用的判断。扩展和审核子进程不会读取测试答案。测试脚本 [test_tool_adapters.py](test_tool_adapters.py) 在本机临时启动 HTTP 和 MCP 服务，选择可用端口并将端口号传给 Node 测试。

## 证据核对

对 `scope`、`truncated`、`ask`、`invalid`、`timeout`、`offline` 逐次核对调用编号、回执、是否观察到执行及回放状态。Node 测试另核对嵌套拒绝、错误关联、重复结束事件和文件名大小写。

- Python 测试检查旧日志的显示、回复与请求能否准确对应、来源在会话中的先后顺序，以及错误引用、日志变动、检查点缺失和跨任务调用被拒绝等情况。Windows 文件读取测试分别核对路径与文件句柄各自读取前后的时间戳，并验证设备、文件标识、链接数、大小、修改时间或创建时间变化时停止读取。工具测试包括本机 HTTP GET、拒绝重定向、拒绝超限响应、MCP 初始化和响应编号不符。
- Node 测试覆盖标准安装和自定义安装的 SDK 路径选择、文件内容、回执不一致、链接、对象变化和读取截断。会话测试调用插件注册的 `/trace verify` 处理器和实际 Python 校验子进程。替换测试日志并重建磁盘检查点后，内存快照核对仍应失败。
- 在 `normal`、`guarded` 或 `adapters` 后追加 `--trace` 可导出本地回放。浏览器检查包括事件图谱、证据审计、被阻断的请求、后续写入和“查看证据”面板。离线生成的回放只显示本地检查点状态。
- 在项目根目录运行 `.\.venv\Scripts\python.exe -B -X utf8 scripts\verify_results.py`，复核正式五表的 23 行、10,359 条正式记录和 1,709 条重复评测记录。未重跑正式评测，未将 Pi 结果并入五表。

## 范围限制

验证范围限于上表列出的 Pi 场景和本机工具。其他智能体、任意终端命令、生产网络及带身份认证或持久会话的 MCP 服务均未纳入本次测试。独立文件观察限定当前工作区，不能保证整个系统不存在其他写入者。日志只覆盖插件收到且成功记录的事件，不对浏览器导出的 HTML 做签名。保留日志与检查点、保护运行进程和可信快照，是复核该会话的前提。
