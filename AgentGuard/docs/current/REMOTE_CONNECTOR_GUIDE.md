# WSS 服务器与本地连接器

连接器让网页通过出站 WSS 连接访问另一台电脑上明确授权的项目。新模式在网页服务端规划任务，在设备端通过 AgentGuard 读取和修改文件，审查与规划共用原任务预算。公网网页登录、证书和双机部署需要分别准备与验证。

## 在聊天中使用远程项目

1. 在工程根目录使用开发者入口 `.\.venv\Scripts\python.exe -B -X utf8 -m judge_ui --enable-chat --open-browser`，追加 `--remote-certificate <服务端证书.pem> --remote-key <证书私钥.pem> --remote-port 0`，并保留原有聊天/API配置。程序输出实际 WSS 地址；跨电脑时还须用 `--remote-host` 指定可达的监听地址并使用证书覆盖的主机名和实际可访问端口。未配置监听时，普通本机聊天仍可使用。
2. 在聊天的 **＋ → 更多工具 → 远程项目** 中创建短时配对码。
3. 在要共享项目的电脑上安装同一套代码和连接器依赖。选择该电脑的项目目录，并为设备端审查配置它自己的 DeepSeek Key；Key 不会由网页服务器复制到设备。
4. 启动下面的新版连接器。首次按隐藏输入提示输入配对码，再在网页刷新设备，选择电脑及项目，点击 **在聊天中使用此项目**。
5. 直接在聊天中提出任务，例如“读取 note.txt，说明其中内容”。默认只读。需要修改时在连接器命令增加 `--allow-write`；每次修改先在网页卡片核对设备、项目和完整差异，再在设备控制台输入显示的摘要确认。两处确认都通过才会执行。等待确认时可停止或到期拒绝，无交互控制台时不能批准修改。

```powershell
# 在包含代码的工程目录运行。下面变量均由本地操作者填写；状态和Key必须在共享项目之外。
$AgentGuardDeviceState = Join-Path $env:LOCALAPPDATA 'AgentGuard/connector'
$AgentGuardDeviceKey = Join-Path $env:LOCALAPPDATA 'AgentGuard/secrets/deepseek.env'
.\.venv\Scripts\python.exe -B -X utf8 -m agentguard.remote connector --url wss://你的已授权主机:实际端口 --state "$AgentGuardDeviceState" --project "C:/示例项目" --confirm-local-access --agent-tools --deepseek-credentials-file "$AgentGuardDeviceKey"
```

事先在 `$AgentGuardDeviceKey` 指向的文件中写入 `DEEPSEEK_API_KEY=你的DeepSeek密钥`。该文件由设备本地读取，不能作为聊天附件或放进共享项目。使用私有 CA 时，再加 `--ca-file <CA证书.pem>`，证书校验不能关闭。每次模型调用仍可能产生厂商费用；配对、查看设备、选择项目本身不调用模型。

`--allow-commands` 仅与 `--agent-tools` 一起使用，且只开放设备项目状态中已经由人类登记的具名运行环境。没有登记时列表为空，不安装镜像、不执行任意命令。实际执行前仍需确认；代码运行或浏览器等隔离能力需要设备上的 Docker，普通读取不需要。

当前远程任务仅使用项目工具，不与会话附件、图片或扩展混用；本机组合任务不受影响。设备端内容不能作为服务器本机路径访问。连接中断、设备撤销或已派发效果无法确认时保留原记录；不会自动重试。中断任务先核对设备文件，再新建任务。设备重启后不能用新 job 重建旧任务的来源记录。

## 下载远程文件

可以在同一聊天中要求“将这个文件提供下载”。系统先通过受控读取准备原件，再显示文件名、大小和 SHA-256 的发布确认卡片。网页与设备端都确认后，文件分块传输到网页服务所在电脑，完成大小和摘要核验后才显示下载入口。进度显示已传字节数；传输失败或连接中断时不会把不完整文件登记成可下载产物，也不会自动重新发布。

支持文本及已支持的 PNG、PDF、DOCX、XLSX 等产物格式，单件最多 10 MiB；代码等文本可能加 `.txt` 后缀，文件字节不变。命令生成的文件还受原命令输出大小与格式限制，且只能发送该任务确实生成、观察并登记的输出。内容附有禁止外发或限制接收方的来源约束时，人工确认也不能解除它。下载原件不会自动变成新一轮模型输入。

网页的 HTTPS 登录和连接器的 WSS 配对分别配置。网页登录步骤见[网络访问配置](REMOTE_WEB_GUIDE.md)；只在本机使用无需配置网络登录。

旧连接器在下方 **手动项目操作** 中保留；`--guarded-project-tools` 是旧的独立工具循环，不能与新版 `--agent-tools` 同时选择。后面的独立 relay 示例用于手动操作；聊天模式应连接网页服务启动的同进程 WSS，才能共享原任务预算。

## 授权与实际能力

账号由服务端宿主或管理员 CLI 创建，网络请求不能提交 user_id 来获得身份。配对码有效期最多 120 秒且只能使用一次。连接器启动必须在本地明确选择项目并确认访问；根目录从不经由模型或 relay 提供。账号凭据、设备令牌和防重放记录在 Windows 使用当前用户 DPAPI，在 POSIX 使用 0600 文件；DPAPI 不可用时直接拒绝，不回退明文。

基础连接器有 list/read/propose：目录与文本预览走已有 ProjectWorkspace 边界，修改预览走 ChangeStore；read 是人工文件预览接口。模型读取及模型工具执行走显式启用的 guarded adapter。apply 要求本地用户核对完整 diff 并输入其精确摘要，同时使用现有 ProjectToolHost/AgentGuard 写入器。run 使用现有有界项目工具循环，仍受项目权限、逐项批准、测试配置与停止事件约束。没有任意 shell 或远程新增项目授权。

设备状态包含 capabilities；未配置 apply/run 的连接器会明确拒绝这些任务。令牌每次连接轮换：连接器先持久化新令牌，再确认；确认之后旧令牌作废。设备可撤销，离线设备不能新派发任务。已派发的效果丢失回执、过期或取消后保留 UNKNOWN，不能自动重复写入或执行。待发/中断的读取可以恢复。单进程持久状态保留最多 1000 条 job/receipt；达到上限时拒绝新任务，不删除防重放证据。

## 独立 CLI

在工程目录使用 `.\.venv\Scripts\python.exe -B -X utf8 -m agentguard.remote --help`。依赖见 requirements-connector.txt；启动不自动安装依赖。

下面仅作明确回环开发验收，使用独立样例目录；参数中的路径需换成自行选择的私有状态目录。credential-file 与 pair-file 是受保护文件，不能作为模型附件或加入共享项目。Windows 受保护文件只能由同一系统用户解密。不要把 DPAPI 密文复制到另一用户环境作为账号登录方案。

```powershell
# 管理员在服务器宿主创建一次账号并启动 relay，凭据写私有文件，不打印 bearer。
.\.venv\Scripts\python.exe -B -X utf8 -m agentguard.remote relay --state C:/AgentGuardDemo/remote-relay/state.json --port 8766 --allow-insecure-loopback --bootstrap-owner sample-user --credential-file C:/AgentGuardDemo/remote-relay/account.json

# 同一系统用户以账号身份产生配对码，写入受保护文件，不将代码写入日志。
.\.venv\Scripts\python.exe -B -X utf8 -m agentguard.remote account --url ws://127.0.0.1:8766 --allow-insecure-loopback --credential-file C:/AgentGuardDemo/remote-relay/account.json --operation pair --output-file C:/AgentGuardDemo/remote-local/pair.json

# 连接器仅建立出站连接，不监听本地入站端口。项目必须是独立、显式选择的样例。
.\.venv\Scripts\python.exe -B -X utf8 -m agentguard.remote connector --url ws://127.0.0.1:8766 --allow-insecure-loopback --state C:/AgentGuardDemo/remote-local/state --project C:/AgentGuardDemo/sample-project --confirm-local-access --allow-write --pair-file C:/AgentGuardDemo/remote-local/pair.json
```

首次启动也可不指定 pair-file，通过隐藏输入提示输入网页产生的配对码。再次连接使用私有保存的设备令牌。新增项目需本地重启并显式提供 `--project`，远端不能增补根目录。`--allow-write` 只授予现有项目写权限，基础 CLI 仍不具有 apply/run adapter。

要实际启用受控写入及完整模型工具循环，再由本地用户显式添加 `--guarded-project-tools`。它使用既有 DeepSeek 审查/模型配置，实际任务可能调用付费 API；本次回归没有读取真实凭据或发起付费调用。apply 和 run 中每次所需的人类批准都会在本地控制台展示完整预览并要求输入摘要。测试执行仍只能使用本地预先登记的 ProjectTestRunner 配置，没有配置就不执行测试。

账号控制 CLI 的 `--request-file` 接收一个有界 UTF-8 JSON 参数对象。先 `--operation devices` 得到该账号的 device_id/project_id；再 bind、submit、status、cancel 或 revoke。例如：

```json
{"session_id":"sample-session","device_id":"device-...","project_id":"project-..."}
```

```json
{"session_id":"sample-session","task_id":"task-one","action":"read","args":{"path":"hello.txt"},"job_id":"job-one"}
```

重复 job_id 必须绑定完全相同的账号、会话、任务、项目、动作及参数；修改请求复用旧 ID 会被拒绝。基础 read/list 文件结果来自真实本地文件；没有模型参与这两个人工预览接口。

## WSS 与 HTTP 网页桥

回环开发标志只允许 loopback 的 ws。实际远程连接必须是 WSS：relay 使用 `--certificate <cert.pem> --key <key.pem>`，连接器使用 `--url wss://your-authorized-host:port`，私有 CA 可指定 `--ca-file <ca.pem>`。证书链与主机名校验默认开启，不能关闭。密钥不放入命令行内容、URL query 或日志。

`judge_ui.chat_remote.get_remote_bridge(manager)` 为现有本机 HTTP 服务创建独立私有账号，提供 pair/devices/revoke/bind/submit/status/cancel，账号 bearer 不返回浏览器。HTTP 层必须继续执行已有 Host/Origin/token 检查，并先验证当前聊天会话。桥的 `start_listener(host, port, ssl_context=..., allow_insecure_loopback=False)` 在后台线程启动共享同一 RelayState 的 WSS；`listener_info()` 显示实际监听状态，`close()` 停止监听。没有配置 TLS 或明确回环开发标志时启动失败。监听地址不能替代跨机器可访问的已认证 HTTPS 网页部署。

不要让独立 relay CLI 与网页桥同时读写同一个状态文件：这是单进程存储；独立 CLI 使用其自己的账号控制通道。同进程网页桥共享同一个内存 RelayState，因此设备在线和派发结果一致。

## 公网部署前提与本次验证边界

生产账号登录/SSO、HTTPS 页面入口、证书部署、服务进程身份、私有状态 ACL/备份、配额与审计保留需要真实部署方配置；当前本机账号并不等于完整多租户 SaaS。公开部署需要用户另行授权目的地。本模块不会购买证书、开放防火墙或发布服务。

回归使用独立样例项目、模拟审查/模型、真实 loopback WSS 与临时自签证书；还启动独立 relay/connector CLI 进程执行真实读取。未知 CA 被拒绝，越界路径/私有文件/远程 root 参数被拒绝，账号越租、配对复用、过期、撤销、离线和重复效果有测试。运行必须通过 scripts.regression；Windows DPAPI 在受限 Codex 令牌下可能返回 Win32 2，需在宿主可用 DPAPI 的执行身份运行同一离线回归，不降低保护或改成明文。
