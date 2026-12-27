# 高级组件准备说明

先按[部署说明](DEPLOYMENT_GUIDE.md)安装工程依赖。以下高级聊天工具使用[开发者入口](CHAT_GUIDE.md#高级工具入口)。关闭旧服务后，在工程根目录的同一 PowerShell 中设置所需变量并启动。中文启动器不转发下文的搜索与浏览器配置。

## 材料索引与本地记忆

这两项使用Python自带SQLite，无需额外下载PG或embedding模型，也不需要Docker。材料索引由网页显式更新，仅缓存已授权项目与已接受原件；命中时重新读取当前原文。长期记忆默认关闭，保存、编辑、删除均需原版本核对、安全审查和精确人工确认；审查仍需要已配置的DeepSeek API。

这些私有数据位于服务项目状态目录的`agent/material-index/`与`agent/memories/`，不要放入业务项目或提交包。索引损坏可在网页重建；记忆正文与责任记录不一致时保留错误和原件，不通过删库、改SHA或复制别人的私有目录解决。备份恢复须保留整个同属控制目录。攻防验证台的PG/pgvector实验沿用下方原配置，不能以普通本地记忆替代该实验。

## 办公材料与文件生成

基础聊天无需办公组件。需要读取PDF、DOCX或XLSX时，在项目根目录使用启动服务的同一个虚拟环境安装可选锁文件：

```powershell
.\.venv\Scripts\python.exe -m pip install -r requirements-agent-office.txt
.\.venv\Scripts\python.exe -m pip check
```

锁文件包含pypdf、openpyxl、defusedxml及固定生成/渲染依赖。安装失败先检查官方PyPI网络、Python3.11和系统位数；不通过换用未知模板或关闭XML防护解决。安装后停止旧服务并重新启动。普通文件工具仍限64KiB文本；本轮办公开关提供独立10MiB原件入口。

生成真实Word/PDF/Excel/图表还需要Docker Desktop的Linux容器引擎。先启动Docker，再查看固定组件准备计划（此命令不下载、不调用模型）：

```powershell
.\.venv\Scripts\python.exe -B -X utf8 -m scripts.prepare_agent_office
```

核对输出的官方来源、固定Python镜像摘要、依赖和字体后，将本次`approval_digest`填入以下命令：

```powershell
.\.venv\Scripts\python.exe -B -X utf8 -m scripts.prepare_agent_office --approve <本次approval_digest>
```

这一步下载官方Python基础镜像、PyPI锁定包和Noto Sans SC字体/OFL许可，构建专用镜像，可能需要数分钟；最长30分钟。它不读取模型Key、不运行模型，也不安装到宿主全局Python。镜像、字体及源码摘要登记在本工程`.agentguard-private/office-preparation/office-image.json`，操作者无需手写容器ID或固定端口。不要复制其他机器的登记。变更固定渲染源码后，重新查看计划并准备组件；普通启动不会自动下载或构建。

字体来自Google Fonts官方源，采用SIL Open Font License；精确URL、SHA、字节数及OFL来源写在准备计划中。镜像保留依赖的LICENSE/NOTICE及字体许可，DOCX/PDF使用合规子集嵌入。下载失败时检查计划列出的Docker Hub、pypi.org、fonts.gstatic.com和api.github.com；若官方资源变动导致摘要不符，应核对新版本，不跳过校验。离线网络可由部署方在相同源码环境构建后导入镜像，再做本机登记与实测；不能只填写一个未核验的镜像tag。

准备成功显示`status: image_prepared`及完整`sha256:`内容ID。它表示镜像准备完成，尚不是业务/隔离验收通过。重启服务后，在办公面板上传一份小DOCX和XLSX，明确读取范围、计算并生成PDF；预览、确认保存和下载后核对原件。缺依赖、中文字体、Docker连接或可用内存时，工具保留失败，不影响普通聊天。保持主机至少4GiB可用内存；生成固定512MiB/8进程/60秒、断网、非root、只读根，工作卷128MiB、输出卷16MiB。单次原件与预览合计最多16MiB；页数过多时缩小任务范围。

扫描PDF提示需要OCR时，当前入口不提供OCR，不会暗中下载模型或调用收费识别。DOCX/XLSX没有完整排版器时，结构/数值核对与人工排版核对分别显示；PDF/PNG可查看自动生成的实际预览。不要将没有预览写成已经完成视觉验收。

## 可选 OpenSearch 搜索服务

在启动服务的 PowerShell 中设置一个操作者已准备的公开 HTTPS OpenSearch JSON endpoint：

```powershell
$env:AGENTGUARD_SEARCH_ENDPOINT="https://你的搜索服务/OpenSearch路径"
.\.venv\Scripts\python.exe -B -X utf8 -m judge_ui --enable-chat --open-browser
```

此地址必须无查询参数、userinfo、密钥、片段或非443端口。服务接收 `?q=完整查询`，返回 `[查询, 标题数组, 摘要数组, URL数组]`，三组数组长度相等且不超过10项，响应媒体类型为 `application/json` 或 `application/x-suggestions+json`。服务启动时读取地址，修改后需要重启。删除环境变量后重启可关闭搜索。聊天页只读显示状态，不保存凭据或修改配置。

未配置时正常聊天、项目和已授权URL文本阅读不受影响。登记及状态刷新不联网，不下载组件、不自动选用搜索服务；实际查询需逐次确认完整查询和URL。服务运营方的费用与条款须由操作者自行确认，本工程不会自动创建账号或购买额度。真实搜索endpoint连接验收仍待执行。

## 现有高级组件

操作步骤见[可选实验环境](DEPLOYMENT_GUIDE.md#可选实验环境)。`.\tools\prepare_components.cmd` 提供 `plan/init/check/start/stop` 和镜像导入导出。默认只显示计划，初始化需操作者确认，不调用模型。

每台机器生成新随机owner、完整CID、网络ID和loopback端口，独立登记在.agentguard-private；口令使用当前Windows用户DPAPI及受保护私有目录。保持原受限镜像、SQL身份、非超级用户、网络/挂载/内存/PID核验，不修改历史合同或资源。如果创建失败，会保留创建请求、首次失败原因和清理结果。无法核实是否清理成功时，状态标为未确认。

精简包未附带 `deploy-images`、虚拟环境、模型权重、密钥或本机授权。运行记忆实验需另备 Docker Desktop、指定的 PG/pgvector 镜像和固定版本的检索模型。历史有限执行还需原有的 exec 与 helper 专用镜像。相关内容 ID 见[有限执行环境准备](DEPLOYMENT_GUIDE.md#有限执行环境准备)。未取得原镜像时跳过该项。

PG 端口可用 `--port auto` 自动登记。自定义私有目录时，开发者入口另加 `--components-config` 指定本机生成的 `local-components.json`。不同机器须分别初始化。旧 Compose 配置仅供历史参考。

## 可选受控浏览器

需要本机Docker和与Playwright 1.63.0 / Chromium revision1243匹配的固定镜像。源码不包含浏览器二进制，也不使用个人Chrome、个人profile或远程CDP。准备入口默认只显示计划，不下载或启动浏览器：

```powershell
.\.venv\Scripts\python.exe -B -X utf8 -m scripts.prepare_agent_browser
```

操作者核对官方镜像来源、锁定依赖与网络下载范围后，使用输出的精确`approval_digest`再次执行同一命令并添加`--approve <摘要>`。准备脚本只操作专用镜像，不读取模型Key、不运行模型，也不会自动给聊天开启浏览器。镜像准备完成与真实worker/隔离验证是不同状态。

启动聊天前配置准备结果中的完整immutable image ID；不能填写可变tag或模型建议的镜像地址。下面示例须替换为本机实际核验结果：

```powershell
$env:AGENTGUARD_BROWSER_IMAGE="sha256:<64位本机镜像内容ID>"
.\.venv\Scripts\python.exe -B -X utf8 -m judge_ui --enable-chat --open-browser
```

聊天页“受控浏览器”显示配置状态，实际首次调用仍会核验Docker、包与浏览器版本、非root、沙箱、禁网容器、只读根及资源限制。浏览器固定1GiB/1CPU/192PID（包含Chromium线程），线程/PID预算使用专用浏览器配置，不扩宽一般CLI或执行环境限制。容器不能访问项目根、宿主HOME、Docker socket或真实凭据；网络仅通过宿主有界IPC网关、DNS/TLS钉扎及每次精确批准的请求接收响应。不能通过关闭Chromium沙箱、privileged或开放容器网络解决启动失败。

网页正文32KiB、交互节点200、截图和单个原件5MiB、会话网络累计64MiB、最多128个网络请求；上传以有界分块传递已核验bytes，不把宿主路径交给worker。完整POST内容和原附件须在原确认中绑定；multipart仅为协议边界允许额外64KiB封装，文件本身仍限5MiB。超过边界、证据不完整或清理未知均拒绝继续。缺组件时保留普通聊天、已配置文本阅读和独立搜索能力。

上述准备命令与本机检查不代表已完成实际模型、数据库或容器实验，也无法替代其他设备上的部署验证。

## 可选 MCP 原件读取组件

需要本机Docker Desktop的Linux容器模式，当前原生stdio隔离已验证Windows。先启动Docker，保留至少4GiB可用内存。准备入口默认只显示固定官方Python镜像、当前worker摘要及资源计划，不启动任务或调用模型：

```powershell
.\.venv\Scripts\python.exe -B -X utf8 -m scripts.prepare_agent_mcp
```

核对计划后，再运行同一命令并添加输出的`--approve <approval_digest>`。准备会下载或检查锁定内容摘要的官方Python基础镜像，不要求另装模型或embedding。实际运行仍重新检查镜像、默认seccomp、非root、只读根、禁网及资源限制：容器512MiB/8PID/1CPU，本地stdio进程256MiB/4PID。只挂载所选原件的正向副本，不挂载整个项目、宿主凭据目录或Docker socket。

聊天页先预览目标，再发现并接受工具目录；首次实际读取仍需单独确认。若提示镜像缺失，重新执行准备入口；Docker访问失败时检查服务是否在当前登录用户下启动、Docker Desktop是否已就绪及Linux模式，不要关闭沙箱或使用privileged绕过。清理未知时保留原任务和组件记录，核对服务日志与本轮隔离实例后再处理，不能删除控制记录强行解锁。此入口当前支持本地UTF-8原件读取；HTTPS传输基础并不表示已经开放任意第三方服务或认证写入工具。

## 可选资料子任务

资料子任务使用当前Windows登录用户和项目Python启动固定本地文件服务，不需要另配Docker、数据库或向量模型。先按部署指南安装基础依赖，并确保项目及会话数据目录可写、系统至少有4GiB可用内存；不要把项目放在只读目录。文件服务共用512MiB资源预留，每个进程固定256MiB/4PID，不会为每个子任务另开一套文件服务。

聊天页需先上传UTF-8原件，再明确开启文件工具和资料子任务；保存报告另行选择并逐项确认。仅打开页面不会启动这些服务。若提示子任务配置失败，查看启动终端中的原错误，核对Python解释器、依赖、目录权限和可用内存；可先关闭本轮资料子任务选项继续普通聊天。该选项不会代替API配置，真实模型请求仍使用本轮选择的厂商并计入共享上限。

停止后如仍提示资源清理未确认，请保留服务窗口和原记录，等待原请求返回；不要删除控制文件、伪造清理状态或重发旧写入。清理确认前服务不会释放原会话锁。结果待核对的任务应先检查已生成文件与执行记录，重新尝试时新建对话；服务重启只保留历史证据，不会自动恢复实时子任务权限。
