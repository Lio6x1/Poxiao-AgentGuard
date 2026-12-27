# 破晓智盾（AgentGuard）部署说明

请将完整提交包解压到当前账户可写的本机短路径。打开包含 `README.md`、`tools` 和 `启动破晓智盾.cmd` 的 `AgentGuard` 文件夹。下文称这个文件夹为“工程根目录”。在资源管理器地址栏输入 `powershell` 并回车，即可在这里运行命令。

首次使用请安装 Python 3.11（64 位）。根据需要选择下面的操作。

- **只想核对五张正式评测表**　运行 `py -3.11 -B -X utf8 scripts/verify_results.py`。成功时输出以 `AgentGuard OK` 开头。无需安装工作台依赖，详细数字见[发布核对](RELEASE_CHECKLIST.md)。
- **查看网页或使用实时对话**　按下方“快速启动”操作。网页首页包含“开始对话”“防护对比”“案例回放”和“实验结果”。筛选题号、切换轮次和查看证据的步骤见[测试指南](TEST_AND_UI_GUIDE.md)。
- **使用 Pi 终端扩展**　请看第 4 节和 [Pi 扩展指南](../../AgentGuard-Pi/README.md)。网页工作台可以单独使用，无需安装 Pi。单例验证见[Pi 示例指南](../../../Pi示例验证.html)。

## 快速启动

1. **仅首次安装**　在工程根目录运行 `.\tools\setup_review.cmd`，也可以双击 `tools` 文件夹里的 `setup_review.cmd`。看到 `Ready` 后按任意键结束安装。首次安装通常需要联网，离线安装见[环境配置指南](环境配置指南.md)。
2. **查看结果和案例回放**　安装后，双击提交包顶层的 `离线启动工作台.cmd`，或在工程根目录运行 `.\启动破晓智盾.cmd --offline`。无需模型密钥、数据库或容器。保持启动窗口打开。若未自动打开浏览器，请将窗口中显示的完整地址复制到浏览器地址栏。
3. **核对数据**　点击首页右上角的“设置”，在“本机环境检查”中点“重新检测”。确认“实验结果”和“正式溯源索引”都显示“已核对”，且实验结果共 5 张正式表、10,359 条记录。离线模式下“模型与外部组件”显示“未检测”属正常现象。

**一键启动实时模式**　实时对话和防护对比使用 DeepSeek。只查看结果时可跳过以下步骤。

1. 关闭旧服务，在当前工程运行 `.\tools\配置API.cmd`。首次粘贴 DeepSeek API Key 时，窗口不会显示字符。已有配置时按回车保留，输入 `U` 更新，输入 `0` 取消。
2. 保存后双击根目录的 **`启动破晓智盾.cmd`**。下次可直接双击这个文件。请使用本次启动窗口显示的地址，每次只保留一个服务窗口。
3. 发送请求可能产生模型费用。新解压的副本不会继承其他工程私有目录中的密钥。请勿把密钥放入交付包或故障截图。

**排查启动问题**　根目录的启动脚本通过 `tools\start_review.cmd` 调用 `judge_ui\offline.py`，启动时由系统选择端口。安装、配置与可选组件工具位于 `tools` 文件夹。

如需检查依赖，请运行 `.\.venv\Scripts\python.exe -B -X utf8 -m scripts.check_agent_environment`。它只检查软件包、命令和环境变量是否存在，不读取密钥文件，不验证模型账号，也不启动 Docker、数据库或模型下载。可选组件未安装时仍可打开普通聊天页面。

如果启动时提示文件缺失，可在工程根目录粘贴以下检查命令。每项应输出 `True`。若出现 `False`，请先确认当前目录是否正确，再从同一个压缩包完整解压。

```powershell
Test-Path .\scripts\verify_results.py
Test-Path .\DELIVERY_MANIFEST.json
Test-Path .\tools\setup_review.cmd
Test-Path .\tools\配置API.cmd
Test-Path .\启动破晓智盾.cmd
Test-Path .\tools\start_review.cmd
Test-Path .\tools\prepare_components.cmd
Test-Path .\requirements-agent-full.lock.txt
Test-Path .\tools\configure_jev.cmd
Test-Path .\judge_ui\offline.py
Test-Path .\docs\current\DEPLOYMENT_GUIDE.html
Test-Path .\AgentGuard-Pi\agentguard.ts
Test-Path .\AgentGuard-Pi\Start-Pi.ps1
```

## 1 安装位置与硬件

建议使用 Windows 10 或 11（64 位）、Python 3.11、4 核以上 CPU 和 16 GiB 内存。普通测试建议预留 10 GiB 磁盘空间。若还需安装检索模型和容器镜像，建议预留 20 GiB 以上。启用受资源限制的任务时，程序仍会核对可用内存是否达到 4 GiB，以及能否同时运行相应任务。

请保留整个工程的目录结构。换机或更换路径后，请在新副本运行 `.\tools\setup_review.cmd` 重新创建 Python 虚拟环境 `.venv`。运行中的任务会记录当前目录，请等任务结束后再移动工程。

本包在 Windows x86_64 和 Python 3.11.9 上验证过。其他系统、ARM 设备或其他 Python 版本未完成验证。请在 [Python 3.11.9 官方发布页](https://www.python.org/downloads/release/python-3119/) 选择 Windows installer (64-bit)，安装时启用 Python Launcher。安装后重新打开 PowerShell，运行下列命令。

```powershell
py -3.11 --version
py -3.11 -c "import struct; print(struct.calcsize('P') * 8)"
```

输出应为 `3.11.x` 和 `64`。安装脚本优先选择 `py -3.11`，其次尝试 PATH 中的 `python`。未装启动器时，请用 `python` 替换上述命令中的 `py -3.11` 并核对版本。主工作台与复算不要求 GPU、Node.js 或 npm。Pi 扩展另需 Node.js 24 和 Pi 1.10.0。

## 2 安装Python依赖

在工程根目录打开 PowerShell，运行以下命令。如果已经在“快速启动”中完成安装，可以直接核对安装结果。

```powershell
.\tools\setup_review.cmd
```

安装脚本在根目录创建或复用 `.venv`，按 `requirements-agent-full.lock.txt` 核对下载包的校验值，再运行 `pip check`。如果现有解释器的版本或位数不符，安装会停止。将旧环境移出工程后重试。看到 `Ready` 后按任意键结束安装。普通浏览无需安装本地模型。离线安装需另备依赖包。

如需在 AI 对话中上传图片、粘贴截图或识别图片，请另外安装图片校验组件。

```powershell
.\.venv\Scripts\python.exe -m pip install -r requirements-chat-images.txt
.\.venv\Scripts\python.exe -c "from PIL import Image; print('IMAGE_OK')"
```

成功时输出 `IMAGE_OK`。安装后请重启工作台。图片问答使用 DeepSeek 的 `deepseek-flash` 和 `DEEPSEEK_API_KEY`，无需另配密钥。仅文字聊天可跳过此步骤。图片上传后先存在本机，点击发送后才会传给 DeepSeek。详见 [AI 对话说明](CHAT_GUIDE.md)。

安装工具显示 `Ready` 后按任意键结束安装，再核对解释器版本和依赖。

```powershell
.\.venv\Scripts\python.exe --version
.\.venv\Scripts\python.exe -m pip check
.\.venv\Scripts\python.exe -c "import deepagents, langchain, langgraph, psycopg; print('IMPORT_OK')"
```

三个命令应分别显示 `3.11.x`、`No broken requirements found` 和 `IMPORT_OK`。安装缺失依赖时请使用 `.\.venv\Scripts\python.exe -m pip`，以免装到其他环境。若网络超时，先检查 Python 包下载地址是否可访问。若校验值不匹配，请保留错误信息并核对交付包和缓存。不要删除校验值、逐项升级依赖或复制其他工程的 `.venv`。离线安装需要另备适用于 Windows 和 Python 3.11 的完整 wheel 安装包。

如果需要代码审查或代码仓库案例，请从 [Git for Windows 官方入口](https://git-scm.com/install/windows) 安装 Git，并确保可以在命令行运行。重新打开 PowerShell，执行 `git --version` 应显示版本。历史 CVE20 材料仅需 Python 即可核对，详见[历史 CVE20 离线核对](../CVE20_SETUP.md#cve20)。

## 3　验收与故障处理

- 从“实验结果”中点击任意方法，确认可以查看逐题记录。五张表的数据文件与脱敏事件索引应来自同一个解压包。
- 端口在启动时分配。若旧书签无法打开，请使用当前窗口显示的地址。出现聊天记录占用提示时，先保存草稿并等待任务结束，再关闭重复实例。不要删除会话锁文件。
- 首页全屏后可以在四个模块间往返。如果菜单与本指南不符，请先关闭旧服务，再从当前工程启动并使用新地址。
- 反馈故障时请提供系统版本、Python 版本、操作步骤和已隐去敏感信息的错误提示。请勿包含密钥、原始请求或私人文件路径。

## 4　Pi 扩展接入（可选）

`AgentGuard-Pi/` 提供 Pi 1.10.0 的终端扩展。扩展在工具运行前审核请求，运行后核对执行记录。它与网页工作台独立运行。只浏览网页时可跳过本节。已验证的环境为 Windows PowerShell 5.1、Python 3.11、Node.js 24 和 Pi 1.10.0。

先确认工程根目录中有 `.venv\Scripts\python.exe`。若 Pi 不在默认位置，请按 [Pi 扩展说明](../../AgentGuard-Pi/README.md) 将环境变量 `AG_PI_CLI` 设为 Pi 1.10.0 的 `cli.js` 完整路径。以下命令从工程根目录开始。它们在本机模拟模型回复，无需密钥。前两项分别生成回放，最后一项应通过 9 个测试，且无跳过。

```powershell
Set-Location .\AgentGuard-Pi
..\.venv\Scripts\python.exe -B -X utf8 .\test_pi.py normal --trace
..\.venv\Scripts\python.exe -B -X utf8 .\test_pi.py adapters --trace
..\.venv\Scripts\python.exe -B -X utf8 -m unittest -v test_mcp_discovery
```

**输入自己的任务**　留在 `AgentGuard-Pi` 目录。在本机启动兼容 OpenAI Chat Completions 的模型服务后，将下列示例中的模型名换成实际名称，运行 `.\Start-Pi.ps1 -MainModel local-main -ReviewModel local-review`。主模型需要支持流式响应和工具调用，审核模型需要支持 JSON 输出。本机主模型服务仅用于此处的交互式接入。顶层 Pi 示例菜单的真实对照使用 DeepSeek API，无需本机模型服务。

要让扩展负责执行文件操作，可加 `-GuardDispatch`。若要自动发现工具，请先启动本机 MCP 服务，再加 `-McpUrl http://127.0.0.1:18081/mcp -McpDiscover`，并换成实际服务地址。详见 [Pi 扩展说明](../../AgentGuard-Pi/README.md) 和[验证记录](../../AgentGuard-Pi/VERIFICATION.md)。继续以下章节前，请运行 `Set-Location ..` 回到工程根目录。

## 可选实验环境

下列步骤面向需要重现早期记忆和受限命令执行实验的开发者。浏览评测表和回放无需准备这些组件。详见[组件说明](COMPONENT_SETUP.md)。

### 记忆组件准备

本节介绍早期实验使用的 PostgreSQL（下文简称 PG）和 pgvector。工作台的材料索引和本地长期记忆使用 Python 自带的 SQLite，无需本节组件。对本地记忆进行新增、修改或删除，仍需配置 DeepSeek 审核并逐次确认。详见[对话使用指南](CHAT_GUIDE.md)中的“查看核查、材料检索与长期记忆”。

pgvector 用于存储和查询向量。检索模型会把文本转换为向量，供记忆实验使用。请在自己的 Windows 账户下完成配置，不要复制其他用户的私有文件。

#### 下载 Docker 和检索模型

请从 [Docker Desktop 官方 Windows 安装指引](https://docs.docker.com/desktop/setup/install/windows-install/) 下载 Windows x86_64 安装包，按该页要求安装并选择 WSL 2 与 Linux 容器引擎。请核对 WSL 版本，并在任务管理器的 CPU 性能页确认硬件虚拟化已启用。如未启用，请按电脑厂商指引进入 BIOS 或 UEFI 设置。

重新打开 PowerShell，检查以下三项。

```powershell
wsl --version
docker version
docker info --format '{{.OSType}}'
```

若 WSL 版本过低，运行 `wsl --update` 并按提示重启。未安装 WSL 时，请先按 Docker 官方页面的指引准备。启动 Docker Desktop 后，等待 `docker version` 同时显示 Client 和 Server，且 `OSType` 为 `linux`。若只看到 Client，请等待引擎启动完成后重试。

以下命令从[官方模型目录](https://huggingface.co/sentence-transformers/paraphrase-multilingual-MiniLM-L12-v2/tree/e8f8c211226b894fcb81acc59f3b34ba3efd5f42) 下载指定版本的 384 维文本检索模型。下载量约 0.50 GB，需能访问 Hugging Face。使用该检索模型无需本机 GPU。脚本只下载项目需要的文件。

```powershell
.\.venv\Scripts\python.exe -B -X utf8 -m scripts.prepare_embedding_model `
  --revision e8f8c211226b894fcb81acc59f3b34ba3efd5f42 `
  --dest .agentguard-models/paraphrase-multilingual-MiniLM-L12-v2
```

此步骤不会调用 DeepSeek。成功时退出码为 0，并显示 `resource_id=minilm-multilingual-v1`、版本号、文件数、字节数和 `model-manifest.json` 位置。该版本共 11 个文件、499,557,407 字节。请保留命令中的版本号并下载全部所需文件。

下载完成后，在同一目录运行以下命令，核对每个文件的大小及 SHA-256 校验值。

```powershell
.\.venv\Scripts\python.exe -B -X utf8 -c "from agentguard.core.embedding_provider import verify_resource; m=verify_resource('.agentguard-models/paraphrase-multilingual-MiniLM-L12-v2'); print('EMBEDDING_OK', m['revision'], m['verified_bytes'])"
```

确认输出包含 `EMBEDDING_OK`、所选版本号和 `499557407` 后再继续。下载中断时，恢复网络连接后用相同的版本号和目录重新执行准备命令。若仍缺文件，请记录报错中的文件名，不要改动清单。记忆测试期间只读取本机模型文件，不会临时下载。

下一节的 `--pull-postgres` 会按指定校验值下载数据库镜像，无需另行安装 Windows PostgreSQL 服务。提交包不含这些安装包和检索模型文件。

#### 初始化并登记专用 PG

先运行 `plan` 查看将使用的资源，再运行 `init` 初始化。默认端口为 55433。使用 `--port auto` 可自动选择一个仅供本机使用的空闲端口，避免与已安装的数据库冲突。

```powershell
.\tools\prepare_components.cmd plan --port auto
.\tools\prepare_components.cmd init --embedding .agentguard-models/paraphrase-multilingual-MiniLM-L12-v2 --port auto --pull-postgres
```

`--pull-postgres` 下载指定版本的 `pgvector/pgvector` 镜像并核对镜像 ID。请先查看计划，确认后输入 `YES` 同意下载和创建资源。该命令不会调用 DeepSeek。镜像下载失败时，先检查能否访问 Docker Hub，此时还没有创建数据库容器。

工具会为本次操作新建一个带所有者标签的容器、一个数据卷和一个网络。容器仅绑定 `127.0.0.1`，限制为 512 MiB 内存、1 个 CPU、128 个进程，并要求本机至少有 4 GiB 可用内存。网络配置会避开已有 Docker 子网和本机 IPv4 路由。工具创建独立数据库 `agentguard_codex_test`、非超级用户 `agcodex` 及 pgvector 扩展，不连接已有业务数据库。

成功时退出码为 0，`status=READY`。`database_identity_verified`、`application_role_restricted`、`embedding_verified`、`vector_probe` 四项都应为 `true`。工具会自动保存数据库端口和容器 ID。以下文件仅保存在本机。

| 文件 | 用途 |
|---|---|
| `.agentguard-private/local-components.json` | 模型、数据库及加密凭据的位置 |
| `.agentguard-private/pg/resource-manifest.json` | 容器 ID、网络 ID、端口、资源限制和所有者信息 |
| `.agentguard-private/pg/password.dpapi` | 由当前 Windows 用户加密保存的数据库密码 |
| `.agentguard-private/pg/preparation-result.json` | 初始化结果和诊断信息 |
| `.agentguard-private/pg/preparation-failed.json` | 首次失败原因及本次临时资源是否已清理 |

`pg` 目录只允许当前用户访问。初始化使用的临时明文文件在结束时删除。密码不会出现在命令行、网页或公开 JSON 中。不要打包或分享 `.agentguard-private`。更换电脑或 Windows 账户后，请重新初始化。

工具不会覆盖已有配置。若端口冲突，可用 `--port auto`。初始化失败时请保留原记录，先查看失败原因。如果记录确认本次资源已清理，可指定新的私有子目录再次准备。

```powershell
.\tools\prepare_components.cmd init --private .agentguard-private\local2 --embedding .agentguard-models/paraphrase-multilingual-MiniLM-L12-v2 --port auto --pull-postgres
```

使用自定义目录时，后续 `check`、`start` 和 `stop` 命令都要加同一个 `--private` 参数。如需指定组件配置，先关闭原工作台，在工程根目录运行以下开发者命令。

```powershell
.\.venv\Scripts\python.exe -B -X utf8 -m judge_ui --enable-chat --open-browser --components-config .agentguard-private\local2\local-components.json
```

若无法确认资源是否已清理，请根据失败记录核对资源名称和所有者，仅处理本次操作创建的资源。

#### 复查、启动与停止

重启电脑后先打开 Docker Desktop，再用 `start` 启动专用数据库。用 `check` 核对容器、网络、数据卷、数据库身份、角色和检索模型。`--probe` 会额外创建临时向量表，检查结束后删除。测试完成后才运行 `stop`，该命令会保留数据卷。

```powershell
.\tools\prepare_components.cmd start
.\tools\prepare_components.cmd check --probe
.\tools\prepare_components.cmd stop
```

`stop` 只停止本机登记且 ID 相符的容器。`start` 不会创建替代容器。数据库没有运行、资源配置与登记信息不符或 Windows 无法解密密码时，程序会报错。文件名以 `operation` 开头的操作记录保存在 `pg` 目录。

这些命令面向开发者。请勿把数据库工具的参数直接传给根目录的工作台启动脚本。

请在工程根目录运行上方命令。组件配置中的相对路径以配置文件所在目录为准。移动工程后需重建 `.venv`，检查 `embedding_directory` 是否仍指向可用目录，再重启服务。换机后重新初始化本机资源。

若工作台无法访问 Docker，但同一账户在 PowerShell 中运行 `docker version` 正常，请先关闭旧服务，再从该 PowerShell 窗口重新启动。网页只显示准备要求，任务实际运行时仍会核对身份和权限。

### 有限执行环境准备

该环境使用 Windows 上 Docker Desktop 的 Linux 引擎和固定的 `sdk-finite-copy` 配置，只支持预先指定的命令和文件范围。程序先在 PATH 中查找 Docker 命令，再尝试默认安装路径。网页不会自动构建、下载镜像或安装组件。

**交付包不含 `deploy-images`。** 早期受限执行实验依赖两个专用镜像，当前没有公共下载地址。若没有这两个原始镜像，请跳过本节。初始化记忆组件无需这两个镜像。若已获得可信来源提供的原始镜像，请先核对归档校验值并导入，再按下列 ID 确认内容一致。

```text
exec: sha256:9869507e87baaf65d1c14e68fd4d75519ab423242b1a42371985e879a6e47ec4
helper: sha256:971d456502b35cf9355efb65b19712033edea89e009cbaf4e343fbac594d978f
```

运行以下命令检查本机镜像 ID。

```powershell
docker image inspect --format '{{.Id}}' sha256:9869507e87baaf65d1c14e68fd4d75519ab423242b1a42371985e879a6e47ec4
docker image inspect --format '{{.Id}}' sha256:971d456502b35cf9355efb65b19712033edea89e009cbaf4e343fbac594d978f
```

每条输出应与对应命令中的 ID 完全相同。仅凭同名标签无法确认内容一致。每次运行时，程序会为当前案例创建并清理隔离资源，限制内存、进程数、命令、文件和网络访问。若 Docker 未打开、镜像缺失、网络冲突或资源不足，请按具体报错处理，不要更换镜像版本或绕过限制。此项实验无需单独初始化数据库。

## 项目助手的可选环境

根目录的一键启动提供普通对话和实时防护对比。使用项目读写、项目测试、浏览器、MCP 或连接器时，请先关闭旧服务，再在工程根目录运行以下命令。高级功能需要相应的组件和授权。发送模型请求可能产生费用。

```powershell
.\.venv\Scripts\python.exe -B -X utf8 -m judge_ui --enable-chat --open-browser
```

项目读写使用 Python 标准库，安全审核需要配置 DeepSeek API。请按需要选择下列组件。

- **项目测试**　使用 Docker Desktop 的 Linux 容器引擎或本机 Linux Docker 服务。请自行准备包含 Python 和相关测试依赖的镜像。程序不会自动下载镜像。运行前请确保至少有 4 GiB 可用内存。测试容器默认使用 512 MiB 内存、8 个进程和 1 个 CPU。项目快照最多 1,000 个文件，共 16 MiB，每个文件最多 64 KiB。
- **Word 和 PDF 文本读取**　DOCX 文本解析使用标准库。读取 PDF 时，在当前工作台使用的 Python 环境中运行 `.\.venv\Scripts\python.exe -m pip install -r requirements-chat-documents.txt` 安装 pypdf。解析在独立进程中执行，需要 4 GiB 可用内存。该入口不识别图片中的文字。
- **办公材料读取与报告生成**　需要 `requirements-agent-office.txt` 中的依赖、指定的 Docker 镜像及开源中文字体。建议另留 5 GiB 磁盘空间，运行前保留至少 4 GiB 可用内存。详见[办公组件准备步骤](COMPONENT_SETUP.md#办公材料与文件生成)和[AI 对话操作](CHAT_GUIDE.md#网页与办公文档)。
- **图片**　按第 2 节说明安装 `requirements-chat-images.txt` 中的依赖，安装后重启服务。
- **本地连接器**　使用 `requirements-connector.txt` 中的依赖。在 Windows 上，账号和设备信息由当前用户通过系统数据保护接口（DPAPI）加密。请使用原账户运行，不要复制其他 Windows 用户的密文。

开发者入口将项目授权、备份、快照和检查点保存在 `%LOCALAPPDATA%\AgentGuard\project-state\<输出目录摘要>\` 下。可用 `--project-state-root` 指定独立私有目录。聊天记录保存在 `--output` 指定目录下的 `chats/` 中，默认为 `.agentguard-tmp/ui/chats/`。根目录的一键启动默认使用 `artifacts/offline-state/`，聊天记录保存在其中的 `local-runs/chats/`。迁移前请分别备份，不要将私有数据放入允许模型编辑的项目或交付包。

在聊天页面的“项目测试”中填写本机镜像和项目内测试目录。确认后按程序实际退出码查看结果。若 Docker 未启动、镜像缺失、资源不足或无法确认临时资源已清理，程序会保留失败记录，不会改为直接在本机运行命令。

**远程连接（可选）**　网页服务可通过 `--remote-certificate <cert.pem> --remote-key <key.pem> --remote-host <绑定地址> --remote-port <端口>` 启用加密的 WSS 连接。未提供这些参数时不会启动连接器。完整命令与本机授权步骤见[连接器指南](REMOTE_CONNECTOR_GUIDE.md)。默认网页仅限本机访问。若需从其他电脑访问，请按[可选 HTTPS 网络访问](REMOTE_WEB_GUIDE.md)配置证书、固定端口、访问地址和单用户登录，并自行准备域名、防火墙及反向代理。
