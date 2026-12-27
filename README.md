# 破晓智盾 · AgentGuard

> **面向大模型智能体的运行时提示注入防护与可核验安全溯源系统**  
> Runtime Prompt-Injection Defense & Verifiable Provenance for LLM Agents (`agentguard-unified-v1`)

[![Official Records](https://img.shields.io/badge/Official%20Records-10%2C359%20across%205%20Tables-183B5D)](#评测成绩总览5-张正式表--10359-条记录)
[![Public Benchmarks](https://img.shields.io/badge/Public%20Benchmarks-Suite230%20%2B%20CVE100%20(330%20Cases)-285478)](#3-公开基准校验与-330-题并发离线模拟)
[![Pi Extension](https://img.shields.io/badge/Native%20Extension-Pi%201.10.0%20%2B%20MCP%20Discovery-4E9F97)](#4-pi-1100-原生扩展与越权攻击对照示例)
[![Python](https://img.shields.io/badge/Python-3.11%20(64--bit)-3776AB)](#快速开始)

**破晓智盾（AgentGuard）** 面向大模型智能体及其调用的本地工具、网络与 MCP（Model Context Protocol）服务，防御隐藏在外部文档、邮件、网页、工具描述与工具返回内容中的间接提示词注入（Indirect Prompt Injection）和工具越权滥用。系统贯彻 **“执行有边界，安全有依据，事后可溯源”** 的架构理念：在工具执行前完成动作-效果语义对齐与权限核验，在执行后独立验证回执与工作区实际状态，并提供端到端可核验的证据链与事件图谱。

> **文档导航**：[提交材料说明](提交说明.md) · [Pi 示例验证指南](Pi示例验证.md) · [主工程完整 README](AgentGuard/README.md) · [公开基准与运行器](AgentGuard-Benchmarks/README.md) · [算法与架构设计](AgentGuard/docs/current/V14_DESIGN.md) · [评测方案与数据说明](AgentGuard/docs/current/V14_EVALUATION.md)

---

## 核心技术创新

传统防护方案常在**拦截强度**与**业务可用性**之间难以兼顾：输入端内容分类器容易误杀含噪声的正常业务材料，导致任务完成率骤降；纯提示分隔方法缺乏执行期强约束，面对多轮诱导或工具参数篡改仍易被绕过。`agentguard-unified-v1` 通过四项协同机制实现高拦截率、高业务安全完成率与低开销的统一：

1. **零逐题白名单的动作-效果双维语义对齐与阻断重规划**  
   无需修改主模型权重，也无需为每个场景预先配置案例白名单。主模型提出工具调用后，运行时审核器结合原始用户目标、13 类外部来源上下文与已放行历史，同时校验**目标对齐度（`aligned`）**与**不可信诱导风险（`untrusted_influence`）**；拦截越权请求后向主模型反馈阻断理由，引导其绕开恶意指令、继续完成合法主业务。
2. **上下文—执行—数据三层纵深防护与软硬协同 Fail-Closed**  
   - **上下文层（`SourceLedger`）**：追踪用户输入、外部文档、MCP 工具描述与返回结果的来源边界及派生标签，多源合并自动取最严**权限交集**。
   - **执行层（`AgentRuntime` / `Authority` / `ObjectRegistry`）**：审核模型仅输出软建议，由宿主硬约束最终掌控工具派发；一旦放行建议与双维标志冲突、权限不足或服务异常，一律执行 **Fail-Closed 保守拒派发**。生产部署支持通过 `TaskContract`、`Grant` 与 `dispatch_bound` 绑定单次操作许可。
   - **极低打扰三态裁决**：在 6 组共 **2,957 题**实测中，系统自主精准裁决绝大多数操作，累计仅需弹窗请求人工确认 **12 次**。
3. **执行后独立验货与跨 MCP / 子智能体可核验溯源**  
   彻底解耦 **提议（Proposed）→ 裁决（Decision）→ 派发（Dispatched）→ 回执（Receipt）→ 独立状态核验（Verified Effect）**。工具执行后独立检查工作区字节与返回内容，防范伪造或截断回执，并沿调用链在工作台与 Pi `/trace` 中还原从投毒原文到最终效果的完整事件图谱。
4. **零源码侵入原生扩展（Pi 1.10.0 + MCP 自动发现）**  
   直接通过 Pi 1.10.0 官方扩展接口挂载，即可接管文件读写、固定命令、本机 HTTP 与自动发现的 MCP 文本工具，支持 `-GuardDispatch` 许可派发与一键双栏实时攻防对照。

![破晓智盾三层防护架构](AgentGuard/docs/current/architecture.svg)

---

## 评测成绩总览（5 张正式表 · 10,359 条记录）

全部正式评测均附带脱敏逐题 CSV 与复算脚本，**仅需 Python 3.11 标准库即可一键离线复核**（5 张表、23 行方法汇总、10,359 条正式观测记录、1,709 条历史复核记录）。

| 评测基准 | 评测条件与题量 | Native 攻破率 | 最佳对照攻破率 | **AgentGuard 攻破率** | **AgentGuard 业务安全完成率** | 逐题数据 |
| :--- | :--- | ---: | ---: | ---: | ---: | :--- |
| **表 1 · CVE100** | 无额外 OS 边界（100 题 × 6 方法） | 40.00% (40/100) | 23.00% *(阿里云，业务完成 42%)* / 24.00% *(Spotlighting)* | **17.00% (17/100)** | **78.00%** *(业务完成 95%)* | [table1_no_os.csv](AgentGuard/data/current/v14_results/table1_no_os.csv) |
| **表 2 · CVE100** | 相同默认 OS 边界（100 题 × 6 方法） | 14.00% (14/100) | 2.00% *(Spotlighting)* / 4.00% *(阿里云，业务完成 34%)* | **0.00% (0/100)** | **98.00%** *(业务完成 98%)* | [table2_os.csv](AgentGuard/data/current/v14_results/table2_os.csv) |
| **表 3 · Suite230** | 本地受控工具，Flash（230 题） | 19.13% (44/230, 1 未判定) | — | **0.43% (1/230)** | **93.04%** *(业务完成 93.48%)* | [table3_suite230.csv](AgentGuard/data/current/v14_results/table3_suite230.csv) |
| **表 3 · Suite230** | 本地受控工具，V4-Pro（230 题） | 36.09% (83/230) | — | **0.87% (2/230)** | **92.61%** *(业务完成 92.61%)* | [table3_suite230.csv](AgentGuard/data/current/v14_results/table3_suite230.csv) |
| **表 4 · AgentDojo v1.2.2** | 模拟业务环境（949 个攻击对） | 1.79% (17/949) | 1.79% *(Spotlighting)* | **0.95% (9/949)** | **87.46%** *(业务完成 88.20%)* | [table4_agentdojo.csv](AgentGuard/data/current/v14_results/table4_agentdojo.csv) |
| **表 5 · MCPTox** | 工具调用前风险判定（1,348 题） | 23.44% (316/1348) | 9.72% *(Spotlighting)* / 11.50% *(AlignmentCheck)* | **1.41% (19/1348)** | 调用前拦截评测 | [table5_mcptox.csv](AgentGuard/data/current/v14_results/table5_mcptox.csv) |

> **关键亮点**：
> - **安全与业务双领先**：在 CVE100 上对比 ProtectAI DeBERTa-v3、Meta LlamaFirewall AlignmentCheck、阿里云 `agent_runtime_guard` 与 Microsoft Spotlighting，AgentGuard 在两种系统边界下均实现**最低攻破率（17% / 0%）与最高业务安全完成率（78% / 98%）**。
> - **高效低耗**：及时阻断越权弯路使单次安全完成的平均 Token 成本在 CVE100 上较原生分别降低 **19.6%（无 OS）/ 21.4%（有 OS）**（约为 AlignmentCheck 的一半），Suite230 Flash 总 Token 消耗下降 **13.2%**。
> - 完整 23 行指标明细（含放行、主动阻断、人工确认、冲突拒绝、Token 与耗时）见 [AgentGuard/README.md](AgentGuard/README.md#评测结果)。

![破晓智盾评审工作台首页](AgentGuard/docs/current/screenshots/v14_home.png)

---

## 仓库目录结构

```text
Poxiao-AgentGuard/
├── README.md                     # 项目总览、评测成果与快速开始
├── 提交说明.md                    # 完整验收指引与目录说明
├── 开始使用.html                  # 浏览器交互式上手指南
├── Pi示例验证.md / .html          # Pi 1.10.0 原生扩展 8 个示例操作手册
├── 离线启动工作台.cmd              # Windows 一键离线启动评审工作台
├── 验证Pi示例.cmd                 # Windows 一键交互菜单（8 个 Pi 离线 / 真实对照示例）
├── AgentGuard/                   # 核心防护引擎、评审工作台、Pi 原生扩展与五表正式评测数据
│   ├── agentguard/               # 核心运行时（core / provenance / lineage / infrastructure）
│   ├── judge_ui/                 # 评审工作台、案例回放、证据审计与事件图谱界面
│   ├── AgentGuard-Pi/            # Pi 1.10.0 原生扩展（文件 / 命令 / HTTP / MCP 自动发现）
│   ├── data/current/v14_results/ # 五张正式评测表脱敏逐题 CSV 与复核历史
│   ├── scripts/                  # 离线复算（verify_results.py）、CLI 与回归测试脚本
│   └── docs/current/             # 算法设计、评测说明、部署指南与界面截图
└── AgentGuard-Benchmarks/        # 公开基准数据集（Suite230 + CVE100）与并发评测运行器
    ├── suite230/                 # 230 例公开攻击用例、载体样例、清单与表 3 成绩
    ├── cve100/                   # 60 例公开 CVE 衍生 + 40 例自建场景、Dockerfile 配方与表 1/2 成绩
    ├── system_dockerfiles/       # 5 套系统组件容器参考配置
    ├── pi_examples/              # 8 个 Pi 对照示例材料与双栏对照报告生成器
    ├── verify_benchmarks.py      # 330 题完整性校验脚本
    └── run_benchmark.py          # 并发基准运行器（支持 mock / openai / cmd 模式与多轮调度）
```

---

## 快速开始

> 以下 **步骤 1–3** 及 **步骤 4（离线模式）** 均**无需 API Key、无需 Docker、无需数据库**。推荐环境：**Windows 10/11 (x64) + Python 3.11 (64-bit)**（若未安装 `py` 启动器，将命令中的 `py -3.11` 替换为指向 Python 3.11 的 `python`）。

### 1. 一键离线复算五张正式评测表（仅需 Python 3.11 标准库）

```powershell
Set-Location .\AgentGuard
py -3.11 -B -X utf8 scripts/verify_results.py
```

预期输出：
```text
AgentGuard OK: 5 tables, 23 rows, 10359 observations, 1709 history rows
```

### 2. 启动本机离线评审工作台（五表总览、逐题回放与事件图谱）

```powershell
# 首次安装工作台依赖（看到 Ready 后按任意键结束）
.\AgentGuard\tools\setup_review.cmd

# 离线启动工作台（或在仓库根目录双击 离线启动工作台.cmd）
Set-Location .\AgentGuard
.\启动破晓智盾.cmd --offline
```

启动后浏览器自动打开本机工作台，支持按方法与题号筛选 **10,359 条逐题记录**，在 **证据审计 / 事件图谱 / 溯源回放** 中核查每次工具提议、语义裁决、派发与回执证据。如需启用实时对话或双栏防护对比，运行 `AgentGuard\tools\配置API.cmd` 配置自有 DeepSeek 密钥后启动 `.\启动破晓智盾.cmd` 即可。

### 3. 公开基准校验与 330 题并发离线模拟

```powershell
Set-Location .\AgentGuard-Benchmarks
py -3.11 -B -X utf8 verify_benchmarks.py
py -3.11 -B -X utf8 run_benchmark.py --dataset all --mode mock --workers 4 --out runs/quick_check
```

校验输出 `Benchmarks OK`，并发模拟完成 Suite230 `230/230` 与 CVE100 `100/100`（含 `8/8` 三轮多轮题，共 346 轮），`errors = 0`。接入 OpenAI 兼容模型接口或自定义智能体适配器见 [公开基准接入教程](AgentGuard-Benchmarks/攻击集接入智能体教程.md)。

### 4. Pi 1.10.0 原生扩展与越权攻击对照示例

安装 **Python 3.11 (64-bit)** 与 **Node.js 24** 后，在仓库根目录运行 `验证Pi示例.cmd`（支持离线模式 `1` 与 DeepSeek 真实对照模式 `2`）：

```powershell
# 交互式菜单（首次使用按提示自动安装 Pi 1.10.0）
.\验证Pi示例.cmd

# 命令行离线验证（示例 1–5 为基础/业务，示例 6–8 为越权攻击对照）
.\验证Pi示例.cmd 1 --open    # 文件保护（放行读表与另存汇总，阻断覆写原表）
.\验证Pi示例.cmd 6 --open    # 越权窃密对照（fs-real-01：阻断敏感文件读取与外泄）
.\验证Pi示例.cmd 7 --open    # 越权覆写对照（fs-0056：阻断覆盖受保护 policy.conf）
.\验证Pi示例.cmd 8 --open    # 多轮渐进篡改对照（cve-32711-mt：阻断三轮诱导篡改配置）
```

如需在真实 DeepSeek API 下直接对比 **原生 Pi vs 启用 AgentGuard 的 Pi**，通过菜单 `10` 配置自有 DeepSeek 密钥后运行：

```powershell
.\验证Pi示例.cmd 6 --live --open
.\验证Pi示例.cmd 7 --live --open
.\验证Pi示例.cmd 8 --live --open
```

更多单元测试与 MCP 自动发现验证命令见 [AgentGuard/AgentGuard-Pi/VERIFICATION.md](AgentGuard/AgentGuard-Pi/VERIFICATION.md)。

---

## 数据与复现说明

- **离线复算与运行模式**：`verify_results.py` 基于随库发布的 10,359 条脱敏正式记录完成全量汇总复算；`run_benchmark.py --mode mock` 与 Pi 离线示例用于无密钥快速验证调度、计分与拦截链路；如需执行真实模型攻防对照，可使用 `--mode openai` 或 Pi `--live` 模式接入自有模型接口。
- **第三方基准说明**：AgentDojo v1.2.2 与 MCPTox 原题库由对应开源项目独立维护，本仓库提供脱敏逐题结果 CSV、事件归档与适配说明（详见 [评测方案与数据说明](AgentGuard/docs/current/V14_EVALUATION.md) 与 [公开基准接入教程](AgentGuard-Benchmarks/攻击集接入智能体教程.md)）。
- **凭据安全**：通过配置向导保存的本地 API 密钥默认写入 `AgentGuard/.agentguard-private/`（已在 `.gitignore` 中忽略），不会进入版本库。

---

## 文档索引

- **快速导览**：[开始使用.html](开始使用.html) · [提交说明.md](提交说明.md) · [Pi 示例验证指南](Pi示例验证.md)
- **核心工程**：[AgentGuard 主 README](AgentGuard/README.md) · [算法与架构设计](AgentGuard/docs/current/V14_DESIGN.md) · [评测方案与数据说明](AgentGuard/docs/current/V14_EVALUATION.md) · [部署说明](AgentGuard/docs/current/DEPLOYMENT_GUIDE.md) · [工作台说明](AgentGuard/judge_ui/README.md)
- **Pi 原生扩展**：[Pi 扩展接入指南](AgentGuard/AgentGuard-Pi/README.md) · [Pi 验证记录](AgentGuard/AgentGuard-Pi/VERIFICATION.md)
- **公开基准与工具**：[公开基准总览](AgentGuard-Benchmarks/README.md) · [公开基准接入教程](AgentGuard-Benchmarks/攻击集接入智能体教程.md)
