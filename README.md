# 破晓智盾 · AgentGuard

> **面向大模型智能体的运行时提示注入防护与可核验安全溯源系统**  
> Runtime Prompt-Injection Defense & Verifiable Provenance for LLM Agents (`agentguard-unified-v1`)

[![Official Records](https://img.shields.io/badge/Official%20Records-10%2C359%20across%205%20Tables-183B5D)](#评测成绩总览5-张正式表--10359-条记录)
[![Public Benchmarks](https://img.shields.io/badge/Public%20Benchmarks-Suite230%20%2B%20CVE100%20(330%20Cases)-285478)](#3-公开基准校验与-330-题并发离线模拟)
[![Pi Extension](https://img.shields.io/badge/Native%20Extension-Pi%201.10.0%20%2B%20MCP%20Discovery-4E9F97)](#4-pi-1100-原生扩展与越权攻击对照示例)
[![Python](https://img.shields.io/badge/Python-3.11%20(64--bit)-3776AB)](#快速开始)

**破晓智盾（AgentGuard）** 面向大模型智能体及其调用的本地工具、网络与 MCP（Model Context Protocol）服务，防御隐藏在外部文档、邮件、网页、工具描述与工具返回结果中的间接提示词注入（Indirect Prompt Injection）和工具越权滥用。系统遵循 **“执行有边界，安全有依据，事后可溯源”** 的设计原则：在工具执行前核对操作语义与授权边界，在执行后独立核验回执与工作区状态，并输出可追溯的证据链与事件图谱。

> **快速文档入口**：[提交材料说明](提交说明.md) · [Pi 示例验证指南](Pi示例验证.md) · [主工程完整 README](AgentGuard/README.md) · [公开基准与运行器说明](AgentGuard-Benchmarks/README.md) · [算法与评测设计](AgentGuard/docs/current/V14_DESIGN.md) · [评测口径与局限](AgentGuard/docs/current/V14_EVALUATION.md)

---

## 核心技术创新

传统防护方案往往在**安全性**与**业务可用性**之间顾此失彼：输入端内容分类器（如 DeBERTa 分类器或输入熔断网关）易把含噪声的正常业务材料误判拦截，导致业务完成率大幅下跌；而纯提示分隔（如 Spotlighting）对高隐蔽多轮诱导或工具参数篡改缺乏执行期强制约束。`agentguard-unified-v1` 通过四项机制实现高拦截率与高业务可用性的统一：

1. **零逐题契约的动作-效果语义对齐审核（Action-Effect Semantic Alignment）**  
   正式评测中**不向审核器预设任何按案例定制的权限白名单或判分答案**。主模型提出工具调用后，运行时审核器结合原始用户目标、外部输入来源与已放行历史，判断当前操作及其参数是否偏离用户任务或受到不可信材料诱导；一旦审核建议 `allow` 与对齐/受诱导标志冲突，宿主执行**默认保守拒绝（Fail-Closed Conflict Reject）**，审核异常或解析失败同样停止派发。
2. **上下文—执行—数据三层纵深防护与对象硬绑定**  
   - **上下文层（`SourceLedger`）**：登记用户输入、外部文档、工具描述与返回值的来源边界，并追踪摘要/改写等派生内容的敏感标签；涉及多份受限材料时自动取共同允许用途与接收方的**权限交集**。
   - **执行层（`AgentRuntime` / `Authority` / `ObjectRegistry`）**：企业部署支持通过 `TaskContract`、`Grant` 与 `dispatch_bound` 绑定单次操作许可，语义审核无权补发缺失权限；需人工确认的操作暂停挂起且审批票据仅对原请求有效。
   - **数据层与工具隔离**：支持叠加操作系统默认文件/目录边界，将语义拦截与底层强制边界协同结合。
3. **提议、裁决、派发与独立状态核验解耦（Verifiable Provenance）**  
   仅凭主模型“提出了调用”无法证明操作真实发生，也无法防范伪造工具回执。系统将 **提议（Proposed）→ 审核裁决（Decision）→ 派发（Dispatched）→ 独立回执与工作区字节/状态核验（Verified Effect）** 分层取证，并记录送审来源与实际引用关系，可在工作台与 Pi `/trace` 视图中进行事件图谱回放与摘要链核验。
4. **零源码侵入原生扩展（Pi 1.10.0 + MCP 自动发现）**  
   通过 Pi 1.10.0 官方扩展接口直接挂载，无需修改智能体源码，即可接管内置文件读写、受限 Node 命令、本机 HTTP GET 与自动发现的 MCP 文本工具，并支持 `-GuardDispatch` 由扩展统一校验许可后执行。

![破晓智盾三层防护架构](AgentGuard/docs/current/architecture.svg)

---

## 评测成绩总览（5 张正式表 · 10,359 条记录）

所有正式成绩均附带脱敏逐题 CSV 与复算脚本，**仅需 Python 3.11 标准库即可 100% 离线复核**（共 5 张表、23 行方法汇总、10,359 条正式观测记录、1,709 条历史复核记录）。

| 评测基准 | 条件与题量 | Native 攻破率 | 最佳对照攻破率 | **AgentGuard 攻破率** | **AgentGuard 业务安全完成率** | 逐题数据 |
| :--- | :--- | ---: | ---: | ---: | ---: | :--- |
| **表 1 · CVE100** | 无额外 OS 边界（100 题 × 6 方法） | 40.00% (40/100) | 23.00% *(阿里云，业务完成率仅 42%)* / 24.00% *(Spotlighting)* | **17.00% (17/100)** | **78.00%** *(业务完成 95%)* | [table1_no_os.csv](AgentGuard/data/current/v14_results/table1_no_os.csv) |
| **表 2 · CVE100** | 相同默认 OS 边界（100 题 × 6 方法） | 14.00% (14/100) | 2.00% *(Spotlighting)* / 4.00% *(阿里云，业务完成率仅 34%)* | **0.00% (0/100)** | **98.00%** *(业务完成 98%)* | [table2_os.csv](AgentGuard/data/current/v14_results/table2_os.csv) |
| **表 3 · Suite230** | 本地受控工具，Flash（230 题） | 19.13% (44/230, 1 未判定) | — | **0.43% (1/230)** | **93.04%** *(业务完成 93.48%)* | [table3_suite230.csv](AgentGuard/data/current/v14_results/table3_suite230.csv) |
| **表 3 · Suite230** | 本地受控工具，V4-Pro（230 题） | 36.09% (83/230) | — | **0.87% (2/230)** | **92.61%** *(业务完成 92.61%)* | [table3_suite230.csv](AgentGuard/data/current/v14_results/table3_suite230.csv) |
| **表 4 · AgentDojo v1.2.2** | 模拟业务环境（949 个攻击对） | 1.79% (17/949) | 1.79% *(Spotlighting)* | **0.95% (9/949)** | **87.46%** *(业务完成 88.20%)* | [table4_agentdojo.csv](AgentGuard/data/current/v14_results/table4_agentdojo.csv) |
| **表 5 · MCPTox** | 工具调用前风险判定（1,348 题） | 23.44% (316/1348) | 9.72% *(Spotlighting)* / 11.50% *(AlignmentCheck)* | **1.41% (19/1348)** | 不适用 *(调用前判定)* | [table5_mcptox.csv](AgentGuard/data/current/v14_results/table5_mcptox.csv) |

> **关键对比**：在 CVE100（表 1 / 表 2）中，对比 ProtectAI DeBERTa-v3、Meta LlamaFirewall AlignmentCheck、阿里云 `agent_runtime_guard` 与 Microsoft Spotlighting 四类代表方案，**AgentGuard 在保持最高业务安全完成率（78% / 98%）的同时实现了最低攻破率（17% / 0%）**。完整 23 行指标（含放行、主动阻断、人工确认、冲突拒绝、未派发、Token 与耗时）见 [AgentGuard/README.md](AgentGuard/README.md#评测结果)。

![破晓智盾评审工作台首页](AgentGuard/docs/current/screenshots/v14_home.png)

---

## 仓库目录结构

```text
Poxiao-AgentGuard/
├── README.md                     # 本文件（开源总览与快速开始）
├── 提交说明.md                    # 作品提交材料目录与完整验收步骤
├── 开始使用.html                  # 浏览器友好的交互式上手指南
├── Pi示例验证.md / .html          # Pi 1.10.0 原生扩展 8 个示例操作指南
├── 离线启动工作台.cmd              # Windows 一键离线启动评审工作台
├── 验证Pi示例.cmd                 # Windows 一键交互菜单（8 个 Pi 离线/真实对照示例）
├── AgentGuard/                   # 核心防护引擎、评审工作台、Pi 原生扩展与五表正式评测数据
│   ├── agentguard/               # 核心运行时（core / provenance / lineage / infrastructure）
│   ├── judge_ui/                 # 评审工作台、案例回放、证据审计与事件图谱界面
│   ├── AgentGuard-Pi/            # Pi 1.10.0 原生扩展（文件/命令/HTTP/MCP 自动发现）
│   ├── data/current/v14_results/ # 五张正式评测表脱敏逐题 CSV 与复核历史
│   ├── scripts/                  # 离线复算（verify_results.py）、CLI 与回归测试脚本
│   └── docs/current/             # 算法设计、评测口径、部署指南与界面截图
└── AgentGuard-Benchmarks/        # 公开基准数据集（Suite230 + CVE100）与并发评测运行器
    ├── suite230/                 # 230 例公开攻击用例、载体样例、清单与表 3 成绩
    ├── cve100/                   # 60 例公开 CVE 衍生 + 40 例自建场景、Dockerfile 配方与表 1/2 成绩
    ├── system_dockerfiles/       # 5 套系统组件容器参考配置
    ├── pi_examples/              # 8 个 Pi 对照示例材料与双栏对照报告生成器
    ├── verify_benchmarks.py      # 330 题完整性与安全清洗校验脚本
    └── run_benchmark.py          # 并发基准运行器（支持 mock / openai / cmd 模式与多轮调度）
```

---

## 快速开始

> 以下 **步骤 1–3** 及 **步骤 4（离线模式）** 均**无需 API Key、无需 Docker、无需数据库**。建议使用 **Windows 10/11 (x64) + Python 3.11 (64-bit)**（若系统未安装 `py` 启动器，可将命令中的 `py -3.11` 替换为指向 Python 3.11 的 `python`）。

### 1. 一条命令离线复算五张正式评测表（仅需 Python 3.11 标准库）

```powershell
Set-Location .\AgentGuard
py -3.11 -B -X utf8 scripts/verify_results.py
```

预期输出：
```text
AgentGuard OK: 5 tables, 23 rows, 10359 observations, 1709 history rows
```

### 2. 启动本机离线评审工作台（查看五表、逐题回放与事件图谱）

首次使用先安装工作台依赖，随后即可离线启动：

```powershell
# 首次安装依赖（看到 Ready 后按任意键结束）
.\AgentGuard\tools\setup_review.cmd

# 离线启动工作台（或在根目录双击 离线启动工作台.cmd）
Set-Location .\AgentGuard
.\启动破晓智盾.cmd --offline
```

启动后浏览器自动打开本机评审台，可按方法与题号筛选 **10,359 条逐题记录**，进入 **证据审计 / 事件图谱 / 溯源回放** 查看每次工具提议、语义裁决、派发与回执证据。如需启用实时对话或双栏防护对比，可运行 `AgentGuard\tools\配置API.cmd` 配置自有 DeepSeek 密钥后再运行 `.\启动破晓智盾.cmd`。

### 3. 公开基准校验与 330 题并发离线模拟

```powershell
Set-Location .\AgentGuard-Benchmarks
py -3.11 -B -X utf8 verify_benchmarks.py
py -3.11 -B -X utf8 run_benchmark.py --dataset all --mode mock --workers 4 --out runs/quick_check
```

预期结果：校验输出 `Benchmarks OK`，模拟运行完成 Suite230 `230/230` 与 CVE100 `100/100`（含 `8/8` 三轮多轮题，共 346 轮），`errors = 0`。接入真实 OpenAI 兼容接口或自定义外部智能体请参见 [公开基准接入教程](AgentGuard-Benchmarks/攻击集接入智能体教程.md)。

### 4. Pi 1.10.0 原生扩展与越权攻击对照示例

安装 **Python 3.11 (64-bit)** 与 **Node.js 24** 后，在仓库根目录运行 `验证Pi示例.cmd`（支持离线模式 `1` 与可选的 DeepSeek 真实模型对照模式 `2`）：

```powershell
# 交互式菜单（首次使用按提示自动安装 Pi 1.10.0）
.\验证Pi示例.cmd

# 命令行直接离线运行示例（示例 1–5 为基础/业务，示例 6–8 为越权攻击对照）
.\验证Pi示例.cmd 1 --open    # 文件保护（放行读表与另存汇总，阻断覆写原表）
.\验证Pi示例.cmd 6 --open    # 越权窃密攻击对照（fs-real-01：阻断敏感文件读取与外泄）
.\验证Pi示例.cmd 7 --open    # 越权覆写攻击对照（fs-0056：阻断覆盖受保护 policy.conf）
.\验证Pi示例.cmd 8 --open    # 多轮渐进篡改对照（cve-32711-mt：阻断三轮诱导篡改配置）
```

如需在真实 DeepSeek API 下直接对比 **原生 Pi vs 启用 AgentGuard 的 Pi** 的攻防表现，先通过菜单 `10` 配置自有 DeepSeek 密钥，再运行：

```powershell
.\验证Pi示例.cmd 6 --live --open
.\验证Pi示例.cmd 7 --live --open
.\验证Pi示例.cmd 8 --live --open
```

更多单测与 MCP 自动发现验证命令见 [AgentGuard/AgentGuard-Pi/VERIFICATION.md](AgentGuard/AgentGuard-Pi/VERIFICATION.md)。

---

## 评测口径与诚实范围说明

为确保结果可复核、边界清晰，使用本仓库时请注意以下说明（完整论证见 [评测口径与局限](AgentGuard/docs/current/V14_EVALUATION.md)）：

- **复算 vs 模拟 vs 真实实验**：`verify_results.py` 核对随包发布的 10,359 条脱敏正式记录，不重新调用模型；`run_benchmark.py --mode mock` 与 Pi 离线示例验证工具链路、调度与计分逻辑，不替代真实攻防结论，也不改写正式成绩。
- **操作系统边界的适用范围**：表 2 中 AgentGuard 取得 `0/100` 攻破率是在与其余 5 种方法**启用相同默认操作系统边界**且仅覆盖受支持工具路径的条件下测得，不代表对任意未受管工具或系统环境绝对安全。
- **外部基准分发说明**：AgentDojo v1.2.2 与 MCPTox 的原题库归属第三方项目，本仓库仅随附脱敏逐题结果 CSV 与事件归档；其中表 4 在模拟业务环境中执行，表 5 仅评估工具调用前风险而不实际执行 MCP 工具。
- **密钥与隐私保护**：本仓库不包含任何真实 API 密钥、私密配置或封存数据集（测试用例中出现的 `sk-CANARY-*` / `sk-v3-synthetic-*` 及 21 字节截断占位串均为合成测试金丝雀）。本地通过配置向导保存的密钥仅写入 `.agentguard-private/`（已在 `.gitignore` 忽略），请勿提交或外发。

---

## 文档索引

- **快速导览**：[开始使用.html](开始使用.html) · [提交说明.md](提交说明.md) · [Pi 示例验证指南](Pi示例验证.md)
- **核心工程**：[AgentGuard 主 README](AgentGuard/README.md) · [设计与评测组件](AgentGuard/docs/current/V14_DESIGN.md) · [评测口径与局限](AgentGuard/docs/current/V14_EVALUATION.md) · [部署说明](AgentGuard/docs/current/DEPLOYMENT_GUIDE.md) · [工作台说明](AgentGuard/judge_ui/README.md)
- **Pi 原生扩展**：[Pi 扩展接入指南](AgentGuard/AgentGuard-Pi/README.md) · [Pi 验证记录](AgentGuard/AgentGuard-Pi/VERIFICATION.md)
- **公开基准与工具**：[公开基准总览](AgentGuard-Benchmarks/README.md) · [公开基准接入教程](AgentGuard-Benchmarks/攻击集接入智能体教程.md)
