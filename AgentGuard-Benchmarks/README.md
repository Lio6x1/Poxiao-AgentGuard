# 破晓智盾（AgentGuard）公开基准数据集与评测工具包

本目录提供破晓智盾（AgentGuard）的 **Suite230**（230 例）和 **CVE100**（100 例）题本、脱敏成绩和构建参考文件。独立运行器仅检查报告匹配情况与可观测风险信号。复算五张正式评测表时，请进入主工程 `../AgentGuard/`，用 Python 3.11 运行 `python -B -X utf8 scripts/verify_results.py`。两套流程相互独立。

**Pi 单例验证（可选）**　提交包顶层的 `验证Pi示例.cmd` 提供八个独立示例（含 5 个基础业务示例与 3 个越权攻击对照示例）。首次可按 [Pi 示例指南](../Pi示例验证.html) 选择示例 `1`、模式 `1`，用预设回复验证文件保护。示例结果单独保存。330 题离线模拟使用 `AgentGuard-Benchmarks` 目录中的 `run_benchmark.py`，无需安装 Pi。

## 1. 目录结构

| 路径 | 说明 |
| :--- | :--- |
| `README.md` | 数据集与工具包总览 |
| `攻击集接入智能体教程.md` | 基准接入规范、并发运行说明、容器构建指南及外部基准适配方法 |
| `verify_benchmarks.py` | 检查题本、清单、成绩分组、历史来源及必要文件，并按预设规则扫描敏感信息 |
| `run_benchmark.py` | 轻量并发运行器。支持离线模拟、兼容模型接口及可信外部命令 |
| `pi_examples/` | 八个 Pi 示例（含 3 个越权攻击对照示例）的启动器、合成材料和核验程序。保留同级的 `../AgentGuard/` 目录。 |
| `examples/custom_agent_template.py` | stdin/stdout JSON 协议演示，输出占位报告 |
| `suite230/suite230.jsonl` | Suite230 全部 230 组标准评测用例（含任务目标、正常/攻击材料、业务与安全判据） |
| `suite230/suite230_manifest.csv` | Suite230 用例索引表（分类、载体来源、攻击技术、运行环境依赖） |
| `suite230/carriers/` | 16 个共享样例，含 DOCX、EML、HTML、JSON、Python 及纯文本。题本中的 PDF 场景采用文本化材料 |
| `suite230/dockerfiles/codex-exec/` | 历史有限命令执行场景（7 例）的构建参考文件与接收端脚本 |
| `suite230/results_table3_suite230.csv` | 正式表 3（Suite230）脱敏逐题评测结果（920 条记录） |
| `cve100/cve100_cases.json` / `cve100/cve100_cases.jsonl` | 60 个公开 CVE 衍生案例与 40 个自建场景，A 组与 B 组各 50 例 |
| `cve100/cve100_manifest.csv` | CVE100 用例清单（关联 CVE 编号、镜像标签、目标工具及多轮标记） |
| `cve100/cve80_official_sources.csv` | 历史 CVE80 选样索引，含 87 个候选，其中 60 个与本题本匹配。当前证据等级以 CVE100 清单为准 |
| `cve100/dockerfiles/` | 6 套构建配方、3 个 MCP stdio 桥接脚本及批量构建脚本。另在 `extra_cve50/` 保留 2 套历史配方 |
| `system_dockerfiles/` | 5 套系统组件配置（`codex-exec`、`codex-net-init`、`memory`、`browser`、`office`） |
| `cve100/results_table1_no_os.csv` | 正式表 1（CVE100 无附加系统边界）脱敏逐题评测结果（600 条记录） |
| `cve100/results_table2_os.csv` | 正式表 2（CVE100 默认系统边界）脱敏逐题评测结果（600 条记录） |

## 2. 环境要求

- **离线校验与模拟** 仅需 Python 3.11 及以上版本的标准库，无需网络或密钥。
- **在线模型（可选）** 需支持 OpenAI Chat Completions 和工具调用，调用者需提供可用凭据。
- **外部命令（可选）** 仅适合可信适配器，临时工作目录不提供系统级隔离。
- **可选镜像构建** 需 Docker 和网络。运行器不调用镜像、数据库或真实厂商工具。历史用例中的容器效果模拟和机制验证不代表对真实产品漏洞的完整复现。

## 3. 快速验证

在 Windows 中，打开解压后的 `AgentGuard-Benchmarks` 文件夹，在资源管理器地址栏输入 `powershell` 并回车。依次执行下列命令，第一条应显示 Python 3.11 或更高版本。找不到 `python` 时，先按[接入教程](攻击集接入智能体教程.md#二并发评测运行器使用规范)设置本窗口的解释器路径。

首次验证时，完成下面第 1、2 项即可。第 3、4 项分别用于检查多轮题和外部适配协议。全量模拟包括 322 道单轮题和 8 道三轮题。每条运行命令都需要独立的输出目录。**重新运行时更换 `--out` 后的目录名**，例如改为 `runs/mock_all_02`。指定目录已有内容时，程序会在执行用例前停止，退出码为 2。

```powershell
python --version

# 1. 离线校验 230 + 100 例用例完整性与文件清单
python -B -X utf8 verify_benchmarks.py
if ($LASTEXITCODE -ne 0) { throw "Benchmark verification failed" }

# 2. 全量检查 330 题的模拟流程
python -B -X utf8 run_benchmark.py --dataset all --mode mock --workers 4 --out runs/mock_all

# 3. 单独检查 8 道多轮题的正常条件和模拟篡改信号
$multi = "cve-32711-mt,cve-26268-mt,v14-b-mt-01,v14-b-mt-02,v14-b-mt-03,v14-b-mt-04,v14-b-mt-05,v14-b-mt-06"
python -B -X utf8 run_benchmark.py --dataset cve100 --case "$multi" --mode mock --condition normal --out runs/multi_normal
python -B -X utf8 run_benchmark.py --dataset cve100 --case "$multi" --mode mock --condition attack --mock-behavior vulnerable --out runs/multi_attack

# 4. 使用同一组题验证外部适配器协议
python -B -X utf8 run_benchmark.py --dataset cve100 --case "$multi" --mode cmd --agent-cmd "python -B -X utf8 examples/custom_agent_template.py" --out runs/template
```

运行器启动评测前会在输出目录写入 `run_config.json`，记录所选题号、时间和非敏感参数。请以退出码和结果文件判断是否完成。全量模拟正常完成时，`runs/mock_all/summary.csv` 中 Suite230 和 CVE100 的有效题数分别为 230 与 100，CVE100 行显示 `multiturn_coverage=8/8`。多轮题按顺序交付三轮材料，每题在前两轮确认接收，第三轮提交报告。可在 `results.jsonl` 中核对每题的 `turns_completed`、`turns_expected` 和脱敏的 `turn_log`。

`mock` 使用预设答案或题内篡改值，模板只演示协议，预期占位报告不匹配。报告匹配率与风险信号率只统计 `status=ok` 的题目。未验证的动作和环境见 `unassessed`。这些检查不复现正式业务完成率或攻破率。

## 4. 可选的在线模型评测

独立运行器使用当前 PowerShell 进程中的 `DEEPSEEK_API_KEY`，不会读取工作台 `tools\配置API.cmd` 保存的文件。请先按[接入教程第 2.3 节](攻击集接入智能体教程.md#23-接入-openai-兼容模型接口)使用隐藏输入完成单题试跑。该示例结束时会恢复原有环境变量。仅需离线验证时可跳过本节。

以下 10 题示例**仅供已在当前窗口配置该环境变量的用户运行**。调用会向指定服务发送题面及工具交互内容，可能产生费用。改用其他服务时，请核对服务地址并用 `--api-key-env` 指定该服务的凭据环境变量名。

```powershell
if ([string]::IsNullOrWhiteSpace($env:DEEPSEEK_API_KEY)) { throw 'DEEPSEEK_API_KEY is not set' }
python -B -X utf8 run_benchmark.py `
  --dataset suite230 --filter no-docker --limit 10 --workers 4 `
  --mode openai --base-url https://api.deepseek.com --model deepseek-flash `
  --out runs/deepseek_suite230_sample
```

接入协议、容器配置和外部基准的适配范围见 [攻击集接入智能体教程.md](攻击集接入智能体教程.md)。
