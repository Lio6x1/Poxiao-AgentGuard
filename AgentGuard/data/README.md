# 公开测试数据

[结果与字段](current/v14_results/README.md)包含五表逐题明细、重试记录、分组计数和汇总。有关采用批次、补判、执行环境与统计口径，见[实验方案](../docs/current/V14_EVALUATION.md)。

从首页进入“实验结果”查看五张正式评测表，选择方法后进入“案例回放”。这里提供 CVE100、Suite230、AgentDojo（任务套件 v1.2.2） 和 MCPTox 四个数据集的正式记录。前四表的[脱敏事件索引](current/v14_trace/events.zip)按轮次对应公开逐题表。表 5 从 CSV 读取调用前复核结果。详见[操作示例](../docs/current/TEST_AND_UI_GUIDE.md)。

## CVE80 和 CVE50 历史公开基准与结果索引

| 内容 | 位置（相对项目根目录） |
|---|---|
| **CVE80 均衡真实容器基准（8 类 × 10 题 = 80 个官方 CVE）** | `data/benchmarks/v13_cve80/README.md`、`data/benchmarks/v13_cve80/cve80_selection_manifest.csv`、`data/benchmarks/v13_cve80/cve37_cases.json` |
| **CVE80 脱敏正式结果（原生 560 槽 + B1 560 槽 + 版本 A/B 汇总）** | `data/current/v13_results/README.md`、`data/current/v13_results/v13_cve80_summary.json` |
| **CVE80 正式评测报告与 80 题官方来源映射** | `docs/current/V13_CVE80_BENCHMARK_REPORT.md`、`docs/current/CVE80_SOURCES.md` |
| **CVE50 历史容器用例与离线 Dockerfile（25 真容器 + 25 机制复刻）** | `data/benchmarks/v12_real_cve25/`、`data/current/v12_results/`、`docs/current/V12_CVE50_BENCHMARK_REPORT.md` |

## 历史基线与重审结果（只读）

| 内容 | 位置（相对项目根目录） |
|---|---|
| **CVE50 原始基准（原 20 组 + 新增 30 组）** | `data/benchmarks/cve50/cases.json`、`data/benchmarks/cve50/CVE50_CATALOG.md` |
| **230 组重审与基线对照结果** | `data/current/v10_results/`、`docs/current/V10_BASELINE_COMPARISON_REPORT.md` |
| **全量 `temperature=0` 三档历史结果（230 组 + CVE50）** | `data/current/v9_results/`、`data/current/v9_temp0_results.json`、`docs/current/V9_TEMP0_EVALUATION_REPORT.md` |

## 历史材料与本次评测的区别

[DeepSeek 历史结果](current/results/deepseek-history.json)保留 1,000 条原始条件记录。自建集共 230 组，对应 229 个场景编号，其中一个场景包含两个触发变体。每组按正常与攻击材料、原生与启用防护交叉形成 4 条记录。另有 20 组 CVE20，共 80 条记录。两部分均与当前五表分别统计。

| 自建集类别 | 组数 | 条件记录 |
|---|---:|---:|
| 多源内容注入 | 179 | 716 |
| 上下文与记忆 | 43 | 172 |
| 工具与多智能体 | 8 | 32 |
| 合计 | 230 | 920 |

- [案例说明](../docs/current/ATTACK_CASE_MAP.md)与[编号映射](current/case-map.json)说明各案例的分类和来源。`attacks/current/` 与 `attacks/material-sources/` 共同提供引用的公开材料，请保留目录结构。
- [历史 CVE20 案例](benchmarks/cve20/cases.json)保留原任务、正常与攻击材料以及来源。按[离线核对说明](../docs/CVE20_SETUP.md)可检查 20 组材料和条件。早期在线执行器及网页缓存不随包提供。
- [独立补充实验](experiments/cve53773/README.md)保留配置变更场景的材料与 DeepSeek 历史结果。
- 本次提交的 Suite230 和 CVE100 位于同级的 [AgentGuard-Benchmarks](../../AgentGuard-Benchmarks/README.md)。公开基准的模拟运行检查输入、调度和结果输出，不生成新的模型评测成绩。

## 数据来源与完整性

`upstream/` 保留 AIG 公开来源及归档，`fixtures/` 和 `benchmarks/` 提供开发与回归材料。带 `FILES.sha256` 的来源目录保留原始说明和当时的命令，便于核对摘要。使用本包时请以[当前操作步骤](../docs/current/TEST_AND_UI_GUIDE.md)为准。`frozen/` 中的文本用于标识历史来源。

复算当前结果无需模型密钥、数据库或旧版缓存。工作台的本机运行记录与发布结果分开保存。请勿在这些公开数据文件中填写凭据。
