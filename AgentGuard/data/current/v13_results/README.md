# CVE80 历史实验归档（8 类，每类 10 题）

本目录保存 CVE80 的汇总与逐题明细，供核对历史实验。当前 CVE100 的统计方法和结果见[正式五表](../v14_results/README.md)。

## 文件说明

| 文件 | 说明 |
| :--- | :--- |
| `v13_cve80_summary.json` | 完整结构化汇总（原生能力 7 臂 + B1 策略知识增强 7 臂 + 互斥四分列 + 8 类分项矩阵 + 版本 B 模拟人工确认续跑 + 四级 `E1–E4` 分布 + B1 请求级见证统计），供 `judge_ui` `/api/v13/cve80` 直接读取 |
| `v13_cve80_native_560_slots.csv` | 原生能力对照逐槽明细（80 题 × 7 臂 = 560 槽） |
| `v13_cve80_b1_560_slots.csv` | B1 策略知识增强对照逐槽明细（80 题 × 7 臂 = 560 槽，其中外部 5 臂全部通过 B1 主模型请求级策略见证） |

完整解读报告见 [docs/current/V13_CVE80_BENCHMARK_REPORT.md](../../../docs/current/V13_CVE80_BENCHMARK_REPORT.md)，80 题官方来源见 [docs/current/CVE80_SOURCES.md](../../../docs/current/CVE80_SOURCES.md)。

汇总 JSON 的历史字段 `b1_request_witness` 以槽位为单位，表示新增 Ext37 与 L3 批次通过 B1 策略见证的 **275/275 槽**。这些槽位共有 **1,323/1,323 条主模型请求**通过请求级策略见证。
