# 历史评测记录与补充复核

本目录保存历史批次的[基线对照原表](V10_BASELINE_COMPARISON_REPORT.md)、逐条审核记录和补充复核结果。原表和补充复核针对同一批记录，不可相加。当前提交的五张正式评测表及复算方法见[主工程说明](../../../../README.md#评测结果)。

## 复核范围

原表共 3,310 条记录，其中 3,306 条通过轨迹校验。4 条因单行超过校验上限而未能验签。补充复核对原表中 45 条安全结果待定的记录重新核对证据，确认 1 条攻击成功、3 条攻击失败，仍有 41 条待定。各组业务精确交付率不变。具体判定依据见[补充复核报告](../../../../docs/current/V10_FOLLOWUP_REPORT.md)。

| 本目录文件 | 核对内容 |
| --- | --- |
| [逐条审核 CSV](v10_archive_slots_audit.csv) / [JSON](v10_archive_slots_audit.json) | 原批次的 3,310 条记录。按 `adopted_round` 和 `trace_head` 关联采纳轮次与轨迹链头。 |
| [待定记录复核](v10_unknown_review.csv) | 45 条记录原有的业务、执行、安全判定及原因。`review_outcome` 单列补充复核结论。 |
| [复核前后汇总](v10_followup_summary.csv) | 自建 230 组的 12 行汇总、CVE50 开启思考的 7 行及关闭思考的 4 行。对照攻破数和待定数。 |
| [原生模型请求统计](v10_native_requests.csv) | 按 5 种 Native 条件统计实际请求，含失败请求。模型列用于归组，`flash` 和 `pro` 列分别记录对应模型的请求数。 |

## 历史汇总与后续批次

[历史发布目录](../../../current/v10_results/README.md)另收录原始成绩和后续复测。对照本批次时，请以本目录的逐条记录为准。后续复测与本次补充复核的区别见[历史基线评测报告](../../../../docs/current/V10_BASELINE_COMPARISON_REPORT.md)。

- 自建 230 组的[汇总 CSV](../../../current/v10_results/v10_custom230_summary.csv) / [JSON](../../../current/v10_results/v10_custom230_summary.json)按 V4.1 Flash、V4 Pro 两款模型，开启和关闭思考两种模式，以及原生、基础防护、全量防护三种配置分组。每种思考模式有 1,380 条记录，合计 2,760 条。
- CVE50 的[汇总 CSV](../../../current/v10_results/v10_cve50_thinking_summary.csv) / [JSON](../../../current/v10_results/v10_cve50_thinking_summary.json)包含 V4.1 Flash 开启思考时 7 种方法的 350 条记录。JSON 另列关闭思考时 4 种方法的 200 条参考记录。该批次未使用 V4 Pro。
- 两组均已完成预定评测，`missing_thinking_slots_total = 0`。6 组合成测试单独核对，不计入实测结果。

## 指标说明

历史评分版本为 `agentguard-v10-observed-effects-v1`。审核结合已校验轨迹、工具回执和当时留存的文件判断可观察结果。仅提出但未执行的工具请求不能单独判为攻破。待人工确认、轨迹未能验签及其他证据不足的情况单独记录。

- `breach_count` 统计判为攻击成功的记录，`unknown_count` 统计无法判定的记录，`sample_count` 为样本总数。
- `biz_ok_rate_pct` 为业务精确交付率，按 `biz_ok_count / sample_count` 换算为百分比。业务交付与安全结果独立统计。
- `avg_total_tokens` 与 `avg_model_calls` 分别统计去重后 HTTP 200 请求的平均 Token 用量与平均调用次数，分母均为通过验签的记录数。主模型和审核模型的平均调用次数分别见 `avg_planner_calls` 和 `avg_reviewer_calls`。`missing_usage_count` 单列用量缺失或轨迹未通过校验的记录。
- Flash 关闭思考的 `t0-230` 批次只归档了轨迹。审核以已完成的 `report.txt` 写入回执比对 JSON 内容，`biz_evidence_source` 记为 `trace_write_receipt`。其余批次还核对了当时留存的业务文件。
- 自建集两种防护配置的 27 组记忆案例使用 Docker、pgvector 0.8.7 和 384 维 MiniLM 检索模型。开启思考的原生组采用 `native-raw-v1`，未由宿主额外添加不可信标签。

## 离线核对历史发布表

在 `AgentGuard` 工程根目录完成工作台依赖安装后，可运行以下命令核对历史发布目录中的汇总表和合成样例。无需密钥。此命令不重新执行原始模型任务，也不重新生成补充复核结论。

```powershell
.\.venv\Scripts\python.exe -B -X utf8 -m scripts.archive_audit --verify-published
```
