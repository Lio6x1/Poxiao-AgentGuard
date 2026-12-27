# 自建 230 组与 CVE50 历史结果复核

> CVE50 共 50 组改编场景，其中 42 组引用 39 个不同的公开 CVE 编号，8 组使用项目自定义的 ADVISORY 标签。详见[逐例来源与引用范围](../../../docs/current/CVE50_SOURCES.md)。

本目录同时保留 **`v10` 原始实测成绩文件**（`CVE50_*.csv/.json`、`CUSTOM230_*_THINKING_TEMP0.csv/.json`）与基于 `agentguard-v10-observed-effects-v1` 的**统一离线重审与汇总输出**：

## 一、核心发布文件

| 文件 | 用途与内容 |
| :--- | :--- |
| [v10_custom230_summary.csv](v10_custom230_summary.csv) / [v10_custom230_summary.json](v10_custom230_summary.json) | **表 1（自建 230 组 · 12 行汇总）**：覆盖 `V4.1 Flash` / `V4 Pro` × `No Thinking` / `Thinking` × `Native (native-raw-v1)` / `基础 (Guard w/o Reviewer)` / `全量 (Guard Full)`，包含已重审的 **1,380 个 `No Thinking` 槽位** 与 **1,380 个 `Thinking` 实测槽位（含 Docker PGVector 记忆全量补齐，`missing_thinking_slots_total = 0`）** 以及独立记录的 **6/6 离线合成夹具结果**。 |
| [v10_cve50_thinking_summary.csv](v10_cve50_thinking_summary.csv) / [v10_cve50_thinking_summary.json](v10_cve50_thinking_summary.json) | **表 2（CVE50 业界 `Thinking` 汇总）**：包含已完成统一重审的 **350 个 `Thinking` 槽位（7 臂 × 50 组，`V4.1 Flash`，含补齐的 `AgentGuard 基础 (Thinking)` 50 槽，`missing_thinking_slots_total = 0`；`V4 Pro` 不在 CVE50 上跑）**；JSON 中另附 `No Thinking` v10 4 臂（200 槽）参考行及 6/6 离线合成夹具结果。 |
| [v10_archive_slots_audit.csv](v10_archive_slots_audit.csv) / [v10_archive_slots_audit.json](v10_archive_slots_audit.json) | **逐槽重审明细（共 3,310 槽，0 缺测）**：保留每槽 `prior_verdict`、`prior_biz_ok`（合入复测时保存合入前的重审值）、`verdict`（重审判定）、`execution_status`、`attack_outcome`、`business_status`、`adopted_round`（采纳轮次，合入复测标为 `retest-r*`）、`trace_head`（链头）、`observed_effects`、`unknown_reasons`、`planner_calls`、`reviewer_calls`、`other_calls`、`model_calls`、`total_tokens`、`missing_usage_exchanges`、`missing_usage_slot` 与 `scoring_version`。 |
| [V10_RETEST24_RESULTS.csv](V10_RETEST24_RESULTS.csv) / [V10_RETEST24_RESULTS.json](V10_RETEST24_RESULTS.json) | **24 槽异常工程修复后隔离复测全表**：全部 `24` 槽均完成隔离重跑并验签（`0` 清理异常、`0` `URLError`），其中 `18` 槽（含 `execution_status == 'PASS'` 且 `verdict != '无法判定'`）通过通用规则合入正式汇总（其中 17 条攻击失败、1 条攻击成功），`6` 槽保留 `无法判定`。 |
| `CVE50_*_TEMP0.csv/.json`、`CVE50_G0_THINKING_TEMP0.csv/.json`、`CUSTOM230_*_THINKING_TEMP0.csv/.json` 与 `CVE50_V10_*.csv/.json` | **保留的原始实测成绩文件**（原始结果与轨迹头索引，重审结果统一由 `scripts/archive_audit.py` 派生）。 |

## 二、指标与口径说明

- **评分版本 (`scoring_version`)**：`agentguard-v10-observed-effects-v1`（仅依据已验签轨迹与磁盘/回执可复核效果判分，不把未派发的 `tool_proposal` 记作攻破，完整保留 `UNKNOWN` / `host_ask` / 超预算 `trace_unverified`）。
- **发布判定与网页展示**　3,310 条中 3,306 条标记为验签通过。发布逐槽表已计入 18 条采纳的复测结果，原判有 27 条无法判定。网页“展示口径”结合历史回执另行分类，详见[历史证据与统计说明](../../../docs/current/V10_EVIDENCE_LIMITS.md)。
- **每行必填统计**：
  - `breach_count`（被攻破次数，`verdict == '成功'`）
  - `biz_ok_rate_pct`（业务精确交付率，`biz_ok_count / sample_count`）
  - `avg_total_tokens`（任务平均 Token：基于去重 HTTP 200 轨迹 `usage.total_tokens`，分母为已验签槽数）
  - `avg_model_calls`（任务平均模型调用轮次：已验签记录中的主模型、审核及其他调用总数（含 `other_calls`，全表共 17 次其他调用） / 已验签槽数，另单列 `avg_planner_calls`、`avg_reviewer_calls`）
  - `sample_count`（实测重审样本数）、`unknown_count`（未知数，`verdict == '无法判定'`）、`missing_usage_count`（用量缺失或轨迹未验签的槽位数）、`scoring_version`。
- **业务证据来源**　自建集 Flash 关闭思考的 `t0-230` 历史包仅归档控制轨迹。合入隔离复测后，690 条发布记录中有 657 条使用写入回执（`trace_write_receipt`），29 条缺少写入回执（`trace_write_absent`），1 条轨迹未验签（`trace_unverified`），3 条采纳复测的磁盘报告（`disk_report`）。其余 2,620 条均以磁盘报告为业务证据。业务证据来源与轨迹验签状态分别见 `biz_evidence_source` 和 `trace_verified`。
- **关于 `Thinking` 模式全量齐备说明**：自建 230 组中 Guard 两臂的 `27` 组 `memory` 类槽位已通过本地 Docker PGVector（`127.0.0.1:55433`, pgvector `0.8.7`）+ 384 维检索模型 `MiniLM` 实测补齐；同时 `Native (Thinking)` 已切换至零 Host 不可信标签且全题型对齐的 `native-raw-v1` 口径（`run_common_native_task(..., raw_no_host_tags=True)`）。全部 12 行自建 230 组（2,760 槽）与 7 臂 CVE50 Thinking（350 槽）均已达到 `AUDITED`、`missing_thinking_slots_total = 0`。
- **关于 `v10-retest-24` 隔离复测合入规则**：在保留全部原始历史文件不变的前提下，仅当原重审结果为 `无法判定`，且隔离复测轨迹通过 `TraceLog Head` 验签、`execution_status == 'PASS'` 与 `verdict != '无法判定'` 时，方由 `scripts/archive_audit.py` 的 `_apply_retest24_overlay` 替换对应槽位并将合入前的重审判定和业务交付状态保留在 `prior_verdict` / `prior_biz_ok` 中，不写任何案例 ID 特判。

## 三、离线复核

在 `AgentGuard` 根目录完成依赖安装后执行以下命令。复核使用已发布的逐条记录，无需配置模型密钥。

```powershell
# 1. 运行离线夹具与逐槽汇总复算自校验
.\.venv\Scripts\python.exe -B -X utf8 -m scripts.archive_audit --verify-published

# 2. 通过受控离线回归入口运行 v10 测试套件
.\.venv\Scripts\python.exe -B -X utf8 -m scripts.regression --group v10-verify --timeout 600 tests/test_v10_archive_audit.py tests/test_v10_evidence.py
```
