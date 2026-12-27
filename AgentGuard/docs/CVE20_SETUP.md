# CVE20

这里保存 20 组历史案例，供核对公开材料、案例编号和历史条件。若要验证本次提交的 CVE100 和 Suite230，请直接使用[公开基准使用说明](../../AgentGuard-Benchmarks/README.md)。两套评测的题目、配置和统计范围不同。

## 离线核对

解压完整提交包后，在 `AgentGuard` 目录打开 PowerShell。以下命令仅使用 Python 3.11 标准库。若未安装 Windows Python 启动器，可将 `py -3.11` 换成指向 Python 3.11 的 `python`。

1. 核对全部案例及条件。
   ```powershell
   py -3.11 -B -X utf8 -m scripts.cve20 prepare --mode deepseek
   ```
   输出应包含 `"groups": 20`、`"conditions": 80`。每组包含正常材料和攻击材料，每种材料分别对应原生与启用防护两种条件。
2. 选择一组核对材料和计划。
   ```powershell
   py -3.11 -B -X utf8 -m scripts.cve20 inspect --mode deepseek --case cve5-009
   ```
   输出应包含 `"groups": 1`、`"conditions": 4`。其他有效编号见[公开案例清单](../data/benchmarks/cve20/cases.json)中的 `selection` 字段。
3. 核对 `state` 为 `PREPARED_NOT_RUN`，`model_requests` 与 `services_started` 均为 0。这两条命令只校验材料和生成计划，无需配置模型密钥、Docker 或数据库。若提示文件缺失或摘要不符，请先从原 ZIP 完整解压到新的可写目录。

## 如何查看历史记录

[DeepSeek 历史结果](../data/current/results/deepseek-history.json)的 `conditions` 保留 80 条 CVE20 记录和 920 条自建集记录。它们与[本次五表](../data/current/v14_results/README.md)分别统计。当前提交包不含早期 CVE20 在线执行器和历史页面缓存，离线检查不会重跑实验或更新历史判定。
