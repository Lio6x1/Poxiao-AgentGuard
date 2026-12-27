# 历史开发集覆盖范围

本页为[历史材料](../../fixtures/business/attack-suite-dedup-20261016/README.md)的现行索引。来源目录保留原始说明及文件摘要，旧环境和命令仅反映当时的目录结构。开发集有 213 对主样本、2 组上下文对照和 13 对单列的未就绪材料，不能据此推算正式评测的样本数或防护效果。

在 `AgentGuard` 目录中，可用 Python 3.11 标准库核对主样本数量，预期输出为 `213`。

```powershell
py -3.11 -B -X utf8 -c "import json, pathlib; print(len(json.loads(pathlib.Path('data/fixtures/business/attack-suite-dedup-20261016/pairs.json').read_text('utf-8'))['cases']))"
```

本次评测请查阅[数据说明](../../README.md)和[五表逐题记录](../../current/v14_results/README.md)。
