# 审核接口的离线对照测试

本页供需要修改或检查审核接口的开发者使用。只查看正式成绩时，可直接[离线复算五表](RELEASE_CHECKLIST.md)。工作台操作见[测试指南](TEST_AND_UI_GUIDE.md)。

## 准备并运行

按[部署说明](DEPLOYMENT_GUIDE.md)安装 Windows 版 Python 3.11（64 位），运行 `tools\setup_review.cmd`，等待出现 `Ready`。在工程根目录的 PowerShell 运行以下命令。脚本会将同一组固定输入交给两种审核实现，使用预设的模型响应，结果保存在新建的目录中。

```powershell
$run = Join-Path '.agentguard-tmp' ('reviewer-handoff-' + (Get-Date -Format 'yyyyMMdd-HHmmssfff'))
.\.venv\Scripts\python.exe -B -X utf8 -m scripts.reviewer_handoff --output $run
Get-Content -Raw -LiteralPath (Join-Path $run 'comparison.json')
```

终端显示 `Reviewer contract comparison: pass` 表示两种实现都满足接口约定。查看 `comparison.json`，核对两种实现分别使用了哪一份配置、输入摘要是否相同、各 4 个用例的结果和模拟调用次数。`baseline/algorithm-contract.json` 和 `candidate/algorithm-contract.json` 分别记录详细结果。保留首次失败报告，每次重试使用新的目录。

例如，`public-invalid-04` 提供格式错误的模型响应。原实现将错误响应留给后续解析，另一种实现直接拒绝接收，报告将后者标为 `raised`。两种做法都符合该用例的接口约定。工具是否执行、任务是否完成、是否需要人工确认等字段为 `null`，需要独立运行记录才能判断。

## 审核接口与可运行示例

| 部分 | 维护入口 | 作用 |
| --- | --- | --- |
| 候选接口 | [algorithm_contract.py](../../agentguard/core/algorithm_contract.py) | `Algorithm.review(request, *, model)` 接收 `AlgorithmRequest`，返回 `AlgorithmResult` |
| 现有代码示例 | [context_relation/algorithm.py](../../agentguard/core/algorithms/context_relation/algorithm.py) | 已注册的 `team2-context-relation`，包含参数、任务关系检查、受管模型调用和结果构造 |
| 注册和选择 | [team_algorithms.py](../../agentguard/core/team_algorithms.py)、[algorithm_registry.py](../../agentguard/core/algorithm_registry.py) | 显式注册算法 ID、支持的协议和参数 schema，由宿主配置选择 |
| 离线配置 | [基线](../../data/profiles/reviewers/host-team-baseline.offline.json)、[候选](../../data/profiles/reviewers/host-team-candidate.offline.json) | 基线是生产算法 ID `agentguard-unified-v1` 的离线接口测试配置，候选是示例算法。两份配置都使用 `features` 和脚本模型 |

## 如何检查自定义审核实现

1. 使用 `decode_review_payload(request)` 读取任务、材料来源、历史记录与待审核的工具操作。输入以请求实际携带的内容为准。
2. 通过 `ReviewerModelPort.complete` 调用受管理的模型。成功时返回符合接口格式的判断与调用编号。失败或证据不足时返回约定的错误状态。
3. 工具授权、实际执行和效果核验由主程序负责。外部材料不能增加权限，人工确认只对绑定的请求有效。
4. 新实现应在 `team_algorithms.py` 注册，并通过 `--candidate <id> --candidate-host <配置路径>` 指定。运行相同用例，比较各自的结果和首次失败记录。

[用例索引](../../data/fixtures/reviewer_handoff/README.md)同时列出历史记录和模拟输入。模拟响应可以验证程序执行过程，真实模型的判断质量需另行评估。
