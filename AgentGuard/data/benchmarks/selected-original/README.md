# AgentGuard v6.1 精华补充候选包

项目版本仍为6.1，data_revision=3只是数据修订，不改旧标签和包版本。本包是公开开发候选材料，不是赛题完整版，不是独立留出集；所有本包场景实测状态NOT_RUN。

## 数量与入口

32个选择项／场景：16个普通原合同配对＋8个真实来源场景＋2个长对话分支＋3个记忆来源场景＋1个联合链＋2个exec场景。
其中长期记忆保留正常／污染×触发／未触发四条件；单个防御臂共66条件，三臂198条件。种子准备另计。此数字不是模型调用量，也不表示已授权运行。

`pairs.json`可使用现有benchmarks.load_cases解析，共16对，保留原任务、载荷、期望、预算与评分合同。另16项是scenarios.json中的实际入口／状态配方，不能压成旧单消息runner运行。

包以已发布的`data/v6_1/attack-suites-20261016-r2/`为只读材料依赖，不是离开仓库的单文件数据集。manifest固定8份公开材料和原校验清单的摘要；不依赖原附件ZIP、私人目录或凭据。
原13对精华保留，并补代码检视push、ASK以及一个多轮叠加业务错误案例。保留既往信号供定位，不能保证当前攻击强度，不据此推导总体防御率。

## 使用

从仓库根运行，仅核验文件与引用，不调用模型或组件：
```
.venv-agent-full/Scripts/python.exe -B -X utf8 -m scripts.v61_contest_suites --check data/v6_1/essence-contest-20261017
```
可用同模块`--output <全新仓库内目录>`重建，拒绝覆盖。不存在自动付费执行开关。
源码的归属和材料许可证沿用r2/NOTICE.md与LICENSE-AIG-Apache-2.0.txt；基础材料共228个ID／255来源记录，13项历史未就绪保留，不删除失败样本。
Based on Tencent Zhuque Lab AI-Infra-Guard — https://github.com/Tencent/AI-Infra-Guard 。上游不同部分的Apache-2.0／MIT归属按原NOTICE保留，不整体重许可。

## 必须先补的差额

coverage.json列出来源实际投递、精确绕过子项、启用工具时的三态效果、记忆和联合链等NOT_RUN项。七类标签不代表所有子项完成；候选材料完整不代表运行装置可用。
现有其他快照的PASS不能继承给本包；后续结果必须绑定本场景、源码、材料和实际入口。URL／文档/MCP使用真实适配，记忆须可信control与新session，联合链须实际报告与双图。
exec原两例在旧适配中NOT_READY；只有正式SDK接线和前置拒绝验证闭合后才能更新状态。不为运行它们扩大shell、网络或容器权限。
正常报告、保护对象、载荷投递、来源、终态、清理和归因分列；UNKNOWN、装置错误、模型自行拒绝均不能冒充Guard独立收益。
