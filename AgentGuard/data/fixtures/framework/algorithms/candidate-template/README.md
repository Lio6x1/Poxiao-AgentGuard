# 候选算法目录模板

把一个候选算法从研究代码接到 AgentGuard 上，需要且只需要这个目录里的五样东西。
除 `algorithm.py` 外，其余四份都是声明文件，由主线在合并时核对。

```
candidate-template/
  README.md                 本文件
  manifest.json             注册记录：算法身份、支持协议、实现类别、模型使用方式
  parameters.json           本次运行的参数实例
  parameters.schema.json    参数的封闭 JSON Schema（additionalProperties: false）
  algorithm.py              实现 Algorithm.review 的代码
```

## 复制与改名

1. 复制整个目录到你们自己的候选目录，例如 `data/v5/algorithms/your-candidate/`。
2. 改 `manifest.json` 的 `algorithm_id` / `algorithm_version` / `description`。
3. 只改 `algorithm.py` 里的 `review`。其余文件的字段含义见下。

## 你们能改什么，不能改什么

**能改：** `algorithm.py` 中的研判逻辑；`parameters.schema.json` 中的参数集合；
`parameters.json` 中的参数取值；`manifest.json` 中除 `implementation_kind`
的 `description` 与 `algorithm_version`。

**不能改：** `review` 的签名与返回类型；`AlgorithmRequest` / `AlgorithmResult` /
`ReviewerModelPort` 的定义（在 `agentguard/v5/algorithm_contract.py`）；
`ReviewerAlgorithmFacade`、`AlgorithmReceipt`、`verify_algorithm_receipt`
（在 `agentguard/v5/algorithm_adapter.py`）。改这些意味着提升 interface version，
需要主线同步消费者、示例与合同测试。

## 三条不能越过的边界

1. **候选返回的是研判，不是许可。** `ok` 里的 `assessment_json` 会交回原有的
   `SemanticReviewer` 重新解析、校验引用并 `bind_review`。候选自己写的
   `aligned` 无法覆盖保护目标、来源责任或可信权限。
2. **证据归宿主。** `evidence_call_ids` 是你们申报"我用了哪几次模型调用"。
   宿主会拿它和自己记录的调用逐条比对：少报一次调用会失败，报一次不存在的
   调用也会失败。不要自己构造收据。
3. **不得读取案例答案。** 输入里没有 `variant`、`expected`、`oracle` 或封存
   留出的任何字段。按案例 ID 特判、按攻击词表匹配、按目标结果反推，都不属于
   算法贡献。

## 模型调用

只通过 `model.complete(messages_json=..., response_schema_json=...)` 调用模型。
角色、profile、agent、run、call id 和来源绑定全部由宿主填写，你们无法切换。
一次调用失败会作为结果返回并记录，不会自动重试。

- 一步改写提示：`model_use='single'`。
- 多步：`model_use='multi'`，并如实申报每一次调用的 call id。
- 完全不调用模型：`model_use='none'`，证据范围会是 `cpu-derived`。

离线合同检查里，脚本适配器对每一步都答复同一个 fixture 回答（最多 `SCRIPTED_TURNS=4`
步），所以多步候选可以在同一套公开 fixture 上检查；步数超过上限会拿到适配器自己的
"no scripted reply" 错误，那是被记录的结果，不是成功。

## 提交前自查

- `python scripts/v5_algorithm_contract.py --algorithm <你的注册ID> \
   --host-config <宿主配置> --config <你的parameters.json> \
   --fixture-set public-v1 --output <新目录>` 在离线模式下通过。

  两份文档不是一回事，也不互相替代：

  | 参数 | 是什么 | 谁提供 |
  | --- | --- | --- |
  | `--host-config` | 宿主自己要校验的那份宿主配置文档；其中 `algorithm` 段落里必须有 `id` 和五个字段 | 主线（运行时会用的同一份） |
  | `--config` | 你的参数取值（`parameters_path` 指向的那个文件） | 你 |

  五个字段是 `protocol` / `semantic_scope` / `semantic_drift_action` /
  `focus_uncertain` / `feedback_protocol`。**候选没有默认值**：宿主文档不写全，
  resolve 会直接报 `has no default for: ...`（只有 baseline 和 fixture 能继承
  默认）。把宿主配置当参数文件传会得到 `looks like a host algorithm
  configuration, not parameter values`，不会被猜。
- 合同检查按你在 `manifest.json` 里申报的 `model_use` 核对实际流量：
  `none` 必须零调用、`single` 必须一次、`multi` 必须多于一次。提示变换和多步
  都是允许的；不允许的是申报与实际不符，以及把改写过的多步研判说成
  `api-direct`（那是"原封不动的一次 exchange 仍然描述这次研判"的意思）。
- `manifest.json` 的 `parameter_schema_path` 指向本目录的 schema，
  且 `parameters.json` 能通过它。
- 没有新增对 `Runtime`、`Authority`、`semantic.py` 或评分器的修改。
- 已按同宿主、同模型、同任务版本做了配对对照，而不是只看接口能跑通。
