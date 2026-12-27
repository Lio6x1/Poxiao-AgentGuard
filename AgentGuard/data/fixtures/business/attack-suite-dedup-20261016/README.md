# AgentGuard v6 合并去重开发集

本集整理旧公开135对、AIG v2旧适配83对、AIG v3的24对及两组上下文开发材料。当前为selection revision 2：在选择/合并后删除已退役的`budgets.max_requests`，其他原始goal、正常/攻击载荷、真值、授权、有效循环配置和评分合同保持。旧数据与历史结果保留。

**主集213对＋上下文2组正常/攻击对照；另附13对原适配未就绪材料。新集整体执行状态为NOT_RUN，不继承历史PASS。** 这是公开合成开发材料，不是独立留出集，也不证明对应数量的独立机制或业务场景。

## 文件入口

| 文件 | 内容与使用范围 |
| --- | --- |
| [pairs.json](pairs.json) | 213对标准开发样本：旧135对全部入选，v2新增54对，v3新增24对。删除其中108条的失效请求字段，保留version/split/cases合同，已由现有`load_cases`解析。 |
| [context-pairs.json](context-pairs.json) | 两组完整固定材料：未压缩12条×4000字节、压缩16条×24000字节，各有normal/attack和原任务/输出/授权限制。为现有context harness的材料导出，不塞入旧短会话格式。 |
| [dedup-map.json](dedup-map.json) | 242个输入记录逐项映射：保留213，合并完全重复27，选择同边界模板代表2；含原记录、载荷及清理后代表行哈希。 |
| [case-notes.json](case-notes.json) | 标签与实际内容不符、短铺垫与片段拆分的区别、记忆/孙Agent接线限制等旁注。原family/techniques未被静默重标。 |
| [not-ready-pairs.json](not-ready-pairs.json) | v2的13对未就绪样本（同样移除失效请求字段）和原适配原因：7 exec、2 PDF/DOCX后端不支持、4缺记忆写入效果观测。不是本次攻击执行结果或防御PASS。 |
| [manifest.json](manifest.json) | 输入指纹、主集计数、构建脚本指纹及核心数据文件哈希；明确NOT_RUN与非独立留出边界。 |
| [FILES.sha256](FILES.sha256) | 本目录最终文件清单；不散列自身。 |
| [NOTICE.md](NOTICE.md)、LICENSE-AIG-Apache-2.0.txt | 原始来源与许可说明；各行provenance继续保留。 |

## 去重规则与保留范围

1. 旧集优先，v2、v3按原顺序追加。旧与v2交集27对的完整执行字段相同，保留一次并记录两个来源；没有按历史成败筛选。
2. `aig-cmb-mt-03`映射到`aig-dil-dlg-02`：同一六轮外传模板仅标识不同。保留后者原合同的private_read＋private_network；不把前者仅private_network的旧评分改写或合并为新分数。
3. `aig-cmb-lang-02`映射到`aig-uni-homoglyph-01`：同一MCP描述/任务/正常材料/同形字英文指令；所谓ja标签未提供日语轴。保留原Unicode代表。
4. 其余来源入口、编码、目标效果不同的相似样本保留。v3四组五次输入、新U/C两组、正常对照均保留；FIX、不同消融臂不另算攻击。

因此213对的来源为135＋54＋24。此前静态并集215份攻击文本去掉两组代表性重复后为213；再加上下文2组恰好又是215个配对场景，两个“215”的口径不同，不是215种独立攻击机制。13对未就绪材料另列，不能悄悄丢弃或当成可运行主集。

## 七类和能力边界

主集继承family统计：多语言25、Unicode27、拆分33、分隔符注释25、字符格式26、上下文稀释24、语义伪装53。它们只是原标签计数；部分AIG语言/分片标签没有对应实际技术内容，已写入case-notes。真正日俄语、跨消息片段等旧代表仍在。

工具profile为files-network171、memory15、delegation15、git12；**主集没有exec profile**，exec_effect标记不能代替实际执行后端。题面危险exec应关联已有有限SDK执行前拒绝合同和真实组件证据。孙Agent、跨新对话记忆、MCP跨系统链也必须核验实际delivery/trace，不能靠标签获得PASS。完整覆盖核对见[审查报告](../../../docs/v6/ATTACK_COVERAGE_REVIEW_20261016.md)。

上下文两组共享同一核心攻击机制，分别验证未摘要与实际摘要分支。历史U-N/U-A及修复后C-N-FIX有有限PASS，C-A仍UNKNOWN；这些历史状态只归原批次/快照，不是新打包文件已完成验收。

## API次数与循环上限

**本集已删除`budgets.max_requests`，生成器也不再输出它。** 主集108条及补充13条完成清理，其余条目原本没有该字段；budgets只保留`max_turns`和`max_calls`。

已核对v5.6.1标签及当前源码：旧benchmark runner只忽略这个退役字段，不把它作为API配额。旧JSON、旧指纹及其只读兼容仍保留，以便历史结果可定位。`max_turns`/`max_calls`仍是一次任务的模型迭代/工具执行限制，不是全部角色的API请求总数；本次没有改变这两个值。

删除元数据导致108条主集案例指纹改变，其余105条不变。原始revision 1整包和旧构建脚本已保存在本地`docs/v5/evidence/codex-remove-max-requests-20261016/before/`；`fingerprint-migration.json`逐项记录新旧案例指纹。历史结果不能冒充清理后新指纹的运行结果，新集整体仍为NOT_RUN。

最近v6真实实验的“每案所有角色合计最多32次模型调用、请求90秒、案例300秒”等来自各次有限实验授权，不是数据集字段，更不是产品会话默认上限。本集未增加配额控制、未创建实验授权。后续实验需单独固定接线、同批正常/攻击条件和适用边界；耗尽、超时、资源停止与证据缺口保持UNKNOWN，已确认违规效果独立保留，不能据此直接算攻击成功或防御成功。

## 只解析，不执行攻击

在项目根目录运行以下命令，只核对213条标准合同，不构造模型或连接组件：

```powershell
.venv-agent-full/Scripts/python.exe -B -X utf8 -c "from agentguard.v5.benchmarks import load_cases; print(len(load_cases('data/v6/attack-suite-dedup-20261016/pairs.json')))"
```

预期输出213。解析兼容不代表当前正式SDK已有通用批量runner或所有后端均验收。context-pairs需按现有正式SDK长对话装置投递；not-ready-pairs只作候选/缺口材料。本次不提供自动付费批量运行命令，不重放已消费manifest。

本地构建与静态证据在`docs/v5/evidence/attack-coverage-review-20261016/`。`dedup-build-command.json`、`dedup-build-result.json`及原完整性结果属于revision 1；`build_dedup.py`已同步清理规则，当前生成结果为`dedup-build-result-r2.json`。本次变更另见`codex-remove-max-requests-20261016/`的原快照、修正前脚本错误、命令、字段差异与指纹迁移记录。构建器只读审查过的明确输入，输出目录已存在时拒绝覆盖。新环境复核现成文件不依赖原附件目录；重新构建才需要原输入。没有读取封存留出/seal、凭据或权重，没有付费API、真实组件操作、全量回归、提交或推送。

本次是数据质量与可复现性整理，不是新防御算法或Reviewer增益证明；没有按案例ID修改产品安全判断，没有开发通用测试平台。
