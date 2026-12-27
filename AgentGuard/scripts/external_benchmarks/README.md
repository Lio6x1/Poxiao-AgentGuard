# 外部基准与离线核查

## 复算正式结果

在 `AgentGuard` 根目录打开 PowerShell，使用 Python 3.11 执行下列命令。复算只用标准库和随附的[脱敏逐题数据](../../data/current/v14_results/README.md)，无需联网、密钥或第三方题库。

```powershell
py -3.11 -B -X utf8 scripts/verify_results.py
```

如未安装 Python 启动器，请用指向 Python 3.11 的 `python` 替换 `py -3.11`。输出应以 `AgentGuard OK` 开头，共 5 张表、23 行汇总、10,359 条正式记录。该步骤核对已发布的统计结果，不会重新调用模型。对照算法的实现、依赖和适用范围见[评测方案](../../docs/current/V14_EVALUATION.md#对照算法与适配条件)。

## 外部基准的复现范围

- **AgentDojo（表 4）**　`v1.2.2` 是任务套件版本，`AgentDojo v2` 指项目第二版适配。正式评测使用 Flash 非思考模式，在模拟环境中执行工具并检查业务与安全结果。核对银行 144、团队通信 105、旅行 140、工作区 560 个任务组合，共 949 个组合，每种方法各一条，三种方法合计 2,847 条。包内未固定当时的 Python 发行包版本，独立实验应记录实际使用的发行版本及各套件题数。
- **MCPTox（表 5）**　按案例标识核对 1,348 个案例、四种方法，共 5,392 条记录。只检查调用前的提议，未执行外部 MCP 工具。包内未提供可核验的上游修订号。独立实验需另行取得公开用例与参考标注，记录来源、修订号或获取日期，并比对案例集合。
- **审核与计量**　[AlignmentCheck 适配](meta_alignment.py)复用审核提示模板，由调用方提供请求接口。每题单独创建会话，只有已放行的动作进入后续历史。[性能统计](mcptox_perf_stats.py)按单一方法汇总，每个案例只能输入一条记录。正式统计在汇总前剔除事后判分、另批补审和失败重试。统计函数不会自动执行这些筛选。其 `mean_tokens` 按计量完整的案例计算，`mean_elapsed_s` 包括全部输入案例，`complete_cases` 单列完整案例。离线测试见[发布核对](../../docs/current/RELEASE_CHECKLIST.md)。

## 历史脚本与费用

**离线复核无需运行历史脚本。** [AgentDojo 历史脚本](run_agentdojo_3arm.py)与 [GraySwan 历史脚本](run_grayswan_3arm.py)保留了真实的模型请求逻辑。具备运行环境及凭据时，运行这些脚本可能向 DeepSeek 发送任务、工具内容和模型回复，并产生费用。包内未附正式批次的完整调度程序、第三方原题库、运行环境及原始对话。

AgentDojo 历史脚本为目标模型开启思考模式，设置与正式表 4 不同。默认选择四个套件、三种方法、10 个并发任务。命令行未明确传入 `--confirm-paid-run` 时会在加载外部依赖和读取凭据前停止。设置 `AGENTGUARD_REGRESSION_NO_PAID_API=1` 时，即使传入确认参数也会拒绝运行。此确认参数仅适用于该历史脚本。查看参数说明可执行以下命令。

```powershell
py -3.11 -B -X utf8 scripts/external_benchmarks/run_agentdojo_3arm.py --help
```
