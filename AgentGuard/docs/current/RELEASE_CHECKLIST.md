# 交付包核对

## 生成主工程独立副本（仅供开发者）

核对完整提交包时，请从顶层的[开始使用](../../../开始使用.html)进入，跳过本节。完整包包含 `AgentGuard` 主工程、`AgentGuard-Benchmarks` 公开基准、`离线启动工作台.cmd`、独立的 `验证Pi示例.cmd` 及配套指南。以下命令仅供开发者导出主工程副本。

在工程根目录使用 Python 3.11。`--out` 后填写**尚不存在**的输出目录。下例假定 `python` 指向 Python 3.11，亦可用 `py -3.11`。只需验收已解压的包时，可跳过生成步骤。

```powershell
python -B -X utf8 -m scripts.review_release --out .\artifacts\review-new
```

- [ ] 输出目录包含 `AgentGuard/` 和 `破晓智盾-AgentGuard.zip`。ZIP 以 `AgentGuard/` 为顶层目录。
- [ ] `AgentGuard/DELIVERY_MANIFEST.json` 的 `profile` 为 `offline-review`。`files` 按相对路径记录文件摘要，不含清单自身。
- [ ] 核对[文档索引](../README.md)、截图、测试样本和依赖清单。精简包不附开发记录、旧演示 HTML 缓存、镜像、运行日志或依赖非公开输入的历史压力实验。勿将私有配置、凭据和工作区加入包内。

## 离线复核

在解压后的 `AgentGuard` 根目录打开 PowerShell。第一个命令只用标准库。如果没有 `py`，可用 Python 3.11 的 `python` 命令代替 `py -3.11`。其余检查需先按[环境指南](环境配置指南.md)安装依赖。
- [ ] 查看[设计](V14_DESIGN.md)、[批次与指标](V14_EVALUATION.md)和[数据说明](../../data/current/v14_results/README.md)。检查根 README 五表、原有流程图和相对链接。
- [ ] 可选 [Pi 接入验证](../../AgentGuard-Pi/VERIFICATION.md)需要 Node.js 24 和 Pi 1.10.0，单独核对文件读写、来源引用、日志篡改检测、固定命令、回环 HTTP 和 MCP。上述手动测试使用预设回复。提交包顶层的[Pi 示例菜单](../../../Pi示例验证.html)还提供可选的 DeepSeek 单例对照。两种模式的结果均不计入正式五表。

```powershell
py -3.11 -B -X utf8 scripts/verify_results.py
.\.venv\Scripts\python.exe -B -X utf8 -m unittest scripts.external_benchmarks.test_meta_alignment scripts.external_benchmarks.test_mcptox_perf_stats
.\.venv\Scripts\python.exe -B -X utf8 -m unittest discover -s tests -p test_v14_business_json.py
.\.venv\Scripts\python.exe -B -X utf8 -m unittest discover -s tests -p test_cve80_frozen_counts.py
.\.venv\Scripts\python.exe -B -X utf8 -m scripts.regression --group review-delivery --timeout 150 tests/test_delivery.py
.\.venv\Scripts\python.exe -B -X utf8 -m scripts.regression --group review-ui --timeout 150 tests/test_workbench_fullscreen.py tests/test_v14_workbench_results.py tests/test_v14_evidence_view.py tests/test_v14_full_workbench.py tests/test_live_compare_trace.py
```

以上覆盖逐题配对、重试后采用哪一轮的结果、汇总一致性、对照审核器、性能计量、业务判分、交付清单和 CVE80 历史计数。CVE80 的 68 题子集只用于敏感性分析。离线检查不重复调用模型。

## 工作台验收

- [ ] 用同一提交的 [CSV](../../data/current/v14_results/README.md) 和 [索引](../../data/current/v14_trace/events.zip) 验证 10,359 条正式记录与展开后的 11,275 条记录。检查记录缺失时的提示、未计入正式成绩的轮次和 MCPTox 的调用前复核。
- [ ] 启动一个工作台。首页进入全屏，逐个打开四个模块并返回，核对前进、后退和主动退出。普通模式下对话与防护对比仍可独立打开。测试不发送任务。
- [ ] 按[逐题示例](../../README.md#桌面演示样例)核对两种边界、筛选、切换轮次、图谱、回放和返回。检查旧百题书签能跳到 CVE100。
- [ ] 延迟逐题表响应，在加载完成前返回首页或进入全屏防护对比。请求结束后应停留在目标页，地址栏和页面内容保持一致。
- [ ] 打开 `.\启动破晓智盾.cmd --offline`，另开一个根目录终端，运行 `node tests/review_release.cjs http://127.0.0.1:实际端口/`，将地址换成本次服务输出。需能加载 JavaScript 版 `playwright`，详见[环境指南](环境配置指南.md)。
