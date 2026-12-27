# 破晓智盾（AgentGuard）文档入口

完整解压后，先看提交包顶层的[开始使用](../../开始使用.html)。主工程部署详见[使用指南](../使用指南.html)、[部署速查（Word）](../部署说明文档.docx)和[测试流程（Word）](../测试样例及测试流程说明文档.docx)。以下命令从 `AgentGuard` 工程根目录执行，使用 Windows 和 Python 3.11（64 位）。

- **只核对成绩**　按[离线复算步骤](current/RELEASE_CHECKLIST.md)核对五张评测表，无需安装其他 Python 依赖或配置密钥。
- **打开网页工作台**　首次双击 `tools\setup_review.cmd` 安装依赖。看到 `Ready` 后，按任意键结束安装。双击提交包顶层的 `离线启动工作台.cmd`，或在工程根目录打开 PowerShell，执行 `.\启动破晓智盾.cmd --offline`。离线安装和浏览器检查见[环境指南](current/环境配置指南.md)。
- **Pi 终端扩展（可选）**　在提交包顶层双击 `验证Pi示例.cmd`。选示例 1、模式 1 查看工具放行与阻断。选示例 3、模式 1 对照原生 Pi 和防护组。离线示例使用预设回复。模式 2 使用个人 DeepSeek 密钥，确认后按量计费。两种模式的结果均单独记录，详见[Pi 示例指南](../../Pi示例验证.html)。手动运行时，先按[安装与模拟演示](../AgentGuard-Pi/README.md#合成任务验证)核对销售原表未被改写、汇总为 30 件。要输入自己的任务，请查看[实际模型接入](../AgentGuard-Pi/README.md#交互接入)。另见 [MCP 工具自动发现](../AgentGuard-Pi/README.md#自动接入-mcp-工具)及[验证记录](../AgentGuard-Pi/VERIFICATION.md)。

- **核心设计与评测**　[评测结果总表](../README.md#评测结果) · [设计与组件](current/V14_DESIGN.md) · [实验方案](current/V14_EVALUATION.md) · [脱敏逐题明细和补跑记录](../data/current/v14_results/README.md) · [版本更新说明](current/V14_CHANGES.md) · [发布核对](current/RELEASE_CHECKLIST.md) · [变更日志](../CHANGELOG.md)

- **实时对话与防护对比**　先关闭已有服务，运行 `.\tools\配置API.cmd` 配置 DeepSeek，再从同一工程双击 `启动破晓智盾.cmd`。发送请求可能产生费用。硬件、安装和故障处理见[部署说明文档](current/DEPLOYMENT_GUIDE.md)。
- 普通对话与开发者入口的功能区别、文档处理和项目授权见 [AI 对话使用说明](current/CHAT_GUIDE.md)。
- **工作台操作指南**　[浏览器版](current/TEST_AND_UI_GUIDE.html) · [Markdown 版](current/TEST_AND_UI_GUIDE.md)。从“案例回放”筛选已有记录、切换重复评测的轮次、打开溯源回放并返回列表。
- 测试材料和案例索引见 [数据说明](../data/README.md) 和 [攻击案例编号说明表](current/ATTACK_CASE_MAP.md)。
- 办公、浏览器和 MCP 等可选组件见 [组件说明](current/COMPONENT_SETUP.md)。

## 历史评测对照

以下报告保留历史模型名称、评测条件和来源索引。各批次的范围和计分方法存在差异，请分开查阅。当前版本的安装与操作见本页上方指南。

- **CVE80 历史评测与来源**　[评测报告](current/V13_CVE80_BENCHMARK_REPORT.md) · [80 题来源与构造映射](current/CVE80_SOURCES.md)。
- **CVE50 历史基准与回执**　[评测报告](current/V12_CVE50_BENCHMARK_REPORT.md) · [CVE50 来源](current/CVE50_SOURCES.md) · [执行回执核验](current/V12_RECEIPT_REVIEW.md)。
