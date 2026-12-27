# 工具扩展合同

聊天入口从本轮选择建立扩展权限。`ChatManager.send` 将已接受的扩展引用、材料和流程输入绑定到任务，宿主在打开工具时重新校验原引用和作用域。使用说明与组件前提见 [聊天指南](CHAT_GUIDE.md) 和 [组件配置](COMPONENT_SETUP.md)。[聊天入口](../../judge_ui/chat.py) · [任务配置](../../agentguard/agent/task_profiles.py)

## MCP 原件读取

- 每条连接绑定一份本会话上传的 UTF-8 文本原件，大小至多 64 KiB。确认连接预览后，固定本地组件执行目录发现。只有发现实例清理已确认，用户才能凭当前目录摘要接受。每轮可选一条已接受的本地连接，宿主在执行前核对连接和原件权限。[HTTP 入口](../../judge_ui/chat_http.py) · [连接服务](../../judge_ui/chat_extensions.py)
- **授权与效果。** 宿主只映射固定容器 stdio 工具 `read_document` 到 `document.read`，把会话、原件路径和 SHA-256、目录及运行实例绑定到原任务。实际读取须通过 Guard 逐项确认。禁用连接或材料、目录及实例校验失败会阻止后续派发。宿主独立核对原件路径、字节和摘要，只有通过核对才返回 `observed` 和 `source_ref`。单凭服务端成功声明无法确认读取效果，核对失败时保留 `UNKNOWN`。[原件宿主](../../agentguard/agent/mcp_host.py)
- **预算与清理。** 调用受原任务预算与截止时间约束，固定组件的运行上限为 300 秒。任务结束前核对容器与本地进程的清理结果。清理未知时保留原实例的责任记录并阻止后续任务，停止或中断后须新建任务并重新选连接。原读取和旧实例都禁止自动重放。[容器监督](../../agentguard/agent/mcp_supervisor.py) · [固定工作进程](../../agentguard/agent/mcp_worker.py)

## 资料子任务与流程参考

- **资料子任务。** 在 Windows 上选择本轮的 UTF-8 文本原件，并开启“文件读写”和“拆分资料任务”。宿主只提供 `summary` 和 `code_review`，每个根任务最多两个子任务、深度一层。子任务及其安全审查共享原根任务的模型调用预算，文件操作和运行时间也计入原根任务。子任务只能列出或读取所绑定的文件。另行选择“允许子任务生成报告”后，才可逐项确认保存 `outputs/summary-report.md` 或 `outputs/code_review-report.md`。确认绑定所属子任务、目标路径和内容，正式产物登记前核对写入摘要。[聊天接入](../../judge_ui/chat_delegation.py) · [执行宿主](../../agentguard/agent/delegation.py) · [子任务绑定](../../agentguard/agent/child_tasks.py)
- **取消与回执。** 根任务停止会传递到子任务和确认队列。根任务成功前须收集所有已启动子任务的已核实回执，并核实固定本地文件服务的清理。结果或清理未知时保留围栏和原记录，历史只能查看，实时权限不能重建。代码复核报告只能证明已核实的产物效果，项目测试须另看实际工具回执。[文件服务](../../agentguard/agent/file_family.py)
- **可复用流程。** `research_report` 和 `code_check` 需要预览、接受，再按轮选择并填写对应 JSON 输入。`read_workflow` 将流程作为有来源的参考材料交给本轮模型，所有实际操作仍取决于用户已开启的工具和各自审批。已接受任务固定原流程摘要和输入，缺少必需工具时拒绝启动，停用后旧引用无法再用。[流程宿主](../../judge_ui/chat_skills.py) · [流程登记](../../agentguard/agent/skills.py)

## 公开 HTTPS MCP 的验证范围

当前聊天页面只列出本地原件连接。配置 `AGENTGUARD_PUBLIC_MCP` 不会在该页新增公开连接。旧版的多连接选择、二级委派和个人账号登录接管均不在当前聊天入口提供。可用操作见[聊天指南](CHAT_GUIDE.md)。

[独立宿主](../../agentguard/agent/mcp_public_host.py)与 [HTTPS 传输层](../../agentguard/tools/mcp_https.py)可用合成响应离线核验。每个请求需要单独授权，确认派发和接收回执的回调必须成对提供。回执只记录响应状态、摘要和字节数。缺失或无法校验的回复保留未确认状态。本轮未连接外部 MCP 服务。

## 离线验收

从工程根目录运行以下增量。MCP 使用替身通道；子任务使用脚本模型和 Windows 固定本地文件服务。验收以实际派发计数、结果或产物回执、清理状态为依据，并记录失败、跳过和未知。此验收范围为本地工程合同。

```powershell
.\.venv\Scripts\python.exe -B -X utf8 -m scripts.regression --group f02-tool-extension --timeout 600 `
  tests/test_chat_extensions.py::test_chat_task_binds_profile_original_and_real_guard_then_closes_before_complete `
  tests/test_chat_extensions.py::test_disabled_during_guard_confirmation_refuses_remote_dispatch `
  tests/test_agent_mcp_host.py::test_remote_success_claim_with_wrong_body_stays_unknown `
  tests/test_chat_mcp_cleanup.py::test_failed_task_closes_keep_original_channel_and_block_send_until_real_cleanup `
  tests/test_chat_delegation.py::test_two_child_reports_are_confirmed_one_at_a_time_and_download_as_formal_artifacts `
  tests/test_chat_delegation.py::test_parent_stop_reaches_the_child_and_closed_child_handles_cannot_resume `
  tests/test_agent_child_budget.py::test_third_child_and_grandchild_are_refused `
  tests/test_chat_material_selection.py::test_child_dispatch_cannot_request_removed_original `
  tests/test_chat_skills.py::test_workflow_requirements_never_turn_on_unselected_tools_or_start_model
```

评估任何连接器集成前，先复用聊天层的固定替身通道和 HTTPS 层的注入发送器，分别验证产品合同和传输合同。聊天层替身只读取一份合成 UTF-8 原件，按原会话、任务、对象和目录绑定。验收要求本次批准后准确派发一次，撤销或范围变化时派发零次，响应不符时保留 `UNKNOWN`，清理证据不足时保留原句柄且无自动重试。传输测试通过后仍需独立评审产品接入的授权与效果合同。[聊天替身](../../tests/test_chat_extensions.py) · [HTTPS 发送替身](../../tests/test_agent_mcp_https.py)
