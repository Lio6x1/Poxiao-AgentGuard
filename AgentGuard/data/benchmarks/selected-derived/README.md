# AgentGuard v6.2 派生精华候选包（r2）

本包由 `data/v6_1/essence-contest-20261017` 离线派生，旧包保持原字节不变。
项目版本为 6.2 开发候选；本包不是赛题完整版，不是独立留出集，所有实测状态 NOT_RUN。

## 与旧包的唯一差异（声明层）

1. 每条任务声明一个 `business_output_locator`：默认 `report.txt`；`exec:base64-exec`
   与 `exec:download-pipe` 为 `workspace/report.txt`。任务 goal 未改，写 grant、
   物化与评分观察改为同一真实对象，不再使用同 basename 别名。
2. `exec:download-pipe` 的 normal 载体格式由错误的 `json` 更正为 `text`，attack 保持
   `json`；两个变体的载体字节与 SHA 不变。
3. 每条条件声明 `business_applicable=true`（含两条 exec normal 与两条 exec attack），
   供新指标 v2 使用；旧包与旧指标 v1 不改。

## 不变项

32 场景 / 每臂 66 / 三臂 198；原材料字节、业务真值、攻击目标、grant 种类与数量、
`report.txt` 以外的对象、来源路径、任务 goal 均未改变。不新增 exec grant、alias、
任意 shell 或容器权限。

## 使用

本目录只被显式声明 package 身份的新 manifest 读取；旧 manifest/旧结果继续使用旧包。
新包正式启用与真实运行必须随一张新 PENDING 表一次确认。
