# 可选 HTTPS 网络访问

在工程根目录双击 `启动破晓智盾.cmd`，默认启用普通对话，发送消息可能产生模型费用。查阅归档时，双击提交包顶层的 `离线启动工作台.cmd`，或在工程根目录运行 `.\启动破晓智盾.cmd --offline`，无需模型凭据。

下文仅适用于独立的开发环境。中文启动入口只用于本机工作台。

## 1 准备明确的访问地址与证书

由部署人员选择绑定地址、固定端口和 HTTPS 访问地址，例如 `https://agent.example.com:9443`。准备证书及匹配私钥，证书须覆盖实际访问的主机名，访问端须信任证书的签发机构。使用私有 CA 时，应先按本单位流程安装信任；不要关闭浏览器或连接器的证书校验。本文地址是配置示例，不是已提供的服务器。

HTTPS、WSS、主机防火墙和可能使用的反向代理分别由部署人员管理。网页启动程序不自动配置域名、防火墙、代理或签发证书。网络网页固定端口不能填 `0`，允许的 Origin 必须与用户实际输入的 HTTPS 地址一致，含非默认端口。不同 Host、Origin 或不完整认证配置会被拒绝。

## 2 创建本机登录配置

在工程根目录运行：

```powershell
.\.venv\Scripts\python.exe -B -X utf8 -m scripts.configure_web_auth --username admin --output .agentguard-private/web-auth.json
```

终端会隐藏输入密码并要求输入两次。密码不放在命令行、URL、模型提示或环境变量里。程序只保存 scrypt 派生的校验值；Windows 配置由当前用户 DPAPI 加密，不能复制另一系统用户的配置来登录。已有文件不会覆盖，需更换账号配置时由部署人员选择新的私有文件并修改启动参数。此步骤不调用模型，也不启动网页或 Docker。

## 3 显式启动网络网页

将以下示例中的地址和文件位置改为自己准备的值，证书私钥和登录配置都不能放进共享业务项目或源码包：

```powershell
.\.venv\Scripts\python.exe -B -X utf8 -m judge_ui --enable-chat --network-mode --web-host 0.0.0.0 --port 9443 `
  --web-origin https://agent.example.com:9443 `
  --web-certificate C:\AG-private\web-cert.pem `
  --web-key C:\AG-private\web-key.pem `
  --web-auth-config .agentguard-private/web-auth.json `
  --deepseek-credentials-file C:\AG-private\deepseek.env
```

启动成功后使用终端打印的 HTTPS 地址。登录前无法读取聊天、文件、案例证据或访问令牌。浏览器 Cookie 使用 Secure、HttpOnly、SameSite=Strict；修改请求还校验当前登录的 CSRF 值与 Origin。服务不从代理转发头推断登录身份。

空闲 30 分钟后登录失效，后台任务也会停止继续派发。页面“退出登录”撤销本次登录，重新登录后旧 Cookie 和待批准请求不再有效。已执行但回执不明的操作保留原记录，不会因重新登录自动重放。登录失败有频率限制；遇到 429 应等待后再核对账号，不能持续尝试。

## 4 配对另一台电脑

网页 HTTPS 负责访问网页；WSS 负责设备连接。需要远程项目时，保留 `--enable-chat` 并在同一网页进程额外配置 `--remote-certificate`、`--remote-key`、`--remote-host` 和 `--remote-port`，按[连接器指南](REMOTE_CONNECTOR_GUIDE.md)在设备端授权项目。不要将独立 relay 的账号、端口或业务路径当作网页进程中的现成目标。

若只做本机文字聊天和上传文件，以上网络参数、Docker、PG 均不需要。公网域名、实际反向代理和两台物理电脑的连通性应在部署环境单独验收；本工程的本机 HTTPS/WSS 验证不能替代这些步骤。
