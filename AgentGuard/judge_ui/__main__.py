"""python -m judge_ui --port 0 (no external operations by default)."""
from agentguard.infrastructure.resources import resource_path
import argparse
import os
from pathlib import Path
import hashlib

from .catalog import build_catalog
from .execution import ExecutionBinding
from .server import create_server


def project_path(root, value):
    if value is None:
        return None
    return Path(value) if Path(value).is_absolute() else resource_path(Path(root), value)


def default_components_config(root):
    # The positive, project-local location is the operator's opt-in. Regression
    # must never discover or read the developer's real local resource settings.
    if os.environ.get('AGENTGUARD_REGRESSION_NO_PAID_API') == '1':
        return None
    selected = resource_path(Path(root), '.agentguard-private/local-components.json')
    return selected if selected.is_file() else None


def load_default_chat_credentials(root):
    """Load DeepSeek from the registered file only when the environment is unset."""
    if os.environ.get('AGENTGUARD_REGRESSION_NO_PAID_API') == '1' or os.environ.get('DEEPSEEK_API_KEY'):
        return
    from agentguard.core.api_model import read_api_key, ApiModelError
    try:
        os.environ['DEEPSEEK_API_KEY'] = read_api_key(
            'DEEPSEEK_API_KEY', credential_file=Path(root) / '.agentguard-private/keys/deepseek.env')
    except ApiModelError:
        # Missing credentials must not prevent reading the published records.
        return


def default_project_state(output):
    """Keep host controls outside editable code, portable across user machines."""
    base=Path(os.environ.get('LOCALAPPDATA') or Path.home()/'.local/share')
    identity=hashlib.sha256(str(Path(output).absolute()).encode('utf-8')).hexdigest()[:16]
    return base/'AgentGuard'/'project-state'/identity


def main():
    root = Path(__file__).resolve().parents[1]
    parser = argparse.ArgumentParser(description='AgentGuard 本机安全验证台')
    parser.add_argument('--port', type=int, default=0)
    parser.add_argument('--open-browser', action='store_true', help='绑定本机端口后打开默认浏览器')
    parser.add_argument('--historical-run', type=Path, help='只读导入历史运行记录；配合--reports按需生成图谱')
    parser.add_argument('--reports', type=Path, help='已有来源页与按需生成的本机缓存目录，子目录名为slot_id')
    parser.add_argument('--output', type=Path, default=resource_path(root, '.agentguard-tmp/ui'))
    parser.add_argument('--enable-live', action='store_true', help='按本机授权启用 DeepSeek 执行器')
    parser.add_argument('--enable-tests', action='store_true', help='允许本机用户在界面确认公开案例测试')
    parser.add_argument('--enable-chat', action='store_true', help='允许本机用户使用 DeepSeek 对话')
    parser.add_argument('--project-state-root',type=Path,help='项目授权与执行记录目录，必须在授权项目之外；默认使用当前用户数据目录')
    parser.add_argument('--remote-certificate',type=Path,help='可选：WSS连接器监听的TLS证书')
    parser.add_argument('--remote-key',type=Path,help='可选：WSS连接器监听的TLS私钥')
    parser.add_argument('--remote-host',default='127.0.0.1',help='WSS监听地址，远程部署须显式配置')
    parser.add_argument('--remote-port',type=int,default=0)
    parser.add_argument('--network-mode',action='store_true',help='显式启用HTTPS单用户网络访问')
    parser.add_argument('--web-host',default='127.0.0.1',help='网页绑定IP，网络访问须显式启用network-mode')
    parser.add_argument('--web-certificate',type=Path,help='网页HTTPS证书')
    parser.add_argument('--web-key',type=Path,help='网页HTTPS私钥')
    parser.add_argument('--web-origin',help='精确HTTPS访问地址，含非默认端口')
    parser.add_argument('--web-auth-config',type=Path,help='显式单用户加密登录配置')
    parser.add_argument('--credentials-file', type=Path, help='指定含 DEEPSEEK_API_KEY 的本机文件，不自动搜索')
    parser.add_argument('--deepseek-credentials-file', type=Path, help='明确指定只含DeepSeek命名Key的本机文件')
    parser.add_argument('--jev-credentials-file', type=Path, help='明确指定只含JEV_API_KEY的本机私有文件')
    parser.add_argument('--components-config', type=Path, help='本机独立的PG登记、加密凭据和embedding位置配置，不启停组件')
    parser.add_argument('--authorization', type=Path, help='维护者登记的一次性新授权；不由浏览器提供')
    parser.add_argument('--run-root', type=Path, help='维护者登记的未使用运行目录')
    args = parser.parse_args()
    web_fields=(args.web_certificate,args.web_key,args.web_origin,args.web_auth_config)
    if args.network_mode and (not all(web_fields) or not 1<=args.port<=65535):
        parser.error('网络模式需HTTPS证书、私钥、精确访问地址、登录配置和固定端口。')
    if not args.network_mode and (any(web_fields) or args.web_host!='127.0.0.1'):
        parser.error('网络网页配置须显式启用 --network-mode。')
    if (args.remote_certificate or args.remote_key) and not (args.remote_certificate and args.remote_key and (args.enable_chat or args.enable_tests)):
        parser.error('WSS需同时提供证书、私钥并启用聊天。')
    for field in ('historical_run','reports','output','credentials_file',
                  'deepseek_credentials_file','jev_credentials_file','components_config',
                  'authorization','run_root','project_state_root','remote_certificate','remote_key','web_certificate','web_key','web_auth_config'):
        setattr(args,field,project_path(root,getattr(args,field)))
    web_options={};remote_context=None
    if args.network_mode or args.remote_certificate:
        import ssl
        def tls(certificate,key):
            context=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);context.minimum_version=ssl.TLSVersion.TLSv1_2
            context.load_cert_chain(certificate,key);return context
        try:
            if args.network_mode:
                from .auth import WebAuth,load_auth_config
                auth=WebAuth(load_auth_config(args.web_auth_config),origin=args.web_origin)
                web_options=dict(bind_host=args.web_host,network_mode=True,ssl_context=tls(args.web_certificate,args.web_key),
                    allowed_origin=args.web_origin,web_auth=auth)
                from .web_server import WebBoundary
                WebBoundary(bind_host=args.web_host,port=args.port,network_mode=True,ssl_context=web_options['ssl_context'],allowed_origin=args.web_origin,auth=auth)
            if args.remote_certificate:remote_context=tls(args.remote_certificate,args.remote_key)
        except (OSError,ValueError):parser.error('HTTPS/WSS证书、私钥或登录配置无法加载，请核对明确指定的配置。')
    args.components_config = args.components_config or default_components_config(root)
    if args.components_config:
        from agentguard.core.local_components import component_environment
        from agentguard.core.embedding_provider import EmbeddingError
        try:
            os.environ.update(component_environment(args.components_config, verify_model=True))
        except (ValueError, OSError, EmbeddingError):
            # Optional vector-memory resources are not a dependency of the page
            # or ordinary chat.  Do not let an old environment silently stand in
            # for the configuration that just failed to load.  Real component
            # dispatch still has its original identity and isolation gates.
            for name in ('AGENTGUARD_COMPONENTS_CONFIG', 'AGENTGUARD_EMBEDDING_MODEL_DIR',
                         'AGENTGUARD_PROBE_CONTAINER_ID'):
                os.environ.pop(name, None)
            args.components_config = None
            print('可选记忆组件未加载，普通聊天仍可使用。需要相关实验时，请按组件配置指引检查配置与模型完整性。', flush=True)
    if args.enable_tests and any((args.enable_live, args.authorization, args.run_root)):
        parser.error('本机确认模式与旧的一次性登记模式不能同时使用')
    if args.jev_credentials_file:
        from agentguard.core.api_model import read_api_key, ApiModelError
        try:os.environ['JEV_API_KEY']=read_api_key('JEV_API_KEY',credential_file=args.jev_credentials_file,environ={})
        except ApiModelError:parser.error('Jev 本机凭据文件无效，请运行 tools/configure_jev.cmd 重新配置。')
    selected = args.deepseek_credentials_file or args.credentials_file
    if selected:
        from agentguard.core.api_model import read_api_key, ApiModelError
        try:
            os.environ['DEEPSEEK_API_KEY'] = read_api_key('DEEPSEEK_API_KEY', credential_file=selected, environ={})
        except ApiModelError:
            parser.error('无法读取指定文件的 DEEPSEEK_API_KEY 配置。')
    if args.enable_chat or args.enable_tests:
        load_default_chat_credentials(root)
    if any((args.enable_live, args.authorization, args.run_root)) and not \
            all((args.enable_live, args.authorization, args.run_root)):
        parser.error('真实执行需同时显式提供 --enable-live、--authorization、--run-root')
    if not 0 <= args.port <= 65535:
        parser.error('invalid local port')
    runner = (ExecutionBinding(root, args.authorization, args.run_root)
              if args.enable_live else None)
    if args.enable_tests:
        from .local_runner import LocalTestRunner
        runner = LocalTestRunner(root)
    catalog = build_catalog(root, historical_run=args.historical_run)
    chat = None
    if args.enable_chat or args.enable_tests:
        from .chat import ChatManager
        chat = ChatManager(args.output / 'chats', project_root=root,
                           project_state_root=args.project_state_root or default_project_state(args.output))
    try:server = create_server(catalog, root=root, output=args.output, port=args.port,
                           runner=runner, reports=args.reports, historical_run=args.historical_run,
                           chat=chat,**web_options)
    except BaseException:
        if chat is not None:chat.close()
        raise
    if remote_context is not None:
        from .chat_remote import get_remote_bridge
        try:remote=get_remote_bridge(chat).start_listener(args.remote_host,args.remote_port,ssl_context=remote_context)
        except BaseException:
            server.server_close();chat.close();raise
        print('AgentGuard connector: '+remote['url'],flush=True)
    url=getattr(server,'ui_url',f'http://127.0.0.1:{server.server_port}')
    print('AgentGuard UI: '+url, flush=True)
    print('服务进程: '+str(os.getpid())+'；数据目录: '+str(args.output), flush=True)
    print('案例测试已启用' if runner else '案例测试未启用', flush=True)
    print('AI对话已启用，发送消息后调用模型' if chat else 'AI对话未启用', flush=True)
    if args.open_browser:
        import webbrowser
        try:
            opened = webbrowser.open(url+'/')
        except (OSError, webbrowser.Error):
            opened = False
        if not opened:
            print('未能自动打开浏览器，请手动打开上方地址。', flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        server.stop_event.set()
    finally:
        if chat is not None:
            if getattr(chat,'_remote_bridge',None): chat._remote_bridge.close()
            chat.close()
        server.server_close()
        if server.job_thread is not None:
            print('等待原执行器停止派发与清理；请勿强制结束进程。', flush=True)
            server.job_thread.join()


def run_cli():
    """Keep actionable startup errors in the launcher window without a traceback."""
    try:
        main()
        return 0
    except OSError as error:
        import errno
        code = getattr(error, 'winerror', None) or error.errno
        if code in (10048, errno.EADDRINUSE):
            print('指定端口已被占用。命令行可用 --port 0 自动选择空闲端口，也可双击启动破晓智盾.cmd。', flush=True)
        elif code in (10013, errno.EACCES):
            print('系统拒绝绑定指定端口。请检查本机端口与访问策略，或在命令行用 --port 0 自动选择空闲端口。', flush=True)
        else:
            print('启动失败：无法访问所需文件或网络资源。请核对明确配置的路径和权限，按部署指南排查；可用 --port 0 选择空闲端口。', flush=True)
        return 2


if __name__ == '__main__':
    raise SystemExit(run_cli())
