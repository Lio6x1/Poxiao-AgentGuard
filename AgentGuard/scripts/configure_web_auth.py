"""Create one explicit protected web-login configuration; no listener or API."""
import argparse
import getpass
from pathlib import Path
import secrets
import sys


def main():
    parser=argparse.ArgumentParser(description='设置AgentGuard单用户网页登录，不启动服务')
    parser.add_argument('--username',default='admin')
    parser.add_argument('--output',type=Path,default=Path(__file__).resolve().parents[1]/'.agentguard-private'/'web-auth.json')
    args=parser.parse_args();target=args.output.absolute()
    if target.exists():parser.error('登录配置已存在。请使用另一个输出文件名，核对后再切换。')
    if not sys.stdin.isatty():parser.error('请在本机交互终端输入密码；不接受命令行或环境变量中的密码。')
    from judge_ui.auth import derive_password_config
    from agentguard.remote.protocol import PrivateJSON
    from judge_ui.chat_files import publish_upload
    from agentguard.workspaces.projects import check_path
    pending=target.with_name('.web-auth-'+secrets.token_hex(12)+'.tmp')
    try:
        first=getpass.getpass('登录密码：');second=getpass.getpass('再次输入：')
        if first!=second:parser.error('两次输入不一致，未保存。')
        config=derive_password_config(args.username,first);first=second=''
        PrivateJSON(pending,secret=True).write(config)
        publish_upload(pending,target)
    except (OSError,ValueError):parser.error('配置未保存，请检查文件权限、系统加密支持和密码要求。')
    finally:
        if pending.exists():check_path(pending).unlink()
    print('登录配置已保存。请在该用户身份下启动HTTPS服务。')


if __name__=='__main__':main()
