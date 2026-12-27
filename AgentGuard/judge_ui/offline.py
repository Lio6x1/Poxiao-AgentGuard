"""Local archive viewer with optional ordinary chat and no experiment runner."""
import argparse
import os
from pathlib import Path
import subprocess
import sys
import webbrowser


ROOT = Path(__file__).resolve().parents[1]


def chat_requested(args, environ):
    # --live-exec already authorises paid model calls for the comparison bench,
    # so it also carries ordinary chat: a launcher that may spend on one page
    # must not leave the chat page in draft-only preview.
    return ((args.chat or args.live_exec) and not args.offline
            and environ.get('AGENTGUARD_REGRESSION_NO_PAID_API') != '1')


def main():
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument('--no-browser', action='store_true')
    parser.add_argument('--chat', action='store_true', help='启用 DeepSeek 普通对话')
    parser.add_argument('--offline', action='store_true', help='仅预览，禁止发送模型请求')
    parser.add_argument('--live-exec', action='store_true',
                        help='允许实时双栏与批量实测调用模型（会读取本机已配置的模型密钥并产生费用）')
    parser.add_argument('--project-state-root', type=Path)
    args = parser.parse_args()
    interactive_chat = chat_requested(args, os.environ)
    # Apply the offline/paid guard before copying secrets or launching a child.
    # Paid comparison always implies chat, including after isolated re-entry.
    live_exec = interactive_chat and args.live_exec
    if not sys.flags.isolated:
        # Windows shell integration needs these to resolve its cache outside the project.
        names = ('SystemRoot', 'SystemDrive', 'ProgramData', 'WINDIR', 'TEMP', 'TMP', 'PATH', 'USERPROFILE',
                 'LOCALAPPDATA', 'APPDATA', 'COMSPEC', 'PATHEXT')
        if interactive_chat:
            names += ('DEEPSEEK_API_KEY',)
        clean = {name: os.environ[name] for name in names if name in os.environ}
        if not interactive_chat:
            clean['AGENTGUARD_REGRESSION_NO_PAID_API'] = '1'
        return subprocess.call(
            [sys.executable, '-I', '-B', '-X', 'utf8', __file__, *sys.argv[1:]],
            env=clean,
        )

    # A direct python -I invocation has not passed through the parent above.
    if not interactive_chat:
        os.environ['AGENTGUARD_REGRESSION_NO_PAID_API'] = '1'
    # Isolated mode excludes the working directory. Use the installed tree only.
    sys.path.insert(0, str(ROOT))
    from judge_ui.chat import ChatManager
    from judge_ui.server import create_server

    if interactive_chat:
        from judge_ui.__main__ import load_default_chat_credentials
        load_default_chat_credentials(ROOT)

    state = args.project_state_root or ROOT / 'artifacts' / 'offline-state'
    output = state / 'local-runs'
    chat = ChatManager(output / 'chats', project_root=ROOT, project_state_root=state)
    try:
        with create_server(None, root=ROOT, output=output, chat=chat,
                           offline=True, interactive_chat=interactive_chat,
                           live_exec=live_exec, port=0) as server:
            try:
                url = f'http://127.0.0.1:{server.server_port}/'
                print(url, flush=True)
                mode = ('普通对话已启用，发送消息可能产生模型费用。' if interactive_chat
                        else '只读模式：对话只保存草稿。要调用模型请双击根目录的「启动破晓智盾.cmd」。')
                if live_exec:
                    mode += '实时双栏与批量实测会真实调用模型，产生费用。'
                print('破晓智盾 · ' + mode + '关闭此窗口可退出。', flush=True)
                if not args.no_browser:
                    webbrowser.open(url)
                server.serve_forever()
            except KeyboardInterrupt:
                server.stop_event.set()
            finally:
                server.view_cache.cleanup()
    finally:
        chat.close()
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
