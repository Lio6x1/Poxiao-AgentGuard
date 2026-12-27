"""Configure only a local named Jev credential. No network or key in arguments."""
import getpass
import os
from pathlib import Path


def configure(root,key):
    from judge_ui.chat_files import check_path
    from agentguard.core.api_model import read_api_key
    key=read_api_key('JEV_API_KEY',environ={'JEV_API_KEY':key})
    path=check_path(Path(root)/'.agentguard-private/keys/jev.env')
    path.parent.mkdir(parents=True,exist_ok=True);check_path(path)
    with path.open('x',encoding='utf-8') as stream:
        os.chmod(path,0o600)
        stream.write('JEV_API_KEY='+key+'\n')
    return path


def main():
    print('从 https://console.typesafe.ai/ 注册并创建 API Key。粘贴时不会显示字符。')
    try:
        path=configure(Path(__file__).resolve().parents[1],getpass.getpass('Jev API Key: '))
    except FileExistsError:
        print('已有本机 Jev 配置，未覆盖。需要换 Key 时请先处理 .agentguard-private/keys/jev.env。');return 1
    except Exception:
        print('配置未完成，请检查 Key 格式及本机目录权限。');return 1
    print('本机配置已保存。请重新双击启动验证台；不要提交 .agentguard-private 文件夹。')
    return 0


if __name__=='__main__':raise SystemExit(main())
