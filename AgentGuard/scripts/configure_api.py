"""Configure DeepSeek locally without requests, key arguments or echoes."""
import getpass
import os
from pathlib import Path
import secrets
import stat
import sys
import warnings

from agentguard.core.api_model import read_api_key
from agentguard.core.atomic_files import replace_private_file
from agentguard.workspaces.projects import pinned_directory
from judge_ui.chat_files import check_path, publish_upload, remove_upload
from scripts.prepare_components import secure_directory


KEY_NAME = 'DEEPSEEK_API_KEY'


def _identity(path):
    check_path(path)
    try:
        info = path.lstat()
    except FileNotFoundError:
        return None
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        raise ValueError('An original ordinary credential file is required')
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns


def _hidden_input(message):
    if not sys.stdin.isatty():
        raise ValueError('A safe local terminal is required')
    with warnings.catch_warnings():
        warnings.simplefilter('error', getpass.GetPassWarning)
        return getpass.getpass(message)


def _validated_key(name, value):
    value = read_api_key(name, environ={name: value})
    field = value.partition('=')[0].strip().upper()
    if (field.endswith('_API_KEY') or value in {'0', '1', '2'}
            or '<' in value or '>' in value
            or value[:1] in ('"', "'") or value[-1:] in ('"', "'")
            or value.upper() in {'YOUR_API_KEY', 'YOUR_KEY'}
            or set(value.lower()) == {'x'}):
        raise ValueError('Paste only the credential value, not a placeholder or assignment')
    return value


def _save(path, name, key, before):
    # Both publication and rollback pin the directory. Acquire that same
    # protection before staging any bytes, including during a key update.
    with pinned_directory(path.parent, mutable=True, private_state=True):
        _save_pinned(path, name, key, before)


def _save_pinned(path, name, key, before):
    if _identity(path) != before:
        raise PermissionError('The selected credential file changed')
    temporary = path.with_name('.api-key-' + secrets.token_hex(12) + '.tmp')
    identity = None
    try:
        check_path(temporary)
        with temporary.open('x', encoding='utf-8', newline='\n') as stream:
            info = os.fstat(stream.fileno())
            identity = (info.st_dev, info.st_ino)
            os.chmod(temporary, 0o600)
            stream.write(name + '=' + key + '\n')
            stream.flush()
            os.fsync(stream.fileno())
        if read_api_key(name, credential_file=temporary, environ={}) != key:
            raise ValueError('The staged named credential differs')
        if _identity(path) != before:
            raise PermissionError('The selected credential file changed')
        if before is None:
            publish_upload(temporary, path)
        else:
            replace_private_file(temporary, path, expected_signature=before)
    finally:
        if identity is not None and temporary.exists():
            remove_upload(temporary, identity)


def configure(root, choice='1', *, hidden_input=None, prompt=None, emit=print):
    """Save or keep the single project-local DeepSeek key."""
    if choice not in ('0', '1'):
        raise ValueError('Only DeepSeek configuration is supported')
    result = dict(status='CANCELLED', saved=[], kept=[], failed=[], cancelled=True)
    if choice == '0':
        emit('已取消，未更改配置。')
        return result
    hidden_input = hidden_input or _hidden_input
    prompt = prompt or input
    try:
        path = check_path(Path(root).absolute() / '.agentguard-private/keys/deepseek.env')
        before = _identity(path)
        keep = False
        if before is not None:
            action = prompt('已有 DeepSeek 配置。按回车保留，输入 U 更新，输入 0 取消：').strip().upper()
            if action == '0':
                raise KeyboardInterrupt
            if action not in ('', 'U'):
                raise ValueError('An explicit update choice is required')
            keep = not action
        if keep:
            read_api_key(KEY_NAME, credential_file=path, environ={})
            if _identity(path) != before:
                raise PermissionError('The selected credential file changed')
        else:
            key = _validated_key(KEY_NAME, hidden_input('请粘贴 DeepSeek API Key 本身（输入隐藏，按 Ctrl+C 取消）：'))
    except (EOFError, KeyboardInterrupt):
        emit('已取消，未更改配置。')
        return result
    except Exception:
        result.update(status='FAILED', failed=['deepseek'], cancelled=False)
        emit('DeepSeek 配置未完成。请检查本机文件权限和 Key 格式。仅粘贴 Key 本身，不含变量名、引号或占位符。')
        return result

    result['cancelled'] = False
    if keep:
        result['kept'].append('deepseek')
        emit('已保留 DeepSeek 配置：' + str(path))
    else:
        try:
            secure_directory(check_path(path.parent))
            check_path(path.parent)
        except Exception:
            result.update(status='FAILED', failed=['deepseek'])
            emit('私有配置目录未能安全准备，未写入新 Key。请检查当前用户的目录权限。')
            return result
        try:
            _save(path, KEY_NAME, key, before)
        except (EOFError, KeyboardInterrupt):
            result.update(status='FAILED', failed=['deepseek'], cancelled=True)
            emit('DeepSeek 保存被中断，保存状态未确认。请重新打开向导核对配置。')
            return result
        except Exception:
            result.update(status='FAILED', failed=['deepseek'])
            emit('DeepSeek 未保存。请检查工程及上级目录权限和并发修改。建议在本机可读写的短路径重新解压后再配置。')
            return result
        result['saved'].append('deepseek')
        emit('已保存 DeepSeek 配置：' + str(path))
    if os.environ.get(KEY_NAME):
        emit('环境变量 DEEPSEEK_API_KEY 优先于默认文件。使用新文件前请处理该变量并重启服务。')
    result['status'] = 'CONFIGURED'
    emit('仅完成本机格式校验，未请求 API，未验证账号或连通性。')
    emit('请正常结束已有服务，再双击工程根目录的“启动破晓智盾.cmd”。本向导不会自动启动服务。')
    return result


def main(argv=None):
    arguments = sys.argv[1:] if argv is None else argv
    if arguments:
        print('此向导不接受命令行参数或Key参数。请双击“tools/配置API.cmd”，在隐藏输入处粘贴Key本身。')
        return 2
    if os.environ.get('AGENTGUARD_REGRESSION_NO_PAID_API') == '1':
        print('离线回归不运行真实本机凭据配置。')
        return 2
    if not sys.stdin.isatty():
        print('请在本机交互终端双击“tools/配置API.cmd”；无法安全隐藏输入时不会保存。')
        return 1
    print('配置 DeepSeek，供普通聊天和实时防护对比使用。')
    try:
        result = configure(Path(__file__).resolve().parents[1])
    except (EOFError, KeyboardInterrupt):
        print('已取消，未更改配置。')
        return 0
    except Exception:
        print('配置未完成，请检查本机目录权限后重新运行。')
        return 1
    return 1 if result['failed'] else 0


if __name__ == '__main__':
    raise SystemExit(main())
