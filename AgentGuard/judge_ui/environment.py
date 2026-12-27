"""Bounded, read-only checks for the selected plan, never a readiness guarantee."""
from agentguard.infrastructure.resources import resource_path
from datetime import datetime, timezone
from importlib import metadata
import json
import os
from pathlib import Path
import re
import subprocess
import sys


def environment_requirements(plan):
    """Describe prerequisites without inspecting the caller's machine or credentials."""
    if plan.get('dataset_id') == 'cve20':
        return dict(mode=plan['mode'], category=plan['category'], scope='requirements-only',
                    blocked=True, checks=[], model_calls=0, resources_started=0,
                    message='此提交包仅支持 CVE20 离线检查，无需配置模型或容器。')
    if plan['mode'] != 'deepseek':
        return dict(mode=plan['mode'], category=plan['category'], scope='requirements-only',
                    blocked=True, checks=[], model_calls=0, resources_started=0,
                    message='历史模型仅供查看归档，不支持新执行。')
    checks = []
    def add(key, label, detail, guide):
        checks.append(dict(id=key, label=label, status='required', detail=detail,
            guide='/setup#' + guide, blocking=False, verified=False))
    add('python', 'Python与依赖', '使用项目虚拟环境，按部署指引安装锁定的Python依赖。', 'python')
    add('api-deepseek', 'DeepSeek API', '配置本人DeepSeek API Key，并确保账户可用、网络可访问服务。', 'api')
    components = plan.get('components', [])
    memory = 'PostgreSQL/pgvector' in components
    execution = 'Docker finite-exec' in components
    if memory or execution:
        add('docker', 'Docker', '运行前请启动Docker Desktop，使用Linux容器，并从有Docker访问权限的本机终端启动验证台。', 'docker')
    if memory:
        add('pg', 'PostgreSQL / pgvector', '启动已登记的专用PG数据库，并按指引配置本机组件入口；仅启动Docker还不够。', 'memory')
        add('embedding', 'embedding检索模型', '准备完整的本地检索模型目录，并在本机组件配置中登记；无需启动聊天模型服务。', 'embedding')
    if execution:
        add('exec', '有限执行环境', '准备指定的有限执行镜像及受限执行配置，按部署指引核对。', 'docker')
    if 'Git' in components:
        add('git', 'Git隔离执行入口', '准备本机已登记的Git可执行文件与受限运行配置。', 'cve20')
    return dict(mode=plan['mode'], category=plan['category'], scope='requirements-only',
        blocked=False, checks=checks, model_calls=0, resources_started=0,
        message='请在运行前准备以下环境；本页仅显示要求，不检测本机状态。')


def inspect_environment(root, plan, *, environ=None):
    root = Path(root).resolve()
    env = os.environ if environ is None else environ
    memory = 'PostgreSQL/pgvector' in plan.get('components', [])
    execution = 'Docker finite-exec' in plan.get('components', [])
    checks = []

    def add(key, label, status, detail, guide, *, blocking=False, verified=False):
        checks.append(dict(id=key, label=label, status=status, detail=detail,
            guide='/setup#' + guide, blocking=blocking, verified=verified))

    if plan['mode'] != 'deepseek' or plan.get('status') == 'AWAITING_SYNC':
        add('runtime-sync', '执行入口', 'unverified',
            '此目录仅供浏览与预览，不支持新执行。', 'api', blocking=True)
        return dict(mode=plan['mode'], category=plan['category'], checked_utc=datetime.now(timezone.utc).isoformat(),
            scope='interface-only', blocked=True, checks=checks, model_calls=0, resources_started=0,
            message='仅显示历史目录，未检查或操作外部环境。')

    add('python', 'Python', 'checked' if sys.version_info >= (3, 11) else 'missing',
        f'{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}；需要3.11或以上。',
        'python', blocking=sys.version_info < (3, 11), verified=sys.version_info >= (3, 11))
    packages = ['deepagents', 'langchain', 'langgraph']
    if memory:
        packages += ['psycopg', 'sentence-transformers']
    lock = resource_path(root, 'requirements-agent-full.lock.txt')
    pins = dict(re.findall(r'^([\w-]+)==([^\s\\]+)', lock.read_text(encoding='utf-8'), re.M)) if lock.is_file() else {}
    for package in packages:
        try:
            installed = metadata.version(package)
            wanted = pins.get(package)
            mismatch = bool(wanted and installed != wanted)
            add('package-' + package, package, 'missing' if mismatch else 'checked',
                '已安装' + installed + ('；锁文件要求' + wanted if mismatch else '；未加载模型。'),
                'python', blocking=mismatch, verified=not mismatch)
        except metadata.PackageNotFoundError:
            add('package-' + package, package, 'missing', '当前Python环境未安装此依赖。', 'python', blocking=True)

    present = bool(env.get('DEEPSEEK_API_KEY'))
    add('api-deepseek', 'DeepSeek凭据', 'configured' if present else 'unverified',
        'DEEPSEEK_API_KEY' + ('已配置；未发送请求，认证和余额未验证。' if present else
                              '未从环境变量检测到；既有安全凭据入口未解密或验证。'), 'api')

    docker_ok = False
    if memory or execution:
        try:
            result = subprocess.run(['docker', 'version', '--format', '{{.Server.Version}}'],
                capture_output=True, text=True, timeout=5, check=False)
            docker_ok = result.returncode == 0 and bool(result.stdout.strip())
            denied = any(word in result.stderr[:4096].lower() for word in
                         ('access is denied', 'access denied', 'permission denied', '拒绝访问'))
            add('docker', 'Docker服务', 'checked' if docker_ok else 'unverified' if denied else 'missing',
                '服务可达；未启动、创建或删除资源。' if docker_ok else
                '网页启动进程的 Docker 访问权限受限。请检查当前用户的 Docker 权限。' if denied else
                'Docker服务不可达，请检查服务是否启动及当前用户的访问权限。',
                'docker', blocking=not docker_ok, verified=docker_ok)
        except FileNotFoundError:
            add('docker', 'Docker服务', 'missing', '当前进程找不到Docker命令，请安装并确认PATH。', 'docker', blocking=True)
        except (subprocess.TimeoutExpired, OSError, UnicodeError):
            add('docker', 'Docker服务', 'unverified', 'Docker状态检查超时或不可用，未判定为通过。', 'docker', blocking=True)
    else:
        add('docker', 'Docker服务', 'not_needed', '所选代表案例不需要Docker，不连接Docker服务。', 'docker')

    if memory:
        container = env.get('AGENTGUARD_PROBE_CONTAINER_ID', '')
        if docker_ok and re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,127}', container):
            try:
                result = subprocess.run(['docker', 'inspect', '--type', 'container', '--format',
                    '{"running":{{json .State.Running}},"status":{{json .State.Status}}}', container],
                    capture_output=True, text=True, timeout=5, check=False)
                state = json.loads(result.stdout) if result.returncode == 0 and len(result.stdout) <= 4096 else {}
                running = state.get('running') is True and state.get('status') == 'running'
                add('pg', 'PG / pgvector', 'unverified' if running else 'missing',
                    '登记容器正在运行；数据库连接、pgvector及精确身份仍待原执行器核验。' if running else
                    '登记的专用PG容器未运行或状态无法确认；本页不会自动启动。', 'memory', blocking=not running)
            except (OSError, ValueError, TypeError, AttributeError, subprocess.TimeoutExpired):
                add('pg', 'PG / pgvector', 'unverified', '登记容器状态无法确认，请检查专用PG部署。', 'memory', blocking=True)
        else:
            add('pg', 'PG / pgvector', 'unverified',
                '未核验数据库连接与身份；可登记AGENTGUARD_PROBE_CONTAINER_ID检查专用容器状态。', 'memory')
        local_registered = False
        if env.get('AGENTGUARD_COMPONENTS_CONFIG'):
            try:
                from agentguard.core.local_components import load_components
                load_components(env['AGENTGUARD_COMPONENTS_CONFIG'])
                local_registered = True
            except (ValueError, OSError):
                pass
        add('memory-dsn', '记忆数据库配置', 'configured' if local_registered or env.get('AGENTGUARD_MEMORY_DSN') else 'unverified',
            '本机资源和加密凭据入口已登记；未解密密码或连接数据库，实际身份仍由原执行器核验。' if local_registered else
            '未接入本机组件配置；请按指引登记资源，不需要把数据库密码填到网页。',
            'memory', blocking=bool(env.get('AGENTGUARD_COMPONENTS_CONFIG')) and not local_registered)
        directory = (resource_path(root, Path(env.get('AGENTGUARD_EMBEDDING_MODEL_DIR') or
                         '.agentguard-models/paraphrase-multilingual-MiniLM-L12-v2'))).resolve()
        try:
            manifest = (directory / 'model-manifest.json').resolve()
            if not manifest.is_relative_to(directory) or not manifest.is_file():
                raise ValueError('manifest absent')
            if manifest.stat().st_size > 65536:
                raise ValueError('manifest too large')
            files = json.loads(manifest.read_text(encoding='utf-8'))['files']
            if not isinstance(files, list) or not 1 <= len(files) <= 64:
                raise ValueError('bounded files required')
            for item in files:
                if not isinstance(item, dict) or type(item.get('path')) is not str or type(item.get('size')) is not int or item['size'] < 0:
                    raise ValueError('invalid declared model file')
                path = (directory / item['path']).resolve()
                if not path.is_relative_to(directory) or not path.is_file() or path.stat().st_size != item['size']:
                    raise ValueError('declared model file absent or size differs')
            add('embedding', 'embedding模型', 'configured',
                '清单及文件大小匹配；未加载权重，文件摘要与检索功能待执行器核验。', 'embedding')
        except (OSError, ValueError, KeyError, TypeError):
            add('embedding', 'embedding模型', 'missing',
                '模型清单或声明文件缺失、大小不符或配置无效，请准备完整的登记模型目录。', 'embedding', blocking=True)
    else:
        add('pg', 'PG / pgvector', 'not_needed', '所选案例不需要记忆数据库。', 'memory')
        add('embedding', 'embedding模型', 'not_needed', '所选案例不需要向量检索模型，不加载权重。', 'embedding')
    if execution:
        registered = plan.get('registered_finite_exec_profile') == 'sdk-finite-copy'
        add('exec-profile', '有限exec镜像与配置', 'configured' if registered else 'unverified',
            '维护者已绑定sdk-finite-copy；真正执行仍由原权限、身份、资源与隔离门核验。' if registered else
            '本选择尚未登记有限exec运行配置；需维护者在精确新授权中绑定sdk-finite-copy。', 'docker', blocking=not registered)
        if registered:
            from scripts.finite_host import IMAGE, HELPER, CLI
            add('exec-cli', '有限exec平台入口', 'configured' if Path(CLI).is_file() else 'missing',
                '沿用Windows Docker Desktop固定执行入口；本检查不创建资源。', 'docker', blocking=not Path(CLI).is_file())
            for role, image in (('exec', IMAGE), ('helper', HELPER)):
                present = False
                if docker_ok:
                    try:
                        result = subprocess.run(['docker','image','inspect','--format','{{.Id}}',image],
                            capture_output=True,text=True,timeout=5,check=False)
                        present = result.returncode == 0 and result.stdout.strip() == image
                    except (OSError, subprocess.TimeoutExpired, UnicodeError):
                        pass
                add('image-' + role, '固定镜像 · ' + role, 'checked' if present else 'missing',
                    '固定摘要镜像已存在；未拉取、构建或启动。' if present else
                    '未确认指定摘要镜像；需维护者按部署指引准备，不自动拉取或替换镜像。',
                    'docker', blocking=not present, verified=present)

    try:
        from agentguard.core.safety import capture_capacity, GIB
        capacity = capture_capacity(root)
        known = capacity.free_memory_bytes is not None and capacity.free_disk_bytes is not None
        enough = known and min(capacity.free_memory_bytes, capacity.free_disk_bytes) >= 4 * GIB
        add('capacity', '内存与磁盘', 'checked' if enough else 'unverified',
            (f'可用内存{capacity.free_memory_bytes / GIB:.1f}GiB，磁盘{capacity.free_disk_bytes / GIB:.1f}GiB；'
             '仅检查原4GiB底线，实际并发余量仍由执行器核验。') if known else '无法确认资源余量。',
            'resources', blocking=not enough, verified=enough)
    except (OSError, ValueError):
        add('capacity', '内存与磁盘', 'unverified', '资源状态检查不可用。', 'resources', blocking=True)
    add('paths', '工作目录', 'unverified' if len(str(root)) > 160 else 'checked',
        '目录较长，建议短安装路径；最终写入路径仍须执行器核验。' if len(str(root)) > 160 else
        '项目根目录长度检查通过；最深写入路径与文件权限仍须运行时核验。', 'paths', verified=len(str(root)) <= 160)
    blocked = any(row['blocking'] for row in checks)
    return dict(mode=plan['mode'], category=plan['category'], checked_utc=datetime.now(timezone.utc).isoformat(),
        scope='read-only', blocked=blocked, checks=checks, model_calls=0, resources_started=0,
        message='存在需先处理的依赖问题。' if blocked else
                '本次只读检查未发现明确阻断项；待验证项和真实执行准入仍需分别核验。')
