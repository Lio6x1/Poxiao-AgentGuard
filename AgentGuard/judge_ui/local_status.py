"""Local diagnostics for the offline viewer. No network, model or credential probes."""
import csv
import hashlib
import json
from importlib import metadata
import platform
import re
import sys

from agentguard.infrastructure.resources import resource_path
from .archive_reader import _EVENT_FILE, _EVENT_SHA256
from .trace_workbench import BUNDLE, DIGEST
from .v10_presentation import published_records
from .v14_evidence import INDEX, INDEX_SHA256
from .v14_results import TABLES, public_results


def _verify_digest(root, path, expected, limit):
    if path.resolve() != path.absolute() or not path.resolve().is_relative_to(root.resolve()):
        raise ValueError('unexpected resource location')
    if path.stat().st_size > limit or not path.is_file():
        raise ValueError('invalid resource')
    with path.open('rb') as stream:
        if hashlib.file_digest(stream, 'sha256').hexdigest() != expected:
            raise ValueError('file differs from release')


def _formal_results(root):
    # Read only the fixed public CSV names, never paths supplied by the manifest.
    manifest = root / 'DELIVERY_MANIFEST.json'
    if manifest.resolve() != manifest.absolute() or manifest.stat().st_size > 4 * 1024 * 1024:
        raise ValueError('invalid delivery manifest')
    inventory = json.loads(manifest.read_text(encoding='utf-8'))
    if not isinstance(inventory, dict) or not isinstance(inventory.get('files'), dict):
        raise ValueError('invalid delivery inventory')
    tables = {filename for filename, _, _ in TABLES.values()}
    for filename in tables | {'summary.csv', 'counts.csv', 'rerun_history.csv'}:
        name = 'data/current/v14_results/' + filename
        _verify_digest(root, root / name, inventory['files'][name], 4 * 1024 * 1024)
    total = sum(int(row['n']) for row in public_results(root))
    return f'{len(tables)} 张正式表、{total:,} 条记录，逐题表、汇总、计数和补跑历史与交付清单一致。'


def index_status(root):
    """Check formal and historical public projections independently."""
    for label, name, expected, limit in (
        ('正式溯源索引', INDEX, INDEX_SHA256, 3_000_000),
        ('历史主链图谱', BUNDLE, DIGEST, 64 * 1024 * 1024),
        ('历史事件时间线', _EVENT_FILE, _EVENT_SHA256, 8 * 1024 * 1024),
    ):
        filename = name.rsplit('/', 1)[-1]
        try:
            path = resource_path(root, name)
            _verify_digest(root, path, expected, limit)
        except FileNotFoundError:
            yield label, 'attention', f'缺少 {filename}，请恢复同一批次的公开索引。'
        except (OSError, ValueError):
            yield label, 'attention', f'{filename} 无法核验，请检查文件及批次。'
        else:
            yield label, 'ok', '公开索引与发布版本一致'


def local_status(root, ready, failed, interactive_chat=False, *, live_exec=False):
    items = []

    def add(label, state, detail):
        items.append(dict(label=label, state=state, detail=detail))

    version = platform.python_version()
    where = '虚拟环境' if sys.prefix != sys.base_prefix else '独立解释器'
    add('本机服务', 'ok', f'Python {version} · {where} · 已启动')
    try:
        lock = (root / 'requirements-agent-full.lock.txt').read_text(encoding='utf-8-sig')
        expected = re.findall(r'^([\w.-]+)(?:\[[\w,.-]+\])?==([^\s;]+)', lock, flags=re.MULTILINE)
        installed = {d.name.lower().replace('_', '-'): d.version for d in metadata.distributions() if d.name}
        mismatch = [name for name,v in expected if installed.get(name.lower().replace('_', '-')) != v]
        if not expected:
            raise ValueError('missing lock entries')
        count = f'{len(expected)-len(mismatch)}/{len(expected)} 项版本一致'
        add('工程依赖', 'attention' if mismatch else 'ok',
            count + ('，待核对 ' + '、'.join(mismatch[:6]) if mismatch else ''))
    except (ValueError, OSError, TypeError):
        add('工程依赖', 'attention', '无法核对锁定清单，请检查工程和解释器。')
    try:
        add('实验结果', 'ok', _formal_results(root))
    except (ValueError, OSError, TypeError, KeyError, csv.Error):
        add('实验结果', 'attention', '正式评测文件缺失或不匹配，请核对交付清单和逐题表。')
    try:
        records = published_records(root)['rows']
        if len(records) != 3310:
            raise ValueError('incomplete archive')
        add('历史归档', 'ok', '3,310 条归档与案例索引一致。')
    except (ValueError, OSError, TypeError, KeyError):
        add('历史归档', 'attention', '数据缺失或批次不匹配，请检查归档文件。')
    for result in index_status(root):
        add(*result)
    if not ready:
        add('历史工作台', 'pending', '正在核验本地目录，完成后自动更新')
    elif failed:
        add('历史工作台', 'attention', '目录校验失败。请核对公开材料，恢复后重启本机服务。')
    else:
        add('历史工作台', 'ok', '目录已加载，单个案例的图谱仍需对应原件')
    if interactive_chat:
        add('普通对话', 'ok', '已启用。模型配置状态见对话页，发送消息可能产生费用。')
        add('防护对比', 'ok', '已启用实时执行，发送请求可能产生模型费用。' if live_exec else '仅可预览，未启用实时执行。')
        add('外部组件', 'unchecked', '未检测数据库或容器。')
        return {'mode':'chat', 'items': items}
    add('模型与外部组件', 'unchecked', '离线模式未连接模型、数据库或容器。仅可预览，不会下发任务。')
    return {'mode':'offline', 'items': items}
