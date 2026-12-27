"""Assemble the Windows archive viewer from an explicit list of public assets."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import sys
from zipfile import ZipFile, ZIP_DEFLATED, ZipInfo

from agentguard.infrastructure.resources import resource_path
from judge_ui import archive_reader, portable, trace_workbench, v12_results
from judge_ui.v10_presentation import published_records, presentation
from scripts.check_published_integrity import verify

ROOT = Path(__file__).resolve().parents[1]
ENTRY = '启动破晓智盾.cmd'
LAUNCHER = r"""@echo off
setlocal
chcp 65001 >nul
"%~dp0app\runtime\python.exe" -I -S -B -X utf8 -m judge_ui.portable %*
if errorlevel 1 (
  echo Startup failed. Extract the complete ZIP to a new folder and try again.
  if "%~1"=="" pause
  exit /b 1
)
exit /b 0
"""
NOTICE = """破晓智盾 | Windows x64 离线工作台
请先完整解压，再双击“启动破晓智盾.cmd”。浏览器会打开本机地址。关闭启动窗口即可退出。
若浏览器没有自动打开，请复制启动窗口中的地址。只在本机使用，无需安装依赖、输入密钥或联网。
防护对比、测试集、历史回放和溯源使用公开归档。对话草稿与文本阅读只在浏览器中处理，离开前请下载。
CVE50 展示 v12 Thinking 汇总和逐案结果。机制复刻提供历史溯源图谱，隔离容器记录展示已有证据。
本包不含模型服务、在线审阅、实验执行器、原始轨迹或内部推理。历史批次与当前结果分开统计。
运行环境许可见 app/runtime/LICENSE.txt。请勿将本包作为通用 Python 环境使用。
"""


def encode(value):
    return json.dumps(value, ensure_ascii=False, separators=(',', ':'), allow_nan=False).encode()


def runtime(base):
    if sys.version_info[:2] != (3, 11) or sys.platform != 'win32' or sys.maxsize <= 2**32:
        raise RuntimeError('Build using CPython 3.11 on Windows x64')
    for name in ('python.exe','python311.dll','python3.dll','vcruntime140.dll',
                 'vcruntime140_1.dll','LICENSE.txt'):
        yield name, (base / name).read_bytes()
    for name in ('_socket','select','unicodedata','_bz2','_lzma','_queue','_decimal'):
        part = 'DLLs/' + name + '.pyd'
        yield part, (base / part).read_bytes()
    for file in sorted((base/'Lib').glob('*.py')):
        if file.stem in sys.stdlib_module_names and not file.is_symlink():
            yield 'Lib/' + file.name, file.read_bytes()
    for folder in ('encodings','collections','email','http','json','urllib','re','html',
                   'importlib','logging','concurrent'):
        for file in sorted((base/'Lib'/folder).rglob('*.py')):
            if not file.is_symlink():
                yield file.relative_to(base).as_posix(), file.read_bytes()
    yield 'python311._pth', b'Lib\r\nDLLs\r\n.\r\n..\r\n'


def payload(base):
    stats = verify()
    records = published_records(ROOT)
    rows = records['rows']
    if len(rows) != stats['published']:
        raise ValueError('Wrong record count')
    for row in rows:
        if row['trace_verified'] and not (archive_reader.event_timeline(ROOT,row)
                                           and trace_workbench.graph_record(ROOT,row)):
            raise ValueError('Missing graph or timeline')
    yield 'published.json', encode(records)
    yield 'overview.json', encode(presentation(ROOT))
    for name in v12_results.FILES:
        yield name, resource_path(ROOT,name).read_bytes()
    receipts = resource_path(ROOT, v12_results.RECEIPTS)
    if receipts.is_file():
        yield v12_results.RECEIPTS, receipts.read_bytes()
    for name in ('judge_ui','agentguard','agentguard/core','agentguard/infrastructure','agentguard/provenance'):
        yield name+'/__init__.py', b''
    for name in ('judge_ui/portable.py','judge_ui/v12_results.py','judge_ui/archive_reader.py','judge_ui/trace_workbench.py',
                 'judge_ui/trace_view.py','agentguard/infrastructure/resources.py',
                 'agentguard/provenance/view_evidence.py'):
        yield name, (ROOT/name).read_bytes()
    for asset in sorted((ROOT/'judge_ui/workbench_assets').iterdir()):
        if asset.suffix in {'.css','.html','.js'}:
            yield asset.relative_to(ROOT).as_posix(), asset.read_bytes()
    for name in portable.FILES:
        part = 'judge_ui/assets/'+name
        body = (ROOT/part).read_bytes()
        if name == 'live_compare.html':
            if body.count(b'/assets/live_compare.js') != 1:
                raise ValueError('Unexpected comparison template')
            body = body.replace(b'/assets/live_compare.js', b'/assets/portable_compare.js')
        if name in ('live_compare.html','home.html'):
            body = body.decode().replace('开始对话','对话草稿').replace('文档审阅','文档阅读').encode()
        yield part, body
    yield 'data/current/resource-layout.json', encode(dict(schema='agentguard-resource-layout-v1',aliases={}))
    for name,digest in ((archive_reader._EVENT_FILE,archive_reader._EVENT_SHA256),
                        (trace_workbench.BUNDLE,trace_workbench.DIGEST)):
        body = resource_path(ROOT,name).read_bytes()
        if sha256(body).hexdigest() != digest:
            raise ValueError('Archive digest mismatch')
        yield name, body
    for name, body in runtime(base):
        yield 'runtime/'+name, body


def build(target, base):
    if target.exists():
        raise FileExistsError('Choose a new output path')
    items = dict(payload(base))
    items['inventory.json'] = encode({name:sha256(body).hexdigest() for name,body in items.items()})
    target.parent.mkdir(parents=True,exist_ok=True)
    with ZipFile(target,'x') as output:
        def put(name, body):
            output.writestr(ZipInfo(name,(2026,1,1,0,0,0)),body,compress_type=ZIP_DEFLATED)
        put(ENTRY,LAUNCHER.replace('\n','\r\n').encode('ascii'))
        put('使用说明.txt',NOTICE.encode('utf-8-sig'))
        for name, body in sorted(items.items()):
            put('app/'+name,body)
    with ZipFile(target) as check:
        if check.testzip() is not None:
            raise ValueError('ZIP failed validation')
    print(target, target.stat().st_size, sha256(target.read_bytes()).hexdigest(),flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output',type=Path,required=True)
    parser.add_argument('--runtime',type=Path,default=ROOT/'.python311')
    args = parser.parse_args()
    build(args.output, args.runtime)

