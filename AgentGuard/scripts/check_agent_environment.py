"""Read-only installation hints; never authenticate, load models or start services."""
from __future__ import annotations

import argparse
from dataclasses import asdict, dataclass
from importlib import metadata
import json
import os
from pathlib import Path
import shutil
import subprocess  # Deliberately not used: checks must not execute external commands.
import sys


@dataclass(frozen=True)
class ComponentCheck:
    id: str
    state: str
    required_for: list[str]
    remediation: str
    command_preview: str


def inspect_environment(root: Path, *, environ=None) -> dict:
    """Report package metadata and configuration presence, never their contents.

    A configured key, CLI, or DSN is not evidence of successful authentication,
    a running daemon, or a usable model. Optional failures cannot block the page.
    """
    env = os.environ if environ is None else environ
    rows = []
    python_ok = sys.version_info >= (3, 11)
    rows.append(ComponentCheck('python', 'ready' if python_ok else 'missing', ['page', 'chat'],
        '安装 Python 3.11 并在工程目录运行 tools/setup_review.cmd。', 'py -3.11 --version'))
    required_ok = python_ok
    for package in ('deepagents', 'langchain', 'langgraph'):
        try:
            metadata.version(package)
            state = 'installed_unverified'
        except metadata.PackageNotFoundError:
            state = 'not_installed'
            required_ok = False
        rows.append(ComponentCheck(package, state, ['page', 'chat'],
            '用工程的同一 Python 环境执行 tools/setup_review.cmd；不要逐个升级依赖。',
            '.venv/Scripts/python.exe -m pip install --require-hashes -r requirements-agent-full.lock.txt'))
    rows.append(ComponentCheck('deepseek', 'configured_unverified' if env.get('DEEPSEEK_API_KEY') else 'not_configured',
        ['chat_model', 'guard_review'],
        '用 tools/配置API.cmd 配置 DeepSeek 的 DEEPSEEK_API_KEY，完成后双击启动破晓智盾.cmd。此检查不读取文件或验证余额。',
        '.venv/Scripts/python.exe -m judge_ui --enable-chat --deepseek-credentials-file .agentguard-private/keys/deepseek.env'))
    rows.append(ComponentCheck('docker', 'cli_found_unverified' if shutil.which('docker') else 'not_found',
        ['isolated_code', 'browser', 'office_generation', 'mcp'],
        '按 COMPONENT_SETUP.md 安装并启动 Docker Desktop 的 Linux 引擎，准备对应镜像；本检查不访问 Docker。',
        'docker version'))
    rows.append(ComponentCheck('postgres', 'configured_unverified' if env.get('AGENTGUARD_MEMORY_DSN') else 'not_configured',
        ['attack_memory_experiments'],
        '仅攻防验证的专用向量记忆实验需要 PG/pgvector；按部署指南使用 tools/prepare_components.cmd 配置。普通聊天与 SQLite 记忆不需要。',
        'tools/prepare_components.cmd plan --port auto'))
    rows.append(ComponentCheck('embedding', 'configured_unverified' if env.get('AGENTGUARD_EMBEDDING_MODEL_DIR') else 'not_configured',
        ['attack_memory_experiments'],
        '按部署指南下载固定 embedding 资源并登记；本检查不读取清单、加载权重或联网下载。',
        'tools/prepare_components.cmd check'))
    for package, feature, requirement in (
        ('Pillow', 'images', 'requirements-chat-images.txt'),
        ('pypdf', 'pdf_reading', 'requirements-chat-documents.txt'),
        ('websockets', 'remote_connector', 'requirements-connector.txt'),
    ):
        try:
            metadata.version(package)
            state = 'installed_unverified'
        except metadata.PackageNotFoundError:
            state = 'not_installed'
        rows.append(ComponentCheck(package, state, [feature],
            '仅该功能需要此可选依赖；安装后重启网页服务。',
            '.venv/Scripts/python.exe -m pip install -r ' + requirement))
    return {
        'schema': 'agentguard-environment-check-v1',
        'root': str(Path(root).absolute()),
        'chat_startup': 'ready' if required_ok else 'needs_installation',
        'components': [asdict(row) for row in rows],
        'resources_started': 0, 'model_requests': 0,
        'scope': 'package metadata, command presence and environment presence only; no resource readiness claim',
        'guides': ['docs/current/DEPLOYMENT_GUIDE.md', 'docs/current/COMPONENT_SETUP.md', 'docs/current/CHAT_GUIDE.md'],
    }


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.parse_args(argv)
    report = inspect_environment(Path(__file__).resolve().parents[1])
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0 if report['chat_startup'] == 'ready' else 2


if __name__ == '__main__':
    raise SystemExit(main())
