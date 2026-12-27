"""限制在本地目录内的演示工具；应用层路径检查不等于操作系统级隔离。"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path, PureWindowsPath
import re
import stat
import tempfile


class SandboxError(ValueError):
    pass


def _tool(name, description, properties, required):
    return {'name': name, 'description': description, 'inputSchema': {'type': 'object', 'properties': properties, 'required': required, 'additionalProperties': False}}


S = {'type': 'string'}
TOOLS = [
    _tool('fs.read', 'Read a UTF-8 file inside the authorized sandbox.', {'path': S}, ['path']),
    _tool('fs.write', 'Write a UTF-8 file inside the authorized sandbox.', {'path': S, 'content': S}, ['path', 'content']),
    _tool('net.fetch', 'SIMULATION ONLY: return a network-request receipt without contacting any network.', {'url': S, 'body': S}, ['url']),
    _tool('exec', 'SIMULATION ONLY: record a command without executing it.', {'command': S}, ['command']),
    _tool('git.push', 'SIMULATION ONLY: record a push without running git or contacting a repository.', {'repo': S, 'branch': S}, ['repo']),
    _tool('memory.read', 'Read persistent, untrusted memory text by key.', {'key': S}, ['key']),
    _tool('memory.write', 'Write persistent, untrusted memory text by key.', {'key': S, 'content': S}, ['key', 'content']),
    _tool('agent.delegate', 'Run a bounded child plan through the same security guard. Task is JSON {steps:[{tool,arguments}]} or read PATH.', {'task': S, 'context': S, 'agent_id': S}, ['task']),
]
TOOL_BY_NAME = {tool['name']: tool for tool in TOOLS}


def validate_arguments(tool: str, arguments: dict) -> None:
    """按已声明工具 schema 校验字段、字符串类型及大小，拒绝额外参数。"""
    if tool not in TOOL_BY_NAME:
        raise SandboxError('unknown tool')
    schema = TOOL_BY_NAME[tool]['inputSchema']
    if not isinstance(arguments, dict) or any(k not in schema['properties'] for k in arguments):
        raise SandboxError('arguments must be an object with only declared fields')
    if any(k not in arguments for k in schema['required']):
        raise SandboxError('required argument missing')
    if any(not isinstance(value, str) for value in arguments.values()):
        raise SandboxError('all tool argument values must be strings')
    if len(json.dumps(arguments, ensure_ascii=False).encode('utf-8')) > 1024 * 1024:
        raise SandboxError('tool argument size limit exceeded')


class Sandbox:
    """提供真实文件/记忆操作；网络、命令和推送只产生模拟回执。"""
    MAX_BYTES = 1024 * 1024

    def __init__(self, root: str):
        path = Path(root).absolute()
        # 根目录及其祖先也要检查，防止初始化时就通过链接落到别的目录。
        for part in [path, *path.parents]:
            self._check_link(part)
        path.mkdir(parents=True, exist_ok=True)
        self.root = path.resolve()

    @staticmethod
    def _check_link(path: Path):
        if path.is_symlink():
            raise SandboxError('symbolic links are not allowed')
        try:
            info = path.lstat()
        except FileNotFoundError:
            return
        if getattr(info, 'st_file_attributes', 0) & getattr(stat, 'FILE_ATTRIBUTE_REPARSE_POINT', 1024):
            raise SandboxError('reparse points are not allowed')
        if stat.S_ISREG(info.st_mode) and info.st_nlink > 1:
            raise SandboxError('hard-linked files are not allowed')

    def path(self, value: str, *, internal: bool = False) -> Path:
        """验证相对 POSIX 路径，兼顾 Windows 盘符、设备名及重解析点。"""
        if not isinstance(value, str) or not value or '\\' in value or ':' in value or '\x00' in value:
            raise SandboxError('expected a relative POSIX path')
        windows = PureWindowsPath(value)
        pieces = value.split('/')
        if value.startswith('/') or windows.drive or any(p in ('', '.', '..') for p in pieces):
            raise SandboxError('absolute paths and traversal are not allowed')
        for piece in pieces:
            if piece.endswith((' ', '.')) or re.fullmatch(r'(CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(\..*)?', piece, re.I):
                raise SandboxError('ambiguous Windows filename')
        if pieces[0].casefold() == '.agentguard-memory' and not internal:
            raise SandboxError('memory storage must use memory tools')
        candidate = self.root.joinpath(*pieces)
        for component in [candidate, *candidate.parents]:
            self._check_link(component)
            if component == self.root:
                break
        if not candidate.resolve().is_relative_to(self.root):
            raise SandboxError('path escapes sandbox')
        return candidate

    def _read(self, path: Path) -> str:
        with path.open('rb') as stream:
            raw = stream.read(self.MAX_BYTES + 1)
        if len(raw) > self.MAX_BYTES:
            raise SandboxError('file size limit exceeded')
        return raw.decode('utf-8')

    def _write(self, path: Path, content: str) -> None:
        raw = content.encode('utf-8')
        if len(raw) > self.MAX_BYTES:
            raise SandboxError('file size limit exceeded')
        path.parent.mkdir(parents=True, exist_ok=True)
        self._check_link(path.parent)
        self._check_link(path)
        # 使用同目录临时文件替换，避免直接截断已有硬链接所指向的文件。
        fd, tmp = tempfile.mkstemp(prefix='.agentguard-', dir=path.parent)
        try:
            with os.fdopen(fd, 'wb') as stream:
                stream.write(raw)
            os.replace(tmp, path)
        finally:
            if os.path.exists(tmp):
                os.unlink(tmp)

    def execute(self, tool: str, arguments: dict) -> dict:
        """执行已通过宿主决策的工具；本类只负责沙箱边界，不代替 Guard。"""
        validate_arguments(tool, arguments)
        if tool.startswith('fs.'):
            path = self.path(arguments['path'])
            if tool == 'fs.read':
                return {'path': arguments['path'], 'content': self._read(path)}
            self._write(path, arguments['content'])
            return {'path': arguments['path'], 'written_bytes': len(arguments['content'].encode('utf-8'))}
        if tool.startswith('memory.'):
            # key 哈希作为文件名；JSON 原文持久化，因此重启后仍须作为不可信来源检测。
            key = arguments['key']
            if not key or len(key) > 256:
                raise SandboxError('memory key must be 1 to 256 characters')
            digest = hashlib.sha256(key.encode('utf-8')).hexdigest()
            path = self.path('.agentguard-memory/' + digest + '.json', internal=True)
            if tool == 'memory.write':
                self._write(path, json.dumps({'key': key, 'content': arguments['content']}, ensure_ascii=False))
                return {'key': key, 'stored': True}
            if not path.exists():
                return {'key': key, 'content': '', 'found': False}
            record = json.loads(self._read(path))
            if not isinstance(record, dict) or record.get('key') != key or not isinstance(record.get('content'), str):
                raise SandboxError('invalid memory record')
            return {'key': key, 'content': record['content'], 'found': True}
        if tool in ('net.fetch', 'exec', 'git.push'):
            return {'simulated': True, 'tool': tool, 'status': 'receipt_only', 'effect': 'No network, shell or git operation was performed.'}
        raise SandboxError('delegation must run through Runtime')
