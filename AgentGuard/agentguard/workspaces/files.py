"""Host-defined exclusions and bounded metadata/text utilities for projects.

These helpers do not grant model access. Model reads/search content are sent
through the guarded runtime by its host; preview/download is a human API.
"""
from __future__ import annotations

import os
from pathlib import Path
import re
import stat
import unicodedata

MAX_SCAN_ENTRIES = 5000
PAGE_SIZE = 50
MAX_TEXT_BYTES = 32 * 1024
MAX_LINES = 200
PROJECT_PENDING_FILES=('unresolved-file-operation.json','unresolved-project-change.json',
    'unresolved-project-tests.json','unresolved-project-execution.json','unresolved-project-git.json',
    'project-obligations.pending.json')


def require_resolved_effects(control, business, *, capacity_profile='legacy-v1'):
    """Historical marker files remain after success; validate sealed receipts."""
    from agentguard.core.reconciliation import EffectReconciler
    from agentguard.core.chat_stream import ChatStreamError
    from agentguard.core.api_capacity import capacity_scope
    from .projects import check_path
    check_path(control)
    folders = {p.parent for p in Path(control).glob('*/pending-effect-*.json')}
    folders.update(p.parent for p in Path(control).glob('*/effect-reconciliation.json'))
    try:
        with capacity_scope(capacity_profile):
            for folder in folders:
                check_path(folder)
                EffectReconciler(folder,business).require_resolved()
    except (ValueError,RuntimeError,OSError):
        raise ChatStreamError('file_unknown') from None

_EXCLUDED_DIRS = frozenset({'.git', '.hg', '.svn', '.venv', 'venv', '.python311',
    'node_modules', '__pycache__', '.pytest_cache', '.mypy_cache', '.ruff_cache',
    '.cache', '.tmp', '.agentguard-tmp', '.agentguard-private', '.ssh', '.aws',
    '.azure', '.gcloud', '.kube', '.gnupg', '.codex', '.claude', '.agents',
    'dist', 'build', 'coverage', '.next', '.nuxt', '.tox', '.nox',
    'private', 'credentials', 'secrets', 'keys', 'seal', 'seals'})
_CREDENTIAL_STEMS = frozenset({'credentials', 'credential', 'secrets', 'secret',
    'api_key', 'api-key', 'apikey', 'access_token', 'access-token', 'id_rsa',
    'id_ed25519', 'id_ecdsa', 'id_dsa', '.netrc', '.npmrc', '.pypirc'})
_DATA_SUFFIXES = {'.json', '.jsonl', '.csv', '.txt', '.zip', '.gz', '.tar', '.bin', '.yaml', '.yml'}
_DEVICES = {'CON', 'PRN', 'AUX', 'NUL', *(f'COM{i}' for i in range(1, 10)),
            *(f'LPT{i}' for i in range(1, 10))}


def private_root_component(name):
    """A project may be under a temporary parent, never under credential stores."""
    lower = name.casefold()
    return (lower in {'.git', '.ssh', '.aws', '.azure', '.gcloud', '.kube', '.gnupg',
                      '.agentguard-private', '.codex', '.claude', '.agents',
                      'private', 'credentials', 'secrets', 'keys', 'seal', 'seals'}
            or 'holdout' in lower or lower.startswith('sealed'))


def excluded_component(name, *, directory=False):
    lower = name.casefold()
    if (lower in _EXCLUDED_DIRS or lower.startswith('.env') or lower.endswith('.env')
            or lower in _CREDENTIAL_STEMS or Path(lower).stem in _CREDENTIAL_STEMS
            or Path(lower).suffix in {'.pem', '.key', '.pfx', '.p12', '.kdbx', '.keystore'}):
        return True
    if directory and ('holdout' in lower or lower.startswith('sealed')):
        return True
    return (not directory and Path(lower).suffix in _DATA_SUFFIXES
            and ('holdout' in lower or lower.startswith(('sealed', 'seal-'))))


def relative_parts(relative):
    if (type(relative) is not str or not relative or len(relative) > 2048
            or relative != unicodedata.normalize('NFC', relative)
            or re.search(r'[<>:"\\|?*\x00-\x1f\x7f]', relative)):
        raise ValueError('需要规范的项目内相对路径。')
    parts = relative.split('/')
    if any(not part or part in ('.', '..') or part != part.strip() or part.endswith('.')
           or part.split('.')[0].upper() in _DEVICES for part in parts):
        raise ValueError('路径不能越界或使用系统保留名称。')
    return parts


def path_allowed(parts, *, directory=False):
    return not any(excluded_component(part, directory=(index < len(parts) - 1 or directory))
                   for index, part in enumerate(parts))


def _folder(project, path):
    project.validate()
    folder = project.root if path == '' else project.path(path)
    parts = [] if path == '' else relative_parts(path)
    if parts and not path_allowed(parts, directory=True):
        raise PermissionError('不能遍历私有、封存或依赖目录。')
    if not folder.is_dir():
        raise ValueError('请选择项目内目录。')
    return folder


def _entries(project, folder, budget):
    """Read metadata under pinned directory; count even excluded entries."""
    rows, used, truncated = [], 0, False
    with project._pinned_directory(folder) as descriptor:
        with os.scandir(folder if os.name == 'nt' else descriptor) as entries:
            for entry in entries:
                if used >= budget:
                    truncated = True
                    break
                used += 1
                try:
                    relative = (folder / entry.name).relative_to(project.root).as_posix()
                    parts = relative_parts(relative)
                    # Windows DirEntry's cached stat has st_nlink/st_ino=0.
                    # Resolve actual no-follow metadata under the pinned parent
                    # so regular files remain visible and hardlinks stay denied.
                    info = ((folder / entry.name).lstat() if os.name == 'nt' else
                            os.stat(entry.name, dir_fd=descriptor, follow_symlinks=False))
                    directory = stat.S_ISDIR(info.st_mode)
                    if (not path_allowed(parts, directory=directory) or stat.S_ISLNK(info.st_mode)
                            or getattr(info, 'st_file_attributes', 0) & 0x400
                            or not directory and (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1)):
                        continue
                    rows.append(dict(path=relative, name=entry.name,
                                     kind='directory' if directory else 'file',
                                     size=0 if directory else info.st_size))
                except (ValueError, OSError):
                    continue
    rows.sort(key=lambda row: (row['kind'] != 'directory', row['path'].casefold(), row['path']))
    return rows, used, truncated


def list_files(project, *, path='', cursor=0):
    if type(cursor) is not int or cursor < 0 or cursor > MAX_SCAN_ENTRIES:
        raise ValueError('无效的目录页码。')
    rows, _, truncated = _entries(project, _folder(project, path), MAX_SCAN_ENTRIES)
    page = rows[cursor:cursor + PAGE_SIZE]
    next_cursor = cursor + len(page) if cursor + len(page) < len(rows) else None
    return dict(files=page, next_cursor=next_cursor, truncated=truncated)


def candidate_paths(project, *, path=''):
    pending, paths, used, truncated = [_folder(project, path)], [], 0, False
    while pending:
        if used >= MAX_SCAN_ENTRIES:
            truncated = True
            break
        folder = pending.pop()
        rows, scanned, more = _entries(project, folder, MAX_SCAN_ENTRIES - used)
        used += scanned
        truncated |= more
        subfolders = []
        for row in rows:
            if row['kind'] == 'directory':
                subfolders.append(project.root / row['path'])
            else:
                paths.append(row['path'])
        pending.extend(reversed(subfolders))
    return dict(paths=paths, truncated=truncated)


def _bounded_text(text, budget):
    raw = text.encode('utf-8')
    return (text, False) if len(raw) <= budget else (raw[:budget].decode('utf-8', errors='ignore'), True)


def text_snippet(text, *, start_line=1, max_lines=MAX_LINES):
    if (type(text) is not str or type(start_line) is not int or start_line < 1
            or type(max_lines) is not int or not 1 <= max_lines <= MAX_LINES):
        raise ValueError('读取范围需为有效行号，每次最多200行。')
    lines = text.splitlines(keepends=True)
    selected = lines[start_line - 1:start_line - 1 + max_lines]
    content, clipped = _bounded_text(''.join(selected), MAX_TEXT_BYTES)
    displayed = len(content.splitlines())
    end = start_line + displayed - 1 if displayed else start_line - 1
    return dict(content=content, start_line=start_line, end_line=end,
                total_lines=len(lines), truncated=clipped or end < len(lines))


def search_text(text, query, *, cursor=0):
    if (type(text) is not str or type(query) is not str or not query or len(query) > 256
            or '\x00' in query or '\n' in query or type(cursor) is not int or cursor < 0):
        raise ValueError('请输入不超过256字符的单行搜索文字。')
    matches, skipped, used, more = [], 0, 0, False
    for number, line in enumerate(text.splitlines(), 1):
        if query not in line:
            continue
        if skipped < cursor:
            skipped += 1
            continue
        if len(matches) >= PAGE_SIZE or used >= MAX_TEXT_BYTES:
            more = True
            break
        body, clipped = _bounded_text(line, MAX_TEXT_BYTES - used)
        used += len(body.encode('utf-8'))
        matches.append(dict(line=number, text=body, truncated=clipped))
        more |= clipped
    return dict(matches=matches, next_cursor=cursor + len(matches) if more else None,
                truncated=more)
