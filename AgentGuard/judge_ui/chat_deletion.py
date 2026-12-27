"""Remove private conversation data without following material or project references."""
from __future__ import annotations

import os
import re
import stat

from agentguard.agent.storage import PrivateStore
from agentguard.workspaces.projects import check_path, pinned_directory


def _kind(path, expected):
    path = check_path(path)
    try:
        mode = path.lstat().st_mode
    except FileNotFoundError:
        return False
    if not expected(mode):
        raise ValueError('删除范围内有无法核对类型的对象。')
    return True


def _tree_paths(directory):
    if not _kind(directory, stat.S_ISDIR):
        return [], []
    files, directories = [], [directory]
    for folder in directories:
        for path in check_path(folder).iterdir():
            mode = check_path(path).lstat().st_mode
            if stat.S_ISDIR(mode):
                directories.append(path)
            elif stat.S_ISREG(mode):
                files.append(path)
            else:
                raise ValueError('会话目录内有无法核对的对象。')
    return files, list(reversed(directories))


def remove_file(path):
    if not _kind(path, stat.S_ISREG):
        return
    with pinned_directory(path.parent, mutable=True, private_state=True) as parent:
        if _kind(path, stat.S_ISREG):
            if os.name == 'nt':
                path.unlink()
            else:
                os.unlink(path.name, dir_fd=parent)


def _remove_directory(path):
    if not _kind(path, stat.S_ISDIR):
        return
    with pinned_directory(path.parent, mutable=True, private_state=True) as parent:
        if _kind(path, stat.S_ISDIR):
            if os.name == 'nt':
                path.rmdir()
            else:
                os.rmdir(path.name, dir_fd=parent)


def _owned_records(directory, prefix, matches, *, max_bytes=2 * 1024 * 1024):
    if not _kind(directory, stat.S_ISDIR):
        return []
    store = PrivateStore(directory, max_bytes=max_bytes)
    with store.locked():
        return [(store.path(name), row) for name in store.names(prefix)
                if matches(row := store.read(name))]


def conversation_paths(manager, sid):
    """Collect and validate exact private objects before touching any stored data."""
    from agentguard.agent.document_chunks import RESULT_BYTES

    ctx = manager._intake_context(sid)
    agent = manager.project_state_root / 'agent'
    files = []
    directories = [manager.directory / 'workspaces' / sid]

    def owned(value):
        return (value.get('owner_id'), value.get('session_id')) == (ctx.owner_id, sid)

    # Select artifacts by authenticated ownership and their private record IDs.
    # Locators of legacy records may refer to originals managed elsewhere.
    for path, row in _owned_records(agent / 'artifacts', 'artifact-', lambda row: owned(row['ref'])):
        identifier = path.stem
        if (row.get('schema') != 'agent-artifact-v1' or row['ref'].get('id') != identifier
                or re.fullmatch(r'artifact-[0-9a-f]{24}', identifier) is None):
            raise ValueError('会话产物的身份无法核对。')
        if row['locator'].get('kind') == 'blob':
            if row['locator'].get('key') != identifier:
                raise ValueError('会话产物的副本无法核对。')
            files.append(path.with_suffix('.blob'))
        files.append(path)

    office = _owned_records(agent / 'office-intake', 'office-', owned)
    if getattr(manager, '_office_service', None) is not None and any(
            row.get('state') in {'received', 'parsing'} for _, row in office):
        from .chat import ChatBusy
        raise ChatBusy('请等待本对话的办公附件解析结束后再删除。')
    files.extend(path for path, _ in office)
    files.extend(path for path, _ in _owned_records(agent / 'office-chunks', 'document-', owned,
                                                    max_bytes=RESULT_BYTES + 1024))
    files.extend(path for path, _ in _owned_records(agent / 'office-chunks' / 'cursors', 'cursor-',
                                                    lambda row: owned(row['context'])))
    for path, row in _owned_records(agent / 'remote-artifacts', 'transfer-', lambda row: owned(row['context']),
                                    max_bytes=8 * 1024 * 1024):
        if row.get('id') != path.stem:
            raise ValueError('会话下载副本的身份无法核对。')
        files.extend((path.with_suffix('.partial'), path))

    # Task IDs come from the validated journal rather than a user path or tool response.
    # Keep every journal until its dependent local state has been cleaned.
    task_records = []
    if _kind(manager.project_state_root / 'tasks', stat.S_ISDIR):
        store = manager._task_store()
        host = manager._host_context(sid)
        for row in store.list_for_session(sid, recover=False):
            if row['schema'] == 'agent-task-v2' and (row['owner_id'], row['identity_ref']) != (
                    host.owner_id, host.authenticated_identity_ref):
                raise PermissionError('任务记录属于另一会话所有者。')
            if row['pending'] or row['requires_reconciliation']:
                from .chat import ChatBusy
                raise ChatBusy('本对话有尚未核对的执行结果。请恢复对话核对后再删除。')
            task = row['id']
            directories.append(agent / 'events' / task)
            for folder in ('budgets', 'catalogs', 'effects', 'delegation'):
                files.append(agent / folder / (task + '.json'))
            for role in ('child', 'root'):
                files.append(store.directory / 'children' / (role + '-' + task[5:] + '.json'))
            task_records.append(store.directory / (task + '.json'))
    files.extend(task_records)

    trees = [_tree_paths(path) for path in directories]
    for path in files:
        _kind(path, stat.S_ISREG)
    return trees, files


def remove_conversation_paths(trees, files):
    for children, directories in trees:
        for path in children:
            remove_file(path)
        for path in directories:
            _remove_directory(path)
    for path in files:
        remove_file(path)
