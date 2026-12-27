"""Attach a user-selected project source version to one conversation."""
import hashlib
import re
import secrets

from agentguard.agent.storage import PrivateStore
from .chat_files import FILE_BYTES


_PROJECT_SNAPSHOT = re.compile(r'inputs/(project-source-[0-9a-f]{24})\.txt\Z')
_HEX = re.compile(r'[0-9a-f]{64}\Z')


def _store(manager, sid):
    return PrivateStore(manager.project_state_root / 'agent' / 'project-materials' / sid)


def accept_project_material(manager, sid, project_id, path, sha256):
    if type(path) is not str or not 1 <= len(path) <= 512 or type(sha256) is not str or not _HEX.fullmatch(sha256):
        raise ValueError('需要预览中的项目路径和原始摘要。')
    with manager.condition:
        row = manager._load(sid)
        if row.get('archived') or manager.active == sid or sid in manager.queued:
            raise ValueError('请在空闲的对话中选择项目材料。')
        project = manager._selected_project(sid)
        if project.id != project_id or row.get('remote_target'):
            raise PermissionError('文件预览已失效，请重新打开当前本机项目。')
        project.require_resolved()
        raw = project.read_source(path)
        if not 1 <= len(raw) <= FILE_BYTES:
            raise ValueError('用于资料子任务的项目副本须为不超过 64 KiB 的文本。')
        if not secrets.compare_digest(hashlib.sha256(raw).hexdigest(), sha256):
            raise PermissionError('项目文件已变化，请重新打开文件并核对新版本。')
        name = 'project-source-' + secrets.token_hex(12)
        filename = name + '.txt'
        saved = dict(path='inputs/' + filename, project_id=project.id, source_path=path, sha256=sha256)
        record = _store(manager, sid)
        with record.locked():
            if record.path(name + '.json').exists():
                raise RuntimeError('项目副本编号冲突，请重新预览。')
            # Bind provenance before the conversation's file becomes visible.
            record.write(name + '.json', saved)
        item = manager._workspace(sid).upload(filename, raw)
        return dict(item, project_source=path)


def snapshot_source_refs(manager, sid, item):
    match = _PROJECT_SNAPSHOT.fullmatch(item['path'])
    if not match:
        return ()
    record = _store(manager, sid)
    filename = match[1] + '.json'
    with record.locked():
        if not record.path(filename).exists():
            return ()
        value = record.read(filename)
    if value.get('sha256') != item['sha256'] or value.get('path') != item['path']:
        raise PermissionError('项目副本与已确认的材料记录不符。')
    return ('project-snapshot:' + value['project_id'], 'project-relative:' + value['source_path'],
            'project-sha256:' + value['sha256'])
