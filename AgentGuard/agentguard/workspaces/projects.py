"""Persistent, revocable user project bindings. No HTTP or model authority here."""
from __future__ import annotations

from contextlib import contextmanager, ExitStack
import json
import os
from pathlib import Path
import re
import secrets
import stat
import threading
import time

from agentguard.core.chat_stream import ChatStreamError

MAX_FILE_BYTES = 64 * 1024
_REGISTRY_BYTES = 256 * 1024
_LOCKS: dict[str, threading.RLock] = {}
_LOCKS_GUARD = threading.Lock()
_ID = re.compile(r'project-[0-9a-f]{24}\Z')


def check_path(path):
    """Check lexical lineage without following links or reading file bytes."""
    path = Path(path).absolute()
    for part in (path, *path.parents):
        try:
            info = part.lstat()
        except FileNotFoundError:
            continue
        if (stat.S_ISLNK(info.st_mode) or getattr(info, 'st_file_attributes', 0) & 0x400
                or stat.S_ISREG(info.st_mode) and info.st_nlink != 1):
            raise ValueError('项目不能使用符号链接、重解析点或硬链接。')
    return path


def _identity(info):
    return info.st_dev, info.st_ino


@contextmanager
def _mutable_directory(path, *, parent=None):
    """Host-state directory: permit child updates, still deny directory deletion.

    Windows READ-only sharing also prevents replacing a child entry. Add WRITE
    sharing for this directory only; never add DELETE sharing or weaken file
    handles. Ordinary project reads retain core's original handle flags.
    """
    from agentguard.core import backend
    if os.name != 'nt':
        with backend._opened(path, directory=True, parent=parent) as descriptor:
            yield descriptor
        return
    import ctypes
    from ctypes import wintypes
    import msvcrt
    api = ctypes.WinDLL('kernel32', use_last_error=True)
    api.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD,
        wintypes.LPVOID, wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
    api.CreateFileW.restype = wintypes.HANDLE
    api.CloseHandle.argtypes = [wintypes.HANDLE]
    handle = api.CreateFileW(str(path), 0x80000000, 3, None, 3, 0x02200000, None)
    if handle == wintypes.HANDLE(-1).value:
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        descriptor = msvcrt.open_osfhandle(handle, os.O_RDONLY | os.O_BINARY)
    except BaseException:
        api.CloseHandle(handle)
        raise
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISDIR(info.st_mode) or getattr(info, 'st_file_attributes', 0) & 0x400:
            raise PermissionError('控制目录不能是重解析点或非目录对象。')
        yield descriptor
    finally:
        os.close(descriptor)


@contextmanager
def pinned_directory(path, *, mutable=False, private_state=False, _state_check=None, _state_deadline=None):
    """Pin every ancestor and the requested directory with core no-follow handles."""
    from agentguard.core import backend
    path = check_path(path)
    if type(private_state) is not bool:raise ValueError('Explicit host-state handle policy required.')
    lineage = [*reversed(path.parents), path]
    identities = [_identity(part.lstat()) for part in lineage]
    until=time.monotonic()+.27 if _state_deadline is None else _state_deadline
    delays=(.01,.02,.04,.08,.12);failure=None
    for attempt in range(6):
        if attempt:
            remaining=until-time.monotonic()
            if remaining<=0:raise failure
            time.sleep(min(delays[attempt-1],remaining))
            if time.monotonic()>=until:raise failure
        if any(_identity(check_path(part).lstat())!=expected for part,expected in zip(lineage,identities)):
            raise PermissionError('项目目录在访问时发生变化。')
        if _state_check is not None:_state_check()
        stack=ExitStack();parent=None;failure=None
        try:
            for part,expected in zip(lineage,identities):
                opener=(_mutable_directory(part,parent=parent) if mutable else backend._opened(part,directory=True,parent=parent))
                try:parent=stack.enter_context(opener)
                except OSError as error:
                    if not private_state or getattr(error,'winerror',None) not in (32,33) or attempt==5:raise
                    failure=error;break
                if _identity(os.fstat(parent))!=expected:raise PermissionError('项目目录在访问时发生变化。')
        except BaseException:stack.close();raise
        if failure is None:break
        stack.close()
    with stack:
        yield parent
        # POSIX directory handles survive rename. Reject namespace swaps too.
        for part, expected in zip(lineage, identities):
            if _identity(check_path(part).lstat()) != expected:
                raise PermissionError('项目目录在访问期间被替换。')


@contextmanager
def pinned_file(path, *, create=False, private_state=False):
    """Host-internal file handle helper; callers separately enforce authority."""
    from agentguard.core import backend
    path = check_path(path)
    if type(private_state) is not bool:raise ValueError('Explicit host-state handle policy required.')
    until=time.monotonic()+.27
    before = None if create else path.lstat()
    def signature(info):return info.st_dev,info.st_ino,info.st_size,info.st_mtime_ns,info.st_ctime_ns
    frozen=None if before is None else signature(before)
    def unchanged():
        target=check_path(path)
        if create:
            if target.exists():raise PermissionError('Private creation target appeared while waiting.')
        else:
            info=target.lstat()
            if not stat.S_ISREG(info.st_mode) or info.st_nlink!=1 or signature(info)!=frozen:
                raise PermissionError('Original private record changed while waiting.')
    with pinned_directory(path.parent,private_state=private_state,
            _state_check=unchanged if private_state else None,_state_deadline=until) as parent:
        if private_state:unchanged()
        with backend._opened(path, parent=parent, write=create, create=create) as descriptor:
            info = os.fstat(descriptor)
            if (info.st_nlink != 1 or before is not None
                    and _identity(info) != _identity(before)):
                raise PermissionError('文件对象在访问时发生变化。')
            yield descriptor
            after = os.fstat(descriptor)
            if after.st_nlink != 1 or _identity(check_path(path).lstat()) != _identity(after):
                raise PermissionError('文件对象在访问期间被替换。')


def _read_bytes(path, maximum, *, private_state=False):
    with pinned_file(path,private_state=private_state) as descriptor:
        if os.fstat(descriptor).st_size > maximum:
            raise ValueError('文件超过读取上限。')
        raw = bytearray()
        while len(raw) <= maximum:
            block = os.read(descriptor, min(8192, maximum + 1 - len(raw)))
            if not block:
                break
            raw.extend(block)
        if len(raw) > maximum:
            raise ValueError('文件超过读取上限。')
    return bytes(raw)


def _unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError('项目登记包含重复字段。')
        result[key] = value
    return result


class ProjectRegistry:
    """Registrations are only minted by the authenticated human-facing host."""

    def __init__(self, state_root):
        self.state_root = check_path(Path(state_root).absolute())
        self.state_root.mkdir(parents=True, exist_ok=True)
        check_path(self.state_root)
        self._identity = _identity(self.state_root.lstat())
        self._file = self.state_root / 'projects.json'
        with _LOCKS_GUARD:
            self._lock = _LOCKS.setdefault(os.path.normcase(str(self.state_root)), threading.RLock())
        with self._lock:
            if not self._file.exists():
                self._save({'schema': 'project-registry-v1', 'projects': []})
            else:
                self._read()

    def _validate_state(self):
        if _identity(check_path(self.state_root).lstat()) != self._identity:
            raise PermissionError('项目登记目录已变化。')

    def _read(self):
        self._validate_state()
        try:
            state = json.loads(_read_bytes(self._file, _REGISTRY_BYTES).decode('utf-8'),
                               object_pairs_hook=_unique)
        except (UnicodeError, json.JSONDecodeError):
            raise ValueError('项目登记损坏，不能继续操作。') from None
        if (type(state) is not dict or set(state) != {'schema', 'projects'}
                or state['schema'] != 'project-registry-v1' or type(state['projects']) is not list
                or len(state['projects']) > 500):
            raise ValueError('项目登记格式无效。')
        seen = set()
        for row in state['projects']:
            if (type(row) is not dict
                    or set(row) != {'id', 'display_name', 'root', 'allow_write', 'identity', 'revoked'}
                    or type(row['id']) is not str or not _ID.fullmatch(row['id'])
                    or row['id'] in seen or type(row['root']) is not str
                    or not Path(row['root']).is_absolute() or type(row['display_name']) is not str
                    or type(row['allow_write']) is not bool or type(row['revoked']) is not bool
                    or type(row['identity']) is not list or len(row['identity']) != 2
                    or any(type(item) is not int for item in row['identity'])):
                raise ValueError('项目登记内容无效。')
            seen.add(row['id'])
        return state

    def _save(self, state):
        self._validate_state()
        body = json.dumps(state, ensure_ascii=False, sort_keys=True).encode('utf-8')
        if len(body) > _REGISTRY_BYTES:
            raise ValueError('项目登记数量超过上限。')
        temporary = self.state_root / ('.projects-' + secrets.token_hex(12) + '.tmp')
        try:
            with pinned_file(temporary, create=True) as descriptor:
                offset = 0
                while offset < len(body):
                    written = os.write(descriptor, body[offset:])
                    if written <= 0:
                        raise OSError('project state write made no progress')
                    offset += written
                os.fsync(descriptor)
            with pinned_directory(self.state_root, mutable=True):
                check_path(self._file)
                os.replace(temporary, self._file)
        finally:
            if temporary.exists():
                check_path(temporary).unlink()

    @staticmethod
    def _metadata(row):
        return {key: row[key] for key in ('id', 'display_name', 'root', 'allow_write')}

    def _record(self, project_id):
        if type(project_id) is not str or not _ID.fullmatch(project_id):
            raise ValueError('无效的项目编号。')
        with self._lock:
            row = next((item for item in self._read()['projects'] if item['id'] == project_id), None)
            if row is None or row['revoked']:
                raise PermissionError('项目未授权或授权已撤销。')
            return row

    def register(self, root: str, *, allow_write: bool = False):
        from .files import private_root_component
        if type(root) is not str or not root or type(allow_write) is not bool:
            raise ValueError('请提供项目绝对路径和明确的写入权限。')
        supplied = Path(root)
        if not supplied.is_absolute() or root.startswith(('\\\\', '//')):
            raise ValueError('需要本机项目的绝对路径。')
        check_path(supplied)
        path = check_path(supplied.resolve(strict=True))
        if (not path.is_dir() or path == Path(path.anchor) or path == Path.home().resolve()
                or path.is_relative_to(self.state_root) or self.state_root.is_relative_to(path)
                or any(private_root_component(part) for part in path.parts[1:])):
            raise ValueError('请选择独立项目目录，不能授权整盘、用户目录或私有目录。')
        with pinned_directory(path) as descriptor:
            identity = list(_identity(os.fstat(descriptor)))
            with self._lock:
                state = self._read()
                existing = next((row for row in state['projects']
                                 if not row['revoked'] and row['identity'] == identity), None)
                if existing:
                    existing['root'], existing['display_name'] = str(path), path.name
                    existing['allow_write'] = allow_write
                    self._save(state)
                    return self._metadata(existing)
                if len(state['projects']) >= 500:
                    raise ValueError('项目登记数量超过上限。')
                for row in state['projects']:
                    other = Path(row['root'])
                    if not row['revoked'] and (path.is_relative_to(other) or other.is_relative_to(path)):
                        raise ValueError('该目录与已登记项目重叠，请使用已有项目或先撤销授权。')
                row = dict(id='project-' + secrets.token_hex(12), display_name=path.name,
                           root=str(path), allow_write=allow_write, identity=identity, revoked=False)
                state['projects'].append(row)
                self._save(state)
                return self._metadata(row)

    def get(self, project_id):
        result = ProjectWorkspace(self, self._record(project_id))
        result.validate()
        return result

    def list(self):
        with self._lock:
            return [self._metadata(row) for row in self._read()['projects'] if not row['revoked']]

    def revoke(self, project_id):
        self._record(project_id)
        with self._lock:
            state = self._read()
            next(row for row in state['projects'] if row['id'] == project_id)['revoked'] = True
            self._save(state)


class ProjectWorkspace:
    def __init__(self, registry, row):
        self.registry, self.id = registry, row['id']
        self.root = Path(row['root'])
        self.control = registry.state_root / 'controls' / self.id
        self._identity = tuple(row['identity'])

    def validate(self):
        row = self.registry._record(self.id)
        if (Path(row['root']) != self.root or tuple(row['identity']) != self._identity
                or _identity(check_path(self.root).lstat()) != self._identity
                or not self.root.is_dir()):
            raise PermissionError('项目目录已移动或替换，请重新登记。')
        return row

    def metadata(self):
        return self.registry._metadata(self.validate())

    def prepare(self):
        self.validate()
        check_path(self.control).mkdir(parents=True, exist_ok=True)
        check_path(self.control)

    def path(self, relative, *, write=False):
        return self._path(relative,write=write,maximum=MAX_FILE_BYTES)

    def source_path(self, relative):
        """Separate source-reading capability; never raises the legacy writer cap."""
        return self._path(relative,write=False,maximum=1024*1024)

    def _path(self, relative, *, write, maximum):
        from .files import relative_parts, path_allowed
        row = self.validate()
        parts = relative_parts(relative)
        if not path_allowed(parts):
            raise PermissionError('该路径属于私有配置、封存材料或排除目录。')
        if write and not row['allow_write']:
            raise PermissionError('此项目只允许读取。')
        path = check_path(self.root.joinpath(*parts))
        if path.exists():
            info = path.lstat()
            if not stat.S_ISREG(info.st_mode) and not stat.S_ISDIR(info.st_mode):
                raise ValueError('只能访问普通项目文件和目录。')
            if stat.S_ISDIR(info.st_mode) and not path_allowed(parts, directory=True):
                raise PermissionError('不能访问私有、封存或依赖目录。')
            if write and stat.S_ISDIR(info.st_mode):
                raise ValueError('写入目标必须是文件。')
            if stat.S_ISREG(info.st_mode) and info.st_size > maximum:
                raise ValueError('项目文件超过本入口读取上限。')
        elif not write:
            raise FileNotFoundError(relative)
        elif not path.parent.is_dir():
            raise ValueError('目标文件的目录不存在，请选择已有目录。')
        return path

    def read_source(self, relative):
        path=self.source_path(relative)
        if not path.is_file():raise ValueError('源读取只接受普通文件。')
        with self._pinned_directory(path.parent):
            raw=_read_bytes(path,1024*1024)
            self.validate()
        text=raw.decode('utf-8-sig')
        if '\x00' in text:raise ValueError('源文件不是UTF-8文本。')
        return raw

    @contextmanager
    def _pinned_directory(self, path):
        self.validate()
        path = Path(path)
        if path != self.root:
            relative = path.relative_to(self.root).as_posix()
            if self.path(relative) != path:
                raise PermissionError('目录不在项目中。')
        with pinned_directory(path) as descriptor:
            self.validate()
            yield descriptor
            self.validate()

    @contextmanager
    def _pinned_file(self, path, *, create=False):
        path = Path(path)
        relative = path.relative_to(self.root).as_posix()
        if self.path(relative, write=create) != path:
            raise PermissionError('文件不在项目中。')
        with self._pinned_directory(path.parent):
            with pinned_file(path, create=create) as descriptor:
                self.validate()
                yield descriptor
                self.validate()

    def download(self, relative):
        path = self.path(relative)
        with self._pinned_file(path) as descriptor:
            raw = bytearray()
            while len(raw) <= MAX_FILE_BYTES:
                block = os.read(descriptor, min(8192, MAX_FILE_BYTES + 1 - len(raw)))
                if not block:
                    break
                raw.extend(block)
            if len(raw) > MAX_FILE_BYTES:
                raise ValueError('单个项目文件最多64KiB。')
        content = bytes(raw)
        text = content.decode('utf-8-sig')
        if '\x00' in text:
            raise ValueError('当前仅支持UTF-8文本文件。')
        return content

    def require_resolved(self):
        self.validate()
        check_path(self.control)
        from .files import PROJECT_PENDING_FILES
        if any((self.control / name).exists() for name in PROJECT_PENDING_FILES):
            raise ChatStreamError('file_unknown')
        from .files import require_resolved_effects
        require_resolved_effects(self.control,self.root,capacity_profile='provider-v1')

    def list_files(self, path='', cursor=0):
        from .files import list_files
        return list_files(self, path=path, cursor=cursor)

    def candidate_paths(self, path=''):
        from .files import candidate_paths
        return candidate_paths(self, path=path)
