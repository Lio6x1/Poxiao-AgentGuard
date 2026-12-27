"""Durable multi-file proposals; actual effects require a guarded host writer.

The journal is not an execution permit. Each apply requires the exact preview
digest and a caller-supplied AgentGuard writer. Uncertain effects stay fenced;
there is deliberately no automatic retry or automatic rollback of those effects.
"""
from __future__ import annotations

from contextlib import contextmanager, ExitStack
import copy
import difflib
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import secrets
import threading
import time

from agentguard.core import backend
from .projects import check_path, pinned_directory, pinned_file


FILE_BYTES = 64 * 1024  # The existing controlled backend's content bound.
CHANGE_BYTES = 512 * 1024
RECORD_BYTES = 4 * 1024 * 1024
_ID = re.compile(r'change-[0-9a-f]{24}\Z')
_SHA = re.compile(r'[0-9a-f]{64}\Z')
_LOCKS = {}
_LOCKS_GUARD = threading.Lock()
_STATIC = ('schema', 'change_id', 'project_id', 'created', 'reverts',
           'root_identity', 'edits', 'diffs')


def _hash(raw):
    return hashlib.sha256(raw).hexdigest()


def _encoded(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True,
                      separators=(',', ':'), allow_nan=False).encode('utf-8')


def _digest(record):
    return _hash(_encoded({key: record[key] for key in _STATIC}))


def _pairs(rows):
    result = {}
    for key, value in rows:
        if key in result:
            raise ValueError('修改记录存在重复字段。')
        result[key] = value
    return result


def _identity(info):
    return [info.st_dev, info.st_ino]


def _valid_identity(value):
    return (type(value) is list and len(value) == 2
            and all(type(item) is int and item >= 0 for item in value))


def _bytes(descriptor, maximum):
    result = bytearray()
    while len(result) <= maximum:
        part = os.read(descriptor, min(65536, maximum + 1 - len(result)))
        if not part:
            break
        result.extend(part)
    if len(result) > maximum:
        raise ValueError('文件超过允许大小。')
    if os.fstat(descriptor).st_nlink != 1:
        raise PermissionError('文件链接在访问时发生变化。')
    return bytes(result)


class ChangeStore:
    _schema=1
    _directory_name='project-changes'
    _record_bytes=RECORD_BYTES
    _extra_fields=frozenset()

    def _row_metadata(self,edit,old,new):return {}

    def _row_cost(self,row):
        count=len((row['new_content'] or '').encode('utf-8'))
        if count>FILE_BYTES or row['before'] is not None and len(row['before'].encode('utf-8'))>FILE_BYTES:
            raise ValueError('单文件最多64KiB。')
        return count

    def __init__(self, state_root, project):
        self.project = project
        self.state_root = Path(state_root).absolute()
        if type(project.id) is not str or not re.fullmatch(r'project-[0-9a-f]{24}', project.id):
            raise ValueError('项目编号无效。')
        self.directory = self.state_root / self._directory_name / project.id
        self.marker = Path(project.control) / 'unresolved-project-change.json'
        project.validate()
        for directory in (self.directory, Path(project.control)):
            check_path(directory).mkdir(parents=True, exist_ok=True)
            check_path(directory)
        self.lock_path = self.directory / 'changes.lock'
        with _LOCKS_GUARD:
            self._lock = _LOCKS.setdefault(os.path.normcase(str(self.directory)), threading.RLock())

    @contextmanager
    def _locked(self):
        with self._lock, pinned_directory(self.directory, mutable=True) as parent:
            check_path(self.lock_path)
            if not self.lock_path.exists():
                try:
                    with pinned_file(self.lock_path, create=True) as fd:
                        os.write(fd, b'0')
                        os.fsync(fd)
                except FileExistsError:
                    pass
            before = self.lock_path.lstat()
            stack = ExitStack()
            try:
                fd = stack.enter_context(backend._opened(self.lock_path, write=True, parent=parent))
                info = os.fstat(fd)
                if info.st_nlink != 1 or _identity(info) != _identity(before):
                    raise PermissionError('修改锁对象发生变化。')
                if os.name == 'nt':
                    import msvcrt
                    msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
                else:
                    import fcntl
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError as error:
                stack.close()
                raise RuntimeError('项目修改正在进行，或修改记录无法安全访问。') from error
            try:
                self.project.validate()
                yield
            finally:
                try:
                    if os.name == 'nt':
                        os.lseek(fd, 0, os.SEEK_SET)
                        msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
                    else:
                        fcntl.flock(fd, fcntl.LOCK_UN)
                finally:
                    stack.close()

    def _record_path(self, change_id):
        if type(change_id) is not str or not _ID.fullmatch(change_id):
            raise ValueError('修改编号无效。')
        return self.directory / (change_id + '.json')

    def _read_json(self, path):
        check_path(path)
        with pinned_file(path) as fd:
            raw = _bytes(fd, self._record_bytes)
        try:
            return json.loads(raw.decode('utf-8'), object_pairs_hook=_pairs,
                              parse_constant=lambda _: (_ for _ in ()).throw(ValueError('非法数值。')))
        except (UnicodeError, json.JSONDecodeError) as error:
            raise ValueError('修改记录损坏，停止执行。') from error

    def _write_json(self, path, value):
        raw = _encoded(value)
        if len(raw) > self._record_bytes:
            raise ValueError('修改记录过大。')
        check_path(path)
        temporary = path.with_name('.write-' + secrets.token_hex(12) + '.tmp')
        with pinned_directory(path.parent, mutable=True) as parent:
            try:
                with pinned_file(temporary, create=True) as fd:
                    offset = 0
                    while offset < len(raw):
                        count = os.write(fd, raw[offset:])
                        if count <= 0:
                            raise OSError('metadata write made no progress')
                        offset += count
                    os.fsync(fd)
                # Existing metadata is checked even though replacement would
                # not write through a hard link. Never normalize unsafe state.
                if path.exists():
                    with pinned_file(path) as fd:
                        if os.fstat(fd).st_nlink != 1:
                            raise PermissionError('修改记录不允许使用硬链接。')
                if os.name == 'nt':
                    os.replace(temporary, path)
                else:
                    os.replace(temporary.name, path.name, src_dir_fd=parent, dst_dir_fd=parent)
                    os.fsync(parent)
            finally:
                if temporary.exists():
                    temporary.unlink()

    def _read(self, change_id):
        record = self._read_json(self._record_path(change_id))
        try:
            fields = set(_STATIC) | {'digest', 'state', 'effects'}
            if (type(record) is not dict or set(record) != fields
                    or record['schema'] != self._schema or record['change_id'] != change_id
                    or record['project_id'] != self.project.id
                    or not _valid_identity(record['root_identity'])
                    or type(record['digest']) is not str or not _SHA.fullmatch(record['digest'])
                    or not hmac.compare_digest(_digest(record), record['digest'])
                    or record['state'] not in {'proposed', 'applying', 'applied', 'unknown', 'cancelled', 'blocked'}
                    or type(record['created']) not in (int, float)
                    or record['reverts'] is not None and not _ID.fullmatch(record['reverts'])
                    or type(record['edits']) is not list or not 1 <= len(record['edits']) <= 10
                    or type(record['effects']) is not list or len(record['effects']) != len(record['edits'])
                    or type(record['diffs']) is not list or len(record['diffs']) != len(record['edits'])):
                raise ValueError()
            total, paths = 0, set()
            for row, effect in zip(record['edits'], record['effects']):
                if (type(row) is not dict or set(row) != {'path', 'kind', 'expected_sha256',
                        'new_content', 'before', 'before_snapshot'}|self._extra_fields
                        or type(row['path']) is not str or row['path'].casefold() in paths
                        or row['kind'] not in {'write', 'delete'}
                        or row['kind'] == 'delete' and (record['reverts'] is None or row['new_content'] is not None)
                        or row['kind'] == 'write' and type(row['new_content']) is not str
                        or row['before'] is not None and type(row['before']) is not str
                        or row['before_snapshot']['sha256'] != row['expected_sha256']
                        or row['expected_sha256'] != (None if row['before'] is None else _hash(row['before'].encode('utf-8')))
                        or type(effect) is not dict or set(effect) != {'path', 'state', 'after'}
                        or effect['path'] != row['path']
                        or effect['state'] not in {'planned', 'inflight', 'completed', 'unknown', 'refused'}):
                    raise ValueError()
                paths.add(row['path'].casefold())
                total += self._row_cost(row)
                self._validate_snapshot(row['before_snapshot'])
                if effect['after'] is not None:
                    self._validate_snapshot(effect['after'])
                if effect['state'] == 'completed' and effect['after'] is None:
                    raise ValueError()
            if total > CHANGE_BYTES:
                raise ValueError()
            if record['state'] == 'applied' and any(row['state'] != 'completed' for row in record['effects']):
                raise ValueError()
            if record['state'] == 'proposed' and any(row['state'] != 'planned' for row in record['effects']):
                raise ValueError()
        except (KeyError, TypeError, ValueError, UnicodeError) as error:
            raise ValueError('修改记录损坏，停止执行。') from error
        return record

    @staticmethod
    def _validate_snapshot(snapshot):
        if (type(snapshot) is not dict or set(snapshot) != {'identity', 'sha256', 'parents'}
                or snapshot['identity'] is not None and not _valid_identity(snapshot['identity'])
                or (snapshot['identity'] is None) != (snapshot['sha256'] is None)
                or snapshot['sha256'] is not None and not _SHA.fullmatch(snapshot['sha256'])
                or type(snapshot['parents']) is not list or not snapshot['parents']):
            raise ValueError('文件快照无效。')
        for item in snapshot['parents']:
            if (type(item) is not dict or set(item) != {'path', 'identity'}
                    or type(item['path']) is not str or not _valid_identity(item['identity'])):
                raise ValueError('目录快照无效。')

    def _snapshot(self, relative):
        self.project.validate()
        path = self.project.path(relative, write=True)
        lineage = [self.project.root]
        current = self.project.root
        for part in Path(relative).parts[:-1]:
            current = current / part
            lineage.append(current)
        parents = []
        for parent in lineage:
            with self.project._pinned_directory(parent) as fd:
                parents.append(dict(path=parent.relative_to(self.project.root).as_posix(),
                                    identity=_identity(os.fstat(fd))))
        with self.project._pinned_directory(path.parent):
            if not path.exists():
                return dict(identity=None, sha256=None, parents=parents), None
            with self.project._pinned_file(path) as fd:
                identity = _identity(os.fstat(fd))
                raw = _bytes(fd, FILE_BYTES)
                if _identity(os.fstat(fd)) != identity:
                    raise PermissionError('文件身份发生变化。')
        raw.decode('utf-8')
        if b'\x00' in raw:
            raise ValueError('项目修改仅支持 UTF-8 文本。')
        return dict(identity=identity, sha256=_hash(raw), parents=parents), raw

    def _assert_snapshot(self, row):
        snapshot, raw = self._snapshot(row['path'])
        if snapshot != row['before_snapshot']:
            raise PermissionError('文件或目录在预览后发生变化，请重新生成修改。')
        return snapshot, raw

    def _public(self, record):
        result = {key: copy.deepcopy(record[key]) for key in
                  ('change_id', 'digest', 'state', 'diffs', 'effects', 'created', 'reverts')}
        result['edits'] = [{key: copy.deepcopy(row[key]) for key in
                            ('path', 'kind', 'expected_sha256', 'new_content')}
                           for row in record['edits']]
        return result

    def _propose(self, edits, *, reverts=None):
        self.project.require_resolved()
        if type(edits) is not list or not 1 <= len(edits) <= 10:
            raise ValueError('每个修改集需要 1 至 10 个文件。')
        rows, diffs, paths, total = [], [], set(), 0
        for edit in edits:
            if type(edit) is not dict or set(edit) != {'path', 'expected_sha256', 'new_content', 'kind'}|self._extra_fields:
                raise ValueError('修改参数不匹配。')
            path, kind, expected, new = (edit[key] for key in ('path', 'kind', 'expected_sha256', 'new_content'))
            if (type(path) is not str or path.casefold() in paths or kind not in {'write', 'delete'}
                    or expected is not None and (type(expected) is not str or not _SHA.fullmatch(expected))
                    or kind == 'delete' and (reverts is None or new is not None)
                    or kind == 'write' and (type(new) is not str or '\x00' in new)):
                raise ValueError('修改路径、内容或摘要无效。')
            paths.add(path.casefold())
            snapshot, old = self._snapshot(path)
            if expected != snapshot['sha256'] or kind == 'delete' and old is None:
                raise PermissionError('文件内容与修改前提不一致。')
            before = None if old is None else old.decode('utf-8')
            row=dict(path=path, kind=kind, expected_sha256=expected,
                new_content=new, before=before, before_snapshot=snapshot,**self._row_metadata(edit,old,new))
            total+=self._row_cost(row)
            if total>CHANGE_BYTES:raise ValueError('修改内容合计最多512KiB。')
            rows.append(row)
            diff = ''.join(difflib.unified_diff((before or '').splitlines(keepends=True),
                        (new or '').splitlines(keepends=True), fromfile='/dev/null' if before is None else 'a/' + path,
                        tofile='/dev/null' if kind == 'delete' else 'b/' + path))
            diffs.append(dict(path=path, diff=diff))
        record = dict(schema=self._schema, change_id='change-' + secrets.token_hex(12), project_id=self.project.id,
                      created=time.time(), reverts=reverts, root_identity=_identity(self.project.root.stat()),
                      edits=rows, diffs=diffs, state='proposed',
                      effects=[dict(path=row['path'], state='planned', after=None) for row in rows])
        record['digest'] = _digest(record)
        self._write_json(self._record_path(record['change_id']), record)
        return self._public(record)

    def propose(self, edits):
        if type(edits) is not list or any(type(row) is not dict or
                set(row) != {'path', 'expected_sha256', 'new_content'} for row in edits):
            raise ValueError('只可提出文件内容修改；删除不能由模型直接提出。')
        with self._locked():
            return self._propose([dict(row, kind='write') for row in edits])

    def inspect(self, change_id):
        with self._locked():
            return self._public(self._read(change_id))

    def list(self):
        with self._locked():
            paths = list(self.directory.glob('change-*.json'))
            if len(paths) > 1000:
                raise ValueError('项目修改记录数量超过限制。')
            records = [self._read(path.stem) for path in paths]
            return [dict(change_id=row['change_id'], digest=row['digest'], state=row['state'],
                         created=row['created'], file_count=len(row['edits']), reverts=row['reverts'])
                    for row in sorted(records, key=lambda row: row['created'], reverse=True)]

    def _clear_marker(self, record):
        marker = self._read_json(self.marker)
        if marker != dict(change_id=record['change_id'], digest=record['digest']):
            raise PermissionError('项目修改标记不匹配。')
        with pinned_directory(self.marker.parent, mutable=True) as parent:
            check_path(self.marker)
            if os.name == 'nt':
                self.marker.unlink()
            else:
                os.unlink(self.marker.name, dir_fd=parent)
                os.fsync(parent)

    @staticmethod
    def _stopped(stop):
        return stop is not None and (stop.is_set() if hasattr(stop, 'is_set') else stop())

    def apply(self, change_id, *, expected_digest, writer, stop=None):
        if not callable(writer):
            raise TypeError('必须提供受控的宿主执行器。')
        with self._locked():
            record = self._read(change_id)
            if type(expected_digest) is not str or not hmac.compare_digest(record['digest'], expected_digest):
                raise PermissionError('批准与本次修改预览不匹配。')
            if record['state'] == 'applied':
                return self._public(record)  # Idempotent response, never dispatch twice.
            if record['state'] != 'proposed':
                raise RuntimeError('该修改已经派发或结束，不能重复执行。')
            self.project.require_resolved()
            if _identity(self.project.root.stat()) != record['root_identity']:
                raise PermissionError('项目根目录发生变化。')
            # Every old image is durably present in the proposal, and every
            # target is revalidated before even the first effect is attempted.
            for row in record['edits']:
                self._assert_snapshot(row)
            if self._stopped(stop):
                record['state'] = 'cancelled'
                self._write_json(self._record_path(change_id), record)
                return self._public(record)
            self._write_json(self.marker, dict(change_id=change_id, digest=record['digest']))
            record['state'] = 'applying'
            self._write_json(self._record_path(change_id), record)
            for row, effect in zip(record['edits'], record['effects']):
                if self._stopped(stop):
                    record['state'] = 'cancelled'
                    self._write_json(self._record_path(change_id), record)
                    self._clear_marker(record)
                    return self._public(record)
                try:
                    self._assert_snapshot(row)
                    effect['state'] = 'inflight'
                    self._write_json(self._record_path(change_id), record)
                    dispatch = {key: copy.deepcopy(row[key]) for key in
                                ('path', 'kind', 'expected_sha256', 'new_content',*self._extra_fields)}
                    dispatch['expected_identity'] = copy.deepcopy(row['before_snapshot']['identity'])
                    dispatch['expected_parents'] = copy.deepcopy(row['before_snapshot']['parents'])
                    outcome = writer(dispatch)
                    if type(outcome) is not dict:
                        raise RuntimeError('宿主未返回可核对的执行结果。')
                    if outcome.get('state') != 'allow':
                        # A refusal is resolved only when no effect occurred,
                        # including exact object identity, not just equal text.
                        self._assert_snapshot(row)
                        if outcome.get('fenced') or outcome.get('effect_state') == 'unknown':
                            raise RuntimeError('宿主报告未知效果。')
                        effect['state'] = 'refused'
                        record['state'] = 'blocked'
                        self._write_json(self._record_path(change_id), record)
                        self._clear_marker(record)
                        return self._public(record)
                    if outcome.get('fenced') or outcome.get('effect_state') == 'unknown' or outcome.get('ok') is False:
                        raise RuntimeError('宿主未确认本次效果。')
                    after, raw = self._snapshot(row['path'])
                    expected = None if row['kind'] == 'delete' else row['new_content'].encode('utf-8')
                    if (raw != expected or after['parents'] != row['before_snapshot']['parents']
                            or row['kind'] == 'write' and row['before_snapshot']['identity'] is not None
                            and after['identity'] != row['before_snapshot']['identity']):
                        raise RuntimeError('实际文件效果与批准内容不一致。')
                    effect.update(state='completed', after=after)
                    self._write_json(self._record_path(change_id), record)
                except Exception:
                    effect['state'] = 'unknown'
                    record['state'] = 'unknown'
                    self._write_json(self._record_path(change_id), record)
                    return self._public(record)
            record['state'] = 'applied'
            self._write_json(self._record_path(change_id), record)
            self._clear_marker(record)
            return self._public(record)

    def propose_revert(self, change_id):
        with self._locked():
            self.project.require_resolved()
            original = self._read(change_id)
            if original['state'] not in {'applied', 'cancelled', 'blocked'} or original['reverts'] is not None:
                raise ValueError('该修改尚未形成可撤销的已确认效果。')
            edits = []
            for row, effect in zip(original['edits'], original['effects']):
                if effect['state'] != 'completed':
                    continue
                current, _ = self._snapshot(row['path'])
                if current != effect['after']:
                    raise PermissionError('文件在修改后又发生变化，不能覆盖后续编辑。')
                edits.append(dict(path=row['path'], expected_sha256=current['sha256'],
                                  new_content=row['before'], kind='delete' if row['before'] is None else 'write'))
            if not edits:
                raise ValueError('没有可撤销的已确认修改。')
            return self._propose(edits, reverts=change_id)
