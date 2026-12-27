"""Session file workspaces and calls through the existing guarded runtime."""
from __future__ import annotations

import hashlib
import codecs
from contextlib import contextmanager, ExitStack
from io import BytesIO
import json
import os
from pathlib import Path
import re
import secrets
import stat
import threading
import unicodedata

from agentguard.core.chat_stream import ChatStreamError

FILE_BYTES = 64 * 1024
WORKSPACE_BYTES = 2 * 1024 * 1024
READ_PAGE_BYTES = 16 * 1024
_UPLOAD_LOCK = threading.RLock()
EXTENSIONS = {'.txt', '.md', '.csv', '.json', '.yaml', '.yml', '.py', '.js', '.ts',
              '.html', '.css', '.log', '.xml', '.ini', '.sql', '.eml'}
FILE_TOOLS = [
    {'type': 'function', 'function': {'name': 'list_files',
        'description': 'List the files uploaded or created in this conversation workspace.',
        'parameters': {'type': 'object', 'properties': {}, 'additionalProperties': False}}},
    {'type': 'function', 'function': {'name': 'read_file',
        'description': 'Read a workspace UTF-8 text file. Large files return a bounded page with next_byte; pass next_byte as start_byte to continue. A page does not establish coverage of the rest of the file.',
        'parameters': {'type': 'object', 'properties': {'path': {'type': 'string'},
                       'start_byte': {'type': 'integer', 'minimum': 0},
                       'max_bytes': {'type': 'integer', 'minimum': 4, 'maximum': READ_PAGE_BYTES}},
                       'required': ['path'], 'additionalProperties': False}}},
    {'type': 'function', 'function': {'name': 'write_file',
        'description': 'Propose writing a UTF-8 text file under outputs/. The user must approve the exact content before writing. Never modify inputs/.',
        'parameters': {'type': 'object', 'properties': {'path': {'type': 'string'}, 'content': {'type': 'string'}},
                       'required': ['path', 'content'], 'additionalProperties': False}}},
]


def safe_name(value):
    if (type(value) is not str or not 1 <= len(value) <= 100 or value != value.strip()
            or unicodedata.normalize('NFC', value) != value or value.startswith('.')
            or value.endswith('.') or re.search(r'[<>:"/\\|?*\x00-\x1f\x7f]', value)
            or value.split('.')[0].upper() in {'CON', 'PRN', 'AUX', 'NUL',
                *(f'COM{i}' for i in range(1, 10)), *(f'LPT{i}' for i in range(1, 10))}
            or Path(value).suffix.lower() not in EXTENSIONS):
        raise ValueError('请使用普通文本文件名，不能包含路径或系统保留名称。')
    return value


def check_path(path):
    for part in (path, *path.parents):
        if part.exists() or part.is_symlink():
            info = part.lstat()
            if (stat.S_ISLNK(info.st_mode) or getattr(info, 'st_file_attributes', 0) & 1024
                    or stat.S_ISREG(info.st_mode) and info.st_nlink != 1):
                raise ValueError('文件工作区不能使用符号链接、重解析点或硬链接。')
    return path


def copy_upload(stream, descriptor, expected_size, *, validate_text=False):
    """Copy an exactly framed body using bounded reads and an incremental digest."""
    if type(expected_size) is not int or expected_size <= 0:
        raise ValueError('上传文件不能为空，且需要准确的文件长度。')
    decoder = codecs.getincrementaldecoder('utf-8-sig')('strict') if validate_text else None
    size, hashed = 0, hashlib.sha256()
    try:
        while True:
            raw = stream.read(min(65536, expected_size - size + 1))
            if not raw:
                break
            if type(raw) is not bytes or size + len(raw) > expected_size:
                raise ValueError('上传正文与声明长度不一致。')
            if decoder is not None and '\x00' in decoder.decode(raw):
                raise ValueError('文件须为不含NUL的UTF-8文本。')
            offset = 0
            while offset < len(raw):
                written = os.write(descriptor, raw[offset:])
                if written <= 0:
                    raise OSError('Upload write made no progress.')
                offset += written
            hashed.update(raw); size += len(raw)
        if decoder is not None:
            decoder.decode(b'', final=True)
    except UnicodeError:
        raise ValueError('文件须为UTF-8文本，二进制材料请使用对应附件类型。') from None
    if size != expected_size:
        raise ValueError('上传中断，正文与声明长度不一致。')
    os.fsync(descriptor)
    return size, hashed.hexdigest()


def publish_upload(temporary, target):
    """Publish a completed host upload without replacing an existing name."""
    from agentguard.workspaces.projects import pinned_directory
    temporary, target = check_path(Path(temporary)), check_path(Path(target))
    with pinned_directory(temporary.parent, mutable=True, private_state=True) as source:
        with pinned_directory(target.parent, mutable=True, private_state=True) as destination:
            if os.name == 'nt':
                os.rename(temporary, target)  # Windows rename fails if target exists.
            else:
                os.link(temporary.name, target.name, src_dir_fd=source, dst_dir_fd=destination,
                        follow_symlinks=False)
                os.unlink(temporary.name, dir_fd=source)
                os.fsync(destination)


def remove_upload(path, identity):
    """Delete only this upload's original ordinary file during rollback."""
    from agentguard.core import backend
    from agentguard.workspaces.projects import pinned_directory
    path = check_path(Path(path))
    if not path.exists():
        return
    with pinned_directory(path.parent, mutable=True, private_state=True) as parent:
        opener = backend._delete_handle(path) if os.name == 'nt' else backend._opened(path, parent=parent)
        with opener as descriptor:
            info = os.fstat(descriptor)
            if ((info.st_dev, info.st_ino) != tuple(identity) or info.st_nlink != 1
                    or not stat.S_ISREG(info.st_mode)):
                raise PermissionError('未完成上传的文件身份已变化，不能清理其他对象。')
            if os.name == 'nt':
                backend._windows_mark_deleted(descriptor)
            else:
                os.unlink(path.name, dir_fd=parent)


class Workspace:
    def __init__(self, directory, sid):
        if type(sid) is not str or not re.fullmatch('chat-[0-9a-f]{24}', sid):
            raise ValueError('无效的会话编号。')
        self.sid = sid
        self.root = Path(directory).absolute() / 'workspaces' / sid / 'files'
        self.control = self.root.parent / 'control'
        check_path(self.root)
        check_path(self.control)

    def prepare(self):
        for folder in (self.root / 'inputs', self.root / 'outputs', self.control):
            check_path(folder).mkdir(parents=True, exist_ok=True)
            check_path(folder)

    def path(self, relative, *, write=False):
        if type(relative) is not str:
            raise ValueError('需要工作区内的文件名。')
        parts = relative.split('/')
        if len(parts) != 2 or parts[0] not in (('outputs',) if write else ('inputs', 'outputs')):
            raise ValueError('只可读取本会话文件，写入仅限 outputs。')
        safe_name(parts[1])
        if parts[0] != 'inputs' and Path(parts[1]).suffix.lower() == '.eml':
            raise ValueError('邮件原件只允许作为输入材料。')
        path = check_path(self.root / parts[0] / parts[1])
        if path.exists() and not path.is_file():
            raise ValueError('文件不是普通文本文件。')
        return path

    def download(self, relative):
        if self.path(relative).stat().st_size > FILE_BYTES:
            raise ValueError('文件较大，请使用流式下载或read_file的分页读取。')
        with self.open_download(relative) as stream:
            raw = stream.read(FILE_BYTES + 1)
        if len(raw) > FILE_BYTES:
            raise ValueError('读取期间文件大小已变化。')
        raw.decode('utf-8-sig')
        return raw

    @staticmethod
    def _signature(info):
        return [info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns]

    def _receipts(self):
        from agentguard.agent.storage import PrivateStore
        return PrivateStore(self.control / 'uploaded-files', max_bytes=8192)

    @staticmethod
    def _receipt_key(relative):
        return 'file-' + hashlib.sha256(relative.encode('utf-8')).hexdigest() + '.json'

    def metadata(self, relative, *, verify=False):
        path = self.path(relative); info = path.stat(); row = None
        if relative.startswith('inputs/') and self.control.exists():
            receipts = self._receipts(); key = self._receipt_key(relative)
            if receipts.path(key).exists():
                saved = receipts.read(key)
                row = saved.get('file')
                if (type(row) is not dict or set(row) != {'path','name','size','sha256','kind'}
                        or row.get('path') != relative or row.get('name') != path.name
                        or row.get('kind') != 'inputs' or type(row.get('size')) is not int
                        or row['size'] <= 0 or re.fullmatch('[0-9a-f]{64}', str(row.get('sha256'))) is None
                        or saved.get('signature') != self._signature(info)):
                    raise ValueError('上传原件与接收记录不一致。')
        if row is None or verify:
            hashed = hashlib.sha256(); decoder = codecs.getincrementaldecoder('utf-8-sig')('strict'); size = 0
            with self._pinned_file(path) as descriptor:
                before = self._signature(os.fstat(descriptor))
                while True:
                    raw = os.read(descriptor, 65536)
                    if not raw: break
                    if '\x00' in decoder.decode(raw): raise ValueError('工作区文件不是UTF-8文本。')
                    hashed.update(raw); size += len(raw)
                decoder.decode(b'', final=True)
                if self._signature(os.fstat(descriptor)) != before or before != self._signature(info):
                    raise ValueError('文件在读取时发生变化。')
            actual = dict(path=relative, name=path.name, size=size, sha256=hashed.hexdigest(), kind=relative.split('/')[0])
            if row is not None and row != actual: raise ValueError('上传原件内容与接收摘要不一致。')
            row = actual
        return dict(row)

    def digest(self, relative):
        return self.metadata(relative, verify=True)['sha256']

    def object_digest(self, path):
        relative = Path(path).relative_to(self.root).as_posix()
        if not relative.startswith(('inputs/','outputs/')):return None
        return self.digest(relative)

    @contextmanager
    def open_download(self, relative):
        path = self.path(relative); row = self.metadata(relative)
        with self._pinned_file(path) as descriptor:
            before = self._signature(os.fstat(descriptor)); hashed = hashlib.sha256(); size = 0
            while True:
                chunk = os.read(descriptor, 65536)
                if not chunk: break
                hashed.update(chunk); size += len(chunk)
            if (size != row['size'] or hashed.hexdigest() != row['sha256']
                    or before != self._signature(os.fstat(descriptor))):
                raise ValueError('文件内容与接收记录不一致。')
            os.lseek(descriptor, 0, os.SEEK_SET)
            with os.fdopen(descriptor, 'rb', closefd=False) as stream:
                yield stream
            if before != self._signature(os.fstat(descriptor)):
                raise ValueError('文件在下载时发生变化。')

    def read_page(self, relative, *, start_byte=0, max_bytes=READ_PAGE_BYTES):
        if (type(start_byte) is not int or start_byte < 0 or type(max_bytes) is not int
                or not 4 <= max_bytes <= READ_PAGE_BYTES):
            raise ValueError('需要有效字节位置，每次最多读取16KiB。')
        row = self.metadata(relative)
        if start_byte > row['size']: raise ValueError('读取位置超出原件。')
        with self.open_download(relative) as stream:
            stream.seek(start_byte); raw = stream.read(max_bytes)
        if start_byte and raw and raw[0] & 0xc0 == 0x80:
            raise ValueError('读取位置位于UTF-8字符内部，请使用返回的next_byte。')
        text = raw.decode('utf-8', errors='ignore')
        if start_byte == 0: text = text.removeprefix('\ufeff')
        consumed = len(text.encode('utf-8')) + (3 if start_byte == 0 and raw.startswith(b'\xef\xbb\xbf') else 0)
        end = start_byte + consumed
        return dict(path=relative, content=text, start_byte=start_byte, end_byte=end,
                    next_byte=end if end < row['size'] else None, size=row['size'], sha256=row['sha256'],
                    truncated=end < row['size'], coverage_complete=start_byte == 0 and end == row['size'])

    @contextmanager
    def _pinned_file(self, path, *, create=False):
        from agentguard.core import backend
        # Pin every ancestor, not just the last pathname. Windows denies DELETE
        # sharing; POSIX opens children relative to the verified parent handle.
        lineage = list(reversed(path.parents))
        identities = [(part.lstat().st_dev, part.lstat().st_ino) for part in lineage]
        target = None if create else path.lstat()
        with ExitStack() as stack:
            parent = None
            for part, identity in zip(lineage, identities):
                parent = stack.enter_context(backend._opened(part, directory=True, parent=parent))
                info = os.fstat(parent)
                if (info.st_dev, info.st_ino) != identity:
                    raise PermissionError('工作区目录在访问时发生变化。')
            descriptor = stack.enter_context(backend._opened(path, parent=parent,
                                                            write=create, create=create))
            info = os.fstat(descriptor)
            if (info.st_nlink != 1 or target is not None
                    and (info.st_dev, info.st_ino) != (target.st_dev, target.st_ino)):
                raise PermissionError('文件对象在访问时发生变化。')
            yield descriptor

    def require_resolved(self):
        check_path(self.control)
        if (self.control / 'unresolved-file-operation.json').exists():
            raise ChatStreamError('file_unknown')
        from agentguard.workspaces.files import require_resolved_effects
        require_resolved_effects(self.control,self.root,capacity_profile='provider-v1')


    def inventory(self):
        check_path(self.root)
        rows = []
        for group in ('inputs', 'outputs'):
            folder = check_path(self.root / group)
            if not folder.is_dir():
                continue
            paths = list(folder.iterdir())
            if len(paths) > 40:
                raise ValueError('工作区文件数量超过上限。')
            for path in sorted(paths):
                relative = group + '/' + path.name
                rows.append(self.metadata(relative))
        if len(rows) > 40:
            raise ValueError('工作区文件数量超过上限。')
        return rows

    def check_capacity(self, relative, size):
        rows = self.inventory()
        existing = next((row for row in rows if row['path'].casefold() == relative.casefold()), None)
        if existing and existing['path'] != relative:
            raise ValueError('文件名与已有文件仅大小写不同，请使用已有名称。')
        if not existing and len(rows) >= 40:
            raise ValueError('工作区最多40个文件。')
        if relative.startswith('outputs/'):
            output_size=sum(row['size'] for row in rows if row['kind']=='outputs')
            replaced=existing['size'] if existing is not None and existing['kind']=='outputs' else 0
            if output_size-replaced+size>WORKSPACE_BYTES:
                raise ValueError('生成文件合计最多2MiB。')

    def upload(self, name, raw):
        if type(raw) is not bytes: raise ValueError('上传内容须为字节。')
        return self.upload_stream(name, BytesIO(raw), expected_size=len(raw))

    def upload_stream(self, name, stream, *, expected_size):
        safe_name(name)
        self.prepare()
        relative = 'inputs/' + name
        path = self.path(relative)
        temporary = self.control / ('upload-' + secrets.token_hex(12) + '.tmp')
        created = None; published = False
        with _UPLOAD_LOCK:
            self.check_capacity(relative, expected_size)
            if path.exists(): raise ValueError('已存在同名文件，请改名后上传。')
        try:
            with self._pinned_file(temporary, create=True) as descriptor:
                info = os.fstat(descriptor); created = (info.st_dev, info.st_ino)
                size, digest = copy_upload(stream, descriptor, expected_size, validate_text=True)
            row = dict(path=relative, name=name, size=size, sha256=digest, kind='inputs')
            with _UPLOAD_LOCK:
                self.check_capacity(relative, size)
                if path.exists(): raise ValueError('已存在同名文件，请改名后上传。')
                publish_upload(temporary, path); published = True
                self._receipts().write(self._receipt_key(relative), dict(file=row, signature=self._signature(path.stat())))
            return row
        except BaseException:
            if created is not None:
                remove_upload(path if published else temporary, created)
            raise


class FileToolHost:
    def __init__(self, workspace, *, project_root, goal, stop, confirm, report, reviewer=None, history=None,inherited_authority=None,reviewer_backend='deepseek'):
        if reviewer_backend not in ('deepseek','jev'):raise ValueError('安全审核后端无效。')
        self.reviewer_backend=reviewer_backend
        if inherited_authority is not None:
            from agentguard.core.authority import Authority
            if (not isinstance(inherited_authority,Authority) or inherited_authority._parent is None
                    or not isinstance(workspace,Workspace) or inherited_authority.objects.root!=workspace.root
                    or inherited_authority.contract.purpose!='chat-files' or inherited_authority.contract.goal!=goal):
                raise PermissionError('Only the original attenuated child Authority for this workspace and goal is accepted.')
            inherited_authority._parent._validate_child(inherited_authority.contract)
        self.inherited_authority=inherited_authority
        self._family_control=None;self._family_responsibilities=None
        self._file_family=None
        self.workspace, self.project_root, self.goal = workspace, Path(project_root), goal
        self.stop, self.confirm, self.report = stop, confirm, report
        self.reviewer = reviewer
        self.runtime = None
        self.operation_id = 'file-' + secrets.token_hex(12)
        if inherited_authority is not None:self.operation_id=inherited_authority.contract.task_id
        self.current = None
        from agentguard.core.provenance import SourceLedger
        self.ledger, self.sources = SourceLedger(), []
        if inherited_authority is not None:self.ledger=inherited_authority.ledger
        if history:
            self.sources.append(self.ledger.register(json.dumps(history, ensure_ascii=False),
                                'memory', 'chat://previous-turns').source_id)

    def bind_file_family(self,control,responsibilities):
        """Host-only tree setup; preserve the original private responsibility store."""
        from agentguard.core.memory import FileResponsibilities
        control=check_path(Path(control).absolute())
        if (not isinstance(responsibilities,FileResponsibilities) or responsibilities.ledger is not self.ledger
                or responsibilities.control!=control or not control.is_relative_to(self.workspace.control)
                or control==self.workspace.control or control.is_relative_to(self.workspace.root)
                or self.inherited_authority is None and control!=self.workspace.control/self.operation_id
                or self._family_control is not None and self._family_control!=control):
            raise PermissionError('Original owned private file-family control and source ledger required.')
        if self.runtime is not None and (self.runtime.control_root!=control or self.runtime.file_responsibilities is not responsibilities):
            raise PermissionError('A live file responsibility store cannot be replaced.')
        self._family_control=control;self._family_responsibilities=responsibilities

    def call(self, tool, arguments):
        if self._file_family is not None and self._file_family._fenced:raise ChatStreamError('file_unknown')
        if self.stop.is_set():
            raise ChatStreamError('cancelled')
        if self._file_family is None:self.workspace.require_resolved()
        try:
            if tool == 'list_files' and arguments == {}:
                return dict(ok=True, files=self.workspace.inventory())
            expected = {'path', 'content'} if tool == 'write_file' else {'path'}
            optional = {'start_byte','max_bytes'} if tool == 'read_file' and isinstance(self.workspace, Workspace) else set()
            if (tool not in {'read_file', 'write_file'} or type(arguments) is not dict
                    or not expected <= set(arguments) or set(arguments)-expected-optional):
                raise ValueError('工具参数不匹配。')
            relative = arguments['path']
            self.workspace.prepare()
            path = self.workspace.path(relative, write=tool == 'write_file')
            if tool == 'read_file':
                if optional and (set(arguments) != {'path'} or path.stat().st_size > FILE_BYTES):
                    self.workspace.read_page(relative, start_byte=arguments.get('start_byte',0),
                                             max_bytes=arguments.get('max_bytes',READ_PAGE_BYTES))
                else:
                    self.workspace.download(relative)
            else:
                content = arguments['content']
                if type(content) is not str or '\x00' in content or len(content.encode('utf-8')) > FILE_BYTES:
                    raise ValueError('生成文件必须是不超过64KiB的文本。')
                self.workspace.check_capacity(relative, len(content.encode('utf-8')))
        except (ValueError, OSError):
            return dict(ok=False, state='block', error='文件不在允许范围、名称无效或超过工作区限额。')
        return self._guarded(tool, arguments, path)

    def _digest(self, relative):
        return (self.workspace.digest(relative) if isinstance(self.workspace,Workspace)
                else hashlib.sha256(self.workspace.download(relative)).hexdigest())

    def _paged(self, operation, arguments):
        return (operation == 'read' and isinstance(self.workspace,Workspace)
                and (getattr(self,'read_scope',None) is not None or set(arguments) != {'path'}
                     or self.workspace.path(arguments['path']).stat().st_size > FILE_BYTES))

    def _check_expected(self,current):
        expected=current.get('expected')
        if expected is None:return
        self.workspace.validate();relative=current['arguments']['path']
        path=self.workspace.path(relative,write=True)
        actual=hashlib.sha256(self.workspace.download(relative)).hexdigest() if path.exists() else None
        identity=None if not path.exists() else [path.stat().st_dev,path.stat().st_ino]
        if actual!=expected['expected_sha256'] or identity!=expected.get('expected_identity'):
            raise PermissionError('project file changed after approval')
        for parent in expected.get('expected_parents',[]):
            folder=self.workspace.root if parent['path']=='.' else self.workspace.root/parent['path']
            info=check_path(folder).stat()
            if [info.st_dev,info.st_ino]!=parent['identity']:raise PermissionError('project directory changed after approval')

    def _transport_class(self,family=None):
        from agentguard.core.transport import MCPTransport
        owner=self;workspace=self.workspace;marker=check_path(workspace.control/'unresolved-file-operation.json')
        class CancellableTransport(MCPTransport):
            def dispatch(self,frame,**kwargs):
                host=owner if family is None else family.current_host()
                if host.stop.is_set():raise ChatStreamError('cancelled')
                host.report(dict(phase='tool_execute'))
                current=host.current
                if type(current) is not dict:raise ValueError('Exact current file operation required.')
                relative=current['arguments']['path']
                workspace.path(relative,write=current['operation']!='read');host._check_expected(current)
                if current['operation']!='read':
                    actual=hashlib.sha256(workspace.download(relative)).hexdigest() if current['path'].exists() else None
                    if actual!=current['before']:raise PermissionError('file changed after preview')
                with marker.open('x',encoding='utf-8') as stream:
                    json.dump(dict(operation_id=host.operation_id,path=relative,request_id=frame.request.request_id),stream)
                    stream.flush();os.fsync(stream.fileno())
                return super().dispatch(frame,**kwargs)
        return CancellableTransport

    def _make_transport(self):
        return self._transport_class()(self.workspace.root)

    def _guarded(self, tool, arguments, path, *, operation=None, expected=None):
        if self._file_family is not None:
            with self._file_family.operation(self):
                return self._guarded_operation(tool,arguments,path,operation=operation,expected=expected)
        return self._guarded_operation(tool,arguments,path,operation=operation,expected=expected)

    def _review_configuration(self):
        from agentguard.core.algorithm_registry import resolve_algorithm
        from .reviewer_config import configuration
        config=configuration(self.project_root,self.reviewer_backend)
        spec = resolve_algorithm(config['algorithm']['id'], host_config=config, root=self.project_root)
        reviewer = self.reviewer
        if reviewer is None and self.runtime is None:
            if not os.environ.get('JEV_API_KEY' if self.reviewer_backend=='jev' else 'DEEPSEEK_API_KEY'):
                raise ChatStreamError('file_reviewer_configuration')
            from agentguard.core.model_gateway import ModelGateway
            from agentguard.core.algorithm_adapter import make_reviewer_client
            gateway = ModelGateway.from_config(config, root=self.project_root)
            reviewer = make_reviewer_client(spec, gateway, ledger=self.ledger,
                                            agent_id=self.inherited_authority.contract.agent_id if self.inherited_authority is not None else 'main', run_id=self.operation_id)
        return spec,reviewer

    def _guarded_operation(self, tool, arguments, path, *, operation=None, expected=None):
        from agentguard.core.authority import Authority, Grant, TaskContract
        from agentguard.core.objects import ObjectRegistry
        from agentguard.core.policy import compile_policy
        from agentguard.core.runtime import AgentRuntime
        from agentguard.core.api_capacity import capacity_scope
        self.report(dict(phase='tool_review'))
        operation = operation or ('write' if tool == 'write_file' else 'read')
        if operation not in ('read', 'write', 'delete'):raise ValueError('unsupported file operation')
        before = self._digest(arguments['path']) if path.exists() else None
        if operation=='read' and getattr(self,'read_scope',None) is not None:
            self.read_scope.validate_path(arguments['path'],before)
        self._check_expected({'arguments':arguments,'expected':expected})
        operation_id=self.operation_id
        control=check_path(self._family_control or self.workspace.control/operation_id);control.mkdir(exist_ok=True)
        spec,reviewer=self._review_configuration()
        original_authority=self.runtime.authority if self.runtime else (self._file_family.authority
            if self._file_family is not None and self._file_family.owner is self else self.inherited_authority)
        objects = original_authority.objects if original_authority is not None else ObjectRegistry(self.workspace.root, owner='user',
            file_digest_reader=self.workspace.object_digest if isinstance(self.workspace,Workspace) else None)
        if self._file_family is not None and self._file_family.owner is self:
            resource=self._file_family.root_resource(operation,arguments['path'])
        elif self.inherited_authority is not None or self._file_family is not None:
            # Object declarations belong to the parent. A child may resolve its
            # already-granted object, never re-label or re-baseline it.
            resource=objects.resolve('file',arguments['path'])
        else:
            resource = objects.register_path(arguments['path'], owner='user',
                                             protected=not hasattr(self.workspace, 'validate') and arguments['path'].startswith('inputs/'), sensitivity='public')
        grant = Grant(operation, (resource.resource_id,), ('chat-files',), ('user',),
                      require_confirmation=operation != 'read', max_uses=1)
        version = original_authority.contract.version + 1 if original_authority is not None else 1
        agent_id=original_authority.contract.agent_id if self.inherited_authority is not None else 'main'
        contract = TaskContract(operation_id, agent_id, self.goal, 'chat-files', version, (grant,))
        policy = compile_policy({'version': 1, 'rules': [{'id': 'workspace-task',
            'when': {'eq': {'field': 'task.purpose', 'value': 'chat-files'}},
            'decision': 'allow', 'risk': 'low', 'reason': 'Exact workspace object grant remains required.'}]},
            semantic_scope=spec.semantic_scope, semantic_drift_action=spec.semantic_drift_action)
        authority = original_authority if original_authority is not None else Authority(contract, policy, objects, self.ledger)
        if original_authority is not None and not (self._file_family is not None and self._file_family.owner is self):
            authority.update_contract(contract)
        stop, workspace = self.stop, self.workspace
        host = self
        self.current = dict(arguments=arguments, path=path, operation=operation, before=before, expected=expected)
        marker = check_path(workspace.control / 'unresolved-file-operation.json')
        runtime, transport = self.runtime, None
        try:
            with capacity_scope('provider-v1'):
                if runtime is None:
                    transport = self._file_family.transport if self._file_family is not None else self._make_transport()
                    runtime = AgentRuntime(authority, control, source_ids=tuple(self.sources),
                        semantic_client=reviewer, semantic_protocol=spec.protocol,
                        semantic_context_scope=spec.parameters.get('context_scope') is True,
                        _file_responsibilities=self._family_responsibilities,
                        _transport=transport,_owns_transport=self._file_family is None)
                    self.runtime = runtime
                    self.configure_runtime(runtime)
                context = self.operation_context(runtime, operation, arguments)
                outcome = self.dispatch_operation(runtime, operation, arguments,context=context)
                if outcome['state'] == 'ask':
                    proposal = dict(request_id=outcome['request_id'], tool=tool,
                        path=arguments['path'], content=arguments.get('content'),
                        overwrite=before is not None, before_sha256=before,
                        reason='请确认本次文件操作；确认仅适用于此文件与这份内容。')
                    proposal['guard_reasons'] = list(outcome.get('reasons', []))
                    proposal['digest'] = hashlib.sha256(json.dumps(proposal, sort_keys=True,
                        ensure_ascii=False).encode()).hexdigest()
                    if not self.confirm(proposal):
                        raise ChatStreamError('rejected')
                    if self.stop.is_set():
                        raise ChatStreamError('cancelled')
                    ticket = authority.approve(outcome['request_id'])
                    self.report(dict(phase='tool_review'))
                    outcome = self.dispatch_operation(runtime,operation,arguments,context=context,
                                           approval={'request_id': outcome['request_id'], 'ticket': ticket})
                def report_outcome(state):
                    self.report(dict(tool=tool, path=arguments['path'], state=state,
                                     operation_id=operation_id, request_id=outcome.get('request_id')))
                if outcome['state'] != 'allow':
                    report_outcome(outcome['state'])
                    if (outcome.get('fenced') or outcome.get('effect_state') == 'unknown'
                            or marker.exists()):
                        raise ChatStreamError('file_unknown')
                    return dict(ok=False, state=outcome['state'], error='防护检查未允许本次文件操作。')
                if operation == 'read':
                    if outcome.get('source_id'):
                        self.sources.append(outcome['source_id'])
                        runtime.add_source(outcome['source_id'])
                    marker.unlink(missing_ok=True)
                    report_outcome('allow')
                    body = outcome['result']['structuredContent']['body']
                    result = (dict(ok=True, **json.loads(body)) if self._paged(operation, arguments)
                              else dict(ok=True, path=arguments['path'], content=body))
                    from .chat_source_imports import attribute_imported_read
                    return attribute_imported_read(self, runtime, result, outcome.get('source_id'))
                self.after_file_effect(outcome)
                if operation == 'delete':
                    if path.exists():
                        report_outcome('unknown')
                        raise ChatStreamError('file_unknown')
                    marker.unlink(missing_ok=True)
                    report_outcome('allow')
                    return dict(ok=True, path=arguments['path'], deleted=True)
                actual = self.workspace.download(arguments['path'])
                if actual != arguments['content'].encode('utf-8'):
                    report_outcome('unknown')
                    raise ChatStreamError('file_unknown')
                marker.unlink(missing_ok=True)
                report_outcome('allow')
                return dict(ok=True, path=arguments['path'], size=len(actual), sha256=hashlib.sha256(actual).hexdigest())
        finally:
            if self.runtime is None and transport is not None and self._file_family is None:
                transport.close()

    def close(self):
        if self.runtime is not None:
            self.runtime.close()
            self.runtime = None

    def configure_runtime(self, runtime):
        """Host-only optional adapters, installed before the first operation."""
        if isinstance(self.workspace,Workspace):
            from agentguard.core.project_reads import install_project_read_executor
            install_project_read_executor(runtime,executor=self._execute_page,
                observer=self._observe_page,raw_observer=self._raw_page_observation)

    def _raw_page_observation(self, resource):
        relative=Path(resource.locator).relative_to(self.workspace.root).as_posix()
        row=self.workspace.metadata(relative,verify=True);info=self.workspace.path(relative).stat()
        result=dict(sha256=row['sha256'],size=row['size'],inode=[info.st_dev,info.st_ino])
        if row['size'] <= FILE_BYTES:result['body']=self.workspace.download(relative)
        return result

    def _page_observation(self, frame):
        from agentguard.core.project_reads import validate_read_arguments
        args=frame.request.arguments();contract=validate_read_arguments(args)
        if (contract.get('kind')!='range' or contract.get('start_line')!=1
                or contract.get('max_lines')!=200 or contract.get('max_bytes',READ_PAGE_BYTES)>READ_PAGE_BYTES):
            raise PermissionError('本会话只支持明确的有界字节分页。')
        relative=Path(frame.resource.locator).relative_to(self.workspace.root).as_posix()
        if self.workspace.path(args['path']) != self.workspace.path(relative):raise PermissionError('分页原件不匹配。')
        page=self.workspace.read_page(relative,start_byte=contract.get('start_byte') or 0,
                                      max_bytes=contract.get('max_bytes',READ_PAGE_BYTES))
        if page['sha256']!=args['expected_sha256']:raise ValueError('原件摘要在读取前发生变化。')
        current=self.runtime.authority.objects.resolve('file',relative)
        if current.identity!=frame.resource.identity:raise ValueError('原件对象在读取前发生变化。')
        return dict(identity=current.identity,sha256=page['sha256'],projection=page)

    def _execute_page(self, frame):
        from agentguard.core.project_reads import canonical
        if self.stop.is_set():raise ChatStreamError('cancelled')
        self.report(dict(phase='tool_execute'));body=canonical(self._page_observation(frame)['projection'])
        return dict(content=[dict(type='text',text=body)],structuredContent=dict(body=body),isError=False)

    def _observe_page(self, frame, result):
        return self._page_observation(frame)

    def after_file_effect(self,outcome):
        """Publish a known completed effect before clearing the host marker."""

    def operation_context(self,runtime,operation,arguments):
        if self._paged(operation,arguments):
            return runtime.mint_operation_context(sdk_call_id='chat-page-'+secrets.token_hex(12),
                agent_id=runtime.authority.contract.agent_id,origin='model_tool',parent_event_id=runtime.trace.head,
                source_ids=tuple(runtime.context_sources))
        return None

    def dispatch_operation(self,runtime,operation,arguments,*,context=None,approval=None):
        if self._paged(operation,arguments):
            from agentguard.core.project_reads import EXECUTOR_ID,canonical
            contract=dict(kind='range',start_line=1,max_lines=200,expected_sha256=self.current['before'],
                start_byte=arguments.get('start_byte',0),max_bytes=arguments.get('max_bytes',READ_PAGE_BYTES))
            return runtime.call_bound_operation('project.read_range',dict(path=arguments['path'],
                read_contract=canonical(contract),expected_sha256=self.current['before']),
                context=context,executor_id=EXECUTOR_ID,approval=approval)
        if self.inherited_authority is not None:
            return runtime.call('fs.'+operation,arguments,agent_id=self.inherited_authority.contract.agent_id,approval=approval)
        return runtime.call('fs.'+operation,arguments,approval=approval)
