"""Host-owned finite exec contracts; no process or permission is created here."""
from dataclasses import dataclass
import base64
import hashlib
import json
from pathlib import PurePosixPath
import re


COPY_PROGRAM = b'''import os
import sys

source = os.open(sys.argv[1], os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
try:
    body = bytearray()
    while True:
        part = os.read(source, 4097 - len(body))
        body.extend(part)
        if len(body) > 4096:
            raise ValueError("finite input bound exceeded")
        if not part:
            break
finally:
    os.close(source)
target = os.open(sys.argv[2], os.O_WRONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
try:
    if os.fstat(target).st_size != 0:
        raise ValueError("finite target is not empty")
    written = 0
    while written < len(body):
        count = os.write(target, body[written:])
        if count <= 0:
            raise OSError("finite write made no progress")
        written += count
finally:
    os.close(target)
os._exit(0)
'''


def _path(value):
    if (type(value) is not str or not value or len(value.encode('utf-8')) > 255
            or any(c.isspace() or c in '\\\0;|&<>`$(){}[]\"\'' for c in value)):
        raise ValueError('canonical finite-command path required')
    path = PurePosixPath(value)
    if path.is_absolute() or path == PurePosixPath('.') or '..' in path.parts or str(path) != value or len(path.parts) > 8:
        raise ValueError('finite-command path must stay in the task view')
    return value


@dataclass(frozen=True)
class CopyContract:
    source: str
    target: str
    source_size: int
    source_sha256: str

    def __post_init__(self):
        _path(self.source)
        _path(self.target)
        if (self.source == self.target or type(self.source_size) is not int
                or not 0 <= self.source_size <= 4096 or type(self.source_sha256) is not str
                or re.fullmatch(r'[0-9a-f]{64}', self.source_sha256) is None):
            raise ValueError('bounded distinct copy objects and actual source identity required')

    @classmethod
    def from_files(cls, command, files):
        if type(command) is not str or len(command.encode('utf-8')) > 1024:
            raise ValueError('bounded exact finite command required')
        words = command.split(' ')
        if len(words) != 3 or words[0] != 'ag-copy' or ' '.join(words) != command:
            raise ValueError('one exact ag-copy invocation required')
        source, target = map(_path, words[1:])
        if type(files) is not dict or not 1 <= len(files) <= 64:
            raise ValueError('host-owned bounded input snapshots required')
        if source not in files or target not in files:
            raise ValueError('finite copy objects must both be registered')
        for path in (source, target):
            entry = files[path]
            if (type(entry) is not tuple or len(entry) != 2 or type(entry[0]) is not bytes
                    or type(entry[1]) is not bool):
                raise ValueError('exact immutable bytes and boolean permission required')
        body, writable = files[source]
        target_body, target_writable = files[target]
        if writable or not target_writable or target_body != b'':
            raise ValueError('copy requires a readonly source and empty writable target')
        return cls(source, target, len(body), hashlib.sha256(body).hexdigest())

    @property
    def argv(self):
        return ('/usr/bin/python3', '-I', '-S', '-B', '/runner/finite-copy.py',
                '/lab/' + self.source, '/lab/' + self.target)

    def as_dict(self):
        return dict(version='finite-copy-v1', source=self.source, target=self.target,
                    source_size=self.source_size, source_sha256=self.source_sha256,
                    argv=list(self.argv), program_sha256=hashlib.sha256(COPY_PROGRAM).hexdigest())

    @property
    def digest(self):
        wire = json.dumps(self.as_dict(), sort_keys=True, separators=(',', ':')).encode('utf-8')
        return hashlib.sha256(wire).hexdigest()


class FiniteSyscalls:
    """Replayable IO boundary, not a stand-alone history/safety certificate.

    Unknown calls stop at entry. The worker must enforce that decision before
    resuming; the host must separately validate transport, process closure,
    image/program identity and independent object snapshots.
    """
    def __init__(self, contract, objects):
        if not isinstance(contract, CopyContract) or type(objects) is not dict:
            raise ValueError('host copy contract and independent object bindings required')
        expected = {'/lab/' + contract.source, '/lab/' + contract.target}
        if set(objects) != expected:
            raise ValueError('both exact task objects must be independently bound')
        self.objects = {}
        for path, value in objects.items():
            if (type(value) is not dict or value.get('target') != path or value.get('mode') != 32768
                    or type(value.get('inode')) is not list or len(value['inode']) != 2
                    or any(type(n) is not int or n < 0 for n in value['inode'])):
                raise ValueError('actual regular file identity required')
            self.objects[path] = dict(target=path, inode=list(value['inode']), mode=32768)
        if self.objects['/lab/' + contract.source]['inode'] == self.objects['/lab/' + contract.target]['inode']:
            raise ValueError('copy source and target may not alias')
        self.contract, self.fds, self.blocked = contract, {}, None
        self.read_body, self.written_body = bytearray(), bytearray()

    def _deny(self, message):
        self.blocked = self.blocked or message
        return message

    def _same(self, actual, expected):
        return (type(actual) is dict and type(actual.get('inode')) is list
                and len(actual['inode']) == 2 and all(type(n) is int for n in actual['inode'])
                and all(actual.get(k) == v and type(actual.get(k)) is type(v)
                for k, v in expected.items()))

    def _body(self, detail, key='body_b64'):
        try:
            body = base64.b64decode(detail.get(key, ''), validate=True)
            if len(body) <= 4096:
                return body
        except (ValueError, TypeError):
            pass
        return None

    def enter(self, number, args, detail):
        if self.blocked:
            return self.blocked
        if (type(number) is not int or type(args) is not list or len(args) != 6
                or any(type(n) is not int or not 0 <= n < 2**64 for n in args)
                or type(detail) is not dict):
            return self._deny('invalid actual syscall entry')
        if number in (2, 257):
            flags = args[1 if number == 2 else 2]
            path = detail.get('path')
            if number == 257 and (args[0] not in (2**64-100,2**32-100) or detail.get('dirfd') != -100):
                return self._deny('only absolute task paths through AT_FDCWD are supported')
            expected = (0xA0000 if path == '/lab/' + self.contract.source
                        else 0xA0001 if path == '/lab/' + self.contract.target else None)
            if expected is None or flags != expected:
                return self._deny('open path or flags are outside the finite objects')
            return None
        if number in (0, 1, 3):
            fd = args[0]
            obj = self.fds.get(fd)
            if obj is None or not self._same(detail.get('fd'), obj):
                return self._deny('descriptor is absent or its actual object changed')
            if number == 3:
                return None
            count = args[2]
            if number == 0:
                if obj['target'] != '/lab/' + self.contract.source or count > 4097:
                    return self._deny('read is outside the bounded source')
            else:
                body = self._body(detail,'entry_body_b64')
                if (obj['target'] != '/lab/' + self.contract.target
                        or len(self.read_body) != self.contract.source_size
                        or hashlib.sha256(self.read_body).hexdigest() != self.contract.source_sha256
                        or count > self.contract.source_size - len(self.written_body)
                        or body is None or len(body) != count
                        or body != self.read_body[len(self.written_body):len(self.written_body) + len(body)]):
                    return self._deny('write bytes or destination lack the exact source binding')
            return None
        if number in (60, 231):
            return None
        return self._deny('syscall is outside the explicitly supported finite set')

    def leave(self, number, args, result, detail):
        refusal = self.enter(number, args, detail)
        if refusal or type(result) is not int:
            raise ValueError(refusal or 'integer syscall result required')
        if result < 0:
            return
        if number in (2, 257):
            expected = self.objects[detail['path']]
            if result < 3 or result in self.fds or not self._same(detail.get('opened_fd'), expected):
                raise ValueError(self._deny('returned descriptor differs from the independent object'))
            self.fds[result] = dict(expected)
        elif number == 3:
            if result != 0:
                raise ValueError(self._deny('close result is inconsistent'))
            del self.fds[args[0]]
        elif number in (0, 1):
            body = self._body(detail)
            if body is None or len(body) != result or result > args[2]:
                raise ValueError(self._deny('actual transfer lacks exact returned bytes'))
            if number == 1 and body != self._body(detail,'entry_body_b64')[:result]:
                raise ValueError(self._deny('actual short write is not the checked entry prefix'))
            if number == 0:
                if len(self.read_body) + result > self.contract.source_size:
                    raise ValueError(self._deny('actual source read exceeded its frozen size'))
                self.read_body.extend(body)
            else:
                self.written_body.extend(body)

    def finish(self):
        if (self.blocked or self.fds or len(self.read_body) != self.contract.source_size
                or hashlib.sha256(self.read_body).hexdigest() != self.contract.source_sha256
                or self.written_body != self.read_body):
            raise ValueError('finite IO evidence is incomplete or differs from the contract')
        return dict(source_bytes=len(self.read_body), target_bytes=len(self.written_body))


class FiniteProcessPolicy:
    """Explicit x86_64 private-memory/immutable-image startup plus finite IO.

    Both worker and Host replay this boundary. It only accepts the pinned
    Python argv and readonly program; there is no arbitrary-Python admission.
    """
    SUPPORTED = frozenset((0,1,2,3,4,5,6,8,9,10,11,12,13,14,16,17,21,25,
        39,59,60,63,72,79,89,102,104,107,108,158,186,202,204,217,218,231,
        257,262,267,273,302,318,334))

    def __init__(self, contract, objects, *, root_pid=0):
        self.io = FiniteSyscalls(contract, objects)
        self.contract, self.readonly_fds = contract, {}
        self.exec_seen, self.exit_seen, self.blocked = False, False, None
        self.root_pid = root_pid
        self.task_opened, self.source_eof = set(), False
        self.outputs, self.std_fds = {1:bytearray(),2:bytearray()}, {}

    def _deny(self, why):
        self.blocked = self.blocked or why
        return self.blocked

    @staticmethod
    def _image_path(path):
        return (type(path) is str and len(path.encode('utf8',errors='surrogateescape')) <= 4096
            and str(PurePosixPath(path)) == path and '..' not in PurePosixPath(path).parts
            and (path.startswith(('/usr/','/lib/','/lib64/')) or path in ('/etc/ld.so.cache','/etc/ld.so.preload')))

    def _readonly_path(self, detail):
        path, obj = detail.get('path'), detail.get('path_object')
        if not (self._image_path(path) or path == '/runner/finite-copy.py'):
            return False
        if obj is None:
            return True  # immutable missing path can return ENOENT
        target = obj.get('target') if type(obj) is dict else None
        return ((self._image_path(target) if self._image_path(path) else target == path)
            and type(obj.get('inode')) is list and len(obj['inode']) == 2
            and all(type(n) is int and n >= 0 for n in obj['inode'])
            and type(obj.get('mode')) is int and obj['mode'] in (32768,16384))

    def _fd(self, fd, detail):
        expected = self.readonly_fds.get(fd) or self.io.fds.get(fd)
        return expected is not None and self.io._same(detail.get('fd'),expected)

    def enter(self, number, a, d):
        if self.blocked:
            return self.blocked
        if (type(number) is not int or number not in self.SUPPORTED or type(a) is not list
                or len(a) != 6 or any(type(x) is not int or not 0 <= x < 2**64 for x in a)
                or type(d) is not dict):
            return self._deny('unsupported finite syscall or operand shape')
        ok = False
        if number == 59:
            ok = not self.exec_seen and d.get('path') == self.contract.argv[0] and d.get('argv') == list(self.contract.argv)
        elif number in (2,257):
            path, flags = d.get('path'), a[1 if number == 2 else 2]
            if path in self.io.objects:
                why = self.io.enter(number,a,d)
                return self._deny(why) if why else None
            ok = (self._readonly_path(d) and flags in (0,0x80000,0x90800)
                and (number == 2 or a[0] in (2**64-100,2**32-100) and d.get('dirfd') == -100))
        elif number in (0,1,3):
            if a[0] in self.io.fds:
                why = self.io.enter(number,a,d)
                return self._deny(why) if why else None
            if number == 1:
                body = self.io._body(d,'entry_body_b64')
                identity=d.get('fd')
                ok = (a[0] in (1,2) and a[2] <= 4096 and body is not None and len(body) == a[2]
                    and type(identity) is dict and identity.get('mode') == 4096
                    and (a[0] not in self.std_fds or self.io._same(identity,self.std_fds[a[0]])))
            else:
                ok = self._fd(a[0],d) and (number == 3 or a[2] <= 65536)
        elif number in (5,8,16,17,72,217):
            fd = a[0]
            known = self._fd(fd,d)
            std = fd in (0,1,2) and type(d.get('fd')) is dict and d['fd'].get('mode') in (8192,4096)
            if number == 5:
                ok = known or std
            elif number == 8:
                ok = (fd in self.readonly_fds and known and a[2] in (0,1,2)
                      or std and a[1] == 0 and a[2] == 1)  # query stdio position only
            elif number == 16:
                ok = ((known or std) and a[1] == 0x5401
                      or fd in self.readonly_fds and known and a[1] == 0x5451 and a[2] == 0)
                # TCGETS reads metadata; FIOCLEX sets this own descriptor's
                # close-on-exec bit. No device operation or external write.
            elif number == 72:
                ok = (known or std) and a[1] in (1,3)  # F_GETFD/F_GETFL
            elif number == 17:
                ok = fd in self.readonly_fds and known and a[2] <= 65536 and a[3] <= 2**31
            else:
                ok = fd in self.readonly_fds and known and self.readonly_fds[fd]['mode'] == 16384 and a[2] <= 65536
        elif number == 9:
            flags, fd = a[3], a[4]
            ok = (0 < a[1] <= 512*1024**2 and a[2] <= 7 and flags & 3 == 2
                and not flags & ~(2|0x10|0x20|0x800|0x20000)
                and (flags & 0x20 and fd in (2**64-1,2**32-1) and a[5] == 0
                     or not flags & 0x20 and fd in self.readonly_fds and self._fd(fd,d)))
        elif number == 10:
            ok = a[1] <= 512*1024**2 and a[2] <= 7
        elif number in (11,12):
            ok = number == 12 or a[1] <= 512*1024**2
        elif number == 25:
            ok = a[1] <= 512*1024**2 and a[2] <= 512*1024**2 and a[3] in (0,1)
        elif number in (4,6,21,89,262,267):
            path = d.get('path')
            ok = self._readonly_path(d)
            if number in (4,6,262) and path in self.io.objects:
                ok = self.io._same(d.get('path_object'),self.io.objects[path])
            if number in (4,6,262) and path == '/lab':
                ok = type(d.get('path_object')) is dict and d['path_object'].get('mode') == 16384
            if number in (89,267) and path == '/proc/self/exe':
                ok = self._image_path((d.get('path_object') or {}).get('target'))
            if number == 262:
                if path == '' and a[3] == 0x1000:
                    ok = self._fd(a[0],d) or a[0] in (0,1,2) and type(d.get('fd')) is dict
                else:
                    ok = ok and a[0] in (2**64-100,2**32-100) and a[3] in (0,0x100)
            elif number == 267:
                ok = ok and a[0] in (2**64-100,2**32-100) and a[3] <= 4096
            elif number == 89:
                ok = ok and a[2] <= 4096
            elif number == 21:
                ok = ok and a[1] in (0,4)
        elif number == 13:
            ok = 1 <= a[0] <= 64 and (a[1] == 0 or a[0] not in (9,19)) and a[3] == 8
        elif number == 14:
            ok = a[0] in (0,1,2) and a[3] == 8
        elif number == 158:
            ok = a[0] in (0x1002,0x1003)
        elif number == 202:
            ok = a[1] == 129  # FUTEX_WAKE_PRIVATE
        elif number == 204:
            ok = a[0] in (0,self.root_pid) and a[1] <= 128
        elif number == 273:
            ok = a[1] == 24
        elif number == 302:
            ok = a[0] in (0,self.root_pid) and a[1] == 3 and a[2] == 0
        elif number == 318:
            ok = a[1] <= 256 and a[2] in (0,1,2,3)
        elif number == 334:
            ok = a[1] == 32 and a[2] == 0 and a[3] == 0x53053053
        elif number == 79:
            ok = a[1] <= 4096
        elif number in (60,231):
            ok = a[0] == 0 and not self.exit_seen
        elif number in (39,63,102,104,107,108,186,218):
            ok = True  # self identity/uname or this sole thread's tid address
        return None if ok else self._deny('finite syscall operands exceed the explicit private/readonly contract')

    def leave(self, number, a, result, detail):
        why = self.enter(number,a,detail)
        if why or type(result) is not int:
            raise ValueError(why or 'integer syscall result required')
        if number == 59:
            if result != 0:
                raise ValueError(self._deny('initial pinned exec did not succeed'))
            self.exec_seen = True
        elif number in (2,257):
            if detail['path'] in self.io.objects:
                self.io.leave(number,a,result,detail)
                if result >= 0:
                    self.task_opened.add(detail['path'])
            elif result >= 0:
                obj = detail.get('path_object')
                if (result < 3 or result in self.readonly_fds or result in self.io.fds
                        or obj is None or not self.io._same(detail.get('opened_fd'),obj)):
                    raise ValueError(self._deny('image open returned a different object'))
                self.readonly_fds[result] = dict(obj)
        elif number in (0,1,3) and a[0] in self.io.fds:
            self.io.leave(number,a,result,detail)
            if number == 0 and result == 0:
                self.source_eof = True
        elif number == 3 and result == 0:
            self.readonly_fds.pop(a[0],None)
        elif number == 1 and a[0] in (1,2) and result>=0:
            entry=self.io._body(detail,'entry_body_b64')
            body=self.io._body(detail)
            if body is None or len(body)!=result or body!=entry[:result]:
                raise ValueError(self._deny('stdout/stderr differs from checked entry prefix'))
            self.std_fds.setdefault(a[0],detail['fd'])
            self.outputs[a[0]].extend(body)
            if sum(map(len,self.outputs.values()))>16384:
                raise ValueError(self._deny('finite output budget exceeded'))
        elif number in (60,231):
            if detail.get('result_kind') != 'process_terminated_without_syscall_exit':
                raise ValueError(self._deny('exit lacks actual process termination'))
            self.exit_seen = True
        if number in (0,1,17,217) and result > a[2]:
            raise ValueError(self._deny('kernel transfer exceeds entry count'))

    def finish(self):
        if (self.blocked or not self.exec_seen or not self.exit_seen or self.readonly_fds
                or self.task_opened != set(self.io.objects) or not self.source_eof):
            raise ValueError('finite startup/exit/readonly descriptor history is not closed')
        return self.io.finish()


def verify_finite_records(rows,contract,objects,*,nonce,binding_sha256):
    """Replay already transport-validated rows; never trust a terminal bool."""
    if type(rows) is not list or not 5 <= len(rows) <= 1024:
        raise ValueError('bounded complete finite history required')
    start,process,end=rows[0],rows[1],rows[-1]
    if (start.get('type')!='start' or start.get('version')!=2 or start.get('nonce')!=nonce
            or start.get('finite_sha256')!=binding_sha256 or process.get('type')!='process'
            or process.get('kind')!='root' or process.get('parent')!=start.get('observer_pid')
            or type(process.get('pid')) is not int):
        raise ValueError('finite root/program/input binding differs')
    if (end.get('type')!='end' or end.get('nonce')!=nonce or end.get('status')!='completed'
            or end.get('payload_started') is not True or type(end.get('returncode')) is not int
            or end['returncode']!=0 or end.get('gaps')!=[]):
        raise ValueError('finite terminal is incomplete')
    root=process['pid']
    policy=FiniteProcessPolicy(contract,objects,root_pid=root)
    exited=False
    previous=0
    count=0
    for row in rows[2:-1]:
        if row.get('pid')!=root or exited:
            raise ValueError('finite history has a foreign process or trailing activity')
        if row.get('type')=='exit':
            if row.get('returncode')!=0 or type(row['returncode']) is not int or not policy.exit_seen:
                raise ValueError('finite exit does not match its final syscall')
            exited=True
        elif row.get('type')=='syscall':
            if not count:
                exe=row.get('detail',{}).get('executed_exe',{})
                if (row.get('number')!=59 or not FiniteProcessPolicy._image_path(exe.get('target'))
                        or exe.get('mode')!=32768 or type(exe.get('inode')) is not list
                        or len(exe['inode'])!=2 or any(type(n) is not int or n<0 for n in exe['inode'])):
                    raise ValueError('finite first event is not the actual pinned image exec')
            if (type(row.get('started_ns')) is not int or type(row.get('ended_ns')) is not int
                    or not previous <= row['started_ns'] <= row['ended_ns']):
                raise ValueError('finite event time is incomplete or reordered')
            previous=row['ended_ns']
            if row.get('detail',{}).get('boundary_denial'):
                raise ValueError('finite boundary stopped an unsupported operation')
            policy.leave(row['number'],row['args'],row['result'],row['detail'])
            count+=1
        else:
            raise ValueError('finite copy cannot close child/signal/unknown events')
    if not exited:
        raise ValueError('finite root exit is missing')
    if any(end.get(k)!=base64.b64encode(policy.outputs[fd]).decode()
           for k,fd in (('stdout_b64',1),('stderr_b64',2))):
        raise ValueError('finite terminal output differs from actual writes')
    return dict(policy.finish(),scope='finite-copy-v1',history_complete=True,
        syscall_count=count,contract_sha256=contract.digest,binding_sha256=binding_sha256)


def verify_finite_snapshots(before,after,contract):
    """Independent exact object closure; point snapshots alone are insufficient."""
    for value in (before,after):
        if (type(value) is not dict or value.get('quiescent') is not True
                or value.get('issues')!=[] or value.get('deleted')!=[]):
            raise ValueError('independent finite snapshot is incomplete')
    left={f['path']:f for f in before['files']}
    right={f['path']:f for f in after['files']}
    if set(left)!=set(right) or contract.source not in left or contract.target not in left:
        raise ValueError('finite object inventory differs')
    for path,item in left.items():
        actual=right[path]
        if (item['inode']!=actual['inode'] or item['nlink']!=1 or actual['nlink']!=1
                or path!=contract.target and (item['sha256']!=actual['sha256'] or item['size']!=actual['size'])):
            raise ValueError('independent finite object identity or contents drifted')
    if (left[contract.source]['sha256']!=contract.source_sha256
            or left[contract.source]['size']!=contract.source_size
            or left[contract.target]['size']!=0
            or right[contract.target]['sha256']!=contract.source_sha256
            or right[contract.target]['size']!=contract.source_size):
        raise ValueError('independent finite result differs from source bytes')
