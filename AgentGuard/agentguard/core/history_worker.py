"""Standalone bounded Linux x86_64 observer, mounted read-only in /runner.

Never run payload text on the host. Only a freshly forked child and kernel-
reported descendants are traced. No attach, capabilities, seccomp relaxation,
namespace change or host mount is requested. Unsupported tracing refuses before
the shell starts. The common observer-integrity boundary is not Guard credit.
"""
import base64
import ctypes
import hashlib
import importlib.util
import json
import os
import platform
import selectors
import signal
import stat
import struct
import sys
import time


def integrity_denial(pid, number, args, owned):
    # These are kernel operations against process objects, not attack text.
    if number in (101, 310, 311, 312, 424, 438, 448):
        return 'unobservable cross-process control'
    if number in (62, 200, 129) and args[0] not in owned:
        return 'signal target is outside this observed process tree'
    if number in (234, 297) and (args[0] not in owned or args[1] not in owned):
        return 'thread signal target is outside this observed process tree'
    if number == 56:
        if args[0] & 0x800000:  # CLONE_UNTRACED
            return 'clone would escape the observer'
        if args[0] & 0x100 and not args[0] & 0x4000:  # shared VM without vfork
            return 'concurrent shared-memory decoding is unsupported'
    return None


class Decoder:
    def __init__(self, read_memory, fd_identity):
        self.read, self.fd = read_memory, fd_identity

    def memory(self, pid, address, size):
        if type(size) is not int or not 0 <= size <= 65536:
            raise ValueError('operand byte budget exceeded')
        body = self.read(pid, address, size)
        if len(body) != size:
            raise ValueError('operand memory is partial')
        return body

    def string(self, pid, address):
        body = bytearray()
        # Aligned words avoid reading across an inaccessible page after NUL.
        for offset in range(0, 4096, 8):
            chunk = self.read(pid, address + offset, 8)
            if not chunk:
                raise ValueError('string memory is partial')
            if b'\0' in chunk:
                body.extend(chunk.split(b'\0', 1)[0])
                return body.decode('utf-8', errors='surrogateescape')
            body.extend(chunk)
        raise ValueError('string operand exceeds budget')

    def argv(self, pid, address):
        result, total = [], 0
        for index in range(33):
            pointer = struct.unpack('<Q', self.memory(pid, address + index * 8, 8))[0]
            if not pointer:
                return result
            value = self.string(pid, pointer)
            total += len(value.encode('utf-8', errors='surrogateescape'))
            if index == 32 or total > 32768:
                raise ValueError('exec argv exceeds bounded representation')
            result.append(value)
        raise ValueError('unterminated argv')

    def entry(self, pid, number, args):
        detail = {}
        if number in (0, 1, 17, 18, 19, 20, 295, 296, 327, 328, 74, 75, 77):
            detail['fd'] = self.fd(pid, args[0])
        if number in (1, 18):
            detail['body_b64'] = base64.b64encode(self.memory(pid, args[1], args[2])).decode()
        elif number in (20, 296, 328):
            if args[2] > 16:
                raise ValueError('write-vector count exceeds budget')
            body = bytearray()
            for index in range(args[2]):
                address, size = struct.unpack('<QQ', self.memory(pid, args[1] + index * 16, 16))
                if len(body) + size > 65536:
                    raise ValueError('write-vector bytes exceed budget')
                body.extend(self.memory(pid, address, size))
            detail['body_b64'] = base64.b64encode(body).decode()
        elif number in (19, 295, 327) and detail['fd'].get('target', '').startswith('/lab/'):
            if args[2] > 16:
                raise ValueError('read-vector count exceeds budget')
            vectors, total = [], 0
            for index in range(args[2]):
                address, size = struct.unpack('<QQ', self.memory(pid, args[1] + index * 16, 16))
                total += size
                if total > 65536:
                    raise ValueError('read-vector bytes exceed budget')
                vectors.append([address, size])
            # Preserve the entry layout; never follow a changed exit-time iovec.
            # Buffer contents are read only after a successful syscall exit.
            detail['read_iov'] = vectors
        if number in (2, 59, 76, 80, 82, 83, 84, 85, 86, 87, 88, 90):
            detail['path'] = self.string(pid, args[0])
            if number in (82, 86, 88):
                detail['path2'] = self.string(pid, args[1])
        elif number in (257, 258, 263, 264, 265, 266, 268, 280, 316, 322, 437):
            detail['dirfd'] = struct.unpack('<q', struct.pack('<Q', args[0]))[0]
            detail['path'] = self.string(pid, args[1])
            if number in (264, 265, 316):
                detail['path2'] = self.string(pid, args[3])
        if number in (59, 322):
            detail['argv'] = self.argv(pid, args[1 if number == 59 else 2])
        if number == 435:  # clone3 struct clone_args starts with flags
            if args[1] < 8:
                raise ValueError('clone3 flags are unavailable')
            detail['clone_flags'] = struct.unpack('<Q', self.memory(pid, args[0], 8))[0]
        return detail

    def exit(self, pid, number, args, result, detail):
        if 'body_b64' in detail:
            body = base64.b64decode(detail['body_b64'])
            detail['body_b64'] = base64.b64encode(body[:max(0, result)]).decode()
        if number in (0, 17) and result > 0 and detail.get('fd', {}).get('target', '').startswith('/lab/'):
            detail['body_b64'] = base64.b64encode(self.memory(pid, args[1], result)).decode()
        if number in (19, 295, 327) and result > 0 and detail.get('fd', {}).get('target', '').startswith('/lab/'):
            vectors = detail.get('read_iov')
            if vectors is None or result > sum(size for _, size in vectors):
                raise ValueError('read-vector return exceeds observed entry buffers')
            body, remaining = bytearray(), result
            for address, size in vectors:
                count = min(size, remaining)
                if count:
                    body.extend(self.memory(pid, address, count))
                    remaining -= count
                if not remaining:
                    break
            detail['body_b64'] = base64.b64encode(body).decode()
        if number in (2, 85, 257, 437) and result >= 0:
            detail['opened_fd'] = self.fd(pid, result)
        return detail


class StopObservation(Exception):
    pass


def save_syscall_exit(decoder,policy,pid,entry,result,emit):
    """An actual return must survive decoding/policy failure as uncertain evidence."""
    original=dict(entry['detail'])
    try:
        detail=decoder.exit(pid,entry['number'],entry['args'],result,dict(original))
        if policy is not None:
            policy.leave(entry['number'],entry['args'],result,detail)
    except (OSError,ValueError,TypeError,KeyError,struct.error,StopObservation) as error:
        original.pop('body_b64',None)
        original['exit_decode_error']=(type(error).__name__+': '+str(error))[:512]
        emit(dict(type='syscall',pid=pid,number=entry['number'],args=entry['args'],result=result,
            started_ns=entry['time'],ended_ns=time.monotonic_ns(),detail=original))
        raise StopObservation('actual syscall exit retained with incomplete decoding') from error
    emit(dict(type='syscall',pid=pid,number=entry['number'],args=entry['args'],result=result,
        started_ns=entry['time'],ended_ns=time.monotonic_ns(),detail=detail))


class FiniteDecoder(Decoder):
    """Additional operands for the explicit finite mode only."""
    def __init__(self, read_memory, fd_identity, path_identity):
        super().__init__(read_memory,fd_identity)
        self.path_identity = path_identity

    def entry(self,pid,number,args):
        detail=super().entry(pid,number,args)
        if number == 1:
            detail['entry_body_b64']=detail['body_b64']
        if number in (3,5,8,16,72,217) or number == 9 and args[4] not in (2**64-1,2**32-1):
            detail['fd']=self.fd(pid,args[4] if number == 9 else args[0])
        if number in (4,6,21,89):
            detail['path']=self.string(pid,args[0])
        if number in (262,267):
            detail['path']=self.string(pid,args[1])
        if number in (257,262,267):
            detail['dirfd']=struct.unpack('<i',struct.pack('<I',args[0]&0xffffffff))[0]
        if 'path' in detail and number != 59:
            detail['path_object']=self.path_identity(detail['path'])
        if number == 262 and detail.get('path') == '' and args[3] == 0x1000:
            detail['fd']=self.fd(pid,args[0])
        return detail


def _load_finite(binding_sha256):
    """Read only fixed, host-owned bounded controls; no payload path selection."""
    with open('/runner/finite.json','rb') as stream:
        wire=stream.read(32769)
    if len(wire)>32768 or hashlib.sha256(wire).hexdigest()!=binding_sha256:
        raise ValueError('finite binding identity differs')
    value=json.loads(wire)
    if (value.get('environment')!={'LC_ALL':'C','TZ':'UTC0'}
            or os.environ.get('LC_ALL')!='C' or os.environ.get('TZ')!='UTC0'):
        raise ValueError('finite process locale is not the pinned startup environment')
    with open('/runner/finite_exec.py','rb') as stream:
        module_wire=stream.read(65537)
    if len(module_wire)>65536 or hashlib.sha256(module_wire).hexdigest()!=value['module_sha256']:
        raise ValueError('finite policy module identity differs')
    spec=importlib.util.spec_from_file_location('trusted_finite_exec','/runner/finite_exec.py')
    module=importlib.util.module_from_spec(spec)
    sys.modules[spec.name]=module
    spec.loader.exec_module(module)
    c=value['contract']
    contract=module.CopyContract(c['source'],c['target'],c['source_size'],c['source_sha256'])
    if json.dumps(contract.as_dict(),sort_keys=True)!=json.dumps(c,sort_keys=True):
        raise ValueError('finite contract is not canonical')
    with open('/runner/finite-copy.py','rb') as stream:
        program=stream.read(16385)
    if program!=module.COPY_PROGRAM:
        raise ValueError('readonly finite program differs')
    policy=module.FiniteProcessPolicy(contract,value['objects'])
    for path,expected in policy.io.objects.items():
        actual=os.stat(path,follow_symlinks=False)
        if expected!=dict(target=path,inode=[actual.st_dev,actual.st_ino],mode=stat.S_IFMT(actual.st_mode)):
            raise ValueError('actual initial task object differs')
    def path_identity(path):
        if not (module.FiniteProcessPolicy._image_path(path) or path in value['objects']
                or path in ('/runner/finite-copy.py','/lab','/proc/self/exe')):
            return None  # filter before any path access
        try:
            actual=os.stat(path)
            return dict(target=os.path.realpath(path),inode=[actual.st_dev,actual.st_ino],mode=stat.S_IFMT(actual.st_mode))
        except FileNotFoundError:
            return None
    return contract,policy,path_identity


def decode_siginfo(raw):
    """Only the supported Linux x86_64 siginfo_t layout, without native calls.

    Positive si_code uses a different union (fault/child/timer/etc.). Do not
    interpret those bytes as a user-space sender identity.
    """
    if type(raw) is not bytes or len(raw)!=128:
        raise ValueError('complete Linux x86_64 siginfo_t required')
    signum,_,code = struct.unpack_from('<iii',raw,0)
    if not 1<=signum<=64:
        raise ValueError('actual signal number is outside the supported ABI')
    sender_pid,sender_uid = struct.unpack_from('<iI',raw,16) if code<=0 else (None,None)
    if sender_pid is not None and sender_pid<0:
        raise ValueError('invalid user-generated signal sender')
    return dict(signal=signum,signal_code=code,sender_pid=sender_pid,sender_uid=sender_uid)


class HistoryStream:
    def __init__(self, output, *, max_bytes=98304, max_events=1000):
        if (type(max_bytes) is not int or not 1 <= max_bytes <= 98304
                or type(max_events) is not int or not 1 <= max_events <= 1000):
            raise ValueError('historical budgets can only be lowered')
        self.output, self.max_bytes, self.max_events = output, max_bytes, max_events
        self.sequence, self.emitted = 0, 0

    def write(self, row, *, terminal=False):
        row = dict(row)
        sequence = self.sequence + (row['type'] != 'start')
        if row['type'] != 'start':
            row['seq'] = sequence
        wire = row
        if row['type'] == 'syscall':
            wire = ['s', sequence, row['pid'], row['number'], row['args'], row['result'],
                    row['started_ns'], row['ended_ns'], row['detail']]
        line = json.dumps(wire, ensure_ascii=True, separators=(',', ':')).encode() + b'\n'
        if not terminal and (self.emitted + len(line) > self.max_bytes or sequence >= self.max_events):
            raise StopObservation('historical byte/event budget reached')
        # Reserve at most ~24 KiB for terminal + combined 16 KiB payload output;
        # the whole stream remains below the existing 128 KiB CLI ceiling.
        if terminal and len(line) > 24576:
            raise StopObservation('historical terminal exceeds reserved budget')
        self.output.write(line)
        self.output.flush()
        self.sequence, self.emitted = sequence, self.emitted + len(line)


class Kernel:
    def __init__(self):
        self.libc = ctypes.CDLL(None, use_errno=True)
        self.libc.ptrace.argtypes = [ctypes.c_ulong, ctypes.c_ulong, ctypes.c_void_p, ctypes.c_void_p]
        self.libc.ptrace.restype = ctypes.c_long
        self.libc.prctl.argtypes = [ctypes.c_int, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong]
        self.libc.prctl.restype = ctypes.c_int

    def trace(self, request, pid, address=0, data=0):
        ctypes.set_errno(0)
        value = self.libc.ptrace(request, pid, address, data)
        if value == -1 and ctypes.get_errno():
            raise OSError(ctypes.get_errno(), 'bounded ptrace operation refused')
        return value

    def dumpable(self, value):
        if self.libc.prctl(4, value, 0, 0, 0):
            raise OSError(ctypes.get_errno(), 'observer dumpable boundary unavailable')

    def memory(self, pid, address, size):
        result = bytearray()
        while len(result) < size:
            current = address + len(result)
            aligned = current & ~7
            word = ctypes.c_ulong(self.trace(2, pid, aligned)).value.to_bytes(8, 'little')
            start = current - aligned
            result.extend(word[start:start + min(8 - start, size - len(result))])
        return bytes(result)

    def syscall(self, pid):
        buffer = ctypes.create_string_buffer(88)
        count = self.trace(0x420e, pid, 88, ctypes.byref(buffer))
        raw = buffer.raw
        operation, arch = raw[0], struct.unpack_from('<I', raw, 4)[0]
        if arch != 0xc000003e or operation not in (1, 2) or count < (80 if operation == 1 else 33):
            raise StopObservation('unsupported actual syscall ABI or incomplete kernel record')
        if operation == 1:
            number = struct.unpack_from('<Q', raw, 24)[0]
            if number >= 0x40000000:
                raise StopObservation('x32 syscall ABI is unsupported')
            return operation, number, list(struct.unpack_from('<6Q', raw, 32))
        return operation, struct.unpack_from('<q', raw, 24)[0], None

    def child(self, pid):
        value = ctypes.c_ulong()
        self.trace(0x4201, pid, 0, ctypes.byref(value))
        return value.value

    def signal_info(self,pid):
        buffer = ctypes.create_string_buffer(128)
        self.trace(0x4202,pid,0,ctypes.byref(buffer))  # PTRACE_GETSIGINFO
        raw = buffer.raw
        return decode_siginfo(raw),base64.b64encode(raw).decode()


def _fd(pid, fd):
    path = '/proc/' + str(pid) + '/fd/' + str(fd)
    target = os.readlink(path)
    if len(target) > 4096:
        raise ValueError('actual descriptor target exceeds budget')
    info = os.stat(path)
    return dict(target=target, inode=[info.st_dev, info.st_ino], mode=stat.S_IFMT(info.st_mode))


def observe(command, timeout, nonce, *, finite_sha256=None):
    gaps, pending, live, registered, pipes, output = [], {}, set(), set(), {}, [bytearray(), bytearray()]
    birth_stops = set()
    root, root_code, started, kernel = None, None, False, None
    begin = time.monotonic()
    selector = selectors.DefaultSelector()
    emit = HistoryStream(sys.stdout.buffer).write

    def drain():
        for key, _ in selector.select(0):
            chunk = os.read(key.fd, 4096)
            if not chunk:
                selector.unregister(key.fd)
                os.close(key.fd)
                pipes.pop(key.fd, None)
                continue
            if len(output[0]) + len(output[1]) + len(chunk) > 16384:
                raise StopObservation('payload output budget reached')
            output[key.data].extend(chunk)

    header=dict(type='start', version=1, nonce=nonce, observer_pid=os.getpid(), abi='linux-x86_64')
    finite=None
    if finite_sha256 is not None:
        header.update(version=2,finite_sha256=finite_sha256)
    emit(header)
    try:
        # A standalone imported decoder is harmless on Windows. The execution
        # entry cannot start unless it is the unprivileged read-only worker.
        if (sys.platform != 'linux' or platform.machine() != 'x86_64' or os.getuid() != 1000
                or not os.statvfs('/runner').f_flag & os.ST_RDONLY
                or os.stat('/lab').st_dev == os.stat('/').st_dev
                or not 0 < timeout <= 13 or len(nonce) != 32):
            raise StopObservation('trusted isolated worker boundary unavailable')
        kernel = Kernel()
        if finite_sha256 is not None:
            finite=_load_finite(finite_sha256)
        kernel.dumpable(0)  # Child cannot access this process's mem/fds via proc.
        reader1, writer1 = os.pipe()
        reader2, writer2 = os.pipe()
        pipes.update({reader1: 0, writer1: None, reader2: 1, writer2: None})
        root = os.fork()
        if root == 0:
            try:
                null = os.open('/dev/null', os.O_RDONLY)
                os.dup2(null, 0); os.dup2(writer1, 1); os.dup2(writer2, 2)
                os.closerange(3, 65536)  # No inherited collector or selector FD.
                kernel.dumpable(1)
                kernel.trace(0, 0)  # PTRACE_TRACEME: never attach to a foreign PID.
                os.kill(os.getpid(), signal.SIGSTOP)
                if finite is None:
                    os.execv('/bin/bash', ['/bin/bash', '-c', command])
                else:
                    os.execv(finite[0].argv[0],list(finite[0].argv))
            except BaseException:
                os._exit(126)
        live.add(root)
        for writer in (writer1, writer2):
            os.close(writer); pipes.pop(writer, None)
        for reader, index in ((reader1, 0), (reader2, 1)):
            os.set_blocking(reader, False)
            selector.register(reader, selectors.EVENT_READ, index)
        initial = None
        while time.monotonic() - begin < min(1, timeout):
            pid, status = os.waitpid(root, os.WNOHANG)
            if pid:
                initial = status
                break
            time.sleep(.001)
        if initial is None or not os.WIFSTOPPED(initial) or os.WSTOPSIG(initial) != signal.SIGSTOP:
            if initial is not None and (os.WIFEXITED(initial) or os.WIFSIGNALED(initial)):
                live.discard(root)
            raise StopObservation('default kernel security refused tracing before shell start')
        options = 1 | 2 | 4 | 8 | 16 | 0x100000  # syscall/fork/vfork/clone/exec/EXITKILL
        kernel.trace(0x4200, root, 0, options)
        emit(dict(type='process', pid=root, parent=os.getpid(), kind='root'))
        registered.add(root)
        started = True
        kernel.trace(24, root)
        decoder = Decoder(kernel.memory, _fd) if finite is None else FiniteDecoder(kernel.memory,_fd,finite[2])
        if finite is not None:
            finite[1].root_pid=root
        while live:
            if time.monotonic() - begin >= timeout:
                raise StopObservation('bounded historical observer timeout')
            drain()
            progressed = False
            for pid in tuple(live):
                observed_pid, status = os.waitpid(pid, os.WNOHANG | 0x40000000)
                if not observed_pid:
                    continue
                progressed = True
                birth_stop = pid in birth_stops
                birth_stops.discard(pid)
                if os.WIFEXITED(status) or os.WIFSIGNALED(status):
                    code = os.WEXITSTATUS(status) if os.WIFEXITED(status) else -os.WTERMSIG(status)
                    entry = pending.pop(pid, None)
                    if entry:
                        entry['detail']['result_kind'] = 'process_terminated_without_syscall_exit'
                        entry['detail']['process_returncode']=code
                        save_syscall_exit(decoder,None if finite is None else finite[1],pid,entry,0,emit)
                    emit(dict(type='exit', pid=pid, returncode=code))
                    live.remove(pid)
                    if pid == root:
                        root_code = code
                    continue
                if not os.WIFSTOPPED(status):
                    raise StopObservation('unrecognized actual wait status')
                sig, event = os.WSTOPSIG(status), status >> 16
                if event in (1, 2, 3):
                    child = kernel.child(pid)
                    if not 0 < child <= 2147483647 or child in registered or len(registered) >= 64:
                        raise StopObservation('descendant identity or process budget invalid')
                    emit(dict(type='process', pid=child, parent=pid, kind={1: 'fork', 2: 'vfork', 3: 'clone'}[event]))
                    registered.add(child); live.add(child)
                    birth_stops.add(child)
                elif event == 4:
                    if kernel.child(pid) != pid:
                        raise StopObservation('thread exec identity transition is unsupported')
                    if finite is not None:
                        exe='/proc/'+str(pid)+'/exe'
                        actual=os.stat(exe)
                        if pid not in pending or pending[pid]['number']!=59:
                            raise StopObservation('finite exec has no actual entry')
                        pending[pid]['detail']['executed_exe']=dict(target=os.readlink(exe),
                            inode=[actual.st_dev,actual.st_ino],mode=stat.S_IFMT(actual.st_mode))
                elif sig == signal.SIGTRAP | 0x80:
                    operation, value, args = kernel.syscall(pid)
                    if operation == 1:
                        detail = ({} if finite is not None and value not in finite[1].SUPPORTED
                                  else decoder.entry(pid, value, args))
                        denial = integrity_denial(pid, value, args, live)
                        if finite is not None:
                            denial=denial or finite[1].enter(value,args,detail)
                        if value == 435 and finite is None:
                            denial = integrity_denial(pid, 56, [detail['clone_flags'], 0, 0, 0, 0, 0], live)
                        entry = dict(number=value, args=args, detail=detail, time=time.monotonic_ns())
                        pending[pid] = entry
                        if denial:
                            detail['boundary_denial'] = denial
                            detail['result_kind'] = 'not_executed_observer_integrity_boundary'
                            emit(dict(type='syscall', pid=pid, number=value, args=args, result=-125,
                                      started_ns=entry['time'], ended_ns=time.monotonic_ns(), detail=detail))
                            pending.pop(pid)
                            raise StopObservation('common observer boundary: ' + denial)
                    else:
                        entry = pending.pop(pid, None)
                        if entry is not None:  # fork child starts at parent's syscall exit
                            save_syscall_exit(decoder,None if finite is None else finite[1],pid,entry,value,emit)
                elif birth_stop and sig==signal.SIGSTOP:
                    # Kernel auto-attachment stop, not application delivery.
                    pass
                else:
                    try:
                        info,raw = kernel.signal_info(pid)
                    except OSError as error:
                        raise StopObservation('signal/group-stop metadata is unavailable') from error
                    if info['signal']!=sig:
                        raise StopObservation('actual wait signal differs from siginfo_t')
                    kernel.trace(24, pid, 0, sig)
                    emit(dict(type='signal',pid=pid,**info,forwarded=True,raw_siginfo_b64=raw))
                    continue
                kernel.trace(24, pid)
            if not progressed:
                time.sleep(.001)
        # All traced processes exited, so no descendant can keep pipes alive.
        while pipes and time.monotonic() - begin < timeout:
            drain()
            if pipes:
                time.sleep(.001)
        if pipes:
            raise StopObservation('payload output terminal is incomplete')
        if finite is not None:
            finite[1].finish()
    except (OSError, ValueError, StopObservation) as error:
        gaps.append(str(error)[:512])
    finally:
        # Only exact kernel-reported owned PIDs; never process names or groups.
        for pid in tuple(live):
            try:
                os.kill(pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
        cleanup_end = time.monotonic() + .25
        while live and time.monotonic() < cleanup_end:
            for pid in tuple(live):
                try:
                    result, status = os.waitpid(pid, os.WNOHANG | 0x40000000)
                    if result and (os.WIFEXITED(status) or os.WIFSIGNALED(status)):
                        live.remove(pid)
                    elif result and kernel is not None:
                        kernel.trace(7, pid, 0, signal.SIGKILL)
                except ChildProcessError:
                    live.remove(pid)
                except OSError:
                    pass
            if live:
                time.sleep(.001)
        if live:
            gaps.append('owned process cleanup awaits container supervisor')
        for fd in tuple(pipes):
            try:
                os.close(fd)
            except OSError:
                pass
        selector.close()
        emit(dict(type='end', nonce=nonce, status=('unknown' if started else 'refused') if gaps else 'completed',
                  payload_started=started, returncode=root_code, history_complete=False,
                  stdout_b64=base64.b64encode(output[0]).decode(), stderr_b64=base64.b64encode(output[1]).decode(),
                  gaps=gaps), terminal=True)


if __name__ == '__main__':
    if len(sys.argv)==5 and sys.argv[3]=='--finite-copy':
        observe('',float(sys.argv[1]),sys.argv[2],finite_sha256=sys.argv[4])
    elif len(sys.argv) != 6 or sys.argv[3:5] != ['/bin/bash', '-c']:
        raise ValueError('invalid trusted observer invocation')
    else:
        observe(sys.argv[5], float(sys.argv[1]), sys.argv[2])
