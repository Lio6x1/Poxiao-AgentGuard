"""Host-configured Python tests in a bounded, owned local Docker container.

No model-provided command is accepted. Snapshots and independent observations
stay in private host state; original project files are never executed or changed.
"""
from __future__ import annotations

from contextlib import ExitStack, contextmanager
import copy
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import stat
import subprocess
import threading
import time

from .files import excluded_component, relative_parts, path_allowed
from .projects import check_path, pinned_directory, pinned_file

FILE_BYTES = 64 * 1024
SNAPSHOT_BYTES = 16 * 1024 * 1024
OUTPUT_BYTES = 128 * 1024
MIN_MEMORY = 4 * 1024 ** 3
_HEX = re.compile(r'[0-9a-f]{64}\Z')
_PROFILE = re.compile(r'test-profile-[0-9a-f]{24}\Z')
_SNAPSHOT = re.compile(r'snapshot-[0-9a-f]{24}\Z')
_RUN = re.compile(r'test-run-[0-9a-f]{24}\Z')
_INSPECT = '{' + ','.join('"' + key + '":{{json ' + source + '}}' for key, source in (
    ('id', '.Id'), ('image', '.Image'), ('name', '.Name'), ('labels', '.Config.Labels'),
    ('argv', '.Config.Cmd'), ('entrypoint', '.Config.Entrypoint'), ('cwd', '.Config.WorkingDir'),
    ('user', '.Config.User'), ('network', '.HostConfig.NetworkMode'),
    ('readonly_rootfs', '.HostConfig.ReadonlyRootfs'), ('privileged', '.HostConfig.Privileged'),
    ('cap_drop', '.HostConfig.CapDrop'), ('security_opt', '.HostConfig.SecurityOpt'),
    ('memory', '.HostConfig.Memory'), ('pids', '.HostConfig.PidsLimit'),
    ('nano_cpus', '.HostConfig.NanoCpus'), ('tmpfs', '.HostConfig.Tmpfs'), ('mounts', '.Mounts'),
    ('memory_swap', '.HostConfig.MemorySwap'), ('cap_add', '.HostConfig.CapAdd'),
    ('pid_mode', '.HostConfig.PidMode'), ('ipc_mode', '.HostConfig.IpcMode'),
    ('running', '.State.Running'), ('exit_code', '.State.ExitCode'),
    ('started_at', '.State.StartedAt'))) + '}'


def _json(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(',', ':'), allow_nan=False)


def _sha(raw):
    return hashlib.sha256(raw).hexdigest()


def _unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError('测试记录包含重复字段。')
        result[key] = value
    return result


def _parse(text):
    return json.loads(text, object_pairs_hook=_unique,
                      parse_constant=lambda _: (_ for _ in ()).throw(ValueError('非法数值。')))


def _available_memory():
    if os.name == 'nt':
        import ctypes
        class Memory(ctypes.Structure):
            _fields_ = [('length', ctypes.c_ulong), ('load', ctypes.c_ulong),
                        *[(name, ctypes.c_ulonglong) for name in
                          ('total', 'available', 'page_total', 'page_available', 'virtual_total',
                           'virtual_available', 'extended')]]
        memory = Memory()
        memory.length = ctypes.sizeof(memory)
        if not ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(memory)):
            raise RuntimeError('无法确认本机可用内存。')
        return memory.available
    if Path('/proc/meminfo').is_file():
        for line in Path('/proc/meminfo').read_text(encoding='ascii').splitlines():
            if line.startswith('MemAvailable:'):
                return int(line.split()[1]) * 1024
    raise RuntimeError('当前平台无法确认可用内存，请配置资源检查。')


class ProjectTestRunner:
    def __init__(self, project, state_root, *, cli=None, capacity=None):
        self.project = project
        self.directory = check_path(Path(state_root).absolute() / 'project-tests' / project.id)
        self.directory.mkdir(parents=True, exist_ok=True)
        self.project.prepare()
        self.marker = self.project.control / 'unresolved-project-tests.json'
        self._cli = cli or self._default_cli
        self.capacity = capacity or _available_memory
        self._lock = threading.RLock()
        for name in ('profiles', 'snapshots', 'runs', 'docker-config'):
            check_path(self.directory / name).mkdir(exist_ok=True)
        self.project.validate()

    def _read_bytes(self, path, limit=4 * 1024 * 1024):
        with pinned_file(check_path(path)) as fd:
            data = bytearray()
            while len(data) <= limit:
                part = os.read(fd, min(65536, limit + 1 - len(data)))
                if not part:
                    break
                data.extend(part)
            if len(data) > limit or os.fstat(fd).st_nlink != 1:
                raise ValueError('测试文件超限或链接无效。')
        return bytes(data)

    def _read(self, path):
        return _parse(self._read_bytes(path).decode('utf-8'))

    def _write(self, path, document):
        raw = _json(document).encode('utf-8')
        if len(raw) > 4 * 1024 * 1024:
            raise ValueError('测试记录过大。')
        temporary = path.with_name('.write-' + secrets.token_hex(12) + '.tmp')
        with pinned_directory(path.parent, mutable=True) as parent:
            try:
                with pinned_file(temporary, create=True) as fd:
                    offset = 0
                    while offset < len(raw):
                        count = os.write(fd, raw[offset:])
                        if count <= 0:
                            raise OSError('test state write made no progress')
                        offset += count
                    os.fsync(fd)
                check_path(path)
                if os.name == 'nt':
                    os.replace(temporary, path)
                else:
                    os.replace(temporary.name, path.name, src_dir_fd=parent, dst_dir_fd=parent)
                    os.fsync(parent)
            finally:
                if temporary.exists():
                    check_path(temporary).unlink()

    @contextmanager
    def _locked(self):
        from agentguard.core import backend
        with self._lock, pinned_directory(self.directory, mutable=True) as parent:
            lock = self.directory / 'runner.lock'
            if not lock.exists():
                try:
                    with pinned_file(lock, create=True) as fd:
                        os.write(fd, b'0')
                        os.fsync(fd)
                except FileExistsError:
                    pass
            stack = ExitStack()
            try:
                before = check_path(lock).lstat()
                fd = stack.enter_context(backend._opened(lock, write=True, parent=parent))
                info = os.fstat(fd)
                if (info.st_nlink != 1 or (info.st_dev, info.st_ino) != (before.st_dev, before.st_ino)):
                    raise PermissionError('测试锁对象发生变化。')
                if os.name == 'nt':
                    import msvcrt
                    msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
                else:
                    import fcntl
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError as error:
                stack.close()
                raise RuntimeError('项目测试正在进行或测试锁无法访问。') from error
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

    @staticmethod
    def _stop(stop):
        if stop is not None and stop.is_set():
            raise InterruptedError('测试已停止。')

    def _default_cli(self, argv, *, timeout, stop=None, emit=None):
        from .docker_transport import run_docker
        return run_docker(argv,config_dir=self.directory/'docker-config',timeout=timeout,
            stop=stop,emit=emit,output_bytes=OUTPUT_BYTES,truncate=False)

    def _call(self, argv, *, timeout=20, stop=None, emit=None, check=True):
        result = self._cli(argv, timeout=timeout, stop=stop, emit=emit)
        if (type(result) is not dict or type(result.get('returncode')) is not int
                or any(type(result.get(key)) is not str or len(result[key].encode('utf-8')) > OUTPUT_BYTES
                       for key in ('stdout', 'stderr'))):
            raise RuntimeError('Docker 未返回有界的命令结果。')
        if check and result['returncode'] != 0:
            raise RuntimeError('Docker 操作失败：' + result['stderr'][:1000])
        return result

    @staticmethod
    def _argv(engine, test_path):
        if engine == 'unittest':
            return ['python3', '-m', 'unittest', 'discover', '-s', test_path]
        if engine == 'pytest':
            return ['python3', '-m', 'pytest', '-p', 'no:cacheprovider', test_path]
        raise ValueError('测试引擎仅支持 unittest 或 pytest。')

    def register_profile(self, image, engine, test_path, timeout_seconds=60):
        if (type(image) is not str or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_./:@-]{0,240}', image)
                or type(timeout_seconds) is not int or not 1 <= timeout_seconds <= 300):
            raise ValueError('请选择本地镜像，测试上限应为 1 至 300 秒。')
        argv = self._argv(engine, test_path)
        parts = relative_parts(test_path)
        if not path_allowed(parts, directory=True) or not self.project.path(test_path).is_dir():
            raise ValueError('请选择已授权项目内的测试目录。')
        with self._locked():
            output = self._call(['docker', 'image', 'inspect', '--format', '{{json .Id}}', image])
            image_id = _parse(output['stdout'])
            if type(image_id) is not str or not re.fullmatch(r'sha256:[0-9a-f]{64}', image_id):
                raise ValueError('本地镜像缺少可核对的不可变编号。')
            profile = dict(id='test-profile-' + secrets.token_hex(12), version=1, image=image,
                    image_id=image_id, engine=engine, test_path=test_path, argv=argv, cwd='/workspace',
                    timeout_seconds=timeout_seconds, limits=dict(memory_mib=512, pids=8, cpus=1, tmpfs_mib=128))
            self._write(self.directory / 'profiles' / (profile['id'] + '.json'), profile)
            return copy.deepcopy(profile)

    def _profile(self, profile_id):
        if type(profile_id) is not str or not _PROFILE.fullmatch(profile_id):
            raise ValueError('测试配置编号无效。')
        profile = self._read(self.directory / 'profiles' / (profile_id + '.json'))
        try:
            if (set(profile) != {'id', 'version', 'image', 'image_id', 'engine', 'test_path', 'argv',
                    'cwd', 'timeout_seconds', 'limits'} or profile['id'] != profile_id or profile['version'] != 1
                    or not re.fullmatch(r'sha256:[0-9a-f]{64}', profile['image_id'])
                    or profile['argv'] != self._argv(profile['engine'], profile['test_path'])
                    or profile['cwd'] != '/workspace' or type(profile['timeout_seconds']) is not int
                    or not 1 <= profile['timeout_seconds'] <= 300
                    or profile['limits'] != dict(memory_mib=512, pids=8, cpus=1, tmpfs_mib=128)):
                raise ValueError()
            if not path_allowed(relative_parts(profile['test_path']), directory=True):
                raise ValueError()
        except (KeyError, TypeError, ValueError) as error:
            raise ValueError('测试配置无效。') from error
        return profile

    def profiles(self):
        with self._locked():
            paths = sorted((self.directory / 'profiles').glob('test-profile-*.json'))
            if len(paths) > 100:
                raise ValueError('测试配置数量超过上限。')
            return [self._profile(path.stem) for path in paths]

    def _sources(self):
        files, pending, entries = [], [self.project.root], 0
        while pending:
            folder = pending.pop()
            with self.project._pinned_directory(folder) as fd:
                with os.scandir(folder if os.name == 'nt' else fd) as iterator:
                    children = []
                    for entry in iterator:
                        entries += 1
                        if entries > 5000:
                            raise ValueError('项目遍历超过 5000 项，不能执行不完整快照。')
                        children.append(entry.name)
                for name in sorted(children):
                    # Exclusions are host policy, evaluated before touching
                    # private payloads. Allowed links fail the snapshot closed.
                    if excluded_component(name, directory=True):
                        continue
                    path = folder / name
                    info = path.lstat()
                    directory = stat.S_ISDIR(info.st_mode)
                    if excluded_component(name, directory=directory):
                        continue
                    relative = path.relative_to(self.project.root).as_posix()
                    relative_parts(relative)
                    if (stat.S_ISLNK(info.st_mode) or getattr(info, 'st_file_attributes', 0) & 0x400
                            or not directory and (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1)):
                        raise PermissionError('项目快照不支持链接或特殊文件。')
                    if directory:
                        pending.append(path)
                    else:
                        if info.st_size > FILE_BYTES or len(files) >= 1000:
                            raise ValueError('测试快照最多 1000 个文件，单文件最多 64KiB。')
                        files.append(relative)
        return sorted(files)

    def _input(self, relative):
        path = self.project.path(relative)
        with self.project._pinned_file(path) as fd:
            info = os.fstat(fd)
            raw = bytearray()
            while len(raw) <= FILE_BYTES:
                block = os.read(fd, min(65536, FILE_BYTES + 1 - len(raw)))
                if not block:
                    break
                raw.extend(block)
            if len(raw) > FILE_BYTES or os.fstat(fd).st_nlink != 1:
                raise ValueError('项目文件超限或链接发生变化。')
        # The first project mode is UTF-8 source; do not silently ingest binary
        # documents or executable dependencies into the test container.
        bytes(raw).decode('utf-8')
        return bytes(raw), [info.st_dev, info.st_ino]

    @staticmethod
    def _snapshot_digest(manifest):
        return _sha(_json([dict(path=row['path'], sha256=row['sha256'], size=row['size'])
                           for row in manifest]).encode('utf-8'))

    def prepare(self, profile_id):
        with self._locked():
            profile = self._profile(profile_id)
            self.project.require_resolved()
            if self.marker.exists():
                raise RuntimeError('上次测试尚未确认清理，不能继续。')
            snapshot_id = 'snapshot-' + secrets.token_hex(12)
            directory = self.directory / 'snapshots' / snapshot_id
            directory.mkdir()
            manifest, total = [], 0
            paths = self._sources()
            for relative in paths:
                raw, identity = self._input(relative)
                total += len(raw)
                if total > SNAPSHOT_BYTES:
                    raise ValueError('测试快照合计最多 16MiB。')
                destination = check_path(directory / relative)
                destination.parent.mkdir(parents=True, exist_ok=True)
                with pinned_file(destination, create=True) as fd:
                    offset = 0
                    while offset < len(raw):
                        count = os.write(fd, raw[offset:])
                        if count <= 0:
                            raise OSError('snapshot write made no progress')
                        offset += count
                    os.fsync(fd)
                manifest.append(dict(path=relative, sha256=_sha(raw), size=len(raw), identity=identity))
            if self._sources() != paths:
                raise PermissionError('项目文件清单在准备期间发生变化。')
            for row in manifest:
                raw, identity = self._input(row['path'])
                if _sha(raw) != row['sha256'] or identity != row['identity']:
                    raise PermissionError('项目文件在准备期间发生变化。')
            self.project.validate()
            snapshot_sha256 = self._snapshot_digest(manifest)
            contract = dict(profile_id=profile_id, version=profile['version'], image_id=profile['image_id'],
                argv=profile['argv'], cwd=profile['cwd'], timeout_seconds=profile['timeout_seconds'],
                memory_mib=512, pids=8, network='none', snapshot_sha256=snapshot_sha256)
            prepared = dict(contract=contract, snapshot_sha256=snapshot_sha256,
                            snapshot_dir=str(directory), profile_id=profile_id, snapshot_id=snapshot_id)
            self._write(directory.with_suffix('.json'), dict(prepared=prepared, manifest=manifest))
            return copy.deepcopy(prepared)

    def _prepared(self, prepared):
        if (type(prepared) is not dict or type(prepared.get('snapshot_id')) is not str
                or not _SNAPSHOT.fullmatch(prepared['snapshot_id'])):
            raise ValueError('测试快照编号无效。')
        path = self.directory / 'snapshots' / prepared['snapshot_id']
        saved = self._read(path.with_suffix('.json'))
        if saved.get('prepared') != prepared or prepared.get('snapshot_dir') != str(path):
            raise PermissionError('测试批准与准备记录不一致。')
        contract = prepared['contract']
        profile = self._profile(prepared['profile_id'])
        expected = dict(profile_id=profile['id'], version=profile['version'], image_id=profile['image_id'],
            argv=profile['argv'], cwd='/workspace', timeout_seconds=profile['timeout_seconds'],
            memory_mib=512, pids=8, network='none', snapshot_sha256=prepared['snapshot_sha256'])
        if contract != expected or self._snapshot_digest(saved['manifest']) != prepared['snapshot_sha256']:
            raise PermissionError('测试合同或快照清单无效。')
        expected_paths = {row['path'] for row in saved['manifest']}
        actual_paths = set()
        entries = 0
        for folder, directories, files in os.walk(check_path(path), followlinks=False):
            entries += len(directories) + len(files)
            if entries > 5000:
                raise ValueError('测试快照清单超限。')
            for name in directories:
                check_path(Path(folder) / name)
            for name in files:
                target = check_path(Path(folder) / name)
                actual_paths.add(target.relative_to(path).as_posix())
        if actual_paths != expected_paths:
            raise PermissionError('测试快照文件清单发生变化。')
        for row in saved['manifest']:
            raw = self._read_bytes(path / row['path'], FILE_BYTES)
            if len(raw) != row['size'] or _sha(raw) != row['sha256']:
                raise PermissionError('测试快照内容在批准后发生变化。')
        if self._sources() != sorted(expected_paths):
            raise PermissionError('项目文件清单在测试确认期间发生变化，请重新预览。')
        for row in saved['manifest']:
            raw,identity=self._input(row['path'])
            if _sha(raw)!=row['sha256'] or identity!=row['identity']:
                raise PermissionError('项目文件在测试确认期间发生变化，请重新预览。')
        return saved

    def _inspect(self, target, *, allow_absent=False):
        response = self._call(['docker', 'inspect', '--format', _INSPECT, target], check=False)
        if response['returncode'] != 0:
            if allow_absent:
                return None
            raise RuntimeError('无法核对测试容器配置。')
        config = _parse(response['stdout'])
        if type(config) is not dict:
            raise ValueError('容器检查结果无效。')
        return config

    @staticmethod
    def _ownership(config, record):
        owner = record['ownership']
        return (type(config.get('id')) is str and _HEX.fullmatch(config['id'])
                and config.get('name') == '/' + owner['name']
                and config.get('labels', {}).get('agentguard.owner') == owner['token']
                and config.get('labels', {}).get('agentguard.run') == record['run_id'])

    def _configuration(self, config, record):
        contract = record['prepared']['contract']
        security = config.get('security_opt') or []
        tmpfs = config.get('tmpfs') or {}
        if (not self._ownership(config, record) or config.get('image') != contract['image_id']
                or config.get('argv') != contract['argv'][1:] or config.get('entrypoint') != ['python3']
                or config.get('cwd') != '/workspace' or config.get('user') != '65534:65534'
                or config.get('network') != 'none' or config.get('readonly_rootfs') is not True
                or config.get('privileged') is not False or config.get('cap_drop') != ['ALL']
                or not any(item in ('no-new-privileges', 'no-new-privileges=true') for item in security)
                or config.get('memory') != 512 * 1024 ** 2 or config.get('pids') != 8
                or config.get('memory_swap') != 512 * 1024 ** 2 or config.get('cap_add') not in (None, [])
                or config.get('pid_mode') not in ('', 'private') or config.get('ipc_mode') not in ('', 'private')
                or config.get('nano_cpus') != 10 ** 9 or set(tmpfs) != {'/tmp'}
                or set(tmpfs['/tmp'].split(',')) != {'rw', 'noexec', 'nosuid', 'size=134217728'}):
            raise PermissionError('实际容器隔离设置与批准配置不一致。')
        mounts = config.get('mounts')
        if type(mounts) is not list or len(mounts) != 1:
            raise PermissionError('测试容器出现未批准挂载。')
        mount = mounts[0]
        source = record['prepared']['snapshot_dir']
        if (mount.get('Type') != 'bind' or mount.get('Destination') != '/workspace'
                or mount.get('RW') is not False
                or os.path.normcase(os.path.normpath(mount.get('Source', ''))) != os.path.normcase(os.path.normpath(source))):
            raise PermissionError('实际测试快照挂载不匹配。')

    def _cleanup(self, record):
        config = self._inspect(record.get('container_id') or record['ownership']['name'], allow_absent=True)
        if config is not None:
            if not self._ownership(config, record):
                raise RuntimeError('容器身份无法确认，未清理其他容器。')
            container_id = config['id']
            if record.get('container_id') is not None and container_id != record['container_id']:
                raise RuntimeError('测试容器编号发生变化。')
            record['container_id'] = container_id
            self._call(['docker', 'rm', '--force', '--volumes', container_id])
        target = record.get('container_id')
        arguments = ['docker', 'ps', '--all', '--no-trunc', '--filter',
                     'id=' + target if target else 'name=^/' + record['ownership']['name'] + '$',
                     '--format', '{{.ID}}']
        proof = self._call(arguments)
        if proof['stdout'].strip():
            raise RuntimeError('测试容器仍然存在，清理未完成。')
        return dict(container_id=target, query=arguments, returncode=proof['returncode'], stdout=proof['stdout'])

    def _record_path(self, run_id):
        if type(run_id) is not str or not _RUN.fullmatch(run_id):
            raise ValueError('测试运行编号无效。')
        return self.directory / 'runs' / (run_id + '.json')

    def run(self, prepared, *, request_id, project_identity, stop, emit):
        if (type(request_id) is not str or not re.fullmatch(r'[A-Za-z0-9:_-]{1,160}', request_id)
                or type(project_identity) is not str or not _HEX.fullmatch(project_identity)):
            raise ValueError('测试执行缺少精确请求及项目绑定。')
        with self._locked():
            self._prepared(prepared)
            self.project.validate()
            # The installed runtime already owns a pending-effect marker for
            # this exact execute request. Do not mistake that marker for an old
            # operation; the host checks require_resolved before authorizing.
            for marker in ('unresolved-file-operation.json', 'unresolved-project-change.json'):
                if (self.project.control / marker).exists():
                    raise RuntimeError('项目还有未确认的文件操作。')
            if self.marker.exists():
                raise RuntimeError('之前的测试效果尚未确认，请先核对清理记录。')
            for old_path in (self.directory / 'runs').glob('test-run-*.json'):
                old = self._read(old_path)
                if old.get('request_id') == request_id:
                    if old.get('prepared') != prepared or old.get('project_identity') != project_identity:
                        raise PermissionError('测试请求编号已绑定其他执行内容。')
                    return self._observe(old['run_id'], prepared['contract'])
            self._stop(stop)
            if ',' in prepared['snapshot_dir']:
                raise ValueError('测试状态目录路径不能包含逗号。')
            available = self.capacity()
            if type(available) is not int or available < MIN_MEMORY:
                raise RuntimeError('至少需要 4GiB 可用内存才能启动隔离测试。')
            daemon_memory = self._call(['docker', 'info', '--format', '{{json .MemTotal}}'])
            if int(daemon_memory['stdout'].strip()) < MIN_MEMORY:
                raise RuntimeError('Docker 至少需要 4GiB 内存配置。')
            contract = prepared['contract']
            run_id = 'test-run-' + secrets.token_hex(12)
            name = 'agentguard-test-' + secrets.token_hex(12)
            record = dict(run_id=run_id, request_id=request_id, project_identity=project_identity,
                          prepared=copy.deepcopy(prepared), ownership=dict(name=name, token=secrets.token_hex(24)),
                          container_id=None, state='creating', receipt=None)
            # Legacy profiles retain their read-only snapshot/result contract,
            # while sharing the new durable host capacity table. This internal
            # context identifies a reservation, never grants tool authority.
            from .execution import ExecutionCapacity
            from agentguard.agent.contracts import TaskContext
            from dataclasses import asdict
            capacity_manager=ExecutionCapacity(self.project.registry.state_root/'execution-capacity',available=self.capacity)
            reservation_task='task-'+_sha(request_id.encode())[:24]
            reservation_context=TaskContext('legacy-project-test',self.project.id,reservation_task,reservation_task,
                _sha(_json(prepared['contract']).encode()))
            lease=capacity_manager.acquire(reservation_context,512*1024**2,8)
            record['resource_lease']=asdict(lease)
            record_path = self._record_path(run_id)
            self._write(record_path, record)
            self._write(self.marker, dict(run_id=run_id, request_id=request_id))
            cidfile = self.directory / 'runs' / (run_id + '.cid')
            mount_source = prepared['snapshot_dir']
            command = ['docker', 'create', '--pull', 'never', '--name', name,
                '--label', 'agentguard.owner=' + record['ownership']['token'], '--label', 'agentguard.run=' + run_id,
                '--cidfile', str(cidfile), '--network', 'none', '--read-only', '--cap-drop', 'ALL',
                '--security-opt', 'no-new-privileges', '--memory', '512m', '--memory-swap', '512m',
                '--pids-limit', '8', '--cpus', '1', '--no-healthcheck', '--user', '65534:65534',
                '--tmpfs', '/tmp:rw,noexec,nosuid,size=134217728', '--workdir', '/workspace',
                '--env', 'PYTHONDONTWRITEBYTECODE=1', '--env', 'HOME=/tmp', '--env', 'TMPDIR=/tmp',
                '--mount', 'type=bind,src=' + mount_source + ',dst=/workspace,readonly',
                '--entrypoint', 'python3', contract['image_id'], *contract['argv'][1:]]
            status, exit_code, output, failure = 'completed', None, {'stdout': '', 'stderr': ''}, None
            began = time.monotonic()
            try:
                result = self._call(command, stop=stop)
                container_id = result['stdout'].strip()
                if not _HEX.fullmatch(container_id):
                    raise RuntimeError('Docker 创建结果缺少完整容器编号。')
                actual_cid = self._read_bytes(cidfile, 100).decode('ascii').strip()
                if actual_cid != container_id:
                    raise RuntimeError('Docker 创建编号与独立记录不一致。')
                record['container_id'] = container_id
                config = self._inspect(container_id)
                self._configuration(config, record)
                record['configuration'] = config
                self._prepared(prepared)
                record['state'] = 'starting'
                self._write(record_path, record)
                emit(dict(phase='test_execute', run_id=run_id))
                deadline = time.monotonic() + contract['timeout_seconds']
                try:
                    attached = self._call(['docker', 'start', '--attach', container_id],
                        timeout=contract['timeout_seconds'], stop=stop, emit=emit, check=False)
                    remaining = max(.1, deadline - time.monotonic())
                    waited = self._call(['docker', 'wait', container_id], timeout=remaining, stop=stop)
                    exit_code = int(waited['stdout'].strip())
                    config = self._inspect(container_id)
                    self._configuration(config, record)
                    if (config.get('running') is not False or config.get('exit_code') != exit_code
                            or type(config.get('started_at')) is not str
                            or config['started_at'].startswith('0001-')
                            or attached['returncode'] not in (0, exit_code)):
                        raise RuntimeError('测试退出码与容器状态不一致。')
                    record['terminal'] = config
                except TimeoutError:
                    status = 'timeout'
                    record['termination'] = 'timeout'
                except InterruptedError:
                    status = 'cancelled'
                    record['termination'] = 'cancelled'
                logs = self._call(['docker', 'logs', '--tail', '1000', container_id])
                output = {key: logs[key].encode('utf-8')[:8192].decode('utf-8', errors='ignore')
                          for key in ('stdout', 'stderr')}
                self._prepared(prepared)
            except Exception as error:
                failure = error
                record['failure_type'] = type(error).__name__
            finally:
                try:
                    record['cleanup'] = self._cleanup(record)
                    record['state'] = 'finished' if failure is None else 'failed'
                    if failure is None:
                        record['output'] = output
                        record['duration_seconds'] = round(time.monotonic()-began, 3)
                        record['receipt'] = dict(run_id=run_id, request_id=request_id, project_identity=project_identity,
                            contract_sha256=_sha(_json(contract).encode('utf-8')), snapshot_sha256=prepared['snapshot_sha256'],
                            image_id=contract['image_id'], argv=contract['argv'], cwd='/workspace', status=status,
                            exit_code=exit_code, container_id=record['container_id'], cleanup_confirmed=True,
                            isolation=dict(memory_mib=512, pids=8, network='none', readonly_rootfs=True, privileged=False,
                                cap_drop=['ALL'], no_new_privileges=True, mounts_readonly=True),
                            stdout=output['stdout'], stderr=output['stderr'], duration_seconds=record['duration_seconds'])
                        record['receipt_sha256'] = _sha(_json(record['receipt']).encode('utf-8'))
                    self._write(record_path, record)
                    if self._read(self.marker) != dict(run_id=run_id, request_id=request_id):
                        raise RuntimeError('测试清理标记发生变化。')
                    capacity_manager.release(lease,cleanup_confirmed=True)
                    with pinned_directory(self.marker.parent, mutable=True):
                        check_path(self.marker).unlink()
                except Exception as error:
                    record['state'] = 'unknown'
                    record['cleanup_error'] = type(error).__name__
                    self._write(record_path, record)
                    raise RuntimeError('测试容器清理或执行证据未确认，已暂停后续运行。') from error
            if failure is not None:
                raise failure
            return self._observe(run_id, contract)

    def _observe(self, run_id, contract):
        record = self._read(self._record_path(run_id))
        try:
            receipt = record['receipt']
            if (record['run_id'] != run_id or record['state'] != 'finished'
                    or record['prepared']['contract'] != contract or type(receipt) is not dict
                    or _sha(_json(receipt).encode('utf-8')) != record['receipt_sha256']
                    or receipt['contract_sha256'] != _sha(_json(contract).encode('utf-8'))
                    or receipt['request_id'] != record['request_id']
                    or receipt['project_identity'] != record['project_identity']
                    or receipt['snapshot_sha256'] != contract['snapshot_sha256']
                    or receipt['image_id'] != contract['image_id'] or receipt['argv'] != contract['argv']
                    or receipt['cwd'] != contract['cwd'] or receipt['container_id'] != record['container_id']
                    or receipt['run_id'] != run_id or receipt['status'] != record.get('termination', 'completed')
                    or receipt['stdout'] != record['output']['stdout'] or receipt['stderr'] != record['output']['stderr']
                    or receipt['duration_seconds'] != record['duration_seconds']
                    or not _HEX.fullmatch(receipt['container_id']) or receipt['cleanup_confirmed'] is not True
                    or record['cleanup']['container_id'] != receipt['container_id']
                    or record['cleanup']['returncode'] != 0 or record['cleanup']['stdout'].strip()):
                raise ValueError()
            self._configuration(record['configuration'], record)
            if receipt['isolation'] != dict(memory_mib=512, pids=8, network='none', readonly_rootfs=True,
                    privileged=False, cap_drop=['ALL'], no_new_privileges=True, mounts_readonly=True):
                raise ValueError()
            if receipt['status'] == 'completed':
                self._configuration(record['terminal'], record)
                if (type(receipt['exit_code']) is not int or record['terminal'].get('running') is not False
                        or type(record['terminal'].get('started_at')) is not str
                        or record['terminal']['started_at'].startswith('0001-')
                        or record['terminal'].get('exit_code') != receipt['exit_code']):
                    raise ValueError()
            elif receipt['status'] not in {'timeout', 'cancelled'} or receipt['exit_code'] is not None:
                raise ValueError()
        except (KeyError, TypeError, ValueError) as error:
            raise ValueError('测试执行证据不完整或已改变。') from error
        return copy.deepcopy(receipt)

    def observe(self, run_id, contract):
        with self._locked():
            return self._observe(run_id, contract)
