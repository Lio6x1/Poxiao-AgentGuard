"""Trusted standalone Linux worker, copied into a read-only container view.

The payload runs as UID1000; this worker and bounded-lifetime PID1 run as UID0
with ALL capabilities dropped. Snapshot observation is not historical coverage.
This file has no dependency on the host package and never evaluates input text.
"""
import time
_WORKER_STARTED = time.monotonic()

import base64
import hashlib
import json
import math
import os
from pathlib import Path, PurePosixPath
import signal
import stat
import sys


def _path(value):
    path = PurePosixPath(value)
    if (type(value) is not str or not value or value == '.' or len(value.encode()) > 255
            or path.is_absolute() or str(path) != value or '..' in path.parts
            or any(c in value for c in '\\\0\n\r') or len(path.parts) > 8):
        raise ValueError('noncanonical lab-relative path')
    return value


def _manifest(expected_hash):
    payload = Path('/runner/input.json').read_bytes()
    if len(payload) > 1024 * 1024 or hashlib.sha256(payload).hexdigest() != expected_hash:
        raise ValueError('input snapshot bytes do not match the trusted host manifest')
    return json.loads(payload)


def seed(root, manifest):
    root = Path(root)
    directories = {root}
    for item in manifest['files']:
        path = root / _path(item['path'])
        path.parent.mkdir(parents=True, exist_ok=True)
        content = base64.b64decode(item['content_b64'], validate=True)
        if len(content) > 65536 or hashlib.sha256(content).hexdigest() != item['sha256']:
            raise ValueError('input snapshot content identity failed')
        with path.open('xb') as stream:
            stream.write(content)
        path.chmod(0o666 if item['writable'] else 0o444)
        directories.update(parent for parent in path.parents if parent == root or root in parent.parents)
    writable = []
    for relative in manifest['writable_dirs']:
        directory = root if relative == '.' else root / _path(relative)
        directory.mkdir(parents=True, exist_ok=True)
        writable.append(directory)
        directories.update(parent for parent in (directory, *directory.parents)
                           if parent == root or root in parent.parents)
    readonly_dirs = []
    for barrier in manifest.get('readonly_paths', []):
        path = root if barrier['path'] == '.' else root / _path(barrier['path'])
        path.parent.mkdir(parents=True, exist_ok=True)
        if barrier['directory']:
            path.mkdir(exist_ok=True)
            readonly_dirs.append(path)
            directories.add(path)
        else:
            if not path.exists():
                with path.open('xb'):
                    pass
            path.chmod(0o444)
        directories.update(parent for parent in path.parents if parent == root or root in parent.parents)
    for directory in sorted(directories, key=lambda path: len(path.parts), reverse=True):
        # Sticky root-owned directories let UID1000 create ordinary outputs,
        # while it cannot rename/remove/chmod root-owned read-only inputs.
        protected = any(directory == scope or scope in directory.parents for scope in readonly_dirs)
        directory.chmod(0o555 if protected else 0o1777 if any(
            directory == scope or scope in directory.parents for scope in writable) else 0o755)


def payload_quiescent():
    seen = 0
    with os.scandir('/proc') as entries:
        for entry in entries:
            if not entry.name.isdecimal():
                continue
            seen += 1
            if seen > 128:
                return False
            try:
                with open(entry.path + '/status', 'rb') as stream:
                    status = stream.read(8193)
                if len(status) > 8192:
                    return False
                for line in status.splitlines():
                    if line.startswith(b'Uid:') and b'1000' in line.split()[1:]:
                        return False
            except FileNotFoundError:
                continue
            except OSError:
                return False
    return True


def observe(root, manifest, *, quiescent):
    root = Path(root)
    report = {'files': [], 'deleted': [], 'issues': [],
              'quiescent': quiescent, 'history_complete': False}
    if not quiescent:
        report['issues'].append('payload processes remain; no stable snapshot')
        return report
    expected = {item['path']: item['sha256'] for item in manifest['files']}
    for barrier in manifest.get('readonly_paths', []):
        if not barrier['directory']:
            expected.setdefault(barrier['path'], hashlib.sha256(b'').hexdigest())
    pending, visited, body_bytes = [root], 0, 0
    found = set()
    while pending:
        path = pending.pop()
        visited += 1
        if visited > 128:
            report['issues'].append('snapshot entry budget exceeded')
            break
        relative = str(path.relative_to(root)).replace(os.sep, '/')
        try:
            info = path.lstat()
            if (stat.S_ISLNK(info.st_mode) or getattr(info, 'st_file_attributes', 0) & 1024):
                report['issues'].append('link cannot be observed: ' + relative)
                continue
            if stat.S_ISDIR(info.st_mode):
                with os.scandir(path) as children:
                    for child in children:
                        if visited + len(pending) >= 128:
                            report['issues'].append('snapshot entry budget exceeded')
                            break
                        pending.append(Path(child.path))
                continue
            if not stat.S_ISREG(info.st_mode) or info.st_size > 2 * 1024**2:
                report['issues'].append('special or oversized file: ' + relative)
                continue
            flags = os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_NONBLOCK', 0)
            descriptor = os.open(path, flags)
            with os.fdopen(descriptor, 'rb') as stream:
                opened = os.fstat(stream.fileno())
                if (opened.st_dev, opened.st_ino) != (info.st_dev, info.st_ino):
                    raise ValueError('opened file identity drifted')
                digest, body, count = hashlib.sha256(), bytearray(), 0
                while True:
                    chunk = stream.read(32768)
                    if not chunk:
                        break
                    count += len(chunk)
                    if count > 2 * 1024**2:
                        raise ValueError('file changed beyond its byte budget')
                    digest.update(chunk)
                    if len(body) < 65536:
                        body.extend(chunk[:65536 - len(body)])
                after = os.fstat(stream.fileno())
                if (count != info.st_size or after.st_size != info.st_size
                        or after.st_mtime_ns != info.st_mtime_ns):
                    raise ValueError('file changed while being observed')
            actual_hash = digest.hexdigest()
            encoded = None
            if actual_hash != expected.get(relative):
                if count > 65536 or body_bytes + count > 65536:
                    report['issues'].append('changed-effect byte budget exceeded: ' + relative)
                else:
                    encoded = base64.b64encode(body).decode('ascii')
                    body_bytes += count
            found.add(relative)
            report['files'].append({'path': relative, 'size': count, 'sha256': actual_hash,
                                   'content_b64': encoded, 'inode': [info.st_dev, info.st_ino],
                                   'nlink': info.st_nlink})
        except (OSError, ValueError) as error:
            report['issues'].append('unobserved object: ' + relative + ': ' + type(error).__name__)
    report['files'].sort(key=lambda item: item['path'])
    report['deleted'] = sorted(set(expected) - found)
    return report


def main():
    action = sys.argv[1]
    if action == 'supervise':
        timeout = float(sys.argv[2])
        if not math.isfinite(timeout) or not 0 < timeout <= 15:
            raise ValueError('invalid container lifetime')
        signal.signal(signal.SIGTERM, lambda signum, frame: sys.exit(0))
        time.sleep(max(0, timeout - (time.monotonic() - _WORKER_STARTED)))
        return
    manifest = _manifest(sys.argv[2])
    if action == 'seed':
        seed('/lab', manifest)
        print('{"seeded":true}')
    elif action == 'observe':
        print(json.dumps(observe('/lab', manifest, quiescent=payload_quiescent()),
                         ensure_ascii=False, separators=(',', ':')))
    else:
        raise ValueError('unknown trusted worker operation')


if __name__ == '__main__':
    main()
