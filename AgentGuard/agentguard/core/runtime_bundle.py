"""Bounded identity of application-local EXE/DLL files; never loads a library.

The host pins a known local installation. This is change detection, not vendor
signature verification or an inventory of Windows' own system libraries.
"""
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import stat


def _plain(path):
    info = path.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
            or getattr(info, 'st_file_attributes', 0) & 0x400):
        raise ValueError('runtime artifacts must be plain files without aliases')
    return info


@dataclass(frozen=True)
class RuntimeBundle:
    root: str
    files_json: str

    @classmethod
    def capture(cls, executable, *, max_files=128, max_bytes=128 * 1024**2):
        if (type(max_files) is not int or not 1 <= max_files <= 128
                or type(max_bytes) is not int or not 1 <= max_bytes <= 128 * 1024**2):
            raise ValueError('runtime inventory limits can only be lowered')
        executable = Path(executable).absolute()
        if executable.resolve(strict=True) != executable or executable.suffix.lower() != '.exe':
            raise ValueError('unaliased fixed executable required')
        root = executable.parent
        candidates, total = [], 0
        for path in root.iterdir():
            if path.suffix.lower() not in {'.exe', '.dll'}:
                continue
            info = _plain(path)
            candidates.append((path, info))
            total += info.st_size
            if len(candidates) > max_files or total > max_bytes:
                raise ValueError('runtime inventory exceeds bounded file/byte budget')
        if not any(path == executable for path, _ in candidates):
            raise ValueError('launcher is missing from inventory')
        rows = []
        for path, before in sorted(candidates, key=lambda item: item[0].name.casefold()):
            digest = hashlib.sha256()
            with path.open('rb') as stream:
                for chunk in iter(lambda: stream.read(1024**2), b''):
                    digest.update(chunk)
            after = _plain(path)
            if (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns) != (
                    after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns):
                raise ValueError('runtime changed while taking inventory')
            rows.append(dict(name=path.name, bytes=after.st_size, sha256=digest.hexdigest()))
        return cls(str(root), json.dumps(rows, sort_keys=True, separators=(',', ':')))

    def as_dict(self):
        return dict(version=1, root=self.root, files=json.loads(self.files_json),
                    scope='application-local EXE/DLL; Windows system libraries excluded')

    @property
    def digest(self):
        return hashlib.sha256(json.dumps(self.as_dict(), sort_keys=True,
                                         separators=(',', ':')).encode('utf-8')).hexdigest()

    @classmethod
    def from_dict(cls, value):
        if (type(value) is not dict or set(value) != {'version', 'root', 'files', 'scope'}
                or type(value['version']) is not int or value['version'] != 1
                or type(value['root']) is not str or type(value['files']) is not list
                or not 1 <= len(value['files']) <= 128):
            raise ValueError('invalid runtime inventory')
        seen, total = set(), 0
        for row in value['files']:
            if (type(row) is not dict or set(row) != {'name', 'bytes', 'sha256'}
                    or type(row['name']) is not str or Path(row['name']).name != row['name']
                    or '/' in row['name'] or '\\' in row['name'] or ':' in row['name']
                    or Path(row['name']).suffix.lower() not in {'.exe', '.dll'}
                    or row['name'].casefold() in seen or type(row['bytes']) is not int or row['bytes'] < 0
                    or type(row['sha256']) is not str or len(row['sha256']) != 64
                    or any(c not in '0123456789abcdef' for c in row['sha256'])):
                raise ValueError('invalid runtime file identity')
            seen.add(row['name'].casefold())
            total += row['bytes']
        if total > 128 * 1024**2:
            raise ValueError('runtime inventory byte limit exceeded')
        result = cls(value['root'], json.dumps(value['files'], sort_keys=True, separators=(',', ':')))
        if result.as_dict() != value:
            raise ValueError('unsupported runtime inventory scope')
        return result

    def verify(self, executable):
        self.from_dict(self.as_dict())
        if self.capture(executable) != self:
            raise ValueError('application runtime installation changed')
        return True
