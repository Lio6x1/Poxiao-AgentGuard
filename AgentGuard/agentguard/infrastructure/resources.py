"""One host-owned location index for immutable, logically named resources.

This locates project inputs; it does not grant access to a business object.
Callers retain their existing size, containment, no-follow and digest checks.
"""
from functools import lru_cache
import json
from pathlib import Path, PurePosixPath
import re

INDEX = 'data/current/resource-layout.json'
LIMIT = 1024 * 1024
PROJECT_ROOT = Path(__file__).resolve().parents[2]


def _canonical(value):
    if (type(value) is not str or not value or '\\' in value or ':' in value
            or any(ord(c) < 32 for c in value)):
        raise ValueError('invalid project resource location')
    path = PurePosixPath(value)
    if (path.is_absolute() or '..' in path.parts or path.as_posix() != value
            or not path.parts or path.parts[0] not in ('data', 'docs')):
        raise ValueError('resource locations must be canonical project data/docs paths')
    return value


@lru_cache(maxsize=8)
def _read_index(name, modified, size, inode):
    path = Path(name)
    if size > LIMIT:
        raise ValueError('resource location index is oversized')
    with path.open('rb') as stream:
        body = stream.read(LIMIT + 1)
    if len(body) > LIMIT:
        raise ValueError('resource location index is oversized')
    try:
        def unique(pairs):
            result = {}
            for key, item in pairs:
                if key in result:
                    raise ValueError('duplicate resource location key')
                result[key] = item
            return result
        value = json.loads(body.decode('utf-8-sig'), object_pairs_hook=unique)
    except (ValueError, UnicodeError):
        raise ValueError('invalid resource location index') from None
    if (type(value) is not dict or set(value) != {'schema', 'aliases'}
            or value['schema'] != 'agentguard-resource-layout-v1'
            or type(value['aliases']) is not dict or len(value['aliases']) > 4096):
        raise ValueError('invalid resource location index contract')
    aliases = [(_canonical(old), _canonical(new)) for old, new in value['aliases'].items()]
    if any(new == old or new.startswith(old + '/') for _, new in aliases for old, _ in aliases):
        raise ValueError('resource locations must be final paths, not alias chains')
    return tuple(sorted(aliases, key=lambda row: len(row[0]), reverse=True))


def resource_path(root, *parts):
    """Locate a declared project resource, keeping unrelated paths unchanged.

    Exact/longest-prefix mapping is deterministic. Missing mapped objects never
    fall back to old directories. A standalone historical/synthetic root with
    no index keeps its original physical layout.
    """
    root = Path(root)
    path = root.joinpath(*parts)
    for candidate in (root, *root.parents):
        try:
            relative = path.relative_to(candidate)
        except ValueError:
            continue
        if not relative.parts or relative.parts[0] not in ('data', 'docs'):
            continue
        # Traversal/absolute path authority remains the caller's contract; do
        # not reinterpret a noncanonical request as another resource.
        name = relative.as_posix()
        if '..' in relative.parts or re.match(r'^[A-Za-z]:', name):
            return path
        index = candidate / INDEX
        if not index.exists():
            if candidate == PROJECT_ROOT or (candidate / 'data/attacks/current').is_dir():
                raise ValueError('the project resource location index is missing')
            continue
        for item in (index, *index.parents):
            if item == candidate.parent:
                break
            if item.is_symlink() or getattr(item.lstat(), 'st_file_attributes', 0) & 0x400:
                raise ValueError('resource location index cannot use reparse points')
        info = index.stat()
        for old, new in _read_index(str(index), info.st_mtime_ns, info.st_size, info.st_ino):
            if name == old or name.startswith(old + '/'):
                suffix = name[len(old):].lstrip('/')
                return candidate / new / suffix if suffix else candidate / new
        return path
    return path
