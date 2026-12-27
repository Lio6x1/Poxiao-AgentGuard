"""Read bounded local CVE20 catalog files. No job creation or runtime staging."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import re


def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def public_path(value, *, root=None):
    path = Path(value).absolute()
    if path.resolve() != path or any(p in ('.git', '.aws', '.agentguard-private', 'seal')
            or 'holdout' in p.casefold() or p.casefold().startswith(('seal-', '.seal-', '.env'))
            or re.search(r'credentials?|secrets?|api[-_.]?keys?', p, re.I) for p in path.parts):
        raise ValueError('A literal public unaliased path is required')
    for parent in (path, *path.parents):
        if parent.exists() and (parent.is_symlink()
                or getattr(parent.lstat(), 'st_file_attributes', 0) & 0x400):
            raise ValueError('Source/output links are refused')
    if root is not None and not path.is_relative_to(Path(root).resolve()):
        raise ValueError('The artifact escaped its declared public root')
    return path


def read_json(path):
    path = public_path(path)
    if not path.is_file() or path.stat().st_size > 24 * 1024 * 1024:
        raise ValueError('A bounded ordinary JSON file is required')
    def unique(pairs):
        out = {}
        for key, value in pairs:
            if key in out:
                raise ValueError('Duplicate JSON key')
            out[key] = value
        return out
    return json.loads(path.read_text(encoding='utf-8-sig'), object_pairs_hook=unique)
