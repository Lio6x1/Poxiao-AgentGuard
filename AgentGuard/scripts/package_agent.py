"""Create a fresh, bounded product source ZIP from a positive public inventory.

No Git inventory, developer state, credential search, dependency installation or
external component operation is used.  The maintained checkout is unchanged.
The ZIP is a source deliverable, not evidence of a new-PC or live-model test.
"""
from __future__ import annotations

import argparse
import ast
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import zipfile

from agentguard.infrastructure.resources import resource_path
from agentguard.workspaces.projects import pinned_file


MIB = 1024 * 1024
MAX_SOURCE_BYTES = 2 * 1024 * MIB
MAX_ARCHIVE_BYTES = 500 * MIB
MAX_FILE_BYTES = 128 * MIB
MAX_FILES = 16000
CHUNK_BYTES = 256 * 1024
MANIFEST_NAME = 'AGENT_PACKAGE_MANIFEST.json'
ARCHIVE_NAME = 'AgentGuard.zip'
FIXED_IMAGE_FILES = frozenset({'exec.tar', 'helper.tar'})

# Only explicitly named public resources are admitted from data/evidence.
TREES = (
    'agentguard', 'judge_ui', 'scripts', 'policies', 'deploy', 'docs/current',
    'data/current', 'data/attacks/current', 'data/attacks/material-sources',
    'data/fixtures', 'data/benchmarks', 'data/profiles', 'data/examples',
    'data/schemas', 'data/upstream/aig-attack-v1', 'data/experiments/cve53773',
)
WINDOWS_LAUNCHERS = (
    '启动破晓智盾.cmd', 'tools/start_review.cmd', 'tools/setup_review.cmd',
    'tools/prepare_components.cmd', 'tools/配置API.cmd', 'tools/configure_jev.cmd',
)
REVIEW_FILES = tuple('data/evidence/evaluations/v10-review-d2c1b49/' + name for name in (
    'v10_archive_slots_audit.json', 'v10_unknown_review.csv', 'v10_followup_summary.csv',
    'v10_receipt_review.csv', 'v10_receipt_summary.csv', 'v10_native_requests.csv',
))
ROOT_FILES = (
    'README.md', 'AGENTS.md', '.gitignore', '.gitattributes', '.env.example',
    *WINDOWS_LAUNCHERS, *REVIEW_FILES,
    'data/README.md', 'data/frozen/essence-builder.py.txt',
    'data/upstream/aig-attack-v1-original.zip',
    'deploy-images/IMAGES.json', 'deploy-images/SHA256SUMS.txt',
    'deploy/codex-exec/.dockerignore', 'deploy/codex-net-init/.dockerignore',
)
CATALOG_INPUTS = (
    'docs/history/v6_4/FULL_SUITE_MANIFEST_228_FIXED5.json',
    'docs/history/v6_4/results-20261021/METRICS_CURRENT.json',
    'docs/history/v6_4/results-20261021/UNKNOWN_DETAILS_CURRENT.json',
)
REQUIRED_FILES = (
    'README.md', *WINDOWS_LAUNCHERS, 'judge_ui/offline.py', 'requirements.txt',
    'agentguard/__init__.py', 'judge_ui/__init__.py', 'judge_ui/__main__.py',
    'data/current/resource-layout.json', 'data/current/case-map.json',
    'data/attacks/current/manifest.json',
    'data/attacks/material-sources/full/pairs.json',
)
_PRUNED_PARTS = frozenset({
    '__pycache__', 'node_modules', 'venv', 'env', 'runtime', 'sessions',
    'session', 'tasks', 'private-holdout', 'holdout', 'seal',
    'restricted-archives', 'full-agent-workspace',
})
_EXCLUDED_SCRIPTS = frozenset({
    'scripts/joint_reviewer_retest.py',
})
_PRIVATE_DATA_NAMES = frozenset({
    'local-components.json', 'web-auth.json', 'api-keys.txt', 'api-key.txt',
    'credentials.json', 'secrets.json', 'keys.json', 'key.json', 'token.json',
})
_TEXT_SUFFIXES = frozenset({
    '.py', '.ps1', '.sh', '.cmd', '.bat', '.json', '.jsonl', '.yaml', '.yml',
    '.txt', '.md', '.html', '.css', '.js', '.mjs', '.svg', '.mmd', '.csv',
    '.tsv', '.xml', '.sha256', '.toml', '.cfg', '.ini', '.sql',
})
_PUBLIC_BINARY_SUFFIXES = frozenset({'.png', '.jpg', '.jpeg', '.webp', '.gif',
    '.pdf', '.docx', '.xlsx', '.zip'})


def _root(path):
    path = Path(os.path.abspath(os.fspath(path)))
    if not path.is_dir():
        raise ValueError('a source directory is required')
    _safe(path, path)
    return path


def _safe(root, path):
    """Metadata only, before traversal/open/hash; never resolve through a link."""
    if not path.is_relative_to(root):
        raise ValueError('selected path is outside the source directory')
    for ancestor in (path, *path.parents):
        if ancestor == root.parent:
            break
        info = ancestor.lstat()
        if (stat.S_ISLNK(info.st_mode)
                or getattr(info, 'st_file_attributes', 0) & 0x400
                or stat.S_ISREG(info.st_mode) and info.st_nlink != 1):
            raise ValueError('source symlink, hardlink or reparse point refused')
    return path.lstat()


def _canonical(name):
    if (type(name) is not str or not name or '\\' in name or ':' in name
            or any(ord(char) < 32 for char in name)):
        raise ValueError('noncanonical package path')
    path = PurePosixPath(name)
    if path.is_absolute() or '..' in path.parts or path.as_posix() != name:
        raise ValueError('noncanonical package path')
    return name


def _pruned(name):
    parts = PurePosixPath(name).parts
    if any(part.casefold() in _PRUNED_PARTS or part.startswith('.') for part in parts):
        return True
    # Source modules such as sealed.py/credentials.py are ordinary code.  In
    # public data trees, these names identify withheld payloads or misplaced
    # operator state; reject the name before any stat/descent/content read.
    if parts and parts[0] == 'data':
        lowered = tuple(part.casefold() for part in parts)
        if (any('holdout' in part or 'seal' in part for part in lowered)
                or any(part in {'keys', 'credentials', 'secrets'} for part in lowered)
                or lowered[-1] in _PRIVATE_DATA_NAMES):
            return True
    if name == 'scripts/validation' or name.startswith('scripts/validation/'):
        return True
    return name in _EXCLUDED_SCRIPTS


def _admitted_file(name):
    if _pruned(name):
        return False
    path = PurePosixPath(name)
    lower = path.name.casefold()
    if lower.startswith(('authorization_', 'pending_authorization')):
        return False
    if path.suffix.casefold() in _TEXT_SUFFIXES:
        return True
    if (path.suffix.casefold() in _PUBLIC_BINARY_SUFFIXES
            and name.startswith(('data/', 'judge_ui/assets/', 'agentguard/core/workbench_assets/'))):
        return True
    # Dockerfiles and upstream license/notice checksums have no fixed suffix.
    return (lower in {'dockerfile', 'license', 'notice', 'files.sha256'}
        or lower.startswith(('license-', 'license.', 'notice.')))


def _walk(root, directory):
    if not directory.exists():
        return
    info = _safe(root, directory)
    if not stat.S_ISDIR(info.st_mode):
        raise ValueError('a public inventory root must be a directory')
    # Entry names are filtered before lstat and before recursing.  A forbidden
    # tree is not inspected even when it looks like an admissible JSON/source.
    with os.scandir(directory) as entries:
        names = sorted(entry.name for entry in entries)
    for basename in names:
        path = directory / basename
        name = path.relative_to(root).as_posix()
        if _pruned(name):
            continue
        info = _safe(root, path)
        if stat.S_ISDIR(info.st_mode):
            yield from _walk(root, path)
        elif stat.S_ISREG(info.st_mode) and _admitted_file(name):
            yield name


def _small_bytes(root, path, limit):
    info = _safe(root, path)
    if not stat.S_ISREG(info.st_mode) or info.st_size > limit:
        raise ValueError('fixed image metadata size or type differs')
    raw = bytearray()
    with pinned_file(path) as descriptor:
        if os.fstat(descriptor).st_size > limit:
            raise ValueError('fixed image metadata size limit exceeded')
        while block := os.read(descriptor, min(CHUNK_BYTES, limit + 1 - len(raw))):
            raw.extend(block)
            if len(raw) > limit:
                raise ValueError('fixed image metadata size limit exceeded')
    return bytes(raw)


def _fixed_images(root):
    """Only the two declared public offline exec archives, never a tar sweep.

    This reads bounded public metadata, not image bytes.  The image contents
    are streamed and matched to these declarations only after the full source
    size gate.  Nothing loads, unpacks, builds, or invokes a Docker image.
    """
    directory = root/'deploy-images'
    manifest = directory/'IMAGES.json'
    if not manifest.exists():
        # A loose tar without a positive public declaration is not a candidate.
        # Do not open or require it merely because its basename resembles one.
        return []
    try:
        def unique(pairs):
            value = {}
            for name, item in pairs:
                if name in value:
                    raise ValueError('duplicate image metadata key')
                value[name] = item
            return value
        value = json.loads(_small_bytes(root, manifest, 16384).decode('utf-8-sig'), object_pairs_hook=unique)
    except (UnicodeError, json.JSONDecodeError):
        raise ValueError('invalid fixed image manifest') from None
    if (type(value) is not dict or set(value) != {'schema', 'images'}
            or value['schema'] != 'agentguard-v7-bundled-exec-images-v1'
            or type(value['images']) is not list or len(value['images']) != 2):
        raise ValueError('fixed image manifest contract differs')
    rows = value['images']
    seen = set()
    for row in rows:
        if (type(row) is not dict or set(row) != {'file', 'bytes', 'sha256', 'image_id'}
                or type(row['file']) is not str or row['file'] not in FIXED_IMAGE_FILES
                or row['file'] in seen or type(row['bytes']) is not int
                or not 0 < row['bytes'] <= MAX_FILE_BYTES
                or type(row['sha256']) is not str or re.fullmatch('[0-9a-f]{64}', row['sha256']) is None
                or type(row['image_id']) is not str or re.fullmatch('sha256:[0-9a-f]{64}', row['image_id']) is None):
            raise ValueError('fixed image archive declaration differs')
        seen.add(row['file'])
        path = directory/row['file']
        try:
            info = _safe(root, path)
        except FileNotFoundError:
            raise ValueError('required fixed image archive is missing') from None
        if not stat.S_ISREG(info.st_mode) or info.st_size != row['bytes']:
            raise ValueError('fixed image archive size differs from its declaration')
    if seen != FIXED_IMAGE_FILES:
        raise ValueError('fixed image archive inventory differs')
    try:
        checksums = _small_bytes(root, directory/'SHA256SUMS.txt', 4096).decode('ascii').splitlines()
    except (OSError, UnicodeError):
        raise ValueError('fixed image archive checksum list is missing or invalid') from None
    expected = {row['sha256'] + '  ' + row['file'] for row in rows}
    if len(checksums) != 2 or set(checksums) != expected:
        raise ValueError('fixed image archive checksum list differs from its manifest')
    return [dict(row) for row in rows]


def select_files(root):
    """Return only product source, current guides, and named public resources."""
    root = _root(root)
    selected = set()
    for name in ROOT_FILES:
        path = root / name
        if path.exists():
            info = _safe(root, path)
            if not stat.S_ISREG(info.st_mode):
                raise ValueError('a named package input is not a regular file')
            selected.add(name)
    # Requirements and legal notices are direct children only, not a recursive
    # wildcard over an environment or somebody's home directory.
    with os.scandir(root) as entries:
        names = sorted(entry.name for entry in entries)
    for name in names:
        if ((name.startswith('requirements') and name.endswith('.txt'))
                or name.casefold() in {'license', 'license.md', 'license.txt', 'notice', 'notice.md', 'notice.txt'}):
            path = root / name
            if stat.S_ISREG(_safe(root, path).st_mode):
                selected.add(name)
    for name in TREES:
        selected.update(_walk(root, root / name))
    for row in _fixed_images(root):
        selected.add('deploy-images/' + row['file'])
    for logical in CATALOG_INPUTS:
        path = resource_path(root, logical)
        if not path.is_relative_to(root):
            raise ValueError('catalog resource escaped the package root')
        name = _canonical(path.relative_to(root).as_posix())
        if _pruned(name) or not path.is_file():
            raise ValueError('required current catalog resource is missing')
        info = _safe(root, path)
        if not stat.S_ISREG(info.st_mode):
            raise ValueError('required current catalog input is not a file')
        selected.add(name)
    missing = sorted(set(REQUIRED_FILES) - selected)
    if missing:
        raise ValueError('required package inputs missing: ' + ', '.join(missing))
    result = tuple(sorted(_canonical(name) for name in selected))
    if len(result) > MAX_FILES or len({name.casefold() for name in result}) != len(result):
        raise ValueError('package inventory count or case-collision limit exceeded')
    return result


def _signature(info):
    return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def _validate_imports(name, path):
    if not name.endswith('.py') or not name.startswith(('agentguard/', 'judge_ui/', 'scripts/')):
        return
    # Production cannot depend on an absent tests directory.  This is a static
    # source check, never an import/execution of a candidate module.
    with pinned_file(path) as descriptor:
        if os.fstat(descriptor).st_size > 2 * MIB:
            raise ValueError('source inspection size limit exceeded')
        raw = bytearray()
        while block := os.read(descriptor, CHUNK_BYTES):
            raw.extend(block)
            if len(raw) > 2 * MIB:
                raise ValueError('source inspection size limit exceeded')
    source = ast.parse(bytes(raw).decode('utf-8-sig'), filename=name)
    for node in ast.walk(source):
        modules = ([alias.name for alias in node.names] if isinstance(node, ast.Import)
            else [node.module or ''] if isinstance(node, ast.ImportFrom) and node.level == 0 else [])
        if any(module == 'tests' or module.startswith('tests.') for module in modules):
            raise ValueError('product source depends on tests: ' + name)


def _json(value):
    return (json.dumps(value, ensure_ascii=False, sort_keys=True, indent=2) + '\n').encode('utf-8')


def _stream_digest(path):
    value = hashlib.sha256()
    with path.open('rb') as stream:
        while block := stream.read(CHUNK_BYTES):
            value.update(block)
    return value.hexdigest()


def _zip_info(name):
    info = zipfile.ZipInfo(_canonical(name), date_time=(2000, 1, 1, 0, 0, 0))
    info.compress_type = zipfile.ZIP_DEFLATED
    info.create_system = 3
    info.external_attr = (stat.S_IFREG | 0o644) << 16
    return info


def build_package(root, destination, *, max_source_bytes=MAX_SOURCE_BYTES,
                  max_archive_bytes=MAX_ARCHIVE_BYTES):
    """Make a new directory containing source/, AgentGuard.zip and its checksum.

    max_source_bytes bounds uncompressed public inputs (default 2 GiB).
    max_archive_bytes is the final submission ZIP limit, at most 500 MiB.
    Errors retain a newly-created partial output for inspection; success is
    returned only after CRC, file hashes, and the compressed size are verified.
    """
    root = _root(root)
    destination = Path(os.path.abspath(os.fspath(destination)))
    if destination.exists():
        raise FileExistsError('use a new package destination')
    if destination.is_relative_to(root):
        raise ValueError('package output must be outside the source tree')
    if (type(max_source_bytes) is not int or not 0 < max_source_bytes <= MAX_SOURCE_BYTES
            or type(max_archive_bytes) is not int or not 0 < max_archive_bytes <= MAX_ARCHIVE_BYTES):
        raise ValueError('invalid source/archive size limit')
    # Refuse an existing symlink/reparse parent, without following it first.
    for ancestor in destination.parents:
        if not ancestor.exists():
            continue
        info = ancestor.lstat()
        if stat.S_ISLNK(info.st_mode) or getattr(info, 'st_file_attributes', 0) & 0x400:
            raise ValueError('package destination parent is a reparse point')
    names = select_files(root)
    image_rows = _fixed_images(root)
    image_inputs = {'deploy-images/'+row['file']: row for row in image_rows}
    identities = {}
    total = 0
    for name in names:
        info = _safe(root, root / name)
        if info.st_size > MAX_FILE_BYTES:
            raise ValueError('public file size limit exceeded: ' + name)
        total += info.st_size
        identities[name] = _signature(info)
    # Complete metadata gate before opening any candidate bytes.
    if total > max_source_bytes:
        raise ValueError('uncompressed source budget exceeded')
    for name in names:
        _validate_imports(name, root / name)
    destination.mkdir(parents=True, exist_ok=False)
    output = destination / 'source'
    output.mkdir()
    manifest = dict(schema='agentguard-product-package-v1', files={}, source_bytes=total,
        inventory='positive-product-roots-v1', external_components_included=bool(image_rows),
        fixed_exec_images=image_rows,
        live_validation=False,
        excluded=['credentials', 'private configuration', 'runtime state', 'chat uploads',
            'current regression output', 'environments', 'weights', 'other component images',
            'development tests and plans', 'restricted archives'])
    # Validate the two fixed archives first, so a damaged offline resource does
    # not spend time copying the large published evidence-viewer tree.
    for name in sorted(image_inputs) + [name for name in names if name not in image_inputs]:
        path = root / name
        if _signature(_safe(root, path)) != identities[name]:
            raise ValueError('source changed before copy: ' + name)
        target = output / name
        target.parent.mkdir(parents=True, exist_ok=True)
        digest = hashlib.sha256()
        count = 0
        with pinned_file(path) as descriptor, target.open('xb') as stream:
            if _signature(os.fstat(descriptor)) != identities[name]:
                raise ValueError('source identity changed before copy: ' + name)
            while block := os.read(descriptor, CHUNK_BYTES):
                count += len(block)
                if count > identities[name][2]:
                    raise ValueError('source grew during copy: ' + name)
                digest.update(block)
                stream.write(block)
            if count != identities[name][2] or _signature(os.fstat(descriptor)) != identities[name]:
                raise ValueError('source changed during copy: ' + name)
        if _signature(_safe(root, path)) != identities[name]:
            raise ValueError('source replaced during copy: ' + name)
        if name in image_inputs and digest.hexdigest() != image_inputs[name]['sha256']:
            raise ValueError('fixed image archive hash differs from its declaration')
        manifest['files'][name] = dict(size=count, sha256=digest.hexdigest())
    body = _json(manifest)
    with (output / MANIFEST_NAME).open('xb') as stream:
        stream.write(body)
    archive = destination / ARCHIVE_NAME
    with zipfile.ZipFile(archive, 'x', compression=zipfile.ZIP_DEFLATED, compresslevel=6) as bundle:
        for name in sorted((*names, MANIFEST_NAME)):
            target = output / name
            with target.open('rb') as stream, bundle.open(_zip_info(name), 'w') as member:
                while block := stream.read(CHUNK_BYTES):
                    member.write(block)
                    if archive.stat().st_size > max_archive_bytes:
                        raise ValueError('compressed archive size limit exceeded')
    if archive.stat().st_size > max_archive_bytes:
        raise ValueError('compressed archive size limit exceeded')
    with zipfile.ZipFile(archive) as bundle:
        if bundle.testzip() is not None or set(bundle.namelist()) != set((*names, MANIFEST_NAME)):
            raise ValueError('archive CRC or inventory verification failed')
        for name, row in manifest['files'].items():
            digest = hashlib.sha256()
            count = 0
            with bundle.open(name) as stream:
                while block := stream.read(CHUNK_BYTES):
                    count += len(block)
                    digest.update(block)
            if count != row['size'] or digest.hexdigest() != row['sha256']:
                raise ValueError('archive member hash verification failed')
    archive_sha = _stream_digest(archive)
    with (destination/'SHA256SUMS.txt').open('x', encoding='utf-8', newline='\n') as stream:
        stream.write(archive_sha + '  ' + ARCHIVE_NAME + '\n')
    return dict(archive=str(archive), source=str(output), sha256=archive_sha,
        file_count=len(names), source_bytes=total, archive_bytes=archive.stat().st_size,
        fixed_exec_images=len(image_rows),
        manifest=str(output / MANIFEST_NAME), verified=True, live_validation=False)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out', required=True, type=Path, help='new output directory, outside the source tree')
    args = parser.parse_args()
    try:
        result = build_package(Path(__file__).absolute().parents[1], args.out)
    except (OSError, ValueError, SyntaxError, zipfile.BadZipFile) as error:
        parser.error(str(error))
    print(json.dumps(result, ensure_ascii=False, sort_keys=True))


if __name__ == '__main__':
    main()
