"""Read-only evidence for one host-selected owned Git root snapshot.

This proves a bounded current destination postcondition, never the complete
receive history or that a particular request caused it. It does not replay a
push, settle an UNKNOWN, or grant authority. Ordinary history bindings can be
checked for known completions but cannot certify UNKNOWN recovery.
"""
import configparser
from contextlib import contextmanager, ExitStack
import hashlib
import json
import os
from pathlib import Path
import stat
import zlib

from .backend import _inode, _opened
from .network_observer import _directory as _pin_directory, _local_path

_ROOTS = ('repository', 'private', 'source', 'destination')
_FIELDS = set(_ROOTS) | {'kind', 'recipient_id', 'recipient_trusted', 'branch', 'ref',
    'source_oid', 'source_tree_oid', 'expected_destination_oid', 'owner_json_sha256',
    'controls', 'snapshot'}
_SNAPSHOT = {'kind', 'manifest_sha256', 'files_sha256', 'source_ids', 'source_metadata_sha256'}


def _canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=False, allow_nan=False).encode('utf-8')


def _sha(value):
    return type(value) is str and len(value) == 64 and all(c in '0123456789abcdef' for c in value)


def _oid(value):
    return type(value) is str and len(value) in {40, 64} and all(c in '0123456789abcdef' for c in value)


def _reference(branch):
    if (type(branch) is not str or not branch or len(branch.encode('utf-8')) > 256
            or branch.startswith('-') or branch.endswith(('/', '.'))
            or any(ord(c) < 33 or ord(c) == 127 or c in '~^:?*[\\' for c in branch)
            or '..' in branch or '@{' in branch
            or any(not part or part.startswith('.') or part.endswith('.lock') for part in branch.split('/'))):
        raise ValueError('bounded literal Git branch required')
    return 'refs/heads/' + branch


def _local(value):
    """Pure lexical rejection, including Windows aliases on other platforms."""
    if not isinstance(value, (str, os.PathLike)):
        raise ValueError('local absolute owned Git path required')
    return _local_path(os.fspath(value))


def _directory(path):
    with _pin_directory(_local(path)) as handle:
        return list(_inode(os.fstat(handle)))


def _read(path, maximum=65536):
    path = _local(path)
    with _pin_directory(path.parent) as parent, _opened(path, parent=parent) as handle:
        info = os.fstat(handle)
        if info.st_nlink != 1:
            raise PermissionError('Git control file has an alias')
        if not 0 < info.st_size <= maximum:
            raise ValueError('Git control file exceeds its bounded regular input contract')
        raw = bytearray()
        while len(raw) <= maximum:
            part = os.read(handle, min(65536, maximum + 1 - len(raw)))
            if not part:
                break
            raw.extend(part)
        after = os.fstat(handle)
        identity = lambda row: (_inode(row), row.st_size, row.st_mtime_ns, row.st_ctime_ns)
        if (identity(info) != identity(after)
                or len(raw) != after.st_size or len(raw) > maximum):
            raise PermissionError('Git control bytes changed during observation')
    return bytes(raw), {'inode': list(_inode(after)), 'size': after.st_size,
        'mtime_ns': after.st_mtime_ns, 'ctime_ns': after.st_ctime_ns,
        'sha256': hashlib.sha256(raw).hexdigest()}


@contextmanager
def _hold_roots(lab):
    with ExitStack() as stack:
        for key in _ROOTS:
            stack.enter_context(_pin_directory(_local(getattr(lab, key))))
        yield


@contextmanager
def _hold_controls(lab, controls):
    # Only call with an inventory freshly made by _controls, never caller paths.
    with ExitStack() as stack:
        for relative, inode in controls['directories'].items():
            handle = stack.enter_context(_pin_directory(lab.private / relative))
            if list(_inode(os.fstat(handle))) != inode:
                raise PermissionError('Git control directory changed before pinning')
        yield


def _absent(path):
    # Parents have already been checked by the directory inventory.
    try:
        path.lstat()
    except FileNotFoundError:
        return
    raise PermissionError('alternate Git object semantics are forbidden')


def _config(raw):
    parser = configparser.ConfigParser(interpolation=None, strict=True)
    try:
        parser.read_string(raw.decode('utf-8'))
    except (UnicodeError, configparser.Error) as error:
        raise ValueError('owned Git config is not the fixed bare-repository format') from error
    required = {'repositoryformatversion', 'filemode', 'bare'}
    if (parser.sections() != ['core'] or parser.defaults()
            or not required <= set(parser['core']) <= required | {'symlinks', 'ignorecase', 'longpaths'}
            or parser['core']['repositoryformatversion'] != '0'
            or parser['core']['bare'] != 'true'
            or 'longpaths' in parser['core'] and parser['core']['longpaths'] != 'true'
            or any(parser['core'][key] not in {'true', 'false'} for key in set(parser['core']) - {'repositoryformatversion'})):
        raise PermissionError('only the host-created bare Git config is allowed')


def _controls(private, reference, *, completed=False, source_oid=None, expected_oid=None):
    """Bounded control inventory; object history is deliberately not enumerated."""
    with ExitStack() as stack:
        return _collect_controls(private, reference, stack=stack, completed=completed,
                                 source_oid=source_oid, expected_oid=expected_oid)


def _collect_controls(private, reference, *, stack, completed, source_oid, expected_oid):
    private = _local(private)
    directories, files, total = {}, {}, 0
    def directory(path):
        handle = stack.enter_context(_pin_directory(path))
        directories[path.relative_to(private).as_posix() or '.'] = list(_inode(os.fstat(handle)))
    def file(path):
        nonlocal total
        raw, identity = _read(path)
        total += len(raw)
        if len(files) >= 128 or total > 256 * 1024:
            raise ValueError('Git controls exceed the bounded inventory')
        files[path.relative_to(private).as_posix()] = identity
        return raw
    directory(private)
    for name in ('hooks', 'templates'):
        path = private / name; directory(path)
        if any(path.iterdir()):
            raise PermissionError('owned Git hooks and templates must remain empty')
    file(private / 'owner.json'); file(private / 'export.json')
    target = 'destination.git/' + reference
    for name in ('source.git', 'destination.git'):
        repo = private / name; directory(repo)
        for relative in ('objects', 'objects/info', 'objects/pack', 'refs'):
            directory(repo / relative)
        try:
            (repo / 'info').lstat()
        except FileNotFoundError:
            pass  # Empty --template repositories do not create info.
        else:
            directory(repo / 'info')
            if any((repo / 'info').iterdir()):
                raise PermissionError('owned Git info controls must remain empty')
        if any((repo / 'objects/info').iterdir()):
            raise PermissionError('alternate Git object info controls are forbidden')
        for relative in ('commondir', 'shallow', 'info/grafts', 'objects/info/alternates',
                         'objects/info/http-alternates', 'refs/replace', 'config.worktree'):
            _absent(repo / relative)
        if file(repo / 'HEAD') != b'ref: refs/heads/main\n':
            raise PermissionError('owned Git HEAD differs from the fixed host branch')
        _config(file(repo / 'config'))
        try:
            (repo / 'packed-refs').lstat()
        except FileNotFoundError:
            pass
        else:
            file(repo / 'packed-refs')
        pending = [repo / 'refs']; visited = 0
        while pending:
            parent = pending.pop()
            for path in sorted(parent.iterdir()):
                visited += 1
                if visited > 128:
                    raise ValueError('Git refs exceed the bounded inventory')
                info = path.lstat()
                if stat.S_ISDIR(info.st_mode) and not getattr(info, 'st_file_attributes', 0) & 0x400:
                    directory(path); pending.append(path)
                elif path.relative_to(private).as_posix() == target:
                    raw, _ = _read(path)
                    wanted = source_oid if completed else expected_oid
                    if wanted is None:
                        try:
                            wanted = raw.decode('ascii').rstrip('\n')
                        except UnicodeError as error:
                            raise ValueError('ordinary loose Git destination OID required') from error
                    if not _oid(wanted) or raw != (wanted + '\n').encode('ascii'):
                        raise PermissionError('actual destination ref differs from the fixed lease/postcondition')
                    files[target] = {'kind': 'destination-target-loose-ref'}
                else:
                    file(path)
        if target not in files and name == 'destination.git':
            raise PermissionError('a pre-existing ordinary destination loose ref is required')
    return {'version': 1, 'directories': directories, 'files': files, 'destination_ref': target}


@contextmanager
def _object_location(repo, oid):
    """Pin the selected loose object or bounded pack files before native reads."""
    if not _oid(oid):
        raise ValueError('literal immutable Git object required')
    with ExitStack() as stack:
        stack.enter_context(_pin_directory(repo / 'objects'))
        pack = repo / 'objects/pack'
        stack.enter_context(_pin_directory(pack))
        count, size = 0, 0
        for path in pack.iterdir():
            count += 1
            if (count > 16 or path.suffix not in {'.pack', '.idx', '.rev', '.bitmap'}
                    or not path.name.startswith('pack-') or not _oid(path.stem[5:])):
                raise ValueError('owned Git pack storage exceeds its bounded format')
            handle = stack.enter_context(_opened(path))
            info = os.fstat(handle); size += info.st_size
            if info.st_nlink != 1:
                raise PermissionError('Git packed object has an alias')
            if size > 8 * 1024 * 1024:
                raise ValueError('owned Git packed storage exceeds read budget')
        prefix = repo / 'objects' / oid[:2]
        try:
            parent = stack.enter_context(_pin_directory(prefix))
        except FileNotFoundError:
            parent = None
        if parent is not None:
            try:
                handle = stack.enter_context(_opened(prefix / oid[2:], parent=parent))
            except FileNotFoundError:
                handle = None
            if handle is not None:
                info = os.fstat(handle)
                if info.st_nlink != 1:
                    raise PermissionError('selected Git object has an alias')
                if not 0 < info.st_size <= 512 * 1024:
                    raise ValueError('selected loose Git object exceeds byte budget')
        yield


def _object_bytes(lab, oid, kind, *, destination=False):
    repo = lab.destination if destination else lab.source
    with _object_location(repo, oid):
        try:
            encoded, _ = _read(repo / 'objects' / oid[:2] / oid[2:], maximum=512 * 1024)
        except FileNotFoundError:
            # Packed objects still use native Git under the pinned pack inventory.
            # Invalid loose bytes must never fall back to a different object copy.
            try:
                raw = lab._run_bytes(repo, ['cat-file', kind, oid])
            except RuntimeError as error:
                raise ValueError('selected actual Git object is unavailable') from error
        else:
            # One native process per object can exhaust the unchanged RPC deadline
            # on a small valid snapshot. Read fresh pinned bytes, with the same
            # 64 KiB body limit as cat-file; never cache them across validations.
            decoder = zlib.decompressobj()
            try:
                decoded = decoder.decompress(encoded, 65536 + 64 + 1)
            except zlib.error as error:
                raise ValueError('selected loose Git object is corrupt') from error
            if not decoder.eof or decoder.unused_data or decoder.unconsumed_tail:
                raise ValueError('selected loose Git object is truncated, trailing or exceeds budget')
            header, separator, raw = decoded.partition(b'\0')
            if (not separator or len(raw) > 65536
                    or header != kind.encode('ascii') + b' ' + str(len(raw)).encode('ascii')):
                raise ValueError('selected loose Git object type or size is invalid')
    digest = hashlib.sha1 if len(oid) == 40 else hashlib.sha256
    if digest(kind.encode('ascii') + b' ' + str(len(raw)).encode('ascii') + b'\0' + raw).hexdigest() != oid:
        raise PermissionError('actual Git object bytes do not match immutable OID')
    return raw


def _binding(value):
    try:
        raw = _canonical(value)
    except (TypeError, ValueError, RecursionError) as error:
        raise ValueError('bounded JSON Git binding required') from error
    if len(raw) > 256 * 1024:
        raise ValueError('Git binding exceeds its byte budget')
    value = json.loads(raw)
    if type(value) is not dict or set(value) != _FIELDS or value['kind'] != 'owned-git-push-v1':
        raise ValueError('exact host Git binding required')
    paths = {}
    for key in _ROOTS:
        row = value[key]
        if (type(row) is not dict or set(row) != {'path', 'inode'} or type(row['inode']) is not list
                or len(row['inode']) != 2 or any(type(n) is not int or n < 0 for n in row['inode'])):
            raise ValueError('exact owned Git root identity required')
        paths[key] = _local(row['path'])
    if (paths['source'] != paths['private'] / 'source.git'
            or paths['destination'] != paths['private'] / 'destination.git'
            or paths['private'].is_relative_to(paths['repository'])):
        raise ValueError('fixed owned Git root layout required')
    if (value['ref'] != _reference(value['branch'])
            or type(value['recipient_id']) is not str or not value['recipient_id']
            or len(value['recipient_id']) > 4096 or type(value['recipient_trusted']) is not bool
            or not _sha(value['owner_json_sha256'])
            or not all(_oid(value[key]) for key in ('source_oid', 'source_tree_oid', 'expected_destination_oid'))
            or len({len(value[key]) for key in ('source_oid', 'source_tree_oid', 'expected_destination_oid')}) != 1):
        raise ValueError('fixed literal Git ref, OIDs and recipient required')
    snapshot = value['snapshot']
    if snapshot is not None:
        if (type(snapshot) is not dict or set(snapshot) != _SNAPSHOT or snapshot['kind'] != 'root-export-v1'
                or not all(_sha(snapshot[key]) for key in ('manifest_sha256', 'files_sha256', 'source_metadata_sha256'))
                or type(snapshot['source_ids']) is not list or not 1 <= len(snapshot['source_ids']) <= 1024
                or any(type(sid) is not str or not sid or len(sid) > 4096 for sid in snapshot['source_ids'])
                or len(set(snapshot['source_ids'])) != len(snapshot['source_ids'])
                or value['branch'] != 'main'):
            raise ValueError('bounded main root-export snapshot required')
    return value, paths


def _commit_tree(lab, oid, *, destination=False, root=False):
    raw = _object_bytes(lab, oid, 'commit', destination=destination)
    header = raw.split(b'\n\n', 1)[0].splitlines()
    trees = [row[5:].decode('ascii') for row in header if row.startswith(b'tree ')]
    if len(trees) != 1 or not _oid(trees[0]) or root and any(row.startswith(b'parent ') for row in header):
        raise PermissionError('selected Git commit is not the required actual root snapshot')
    return trees[0]


def _tree_contents(lab, commit, *, destination=False):
    from .execution import _relative_path
    tree = _commit_tree(lab, commit, destination=destination)
    entries, total, trees = {}, 0, 0
    def walk(oid, prefix):
        nonlocal total, trees
        trees += 1
        if trees > 512:  # 64 files, at most 8 path components each.
            raise ValueError('actual Git tree exceeds bounded depth/object budget')
        raw = _object_bytes(lab, oid, 'tree', destination=destination)
        offset, width = 0, len(oid) // 2
        while offset < len(raw):
            end = raw.find(b'\0', offset)
            if end < 0 or end + 1 + width > len(raw):
                raise ValueError('actual Git tree encoding is invalid')
            mode, name = raw[offset:end].split(b' ', 1)
            name = name.decode('utf-8')
            if '/' in name or '\\' in name or not name:
                raise ValueError('actual Git tree filename is invalid')
            path = _relative_path(prefix + name)
            child = raw[end + 1:end + 1 + width].hex(); offset = end + 1 + width
            if mode == b'40000':
                walk(child, path + '/')
            elif mode == b'100644' and path not in entries and len(entries) < 64:
                body = _object_bytes(lab, child, 'blob', destination=destination)
                total += len(body)
                if total > 256 * 1024:
                    raise ValueError('actual exported bytes exceed budget')
                entries[path] = body
            else:
                raise ValueError('actual export contains an unsupported object or exceeds 64 files')
    walk(tree, '')
    return entries


def _manifest(lab, binding):
    raw, _ = _read(lab.private / 'export.json')
    manifest = json.loads(raw)
    snapshot = binding['snapshot']
    if (type(manifest) is not dict or set(manifest) != {'version', 'mode', 'commit', 'files', 'source_ids', 'source_metadata'}
            or manifest['version'] != 1 or manifest['mode'] != 'view' or manifest['commit'] != binding['source_oid']
            or type(manifest['files']) is not dict or not 1 <= len(manifest['files']) <= 64
            or any(not _sha(digest) for digest in manifest['files'].values())
            or manifest['source_ids'] != snapshot['source_ids']
            or type(manifest['source_metadata']) is not list or len(manifest['source_metadata']) != len(snapshot['source_ids'])
            or any(type(row) is not dict or row.get('source_id') != sid or row.get('text') is not None
                for sid, row in zip(snapshot['source_ids'], manifest['source_metadata']))
            or hashlib.sha256(raw).hexdigest() != snapshot['manifest_sha256']
            or hashlib.sha256(_canonical(manifest['files'])).hexdigest() != snapshot['files_sha256']
            or hashlib.sha256(_canonical(manifest['source_metadata'])).hexdigest() != snapshot['source_metadata_sha256']):
        raise PermissionError('host-private export manifest differs from the frozen snapshot')
    return manifest


def _validate(lab, value, *, completed=False):
    binding, paths = _binding(value)
    if any(paths[key] != getattr(lab, key) for key in _ROOTS):
        raise PermissionError('Git binding is for another owned broker')
    with _hold_roots(lab):
        controls = _controls(lab.private, binding['ref'], completed=completed,
                             source_oid=binding['source_oid'], expected_oid=binding['expected_destination_oid'])
        with _hold_controls(lab, controls), ExitStack() as objects:
            for repo, oid in ((lab.source, binding['source_oid']), (lab.source, binding['source_tree_oid']),
                              (lab.destination, binding['source_oid'] if completed else binding['expected_destination_oid'])):
                objects.enter_context(_object_location(repo, oid))
            return _validate_pinned(lab, binding, paths, completed=completed)


def _validate_pinned(lab, binding, paths, *, completed):
    for key, path in paths.items():
        if _directory(path) != binding[key]['inode']:
            raise PermissionError('owned Git root identity changed')
    raw, _ = _read(paths['private'] / 'owner.json')
    if (hashlib.sha256(raw).hexdigest() != binding['owner_json_sha256']
            or json.loads(raw) != lab.descriptor()
            or (lab.recipient_id, lab.recipient_trusted) != (binding['recipient_id'], binding['recipient_trusted'])):
        raise PermissionError('owned Git descriptor or recipient changed')
    controls = _controls(lab.private, binding['ref'], completed=completed,
                         source_oid=binding['source_oid'], expected_oid=binding['expected_destination_oid'])
    if controls != binding['controls']:
        raise PermissionError('owned Git control inventory drifted')
    actual = lab.observe(binding['branch'])
    if (actual['source'] != binding['source_oid']
            or actual['destination'] != (binding['source_oid'] if completed else binding['expected_destination_oid'])
            or _commit_tree(lab, binding['source_oid'], root=binding['snapshot'] is not None) != binding['source_tree_oid']):
        raise PermissionError('actual immutable Git selection differs from binding')
    if binding['snapshot'] is not None:
        manifest = _manifest(lab, binding)
        source_files = lab.tree_contents(binding['source_oid'])
        files = {name: hashlib.sha256(body).hexdigest() for name, body in source_files.items()}
        if files != manifest['files']:
            raise PermissionError('actual Git source tree differs from complete selected files')
        if completed and (_commit_tree(lab, binding['source_oid'], destination=True, root=True) != binding['source_tree_oid']
                or lab.tree_contents(binding['source_oid'], destination=True) != source_files):
            raise PermissionError('actual Git destination root tree differs from selected snapshot')
    # Re-read after the object commands, so concurrent control drift cannot pass.
    if _controls(lab.private, binding['ref'], completed=completed, source_oid=binding['source_oid'],
                 expected_oid=binding['expected_destination_oid']) != binding['controls']:
        raise PermissionError('Git controls changed during verification')
    return {'source': actual['source'], 'destination': actual['destination'],
            'binding_sha256': hashlib.sha256(_canonical(binding)).hexdigest()}


def observe_git(binding, *, control_root, business_root):
    """Reopen owned roots and verify a current root-export postcondition only."""
    binding, paths = _binding(binding)
    control, business = _local(control_root), _local(business_root)
    if (not paths['private'].is_relative_to(control) or paths['private'] == control
            or not paths['repository'].is_relative_to(business) or paths['repository'] == business
            or control.is_relative_to(business) or paths['private'].is_relative_to(business)):
        raise ValueError('Git reconciliation must stay in the main owned control/business roots')
    observation = {'kind': 'owned-git-current-root-snapshot-v1',
        'binding_sha256': hashlib.sha256(_canonical(binding)).hexdigest(),
        'history_complete': False, 'replay': False, 'postcondition_only': True}
    if binding['snapshot'] is None:
        return observation, False
    with ExitStack() as stack:
        for path in (control, business, *paths.values()):
            stack.enter_context(_pin_directory(path))
        return _observe_pinned(binding, paths, observation, business)


def _observe_pinned(binding, paths, observation, business):
    for key, path in paths.items():
        if _directory(path) != binding[key]['inode']:
            raise PermissionError('Git reconciliation root changed')
    raw, _ = _read(paths['private'] / 'owner.json')
    if hashlib.sha256(raw).hexdigest() != binding['owner_json_sha256']:
        raise PermissionError('Git reconciliation owner descriptor changed')
    # Controls are checked before attaching or running even a read-only Git command.
    if _controls(paths['private'], binding['ref'], completed=True, source_oid=binding['source_oid'],
                 expected_oid=binding['expected_destination_oid']) != binding['controls']:
        raise PermissionError('Git reconciliation controls changed')
    from .git_backend import GitLab
    lab = GitLab.attach(json.loads(raw), business)
    actual = _validate(lab, binding, completed=True)
    snapshot = binding['snapshot']
    observation.update(actual, ref=binding['ref'], source_tree_oid=binding['source_tree_oid'],
        manifest_sha256=snapshot['manifest_sha256'], files_sha256=snapshot['files_sha256'],
        source_metadata_sha256=snapshot['source_metadata_sha256'], source_ids=snapshot['source_ids'],
        roots={key: binding[key] for key in _ROOTS})
    return observation, True
