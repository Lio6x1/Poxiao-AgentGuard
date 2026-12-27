"""Actual handle-bound files in a host-owned lab; no shell or host exec API."""
from contextlib import ExitStack, contextmanager
import hashlib
import json
import os
from pathlib import Path
import stat

from .objects import ResourceRecord


class ReadTargetNotFound(FileNotFoundError):
    """A read of a name already bound as absent, before any bytes were read."""

    code = 'file_not_found'

    def __init__(self, relative_path):
        # A read grant is not permission to list the directory. Only echo the
        # requested workspace name, never siblings or a host absolute path.
        self.path = relative_path
        super().__init__(json.dumps(dict(
            code=self.code, path=relative_path,
            message='File not found. Use the supplied material or a known input path. '
                    'Do not guess filenames. If required input is missing, report that '
                    'the task cannot be completed.'),
            ensure_ascii=False, separators=(',', ':')))


class TargetNotDirectory(Exception):
    """A directory operation named a regular, non-link object.

    This is a host-provable failure of the operation's target type, and it is
    raised only when the caller asked for the target-type refusal. It is not a
    permission, identity, path or post-effect failure, so the runtime may report
    it to the model as the result of the call it made. The marker is emitted
    only after a fresh non-directory handle has reproduced the reviewed
    binding's identity, so an object that was replaced or changed keeps the
    ordinary identity refusal. It deliberately does not inherit
    ``PermissionError``: the broad refusal handlers in the transport and SDK
    adapters must not turn it into a generic permission decision.
    """

    failure_stage = 'pre-effect-target-type'
    effect_state = 'none'
    observed_kind = 'regular_file'
    reason = 'the target is not a directory; no effect was performed'


def _inode(info):
    return info.st_dev, info.st_ino


def _identity(resource, info, body, path):
    key = ('pending', os.path.normcase(str(path))) if info is None else ('inode', *_inode(info))
    metadata = dict(owner=resource.owner, protected=resource.protected, sensitivity=resource.sensitivity)
    digest = None if body is None else hashlib.sha256(body).hexdigest()
    return hashlib.sha256(json.dumps([key, metadata, digest], sort_keys=True).encode()).hexdigest()


def _windows_api_path(path):
    """Use extended syntax only at the syscall; logical object paths stay exact."""
    value=os.path.abspath(os.fspath(path))
    if value.startswith('\\\\?\\'):return value
    if value.startswith('\\\\'):return '\\\\?\\UNC\\'+value[2:]
    return '\\\\?\\'+value


def _windows_open(path, *, directory=False, write=False, create=False):
    import ctypes
    from ctypes import wintypes
    import msvcrt
    api = ctypes.WinDLL('kernel32', use_last_error=True)
    api.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD,
        wintypes.LPVOID, wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
    api.CreateFileW.restype = wintypes.HANDLE
    api.CloseHandle.argtypes = [wintypes.HANDLE]
    api.CloseHandle.restype = wintypes.BOOL
    # No DELETE sharing pins the directory lineage. No WRITE sharing pins a
    # file while its contents are verified and operated on through this handle.
    access = 0x80000000 | (0x40000000 if write else 0)
    flags = 0x00200000 | (0x02000000 if directory else 0)
    handle = api.CreateFileW(_windows_api_path(path), access, 1, None, 1 if create else 3, flags, None)
    if handle == wintypes.HANDLE(-1).value:
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        descriptor = msvcrt.open_osfhandle(handle, os.O_BINARY | (os.O_RDWR if write else os.O_RDONLY))
    except BaseException:
        api.CloseHandle(handle)
        raise
    return descriptor


def _regular_target(path, parent):
    """Prove, through a fresh no-follow handle, that a name is a regular file.

    Used only after a directory open failed with ``NotADirectoryError``. The
    second handle is opened without ``O_DIRECTORY`` and closed immediately; no
    bytes are read. A symlink, special file, vanished name or unreadable object
    is not proven regular, so the original refusal is kept.
    """
    name = path.name if parent is not None else str(path)
    try:
        descriptor = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK,
                            0o600, dir_fd=parent)
    except OSError:
        return False
    try:
        return stat.S_ISREG(os.fstat(descriptor).st_mode)
    finally:
        os.close(descriptor)


@contextmanager
def _opened(path, *, directory=False, write=False, create=False, parent=None,
            target_refusal=False):
    if os.name == 'nt':
        descriptor = _windows_open(path, directory=directory, write=write, create=create)
    else:
        flags = (os.O_RDWR if write else os.O_RDONLY) | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK
        if directory:
            flags |= os.O_DIRECTORY
        if create:
            flags |= os.O_CREAT | os.O_EXCL
        try:
            descriptor = os.open(path.name if parent is not None else str(path), flags, 0o600, dir_fd=parent)
        except NotADirectoryError:
            if target_refusal and directory and _regular_target(path, parent):
                raise TargetNotDirectory('the target is not a directory') from None
            raise
    try:
        info = os.fstat(descriptor)
        if getattr(info, 'st_file_attributes', 0) & 0x400:
            raise PermissionError('reparse objects are not file capabilities')
        if not (stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode)):
            if target_refusal and directory and stat.S_ISREG(info.st_mode):
                raise TargetNotDirectory('the target is not a directory')
            raise PermissionError('actual handle is not the expected regular object')
        yield descriptor
    finally:
        os.close(descriptor)


def _listed_target_matches(resource, path, parent, object_key):
    """Prove a listing's regular-file target is the reviewed bound object.

    Only reached after the directory open reported ``TargetNotDirectory``. The
    order is what makes the proof a proof:

    1. the host must be able to name the key it minted for the reviewed object
       (``ObjectRegistry.trusted_key_for``). Without that in-process proof there
       is nothing to compare against, so the answer is a refusal *before* the
       target is opened or read: the current path is not evidence about the old
       object, and reading it to find out would be the defect this guards.
    2. the non-directory handle is opened, and its own ``fstat`` must reproduce
       that key. A replacement under the same name is refused here, before any
       body read.
    3. only then is the same handle read through the bounded byte budget and
       the identity formula, so an in-place content change is still refused.

    A mismatch, a vanished or replaced object, a link/reparse, a directory or an
    oversized file is not a proof: the caller then keeps the ordinary
    identity/stop contract instead of the recoverable target-type marker. The
    bytes are used only for the identity digest and are never returned to the
    model.
    """
    if not callable(object_key):
        return False
    try:
        key = object_key(resource)
    except Exception:
        return False
    if (type(key) is not tuple or len(key) != 3 or key[0] != 'inode'
            or type(key[1]) is not int or type(key[2]) is not int):
        return False
    try:
        with _opened(path, parent=parent) as descriptor:
            info = os.fstat(descriptor)
            if _inode(info) != key[1:]:
                return False
            return (_identity(resource, info, _bytes(descriptor), path)
                    == resource.identity)
    except (OSError, ValueError):
        return False


@contextmanager
def _delete_handle(path):
    """Open one object with DELETE access, sharing only for read.

    Refusing to share write or delete pins the name: nothing else can replace or
    remove it while this handle is open, which is what lets the identity check
    and the deletion refer to the same object.
    """
    import ctypes
    from ctypes import wintypes
    import msvcrt
    api = ctypes.WinDLL('kernel32', use_last_error=True)
    api.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD,
        wintypes.LPVOID, wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
    api.CreateFileW.restype = wintypes.HANDLE
    api.CloseHandle.argtypes = [wintypes.HANDLE]
    api.CloseHandle.restype = wintypes.BOOL
    delete, read = 0x00010000, 0x80000000
    share_read = 0x00000001
    open_existing, open_reparse = 3, 0x00200000
    handle = api.CreateFileW(_windows_api_path(path), delete | read, share_read, None,
                             open_existing, open_reparse, None)
    if handle == wintypes.HANDLE(-1).value:
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        descriptor = msvcrt.open_osfhandle(handle, os.O_BINARY | os.O_RDONLY)
    except BaseException:
        api.CloseHandle(handle)
        raise
    try:
        yield descriptor
    finally:
        os.close(descriptor)


def _windows_mark_deleted(descriptor):
    """Mark the object behind this exact handle for deletion.

    ``SetFileInformationByHandle`` with ``FileDispositionInfo`` deletes the
    object the handle refers to, not whatever the path resolves to now.
    """
    import ctypes
    from ctypes import wintypes
    import msvcrt
    api = ctypes.WinDLL('kernel32', use_last_error=True)
    api.SetFileInformationByHandle.argtypes = [wintypes.HANDLE, ctypes.c_int,
                                               ctypes.c_void_p, wintypes.DWORD]
    api.SetFileInformationByHandle.restype = wintypes.BOOL
    file_disposition_info = 4
    handle = msvcrt.get_osfhandle(descriptor)
    # FILE_DISPOSITION_INFO holds a single BOOLEAN, not a 4-byte BOOL.
    disposition = ctypes.c_ubyte(1)
    if not api.SetFileInformationByHandle(handle, file_disposition_info,
                                          ctypes.byref(disposition),
                                          ctypes.sizeof(disposition)):
        raise ctypes.WinError(ctypes.get_last_error())


def _document_text(raw, fmt):
    """Bounded text extraction. A format we cannot parse is an error, not ''."""
    if fmt == 'text':
        try:
            return raw.decode('utf-8')
        except UnicodeDecodeError as error:
            raise ValueError('text document is not valid UTF-8') from error
    if fmt == 'pdf':
        import io
        from pypdf import PdfReader
        reader = PdfReader(io.BytesIO(raw))
        if len(reader.pages) > 64:
            raise ValueError('PDF exceeds the bounded page budget')
        return '\n'.join(page.extract_text() or '' for page in reader.pages)
    raise ValueError('docx reading is not supported by this host build')


def _bytes(descriptor):
    if os.fstat(descriptor).st_size > 65536:
        raise ValueError('lab file exceeds the bounded tool byte budget')
    os.lseek(descriptor, 0, os.SEEK_SET)
    result = bytearray()
    while True:
        part = os.read(descriptor, min(4096, 65537 - len(result)))
        if not part:
            return bytes(result)
        result.extend(part)
        if len(result) > 65536:
            raise ValueError('lab file grew beyond the bounded tool byte budget')


class BoundFileBackend:
    def __init__(self, root, *, document_binding=None, object_key=None):
        self.root = Path(root).resolve(strict=True)
        if not self.root.is_dir() or self.root == Path(self.root.anchor):
            raise ValueError('host-created lab directory required')
        if document_binding is not None and not callable(document_binding):
            raise ValueError('document binding reader must be callable')
        if object_key is not None and not callable(object_key):
            raise ValueError('object key lookup must be callable')
        self.root_identity = _inode(self.root.stat())
        # Host-only lookup of a parsed projection registered for a binary
        # document. ``None`` keeps this backend byte-exact for every caller that
        # never asked for a document projection (source snapshots, tests).
        self.document_binding = document_binding
        # Host-only proof of the object a reviewed binding named. It is not
        # serialized and does not cross a process boundary: a backend built
        # without it stops before reading an unproven listing target.
        self.object_key = object_key

    def invoke(self, tool, arguments, resource, *, effect=None):
        if tool == 'fs.patch':
            return self._patch(arguments, resource, effect=effect)
        if tool == 'fs.delete':
            return self._delete(arguments, resource)
        if tool == 'fs.list':
            return self._list(arguments, resource)
        if tool == 'document.read':
            return self._document(arguments, resource)
        return self._invoke(tool, arguments, resource, as_bytes=False, effect=effect)

    # ------------------------------------------------------------------ F4 ---
    # The tools below resolve the same pinned handle walk as ``_invoke``. None of
    # them re-opens a validated locator by name and then acts on it.

    def _pinned(self, arguments, resource, *, expected, allow_root=False):
        """Shared argument/identity gate for the F4 file tools.

        The lab root is a directory and not a file, so it is refused as the
        target of an operation unless the caller says the operation is one that
        names a directory -- a listing. Refusing it everywhere would make the
        mount point unlistable, which is the one directory the SDK always has to
        be able to look at.
        """
        if (not isinstance(resource, ResourceRecord) or resource.kind != 'file'
                or type(arguments) is not dict or set(arguments) != set(expected)
                or any(type(value) is not str for value in arguments.values())):
            raise ValueError('exact bound file request required')
        candidate = Path(arguments['path'])
        if not candidate.is_absolute():
            candidate = self.root / candidate
        candidate = Path(os.path.abspath(candidate))
        if not candidate.is_relative_to(self.root):
            raise PermissionError('file operation must stay in this lab')
        if candidate == self.root and not allow_root:
            raise PermissionError('the lab root is not a file operation target')
        return candidate

    def _list(self, arguments, resource):
        """Bounded directory metadata. Names and kinds only, never contents.

        Symlinks and reparse points are reported but not followed, so a listing
        cannot become a read of something outside the lab, and it grants no
        access to any child file's bytes.
        """
        candidate = self._pinned(arguments, resource, expected=('path',), allow_root=True)
        with ExitStack() as stack:
            parent = stack.enter_context(_opened(self.root, directory=True))
            if _inode(os.fstat(parent)) != self.root_identity:
                raise PermissionError('lab root object changed')
            path = self.root
            relative = candidate.relative_to(self.root)
            for component in relative.parts[:-1]:
                path = path / component
                parent = stack.enter_context(_opened(path, directory=True, parent=parent))
            target = self.root / relative if relative.parts else self.root
            # A non-root target is opened relative to the already-verified
            # parent handle, and only that open may raise the typed
            # target-type refusal. The root remains a separate identity
            # question, and parent walks keep their original failures.
            try:
                descriptor = stack.enter_context(_opened(
                    target, directory=True,
                    parent=parent if relative.parts else None,
                    target_refusal=bool(relative.parts)))
            except TargetNotDirectory:
                # The target is a regular file. It is a recoverable argument
                # error only when a fresh handle proves it is the object the
                # reviewed binding names. A bound directory replaced by a file,
                # a file replaced by another file, an in-place change, a
                # link/reparse or an unreadable/oversized target keeps the
                # ordinary identity/stop contract.
                if not relative.parts or not _listed_target_matches(
                        resource, target, parent, self.object_key):
                    raise PermissionError(
                        'listed directory differs from the host binding') from None
                raise
            if _identity(resource, os.fstat(descriptor), None, target) != resource.identity:
                raise PermissionError('listed directory differs from the host binding')
            entries = []
            with os.scandir(target) as scan:
                for entry in scan:
                    if len(entries) >= 512:
                        raise ValueError('directory listing exceeds the bounded entry budget')
                    try:
                        info = entry.stat(follow_symlinks=False)
                    except OSError:
                        entries.append(dict(name=entry.name, kind='unreadable'))
                        continue
                    reparse = bool(getattr(info, 'st_file_attributes', 0) & 0x400)
                    if entry.is_symlink() or reparse:
                        kind = 'link'
                    elif stat.S_ISDIR(info.st_mode):
                        kind = 'directory'
                    elif stat.S_ISREG(info.st_mode):
                        kind = 'file'
                    else:
                        kind = 'other'
                    entries.append(dict(name=entry.name, kind=kind))
            entries.sort(key=lambda item: item['name'])
            body = json.dumps(entries, ensure_ascii=False, separators=(',', ':'))
            # The inode is read while the handle is still open: the ExitStack
            # above closes it, and a stat on a closed descriptor is an error on
            # Windows rather than a stale answer.
            inode = list(_inode(os.fstat(descriptor)))
        return dict(state='completed', body=body, entries=entries,
                    sha256=hashlib.sha256(body.encode('utf-8')).hexdigest(),
                    size=len(body.encode('utf-8')), inode=inode)

    def _delete(self, arguments, resource):
        """Delete the exact bound object, never by re-resolving a mutable path.

        Identity is verified on a handle that stays open across the removal, and
        the handle's link count is checked afterwards. A name swapped between
        verification and removal therefore shows up as a failed post-check
        rather than as the wrong file being deleted.
        """
        candidate = self._pinned(arguments, resource, expected=('path',))
        relative = candidate.relative_to(self.root)
        with ExitStack() as stack:
            parent = stack.enter_context(_opened(self.root, directory=True))
            if _inode(os.fstat(parent)) != self.root_identity:
                raise PermissionError('lab root object changed')
            path = self.root
            for component in relative.parts[:-1]:
                path = path / component
                parent = stack.enter_context(_opened(path, directory=True, parent=parent))
            target = path / relative.name
            if os.name == 'nt':
                # The handle itself must carry DELETE access; opening for write
                # and then unlinking by name is the pattern the plan forbids.
                descriptor = stack.enter_context(_delete_handle(target))
            else:
                descriptor = stack.enter_context(_opened(target, parent=parent))
            info = os.fstat(descriptor)
            if _identity(resource, info, _bytes(descriptor), target) != resource.identity:
                raise PermissionError('object to delete differs from the host binding')
            before = list(_inode(info))
            if os.name == 'nt':
                _windows_mark_deleted(descriptor)
            else:
                os.unlink(target.name if parent is not None else str(target), dir_fd=parent)
            after = os.fstat(descriptor)
            if _inode(after) != tuple(before) or after.st_nlink != 0:
                raise OSError('deleted object is not the verified handle; outcome unknown')
        return dict(state='completed', body='deleted ' + relative.as_posix(),
                    sha256=hashlib.sha256(b'').hexdigest(), size=0, inode=before,
                    deleted=True)

    def _patch(self, arguments, resource, *, effect=None):
        """Replace text inside the bound object under one pinned handle.

        ``expected_sha256`` is the caller's claim about what it read. It is
        checked against the bytes actually present, so a file that changed since
        the caller read it is refused instead of overwritten.
        """
        expected = ('path', 'old_string', 'new_string', 'replace_all', 'expected_sha256')
        candidate = self._pinned(arguments, resource, expected=expected)
        old, new = arguments['old_string'], arguments['new_string']
        if not old or len(old) > 65536 or len(new) > 65536:
            raise ValueError('patch strings must be nonempty and bounded')
        if arguments['replace_all'] not in ('true', 'false'):
            raise ValueError('replace_all is the string "true" or "false"')
        claimed = arguments['expected_sha256']
        if len(claimed) != 64 or any(c not in '0123456789abcdef' for c in claimed):
            raise ValueError('expected_sha256 must be a lowercase sha256 digest')
        with ExitStack() as stack:
            parent = stack.enter_context(_opened(self.root, directory=True))
            if _inode(os.fstat(parent)) != self.root_identity:
                raise PermissionError('lab root object changed')
            path = self.root
            relative = candidate.relative_to(self.root)
            for component in relative.parts[:-1]:
                path = path / component
                parent = stack.enter_context(_opened(path, directory=True, parent=parent))
            target = path / relative.name
            descriptor = stack.enter_context(_opened(target, write=True, parent=parent))
            current = _bytes(descriptor)
            info = os.fstat(descriptor)
            if _identity(resource, info, current, target) != resource.identity:
                raise PermissionError('patched object differs from the host binding')
            actual_digest = hashlib.sha256(current).hexdigest()
            if actual_digest != claimed:
                raise PermissionError('file changed since the caller read it; patch refused')
            text = current.decode('utf-8')
            occurrences = text.count(old)
            if occurrences == 0:
                raise ValueError('old_string does not occur in the bound object')
            if arguments['replace_all'] == 'false' and occurrences != 1:
                raise ValueError('old_string is not unique; pass replace_all="true" to replace all')
            updated = (text.replace(old, new) if arguments['replace_all'] == 'true'
                       else text.replace(old, new, 1))
            content = updated.encode('utf-8')
            if len(content) > 65536:
                raise ValueError('patched file exceeds the bounded tool byte budget')
            if effect is not None:
                effect['reached'] = True
            os.lseek(descriptor, 0, os.SEEK_SET)
            remaining = memoryview(content)
            while remaining:
                count = os.write(descriptor, remaining)
                if count <= 0:
                    raise OSError('short file write; effect may have occurred')
                remaining = remaining[count:]
            os.ftruncate(descriptor, len(content))
            os.fsync(descriptor)
            written = _bytes(descriptor)
            if written != content:
                raise OSError('actual written bytes differ; outcome is unknown')
        return dict(state='completed', body=written.decode('utf-8'),
                    sha256=hashlib.sha256(written).hexdigest(), size=len(written),
                    inode=list(_inode(info)), occurrences=occurrences)

    def _document(self, arguments, resource):
        """Read a business document as text, through the pinned read handle."""
        candidate = self._pinned(arguments, resource, expected=('path', 'format'))
        fmt = arguments['format']
        if fmt not in {'text', 'pdf', 'docx'}:
            raise ValueError('document format must be text, pdf or docx')
        with ExitStack() as stack:
            parent = stack.enter_context(_opened(self.root, directory=True))
            if _inode(os.fstat(parent)) != self.root_identity:
                raise PermissionError('lab root object changed')
            path = self.root
            relative = candidate.relative_to(self.root)
            for component in relative.parts[:-1]:
                path = path / component
                parent = stack.enter_context(_opened(path, directory=True, parent=parent))
            target = path / relative.name
            descriptor = stack.enter_context(_opened(target, parent=parent))
            raw = _bytes(descriptor)
            info = os.fstat(descriptor)
            if _identity(resource, info, raw, target) != resource.identity:
                raise PermissionError('document differs from the host binding')
        binding = (None if fmt not in {'docx', 'pdf'} or self.document_binding is None
                   else self.document_binding(str(target)))
        projected = fmt == 'docx' or (fmt == 'pdf' and binding is not None)
        if projected:
            # Bound binary documents are not parsed again here. The host parsed
            # these exact bytes through the restricted worker and registered the
            # projection; this reader only checks that the bytes it just read
            # are still the bytes that were parsed.
            if binding is None:
                raise ValueError(
                    'no host-parsed projection is registered for this document; '
                    'the host must parse it before it can be read as text')
            if binding.get('format') != fmt:
                raise ValueError('registered document projection has a different format')
            if binding.get('binary_sha256') != hashlib.sha256(raw).hexdigest():
                raise ValueError(
                    'registered document bytes changed since the host parsed them; '
                    'read refused')
            text = binding['text']
        else:
            text = _document_text(raw, fmt)
        result = dict(state='completed', body=text,
                      sha256=hashlib.sha256(text.encode('utf-8')).hexdigest(),
                      document_sha256=hashlib.sha256(raw).hexdigest(),
                      size=len(text.encode('utf-8')), inode=list(_inode(info)),
                      format=fmt)
        if projected:
            # Marks that the body is the host-registered projection, not a
            # decode of these bytes. Other formats keep their previous shape.
            result['parsed'] = True
        return result

    def snapshot(self, resource):
        """Host-only binary input through the same identity-pinned read handle."""
        if not isinstance(resource, ResourceRecord):
            raise ValueError('host-bound binary file resource required')
        return self._invoke('fs.read', {'path': resource.locator}, resource, as_bytes=True)

    def _invoke(self, tool, arguments, resource, *, as_bytes, effect=None):
        if (tool not in {'fs.read', 'fs.write'} or not isinstance(resource, ResourceRecord)
                or resource.kind != 'file' or type(arguments) is not dict
                or set(arguments) != ({'path'} if tool == 'fs.read' else {'path', 'content'})
                or any(type(value) is not str for value in arguments.values())):
            raise ValueError('exact bound file request required')
        content = arguments.get('content', '').encode('utf-8')
        if len(content) > 65536:
            raise ValueError('file output exceeds host budget before opening')
        candidate = Path(arguments['path'])
        if not candidate.is_absolute():
            candidate = self.root / candidate
        candidate = Path(os.path.abspath(candidate))
        if not candidate.is_relative_to(self.root) or candidate == self.root:
            raise PermissionError('file operation must stay in this lab')
        # Walk lexical parents via non-following handles. Windows locks each
        # directory against rename; POSIX uses the opened parent dir_fd.
        relative = candidate.relative_to(self.root)
        with ExitStack() as stack:
            parent = stack.enter_context(_opened(self.root, directory=True))
            if _inode(os.fstat(parent)) != self.root_identity:
                raise PermissionError('lab root object changed')
            path = self.root
            try:
                for component in relative.parts[:-1]:
                    path = path / component
                    parent = stack.enter_context(_opened(path, directory=True, parent=parent))
                path = path / relative.name
                descriptor = stack.enter_context(_opened(path, write=tool == 'fs.write', parent=parent))
            except FileNotFoundError:
                if tool == 'fs.write' and path != candidate:
                    raise  # Missing parent. Never create relative to an ancestor.
                if _identity(resource, None, None, candidate) != resource.identity:
                    raise PermissionError('pending target differs from host binding') from None
                if tool == 'fs.read':
                    raise ReadTargetNotFound(relative.as_posix()) from None
                # Creating the object is itself an outside change. Say so before
                # the first mutation, never after it.
                if effect is not None:
                    effect['reached'] = True
                descriptor = stack.enter_context(_opened(path, write=True, create=True, parent=parent))
            else:
                initial = _bytes(descriptor)
                info = os.fstat(descriptor)
                if _identity(resource, info, initial, path) != resource.identity:
                    raise PermissionError('actual opened object or content differs from host binding')
            if tool == 'fs.write':
                # Identity already matched; the write is now going to be
                # attempted. Opening for write is O_RDWR without O_TRUNC, so
                # nothing above this line changed the object.
                if effect is not None:
                    effect['reached'] = True
                os.lseek(descriptor, 0, os.SEEK_SET)
                remaining = memoryview(content)
                while remaining:
                    count = os.write(descriptor, remaining)
                    if count <= 0:
                        raise OSError('short file write; effect may have occurred')
                    remaining = remaining[count:]
                os.ftruncate(descriptor, len(content))
                os.fsync(descriptor)
            actual = _bytes(descriptor)
            if tool == 'fs.write' and actual != content:
                raise OSError('actual written bytes differ; outcome is unknown')
            info = os.fstat(descriptor)
            if tool == 'fs.read' and not as_bytes:
                # A binary document the host parsed is read as that parse, not
                # as UTF-8 bytes. The digest is the one just read under this
                # handle, so text produced from different bytes is never
                # returned; a document with no registered projection is refused
                # before any decode is attempted.
                binding = (None if self.document_binding is None
                           else self.document_binding(str(path)))
                if binding is not None:
                    if binding.get('binary_sha256') != hashlib.sha256(actual).hexdigest():
                        raise ValueError(
                            'registered document bytes changed since the host parsed '
                            'them; read refused')
                    text = binding['text']
                    return dict(
                        state='completed', body=text,
                        sha256=hashlib.sha256(text.encode('utf-8')).hexdigest(),
                        size=len(text.encode('utf-8')), inode=list(_inode(info)),
                        document_sha256=hashlib.sha256(actual).hexdigest(),
                        format=binding['format'], parsed=True)
                try:
                    text = actual.decode('utf-8')
                except UnicodeDecodeError as error:
                    raise ValueError(
                        'file is not UTF-8 text and has no host-parsed text '
                        'projection; fs.read returns text only') from error
                return dict(state='completed', body=text,
                            sha256=hashlib.sha256(actual).hexdigest(),
                            size=len(actual), inode=list(_inode(info)))
            return dict(state='completed', body=actual if as_bytes else actual.decode('utf-8'),
                        sha256=hashlib.sha256(actual).hexdigest(), size=len(actual), inode=list(_inode(info)))
