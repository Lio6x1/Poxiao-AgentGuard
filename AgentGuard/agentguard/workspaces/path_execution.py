"""Native operations for an already-approved exact path action.

The guarded host alone calls this adapter. It has no shell, recursive action,
overwrite fallback, or alternative target after a failed native operation.
"""
from contextlib import contextmanager,ExitStack
import os
import stat

from agentguard.core import backend
from .changes import _bytes,_hash,_identity
from .projects import check_path,pinned_directory
from .path_changes import PathAction,PathChangeStore


@contextmanager
def _entry_handle(path):
    if os.name!='nt':
        with backend._opened(path,directory=path.is_dir()) as fd:yield fd
        return
    import ctypes
    from ctypes import wintypes
    import msvcrt
    api=ctypes.WinDLL('kernel32',use_last_error=True)
    api.CreateFileW.argtypes=[wintypes.LPCWSTR,wintypes.DWORD,wintypes.DWORD,wintypes.LPVOID,wintypes.DWORD,wintypes.DWORD,wintypes.HANDLE]
    api.CreateFileW.restype=wintypes.HANDLE;api.CloseHandle.argtypes=[wintypes.HANDLE]
    handle=api.CreateFileW(str(path),0x80000000|0x00010000,1,None,3,0x02200000,None)
    if handle==wintypes.HANDLE(-1).value:raise ctypes.WinError(ctypes.get_last_error())
    try:fd=msvcrt.open_osfhandle(handle,os.O_RDONLY|os.O_BINARY)
    except BaseException:api.CloseHandle(handle);raise
    try:
        info=os.fstat(fd)
        if getattr(info,'st_file_attributes',0)&0x400 or not (stat.S_ISREG(info.st_mode) or stat.S_ISDIR(info.st_mode)):
            raise PermissionError('路径句柄不是普通文件或目录。')
        yield fd
    finally:os.close(fd)


def _rename(fd,source,destination,source_parent,destination_parent):
    if os.name=='nt':
        import ctypes
        from ctypes import wintypes
        import msvcrt
        # FileRenameInfo, ReplaceIfExists=false. UTF-16 byte count also handles
        # characters represented by a surrogate pair; no string-built command.
        class RenameInfo(ctypes.Structure):
            _fields_=[('Flags',wintypes.DWORD),('RootDirectory',wintypes.HANDLE),
                ('FileNameLength',wintypes.DWORD),('FileName',wintypes.WCHAR*1)]
        name=str(destination).encode('utf-16-le');buffer=ctypes.create_string_buffer(ctypes.sizeof(RenameInfo)+len(name))
        info=ctypes.cast(buffer,ctypes.POINTER(RenameInfo)).contents;info.Flags=0;info.RootDirectory=None;info.FileNameLength=len(name)
        ctypes.memmove(ctypes.addressof(buffer)+RenameInfo.FileName.offset,name,len(name))
        api=ctypes.WinDLL('kernel32',use_last_error=True)
        api.SetFileInformationByHandle.argtypes=[wintypes.HANDLE,ctypes.c_int,wintypes.LPVOID,wintypes.DWORD]
        api.SetFileInformationByHandle.restype=wintypes.BOOL
        if not api.SetFileInformationByHandle(msvcrt.get_osfhandle(fd),3,buffer,len(buffer)):raise ctypes.WinError(ctypes.get_last_error())
    else:
        import ctypes,ctypes.util
        library=ctypes.util.find_library('c')
        if not library:raise OSError('No native no-replace rename implementation available.')
        native=ctypes.CDLL(library,use_errno=True);rename=getattr(native,'renameat2',None)
        if rename is None:raise OSError('This platform lacks atomic no-replace rename; no fallback was run.')
        rename.argtypes=[ctypes.c_int,ctypes.c_char_p,ctypes.c_int,ctypes.c_char_p,ctypes.c_uint];rename.restype=ctypes.c_int
        if rename(source_parent,os.fsencode(source.name),destination_parent,os.fsencode(destination.name),1)!=0:
            code=ctypes.get_errno();raise OSError(code,os.strerror(code))


def execute_path(project,row):
    if type(row) is not dict or not {'action','before'}<=set(row):raise ValueError('需要可信的路径动作快照。')
    action=PathAction(**row['action']);before=row['before'];store=PathChangeStore(project.registry.state_root,project)
    if store._snapshots(action)!=before:raise PermissionError('路径在批准后已经变化。')
    source=check_path(project.root/action.source) if action.source else None
    destination=check_path(project.root/action.destination) if action.destination else None
    with ExitStack() as stack:
        parents={}
        for snapshot in before:
            target=project.root/snapshot['path']
            parents[target.parent]=stack.enter_context(pinned_directory(target.parent,mutable=True))
            for expected in snapshot['parents']:
                folder=project.root if expected['path']=='.' else project.root/expected['path']
                if _identity(check_path(folder).lstat())!=expected['identity']:raise PermissionError('路径父目录身份已变化。')
        project.validate()
        if store._snapshots(action)!=before:raise PermissionError('路径在派发前变化。')
        if action.kind=='mkdir':
            if os.name=='nt':destination.mkdir()
            else:os.mkdir(destination.name,dir_fd=parents[destination.parent])
        elif action.kind=='restore-file':
            raw=action.restore_text.encode('utf-8')
            with backend._opened(destination,write=True,create=True,parent=parents[destination.parent]) as fd:
                offset=0
                while offset<len(raw):
                    count=os.write(fd,raw[offset:])
                    if count<=0:raise OSError('Restore made no progress.')
                    offset+=count
                os.fsync(fd)
        else:
            with _entry_handle(source) as fd:
                info=os.fstat(fd)
                if (info.st_dev,info.st_ino)!=action.expected_identity:raise PermissionError('路径源对象身份不匹配。')
                if stat.S_ISREG(info.st_mode):
                    if _hash(_bytes(fd,1024*1024))!=action.expected_sha256:raise PermissionError('路径源原件摘要不匹配。')
                elif next(source.iterdir(),None) is not None:raise PermissionError('目录不再为空。')
                if action.kind=='rename':_rename(fd,source,destination,parents[source.parent],parents[destination.parent])
                elif os.name=='nt':backend._windows_mark_deleted(fd)
                elif stat.S_ISDIR(info.st_mode):os.rmdir(source.name,dir_fd=parents[source.parent])
                else:os.unlink(source.name,dir_fd=parents[source.parent])
        if os.name!='nt':
            for fd in set(parents.values()):os.fsync(fd)
        project.validate()
    after=store._snapshots(action);store._expected(action,before,after)
    return dict(state='allow',effect_state='applied')
