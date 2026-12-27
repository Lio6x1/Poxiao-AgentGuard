"""User initiated native folder selection, separate from model tools and grants."""
from __future__ import annotations

import base64
import json
import os
from pathlib import Path
import subprocess
import sys
import threading


def browse_folders(path='',cursor=0):
    """Owner-only directory names for a non-graphical chooser; never a model tool."""
    from agentguard.workspaces.projects import check_path
    if type(path) is not str or type(cursor) is not int or cursor<0:raise ValueError('需要明确的目录位置。')
    if not path:
        roots=[Path.home()]
        if os.name=='nt':roots.extend(Path(letter+':/') for letter in 'ABCDEFGHIJKLMNOPQRSTUVWXYZ' if Path(letter+':/').is_dir())
        else:roots.append(Path('/'))
        roots=list(dict.fromkeys(str(root) for root in roots))
        return dict(path='',parent=None,folders=[dict(name=root,path=root) for root in roots],next_cursor=None)
    root=Path(path)
    if not root.is_absolute():raise ValueError('请选择完整目录。')
    root=check_path(root)
    if not root.is_dir():raise ValueError('所选位置不是目录。')
    names=[]
    with os.scandir(root) as entries:
        for entry in entries:
            try:
                if entry.is_symlink() or not entry.is_dir(follow_symlinks=False):continue
                candidate=check_path(root/entry.name)
                names.append(dict(name=entry.name,path=str(candidate)))
            except (ValueError,OSError):continue
    names.sort(key=lambda row:row['name'].casefold())
    return dict(path=str(root),parent=str(root.parent) if root.parent!=root else '',folders=names[cursor:cursor+100],
                next_cursor=cursor+100 if cursor+100<len(names) else None)


WINDOWS_SCRIPT = r'''
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class ProjectFolderPicker {
  [ComImport, Guid("DC1C5A9C-E88A-4DDE-A5A1-60F82A20AEF7")] class OpenDialog { }
  [ComImport, Guid("D57C7288-D4AD-4768-BE02-9D969532D960"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
  interface IOpenDialog {
    [PreserveSig] int Show(IntPtr owner);
    void SetFileTypes(uint count, IntPtr types);
    void SetFileTypeIndex(uint index);
    void GetFileTypeIndex(out uint index);
    void Advise(IntPtr events, out uint cookie);
    void Unadvise(uint cookie);
    void SetOptions(uint options);
    void GetOptions(out uint options);
    void SetDefaultFolder(IShellItem folder);
    void SetFolder(IShellItem folder);
    void GetFolder(out IShellItem folder);
    void GetCurrentSelection(out IShellItem item);
    void SetFileName([MarshalAs(UnmanagedType.LPWStr)] string name);
    void GetFileName([MarshalAs(UnmanagedType.LPWStr)] out string name);
    void SetTitle([MarshalAs(UnmanagedType.LPWStr)] string title);
    void SetOkButtonLabel([MarshalAs(UnmanagedType.LPWStr)] string text);
    void SetFileNameLabel([MarshalAs(UnmanagedType.LPWStr)] string text);
    void GetResult(out IShellItem item);
  }
  [ComImport, Guid("43826D1E-E718-42EE-BC55-A1E261C37BFE"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
  interface IShellItem {
    void BindToHandler(IntPtr context, ref Guid handler, ref Guid iid, out IntPtr result);
    void GetParent(out IShellItem parent);
    void GetDisplayName(uint kind, [MarshalAs(UnmanagedType.LPWStr)] out string name);
  }
  public static string Select() {
    var dialog=(IOpenDialog)new OpenDialog(); IShellItem item=null;
    try {
      uint options; dialog.GetOptions(out options);
      dialog.SetOptions(options | 0x20 | 0x40 | 0x800 | 0x8 | 0x02000000);
      dialog.SetTitle("Choose a project folder");
      int result=dialog.Show(IntPtr.Zero);
      if(result==unchecked((int)0x800704C7))return null;
      Marshal.ThrowExceptionForHR(result);
      dialog.GetResult(out item); string path; item.GetDisplayName(0x80058000,out path); return path;
    } finally {
      if(item!=null)Marshal.FinalReleaseComObject(item);
      Marshal.FinalReleaseComObject(dialog);
    }
  }
}
'@
$folder = [ProjectFolderPicker]::Select()
if ($null -ne $folder) { @{status='selected';path=$folder} | ConvertTo-Json -Compress }
else { @{status='cancelled'} | ConvertTo-Json -Compress }
'''
TK_SCRIPT = '''import json,tkinter as tk
from tkinter import filedialog
root=tk.Tk();root.withdraw()
try:
 path=filedialog.askdirectory(title="Choose a project folder",mustexist=True)
 print(json.dumps(dict(status="selected",path=path) if path else dict(status="cancelled")))
finally:root.destroy()
'''


class FolderPickerError(ValueError):
    pass


class FolderPicker:
    def __init__(self,*,launch=subprocess.Popen,platform=None,timeout=120):
        self.launch=launch;self.platform=platform or os.name;self.timeout=timeout
        self._gate=threading.Lock();self._state=threading.Lock();self.process=None;self.closed=False

    def _command(self):
        if self.platform=='nt':
            executable=Path(os.environ.get('SystemRoot',r'C:\Windows'))/'System32/WindowsPowerShell/v1.0/powershell.exe'
            return [str(executable),'-NoProfile','-STA','-EncodedCommand',base64.b64encode(WINDOWS_SCRIPT.encode('utf-16-le')).decode('ascii')]
        return [sys.executable,'-I','-c',TK_SCRIPT]

    @staticmethod
    def _stop(process):
        if process is None or process.poll() is not None:return
        try:process.terminate()
        except ProcessLookupError:return
        try:process.wait(timeout=2)
        except subprocess.TimeoutExpired:
            process.kill();process.wait(timeout=2)

    def select(self):
        if not self._gate.acquire(blocking=False):raise FolderPickerError('文件夹选择窗口已打开，请先完成或取消。')
        process=None
        try:
            with self._state:
                if self.closed:raise FolderPickerError('选择器已关闭，请刷新后再试。')
                options=dict(stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
                if self.platform=='nt':options['creationflags']=getattr(subprocess,'CREATE_NO_WINDOW',0)
                process=self.launch(self._command(),**options);self.process=process
            output,_=process.communicate(timeout=self.timeout)
            if process.returncode!=0 or len(output)>65536:raise FolderPickerError('系统选择器不可用，请使用下方路径输入。')
            value=json.loads(output.decode('utf-8-sig'))
            if type(value) is not dict:raise ValueError()
            if value=={'status':'cancelled'}:return value
            if set(value)!={'status','path'} or value['status']!='selected' or type(value['path']) is not str:raise ValueError()
            path=Path(value['path'])
            if not path.is_absolute() or not path.is_dir() or any(ord(c)<32 for c in value['path']):raise ValueError()
            return dict(status='selected',path=str(path))
        except subprocess.TimeoutExpired:
            self._stop(process);raise FolderPickerError('选择文件夹已超时，请重新打开。') from None
        except (OSError,UnicodeError,ValueError) as error:
            if isinstance(error,FolderPickerError):raise
            raise FolderPickerError('系统选择器未返回有效文件夹；可使用路径输入。') from None
        finally:
            with self._state:
                if self.process is process:self.process=None
            self._gate.release()

    def close(self):
        with self._state:
            self.closed=True;process=self.process
        self._stop(process)


def choose_folder(manager):
    from .chat import ChatBusy
    with manager.condition:
        if manager.closed or manager.active is not None:raise ChatBusy('请先结束当前任务，再选择项目文件夹。')
        if not hasattr(manager,'_folder_picker'):manager._folder_picker=FolderPicker()
        picker=manager._folder_picker
    return picker.select()
