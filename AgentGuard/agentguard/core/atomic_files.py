"""Bounded atomic host-record replacement across Windows sharing conflicts.

This never retries a model request or business effect. Callers already own the
metadata mutation lock and pin its private directory. Both namespace identities
and the exact old/new file signatures must remain unchanged between attempts.
"""
import os
from pathlib import Path
import stat
import time


def _signature(path,*,missing=False):
    try:info=path.lstat()
    except FileNotFoundError:
        if missing:return None
        raise
    if (not stat.S_ISREG(info.st_mode) or info.st_nlink!=1
            or getattr(info,'st_file_attributes',0)&0x400):
        raise PermissionError('Only the original unlinked ordinary host record may be replaced.')
    return info.st_dev,info.st_ino,info.st_size,info.st_mtime_ns,info.st_ctime_ns


def _parents(path):
    rows=[]
    for parent in (path.parent,*path.parent.parents):
        info=parent.lstat()
        if not stat.S_ISDIR(info.st_mode) or getattr(info,'st_file_attributes',0)&0x400:
            raise PermissionError('Host record directory lineage changed.')
        rows.append((str(parent),info.st_dev,info.st_ino))
    return rows


def replace_private_file(temporary,target,*,expected_signature=None):
    temporary=Path(temporary).absolute();target=Path(target).absolute()
    if temporary.parent!=target.parent or temporary==target:raise ValueError('Atomic host records must share the original directory.')
    new=_signature(temporary);old=_signature(target,missing=True)
    if expected_signature is not None and old != expected_signature:
        raise PermissionError('Host record no longer matches the previously selected file.')
    parents=_parents(target)
    delays=(.01,.02,.04,.08,.12)
    for attempt in range(len(delays)+1):
        if _parents(target)!=parents or _signature(temporary)!=new or _signature(target,missing=True)!=old:
            raise PermissionError('Host record changed during atomic replacement; no retry.')
        try:os.replace(temporary,target);return
        except OSError as error:
            if getattr(error,'winerror',None) not in (32,33) or attempt==len(delays):raise
            # A short-lived namespace read can deny replacement. Retain the
            # same pending metadata commit, then recheck identities before it.
            time.sleep(delays[attempt])
