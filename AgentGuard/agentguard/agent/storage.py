"""Pinned, bounded host-state JSON. A checksum is integrity, never authority."""
from __future__ import annotations

from contextlib import contextmanager
import hmac
import json
import os
from pathlib import Path
import re
import secrets

from agentguard.workspaces.projects import check_path, pinned_directory, pinned_file, _read_bytes, _unique
from agentguard.workspaces.tasks import TaskStore
from .serialization import encoded,digest


class PrivateStore:
    def __init__(self,directory,*,max_bytes=2*1024*1024):
        self._guard=TaskStore(directory)
        self.directory=self._guard.directory
        self.max_bytes=max_bytes

    @contextmanager
    def locked(self):
        with self._guard._locked(): yield self

    def path(self,name):
        self._guard._validate_directory()
        if type(name) is not str or not re.fullmatch('[a-z][a-z0-9-]{0,95}\\.json',name):
            raise ValueError('Invalid private record ID.')
        return check_path(self.directory/name)

    def read(self,name):
        value=json.loads(_read_bytes(self.path(name),self.max_bytes,private_state=True).decode('utf-8'),object_pairs_hook=_unique,
            parse_constant=lambda _: (_ for _ in ()).throw(ValueError('Invalid number.')))
        if type(value) is not dict or set(value)!={'payload','sha256'} or not isinstance(value['sha256'],str) or not hmac.compare_digest(value['sha256'],digest(value['payload'])):
            raise ValueError('Private record integrity changed.')
        return value['payload']

    def write(self,name,value):
        path=self.path(name); raw=encoded(dict(payload=value,sha256=digest(value)))
        if len(raw)>self.max_bytes: raise ValueError('Private record size exceeded.')
        temp=self.directory/('.record-'+secrets.token_hex(12)+'.tmp')
        with pinned_directory(self.directory,mutable=True,private_state=True) as parent:
            try:
                with pinned_file(temp,create=True,private_state=True) as fd:
                    offset=0
                    while offset<len(raw):
                        count=os.write(fd,raw[offset:])
                        if count<=0:raise OSError('Private state write made no progress.')
                        offset+=count
                    os.fsync(fd)
                if path.exists():
                    with pinned_file(path,private_state=True):pass
                if os.name=='nt':
                    from agentguard.core.atomic_files import replace_private_file
                    replace_private_file(temp,path)
                else:
                    os.replace(temp.name,path.name,src_dir_fd=parent,dst_dir_fd=parent);os.fsync(parent)
            finally:
                if temp.exists():check_path(temp).unlink()

    def names(self,prefix=''):
        self._guard._validate_directory()
        return sorted(p.name for p in self.directory.iterdir() if p.name.startswith(prefix) and re.fullmatch('[a-z][a-z0-9-]{0,95}\\.json',p.name))
