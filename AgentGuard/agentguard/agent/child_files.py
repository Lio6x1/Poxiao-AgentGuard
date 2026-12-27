"""Only host-bound files under a real attenuated parent Authority.

The original FileToolHost still owns guarded fs operations and actual byte
observations. This adapter narrows metadata and exact read/write preconditions;
it neither builds a root Authority nor installs another executor loop.
"""
import hashlib
from judge_ui.chat_files import FileToolHost
from .contracts import sha


class DelegatedFileHost(FileToolHost):
    def __init__(self,workspace,*,inherited_authority,readable,writable,source_ids,**kwargs):
        if (type(readable) is not dict or type(writable) is not dict or len(readable)>40 or len(writable)>2
                or set(readable)&set(writable) or type(source_ids) is not tuple or len(source_ids)>1024):
            raise ValueError('Bounded distinct child file scopes and original source references required.')
        for path,value in readable.items():workspace.path(path);sha(value)
        for path,value in writable.items():
            workspace.path(path,write=True)
            if value is not None:sha(value)
        super().__init__(workspace,inherited_authority=inherited_authority,**kwargs)
        self.readable=dict(readable);self.writable=dict(writable)
        for source in source_ids:
            inherited_authority.ledger.get(source)
            if source not in self.sources:self.sources.append(source)

    def _before(self,path,expected):
        target=self.workspace.path(path)
        actual=self._digest(path) if target.exists() else None
        if actual!=expected:raise PermissionError('Child original or destination changed since scope acceptance.')

    def _check_expected(self,current):
        super()._check_expected(current)
        path=current['arguments']['path']
        if path in self.writable:self._before(path,self.writable[path])

    def call(self,name,args):
        if self.stop.is_set():raise PermissionError('Child task stopped before dispatch.')
        if name=='list_files' and args=={}:
            return dict(ok=True,files=[row for row in self.workspace.inventory() if row['path'] in self.readable or row['path'] in self.writable])
        if name not in {'read_file','write_file'} or type(args) is not dict:raise PermissionError('Only the child file tool subset is registered.')
        path=args.get('path')
        if name=='read_file':
            if path not in self.readable:raise PermissionError('File is outside the accepted child read set.')
            self._before(path,self.readable[path])
        elif path not in self.writable:raise PermissionError('File is outside the accepted child write set.')
        else:self._before(path,self.writable[path])
        return super().call(name,args)
