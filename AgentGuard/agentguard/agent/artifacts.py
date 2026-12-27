"""Private immutable originals and verified references to legacy attachments.

Host adapters supply legacy readers. Neither model nor HTTP supplies locators.
Binary output publication requires an explicitly bound guarded publisher.
"""
from __future__ import annotations

from contextlib import contextmanager, ExitStack
from dataclasses import asdict,dataclass
from io import BytesIO
import hashlib
import os
from pathlib import Path
import re
import secrets

from .contracts import ArtifactRef,TaskContext,sha
from .storage import PrivateStore
from agentguard.workspaces.projects import check_path,pinned_directory,pinned_file,_read_bytes


def safe_name(name):
    if (type(name) is not str or not 1<=len(name)<=100 or name!=name.strip()
            or name.startswith('.') or name.endswith('.') or re.search(r'[<>:"/\\|?*\x00-\x1f\x7f]',name)
            or name.split('.')[0].upper() in {'CON','PRN','AUX','NUL',*(f'COM{i}' for i in range(1,10)),*(f'LPT{i}' for i in range(1,10))}):
        raise ValueError('Invalid artifact display filename.')
    return name


def ref_of(value):
    value=dict(value)
    for key in ('source_refs','parent_ids'):value[key]=tuple(value[key])
    return ArtifactRef(**value)


@dataclass(frozen=True)
class PublishedBytes:
    name: str
    mime: str
    content: bytes
    receipt_ref: str


class ArtifactStore:
    def __init__(self,directory,*,readers=None,publisher=None,max_input_bytes=None,profile='legacy-v1',max_read_bytes=None):
        profiles={'legacy-v1':(5*1024**2,64*1024**2,200),'office-v1':(10*1024**2,100*1024**2,40),
            'chat-upload-v1':(5*1024**2,64*1024**2,200),'office-upload-v1':(10*1024**2,100*1024**2,40)}
        if type(profile) is not str or profile not in profiles:raise ValueError('Known host artifact profile required.')
        single,total,count=profiles[profile]
        maximum=single if max_input_bytes is None else max_input_bytes
        if type(maximum) is not int or not 1<=maximum<=10*1024**2:raise ValueError('Bounded artifact input size required.')
        read_maximum=maximum if max_read_bytes is None else max_read_bytes
        if type(read_maximum) is not int or not maximum<=read_maximum<=10*1024**2:raise ValueError('Bounded artifact read size required.')
        self.storage=PrivateStore(directory);self.directory=self.storage.directory
        self.readers=dict(readers or {});self.publisher=publisher;self.max_input_bytes=maximum
        self.max_read_bytes=read_maximum
        self.profile=profile;self._session_bytes=total;self._session_count=count
        self._unbounded_intake=profile in {'chat-upload-v1','office-upload-v1'}

    def _id(self,identifier):
        if type(identifier) is not str or not re.fullmatch('artifact-[0-9a-f]{24}',identifier):
            raise ValueError('Invalid artifact reference.')
        return identifier

    def _context(self,ctx):
        if not isinstance(ctx,TaskContext):raise PermissionError('Host artifact context required.')

    def _records(self):
        names=self.storage.names('artifact-')
        if len(names)>4000:raise ValueError('Artifact catalog capacity exceeded.')
        return [self.storage.read(name) for name in names]

    def _record(self,ctx,identifier):
        self._context(ctx);row=self.storage.read(self._id(identifier)+'.json')
        if type(row) is not dict or set(row)!={'schema','ref','name','locator'} or row['schema']!='agent-artifact-v1':
            raise ValueError('Invalid artifact record.')
        ref=ref_of(row['ref'])
        if (ref.owner_id,ref.session_id)!=(ctx.owner_id,ctx.session_id):
            raise PermissionError('Artifact belongs to another authenticated conversation.')
        if (ref.id!=identifier or type(ref.size) is not int or ref.size<0
                or ref.size>self.max_read_bytes and not (self._unbounded_intake and ref.task_id is None)):
            raise ValueError('Artifact identity or size changed.')
        sha(ref.sha256);safe_name(row['name'])
        return row

    def _quota(self,ctx,size,*,intake=False):
        rows=self._records()
        same=[r for r in rows if (r['ref']['owner_id'],r['ref']['session_id'])==(ctx.owner_id,ctx.session_id)]
        # Only host-declared intake gains unlimited original storage. Generated
        # artifacts retain the profile's aggregate byte budget; large originals
        # neither consume that budget nor widen it. Count limits remain shared.
        bounded=not (self._unbounded_intake and intake)
        charged=[r for r in same if r['ref']['task_id'] is not None] if self._unbounded_intake else same
        if (len(rows)>=4000 or len(same)>=self._session_count
                or bounded and self._session_bytes is not None
                and sum(r['ref']['size'] for r in charged)+size>self._session_bytes):
            raise ValueError('Conversation artifact quota reached.')

    def _new(self,ctx,identifier,name,mime,size,sha256,locator,source_refs=(),parent_ids=(),*,intake=False):
        self._context(ctx);safe_name(name);sha(sha256)
        if type(mime) is not str or not re.fullmatch(r'[A-Za-z0-9.+-]+/[A-Za-z0-9.+-]+',mime) or len(mime)>128:
            raise ValueError('Invalid artifact MIME.')
        if (type(size) is not int or size<0
                or size>self.max_input_bytes and not (intake and self._unbounded_intake)):
            raise ValueError('Artifact input bound exceeded.')
        if len(source_refs)>40 or len(parent_ids)>40 or any(type(v) is not str or len(v)>1024 for v in source_refs):
            raise ValueError('Artifact provenance references exceed bounds.')
        for parent in parent_ids:self._record(ctx,parent)
        ref=ArtifactRef(identifier,ctx.owner_id,ctx.session_id,None if intake else ctx.task_id,mime,size,sha256,tuple(source_refs),tuple(parent_ids))
        return dict(schema='agent-artifact-v1',ref=asdict(ref),name=name,locator=locator)

    def ingest(self,ctx,stream,*,name,mime,source_refs=(),parent_ids=(),intake=False,expected_size=None):
        self._context(ctx);safe_name(name)
        unlimited=intake and self._unbounded_intake
        if expected_size is not None and (type(expected_size) is not int or expected_size<0
                or expected_size>self.max_input_bytes and not unlimited):
            raise ValueError('Original declared size exceeds the host input profile.')
        maximum=(None if unlimited else self.max_input_bytes) if expected_size is None else expected_size
        identifier='artifact-'+secrets.token_hex(12)
        temporary=self.directory/('.artifact-'+secrets.token_hex(12)+'.tmp')
        blob=self.directory/(identifier+'.blob');size=0;hashed=hashlib.sha256()
        committed=False;published=False
        with self.storage.locked():
            try:
                if expected_size is not None:self._quota(ctx,expected_size,intake=intake)
                with pinned_file(temporary,create=True,private_state=True) as fd:
                    while True:
                        raw=stream.read(65536 if maximum is None else min(65536,maximum-size+1))
                        if not raw:break
                        if type(raw) is not bytes or maximum is not None and size+len(raw)>maximum:raise ValueError('Artifact original exceeds input bound.')
                        offset=0
                        while offset<len(raw):
                            n=os.write(fd,raw[offset:])
                            if n<=0:raise OSError('Artifact write made no progress.')
                            offset+=n
                        hashed.update(raw);size+=len(raw)
                    os.fsync(fd)
                if expected_size is not None and size!=expected_size:raise ValueError('Original body differs from its declared size.')
                self._quota(ctx,size,intake=intake)
                row=self._new(ctx,identifier,name,mime,size,hashed.hexdigest(),dict(kind='blob',key=identifier),source_refs,parent_ids,intake=intake)
                with pinned_directory(self.directory,mutable=True,private_state=True) as parent:
                    if blob.exists():raise FileExistsError('Artifact ID collision.')
                    if os.name=='nt':
                        os.rename(temporary,blob)  # Never replace an existing immutable original.
                    else:
                        os.link(temporary.name,blob.name,src_dir_fd=parent,dst_dir_fd=parent,follow_symlinks=False)
                        os.unlink(temporary.name,dir_fd=parent);os.fsync(parent)
                    published=True
                self.storage.write(identifier+'.json',row)
                committed=True
                return ref_of(row['ref'])
            finally:
                if temporary.exists():check_path(temporary).unlink()
                if published and not committed and blob.exists():check_path(blob).unlink()

    def register_legacy(self,ctx,kind,key,*,name,mime,size,sha256,source_refs=()):
        self._context(ctx)
        if kind not in self.readers or type(key) is not str or len(key)>512:
            raise ValueError('Unregistered host attachment reader.')
        with self.storage.locked():
            for row in self._records():
                ref=row['ref']
                if (ref['owner_id'],ref['session_id'])==(ctx.owner_id,ctx.session_id) and row['locator']==dict(kind=kind,key=key):
                    if ((ref['sha256'],ref['size'],row['name'],ref['mime'])!=(sha256,size,name,mime)
                            or tuple(ref['source_refs'])!=(kind+':'+key,*source_refs)):
                        raise ValueError('An original attachment changed after registration.')
                    return ref_of(ref)
            self._quota(ctx,size,intake=True);identifier='artifact-'+secrets.token_hex(12)
            row=self._new(ctx,identifier,name,mime,size,sha256,dict(kind=kind,key=key),
                          source_refs=(kind+':'+key,*source_refs),intake=True)
            self.storage.write(identifier+'.json',row)
            return ref_of(row['ref'])

    def metadata(self,ctx,identifier):
        with self.storage.locked():
            row=self._record(ctx,identifier)
            return dict(row['ref'],name=row['name'])

    def list(self,ctx):
        self._context(ctx)
        with self.storage.locked():
            return [dict(r['ref'],name=r['name']) for r in self._records()
                if (r['ref']['owner_id'],r['ref']['session_id'])==(ctx.owner_id,ctx.session_id)]

    @contextmanager
    def open_read(self,ctx,identifier):
        with ExitStack() as stack:
          with self.storage.locked():
            row=self._record(ctx,identifier);locator=row['locator']
            if type(locator) is not dict or set(locator)!={'kind','key'}:raise ValueError('Invalid artifact locator.')
            if locator['kind']=='blob':
                if locator['key']!=identifier:raise ValueError('Artifact blob identity changed.')
                fd=stack.enter_context(pinned_file(self.directory/(identifier+'.blob'),private_state=True))
                stream=stack.enter_context(os.fdopen(fd,'rb',closefd=False))
            elif locator['kind'] in self.readers:
                original=self.readers[locator['kind']](ctx,locator['key'])
                if type(original) is bytes:stream=stack.enter_context(BytesIO(original))
                elif hasattr(original,'__enter__'):stream=stack.enter_context(original)
                else:raise ValueError('Host attachment reader must return bytes or a pinned stream context.')
            else:raise PermissionError('Artifact reader is not configured.')
            hashed=hashlib.sha256();size=0
            while True:
                raw=stream.read(65536)
                if not raw:break
                if type(raw) is not bytes:raise ValueError('Artifact reader returned nonbinary content.')
                size+=len(raw);hashed.update(raw)
                if size>row['ref']['size']:raise ValueError('Artifact bytes exceed accepted size.')
            if size!=row['ref']['size'] or hashed.hexdigest()!=row['ref']['sha256']:
                raise ValueError('Artifact bytes differ from their accepted original.')
            stream.seek(0)
          yield stream

    def publish(self,ctx,prepared,approval):
        if self.publisher is None:raise PermissionError('No guarded binary publisher is enabled.')
        result=self.publisher(ctx,prepared,approval)
        if not isinstance(result,PublishedBytes) or not result.receipt_ref:
            raise PermissionError('Guarded publication observation required.')
        return self.ingest(ctx,BytesIO(result.content),name=result.name,mime=result.mime,source_refs=(result.receipt_ref,))
