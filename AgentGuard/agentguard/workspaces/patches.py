"""Exact UTF-8 byte patches. Planning never writes business files.

The separate journal permits a 1MiB preimage; legacy ChangeStore and fs.write
retain their 64KiB limits. Stored byte edits are replayed when records are read.
"""
from dataclasses import asdict,dataclass
import os
from pathlib import Path
import re

from .changes import ChangeStore,_hash,_bytes,_identity,CHANGE_BYTES
from .projects import pinned_file

SOURCE_BYTES=1024*1024


@dataclass(frozen=True)
class TextEdit:
    path:str
    base_sha256:str
    start_byte:int
    end_byte:int
    replacement_utf8:str

    def __post_init__(self):
        if (type(self.path) is not str or not self.path or type(self.base_sha256) is not str
                or re.fullmatch('[0-9a-f]{64}',self.base_sha256) is None
                or type(self.start_byte) is not int or type(self.end_byte) is not int
                or not 0<=self.start_byte<=self.end_byte<=SOURCE_BYTES
                or type(self.replacement_utf8) is not str or '\x00' in self.replacement_utf8):
            raise ValueError('需要精确UTF-8字节范围、原件SHA256和替换文字。')
        self.replacement_utf8.encode('utf-8')


def patch_cost(edits):return sum(e.end_byte-e.start_byte+len(e.replacement_utf8.encode()) for e in edits)


def apply_edits(raw,edits):
    if type(raw) is not bytes or len(raw)>SOURCE_BYTES or not 1<=len(edits)<=1000:raise ValueError('补丁基底或数量超出上限。')
    raw.decode('utf-8')
    if b'\x00' in raw:raise ValueError('仅支持UTF-8文本。')
    if any(not isinstance(e,TextEdit) for e in edits):raise ValueError('需要TextEdit。')
    ordered=sorted(edits,key=lambda e:(e.start_byte,e.end_byte));sha=_hash(raw);path=ordered[0].path
    if patch_cost(ordered)>CHANGE_BYTES:raise ValueError('修改字节合计最多512KiB。')
    pieces=[];end=0;previous=None
    for e in ordered:
        if e.path!=path or e.base_sha256!=sha:raise PermissionError('补丁基底不匹配。')
        if e.end_byte>len(raw) or e.start_byte<end or previous==e.start_byte:raise ValueError('补丁越界、重叠或同位插入。')
        raw[:e.start_byte].decode('utf-8');raw[:e.end_byte].decode('utf-8')
        pieces.extend((raw[end:e.start_byte],e.replacement_utf8.encode('utf-8')))
        end=e.end_byte;previous=e.start_byte
    pieces.append(raw[end:]);result=b''.join(pieces)
    if len(result)>SOURCE_BYTES:raise ValueError('修改后源文件超过1MiB。')
    return result


def inverse_edits(raw,edits):
    after=apply_edits(raw,edits);shift=0;result=[]
    for e in sorted(edits,key=lambda e:(e.start_byte,e.end_byte)):
        size=len(e.replacement_utf8.encode());start=e.start_byte+shift
        inverse=TextEdit(e.path,_hash(after),start,start+size,raw[e.start_byte:e.end_byte].decode('utf-8'))
        if result and result[-1].start_byte==start and result[-1].end_byte==start:
            previous=result.pop()
            inverse=TextEdit(e.path,_hash(after),start,start+size,previous.replacement_utf8+inverse.replacement_utf8)
        result.append(inverse)
        shift+=size-(e.end_byte-e.start_byte)
    return result


class PatchChangeStore(ChangeStore):
    _schema=2
    _directory_name='project-patches'
    _record_bytes=25*1024*1024
    _extra_fields=frozenset({'byte_edits'})

    def _public(self,record):return dict(super()._public(record),change_kind='patch')

    def list(self):return [dict(row,change_kind='patch') for row in super().list()]

    def _row_metadata(self,edit,old,new):return dict(byte_edits=edit['byte_edits'])

    def _row_cost(self,row):
        if row['kind']!='write' or row['before'] is None:raise ValueError('字节补丁只修改已存在的文本。')
        raw=row['before'].encode('utf-8');edits=[TextEdit(**e) for e in row['byte_edits']]
        if any(e.path!=row['path'] for e in edits) or apply_edits(raw,edits)!=row['new_content'].encode('utf-8'):
            raise ValueError('保存的补丁与预览不一致。')
        return patch_cost(edits)

    def _snapshot(self,relative):
        self.project.validate()
        if not self.project.metadata()['allow_write']:raise PermissionError('项目只读。')
        path=self.project.source_path(relative)
        if not path.is_file():raise ValueError('补丁目标必须是普通文件。')
        lineage=[self.project.root];current=self.project.root;parents=[]
        for part in Path(relative).parts[:-1]:current=current/part;lineage.append(current)
        for parent in lineage:
            with self.project._pinned_directory(parent) as fd:
                parents.append(dict(path=parent.relative_to(self.project.root).as_posix(),identity=_identity(os.fstat(fd))))
        with self.project._pinned_directory(path.parent),pinned_file(path) as fd:
            identity=_identity(os.fstat(fd));raw=_bytes(fd,SOURCE_BYTES)
            if _identity(os.fstat(fd))!=identity:raise PermissionError('补丁原件身份改变。')
        raw.decode('utf-8')
        if b'\x00' in raw:raise ValueError('仅支持UTF-8文本。')
        return dict(identity=identity,sha256=_hash(raw),parents=parents),raw

    def propose_patch(self,edits):
        if type(edits) not in (list,tuple) or not 1<=len(edits)<=1000:raise ValueError('补丁数量超出上限。')
        grouped={}
        for e in edits:
            if not isinstance(e,TextEdit):raise ValueError('需要TextEdit。')
            grouped.setdefault(e.path,[]).append(e)
        if len({p.casefold() for p in grouped})!=len(grouped) or len(grouped)>10 or patch_cost(edits)>CHANGE_BYTES:
            raise ValueError('补丁最多10文件、512KiB修改字节且路径唯一。')
        with self._locked():
            proposals=[]
            for path,items in grouped.items():
                _,raw=self._snapshot(path);after=apply_edits(raw,items)
                proposals.append(dict(path=path,kind='write',expected_sha256=_hash(raw),new_content=after.decode('utf-8'),byte_edits=[asdict(e) for e in items]))
            return self._propose(proposals)

    def propose(self,edits):raise ValueError('大文件入口只接受精确字节补丁。')

    def propose_revert(self,change_id):
        with self._locked():
            self.project.require_resolved();record=self._read(change_id)
            if record['state'] not in {'applied','cancelled','blocked'} or record['reverts'] is not None:raise ValueError('没有可撤销的已确认修改。')
            proposals=[]
            for row,effect in zip(record['edits'],record['effects']):
                if effect['state']!='completed':continue
                snapshot,raw=self._snapshot(row['path'])
                if snapshot!=effect['after']:raise PermissionError('修改后文件又有编辑，不能覆盖。')
                edits=inverse_edits(row['before'].encode(),[TextEdit(**e) for e in row['byte_edits']])
                proposals.append(dict(path=row['path'],kind='write',expected_sha256=_hash(raw),new_content=row['before'],byte_edits=[asdict(e) for e in edits]))
            if not proposals:raise ValueError('没有可撤销的已确认修改。')
            return self._propose(proposals,reverts=change_id)
