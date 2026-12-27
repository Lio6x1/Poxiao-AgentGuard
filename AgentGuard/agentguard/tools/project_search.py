"""Bounded source projections and host-scoped, durable search continuations.

The default reader is for authenticated human previews. Model hosts must inject
their guarded reader; a cursor is pagination state and never an access grant.
"""
from __future__ import annotations

from bisect import bisect_right
from dataclasses import asdict,dataclass
from fnmatch import fnmatchcase
import hashlib
import re
import secrets
import time
from pathlib import Path

from agentguard.agent.contracts import TaskContext
from agentguard.agent.storage import PrivateStore,digest,encoded
from agentguard.core.chat_stream import ChatStreamError
from agentguard.agent.budget import BudgetExceeded
from agentguard.workspaces.projects import check_path

SOURCE_BYTES=1024*1024
TEXT_BYTES=32*1024
MAX_CURSORS=256


class SourceChanged(ValueError):
    """A continuation's accepted bytes changed; never treat this as a bad file."""


@dataclass(frozen=True)
class TextRange:
    text: str
    start_line: int
    end_line: int
    total_lines: int
    sha256: str
    truncated: bool
    start_byte: int
    end_byte: int
    next_byte: int|None
    size: int


@dataclass(frozen=True)
class SearchPage:
    hits: tuple
    next_cursor: str|None
    truncated: bool
    scanned_files: int
    skipped_files: int=0
    errors: tuple=()
    budget_limited: bool=False


def validate_projection_contract(contract):
    if type(contract) is not dict or contract.get('kind') not in {'range','search'}:
        raise ValueError('未知源投影合同。')
    if contract['kind']=='range':
        required={'kind','start_line','max_lines','expected_sha256','start_byte'}
        if (not required <= set(contract) or set(contract)-required-{'max_bytes'}
                or type(contract.get('max_lines')) is not int
                or not 1<=contract['max_lines']<=200):raise ValueError('每次最多读取200行。')
        if 'max_bytes' in contract and (type(contract['max_bytes']) is not int or not 4<=contract['max_bytes']<=32768):
            raise ValueError('源投影每页最多32KiB。')
        position=contract['start_byte']
        if position is not None and (type(position) is not int or position<0):
            raise ValueError('需要非负字节位置。')
    else:
        if set(contract)-{'kind','query','start_line','expected_sha256'} or not {'kind','query','start_line'}<=set(contract):
            raise ValueError('检索投影字段不匹配。')
        query=contract['query']
        if type(query) is not str or not query or len(query)>200 or any(c in query for c in '\r\n\x00'):
            raise ValueError('需要1至200字的单行检索文字。')
    if type(contract['start_line']) is not int or contract['start_line']<1:raise ValueError('需要有效源行号。')
    sha=contract.get('expected_sha256')
    if sha is not None and (type(sha) is not str or re.fullmatch('[0-9a-f]{64}',sha) is None):
        raise ValueError('需要原件SHA256。')
    return contract


def source_projection(raw,contract):
    """Pure bounded projection reused by the host executor and its observer."""
    validate_projection_contract(contract)
    if type(raw) is not bytes or len(raw)>SOURCE_BYTES:raise ValueError('源文件超过1MiB。')
    text=raw.decode('utf-8-sig')
    if '\x00' in text:raise ValueError('源文件不是UTF-8文本。')
    sha=hashlib.sha256(raw).hexdigest()
    if contract.get('expected_sha256') not in (None,sha):raise SourceChanged('源摘要与接受的基底不同，请重新搜索。')
    lines=text.splitlines(keepends=True);bom=3 if raw.startswith(b'\xef\xbb\xbf') else 0
    offsets=[];offset=bom
    for line in lines:offsets.append(offset);offset+=len(line.encode('utf-8'))
    if contract['kind']=='range':
        line=contract['start_line'];count=contract['max_lines'];position=contract.get('start_byte')
        if type(line) is not int or line<1 or type(count) is not int or not 1<=count<=200:
            raise ValueError('每次最多读取200行。')
        if position is not None:
            if type(position) is not int or not 0<=position<=len(raw) or 0<position<bom:raise ValueError('字节位置不在源内。')
            raw[bom:position].decode('utf-8')  # Reject a cursor inside a UTF-8 character.
            index=max(0,bisect_right(offsets,position)-1)
        else:
            index=line-1;position=offsets[index] if index<len(lines) else len(raw)
        end=offsets[index+count] if index+count<len(lines) else len(raw)
        fragment=raw[position:min(end,position+min(TEXT_BYTES,contract.get('max_bytes',TEXT_BYTES)))].decode('utf-8',errors='ignore')
        finish=position+len(fragment.encode('utf-8'))
        actual_line=index+1
        end_line=actual_line+len(fragment.splitlines())-1 if fragment else actual_line-1
        return asdict(TextRange(fragment,actual_line,end_line,len(lines),sha,finish<len(raw),
            position,finish,finish if finish<len(raw) else None,len(raw)))
    if contract['kind']!='search':raise ValueError('未知源投影。')
    query=contract['query'];start=contract.get('start_line',1)
    if type(query) is not str or not query or len(query)>200 or '\n' in query or '\x00' in query:
        raise ValueError('需要1至200字的单行检索文字。')
    hits=[];next_line=None
    for index in range(start-1,len(lines)):
        line=lines[index];at=line.find(query)
        if at<0:continue
        left=max(0,at-60);fragment=line[left:at+len(query)+160].rstrip('\r\n')
        hit=dict(line=index+1,text=fragment,start_byte=offsets[index]+len(line[:left].encode()),
            end_byte=offsets[index]+len(line[:left+len(fragment)].encode()),sha256=sha)
        if len(hits)>=50 or len(encoded(hits+[hit]))>30*1024:next_line=index+1;break
        hits.append(hit)
    return dict(hits=hits,next_line=next_line,sha256=sha,size=len(raw))


class ProjectSearch:
    def __init__(self,project,*,context,state_root,reader=None,stop=None,ignored=()):
        if not isinstance(context,TaskContext):raise PermissionError('需要宿主项目上下文。')
        if type(ignored) not in (tuple,list) or len(ignored)>100 or any(type(p) is not str or not p or len(p)>256 or p.startswith('!') for p in ignored):
            raise ValueError('忽略规则只能进一步排除项目路径。')
        directory=check_path(Path(state_root).absolute())
        if directory.is_relative_to(project.root) or project.root.is_relative_to(directory):
            raise PermissionError('检索状态不能放在业务根中。')
        self.project,self.context,self.reader,self.stop=project,context,reader,stop
        self.ignored=tuple(ignored);self.storage=PrivateStore(directory,max_bytes=16*1024)

    def _check(self,ctx):
        if ctx!=self.context:raise PermissionError('检索不属于当前宿主上下文。')
        if self.stop is not None and self.stop.is_set():raise ChatStreamError('cancelled')
        self.project.validate()

    def _read(self,ctx,path,contract):
        self._check(ctx)
        validate_projection_contract(contract)
        if self.reader is not None:return self.reader(ctx,path,contract)
        return source_projection(self.project.read_source(path),contract)

    def read_range(self,ctx,path,*,start_line,max_lines,expected_sha256=None,start_byte=None):
        self._check(ctx)
        if expected_sha256 is not None and (type(expected_sha256) is not str or re.fullmatch('[0-9a-f]{64}',expected_sha256) is None):
            raise ValueError('需要原件SHA256。')
        value=self._read(ctx,path,dict(kind='range',start_line=start_line,max_lines=max_lines,
            expected_sha256=expected_sha256,start_byte=start_byte))
        result=TextRange(**value)
        if len(result.text.encode())>TEXT_BYTES:raise ValueError('源片段超出32KiB。')
        return result

    def _inventory(self,path):
        listing=self.project.candidate_paths(path);rows=[]
        for relative in sorted(listing['paths']):
            if any(fnmatchcase(relative,pattern) for pattern in self.ignored):continue
            target=check_path(self.project.root/relative)
            with self.project._pinned_directory(target.parent):
                self.project.validate();info=check_path(target).lstat()
            rows.append(dict(path=relative,size=info.st_size,identity=[info.st_dev,info.st_ino],mtime=info.st_mtime_ns))
        return rows,listing['truncated']

    def search(self,ctx,query,*,path='',cursor=None):
        self._check(ctx)
        if type(query) is not str or not query or len(query)>200 or any(c in query for c in '\r\n\x00'):
            raise ValueError('需要1至200字的单行检索文字。')
        rows,limited=self._inventory(path)
        binding=digest(dict(context=asdict(ctx),project=self.project.metadata(),root_identity=list(self.project._identity),
            query=query,path=path,ignored=self.ignored,manifest=rows))
        offset,line=0,1;source_sha256=None
        if cursor is not None:
            if type(cursor) is not str or not re.fullmatch('cursor-[0-9a-f]{24}',cursor):raise ValueError('无效的检索游标。')
            with self.storage.locked():record=self.storage.read(cursor+'.json')
            if record['binding']!=binding:raise PermissionError('检索范围或原件已改变。')
            if record['expires']<time.time():raise ValueError('检索游标已过期，请重新搜索。')
            offset,line=record['offset'],record['line']
            source_sha256=record.get('source_sha256')
            if line>1 and (type(source_sha256) is not str or re.fullmatch('[0-9a-f]{64}',source_sha256) is None):
                raise ValueError('旧检索游标缺少原件摘要，请重新搜索。')
        hits=[];scanned=0;read_bytes=0;skipped=0;errors=[];budget_limited=False
        while offset<len(rows):
            self._check(ctx);row=rows[offset]
            if scanned>=200:break
            if row['size']>SOURCE_BYTES:
                skipped+=1;scanned+=1;offset+=1;line=1;source_sha256=None
                if len(errors)<8:errors.append(dict(path=row['path'],reason='源文件超过1MiB。'))
                continue
            if read_bytes+row['size']>16*1024*1024:break
            try:
                value=self._read(ctx,row['path'],dict(kind='search',query=query,start_line=line,expected_sha256=source_sha256))
            except BudgetExceeded:
                budget_limited=True;break
            except (ChatStreamError,SourceChanged):
                raise
            except (OSError,UnicodeError,ValueError) as error:
                skipped+=1;scanned+=1;offset+=1;line=1;source_sha256=None
                if len(errors)<8:errors.append(dict(path=row['path'],reason=type(error).__name__))
                continue
            scanned+=1;read_bytes+=value['size'];next_line=value['next_line']
            for hit in value['hits']:
                candidate=dict(hit,path=row['path'])
                if len(hits)>=50 or len(encoded(hits+[candidate]))>30*1024:
                    next_line=hit['line'];break
                hits.append(candidate)
            if next_line is not None:line=next_line;source_sha256=value['sha256'];break
            offset+=1;line=1;source_sha256=None
            if len(hits)>=50:break
        next_cursor=None
        if offset<len(rows):
            with self.storage.locked():
                for name in self.storage.names('cursor-'):
                    if self.storage.read(name)['expires']<time.time():self.storage.path(name).unlink()
                if len(self.storage.names('cursor-'))>=MAX_CURSORS:raise ValueError('检索游标目录已满，请由维护者清理过期检索状态。')
                next_cursor='cursor-'+secrets.token_hex(12)
                self.storage.write(next_cursor+'.json',dict(binding=binding,offset=offset,line=line,source_sha256=source_sha256,expires=time.time()+3600))
        return SearchPage(tuple(hits),next_cursor,bool(next_cursor or limited or skipped),scanned,skipped,tuple(errors),budget_limited)
