"""Rebuildable host-scoped SQLite cache; every served hit is a fresh guarded read.

The host owns accepted refs, exclusions, current permissions and SourceLedger.
reader(actual_task_context, ref_id) returns the actual bounded original SHA,
text, path, location, source_refs, extraction_version and original byte size.
Neither cache rows nor their checksums are authority. Private roots and reader
callbacks must come from the authenticated host, never tool arguments.
"""
from __future__ import annotations

from contextlib import contextmanager
from dataclasses import asdict,dataclass
import json
import os
from pathlib import Path
import secrets
import sqlite3
import time

from .budget import BudgetExceeded
from .contracts import TaskContext,label,sha
from .serialization import digest,encoded
from .storage import PrivateStore
from agentguard.core.chat_stream import ChatStreamError
from agentguard.core.safety import GIB,ResourceSafetyError,RunLimits,capture_capacity,require_capacity
from agentguard.workspaces.projects import check_path,pinned_directory,pinned_file,_read_bytes

MAX_FILES=5000
MAX_TEXT_BYTES=128*1024*1024
MAX_DATABASE_BYTES=256*1024*1024
SOURCE_BYTES=1024*1024
RESULT_BYTES=32*1024


@dataclass(frozen=True)
class IndexScope:
    context:TaskContext
    target_id:str
    authorization_digest:str

    def __post_init__(self):
        if not isinstance(self.context,TaskContext):raise PermissionError('Trusted task context required.')
        label(self.target_id,'index target');sha(self.authorization_digest)

    @property
    def identity(self):
        return dict(owner_id=self.context.owner_id,session_id=self.context.session_id,
                    target_id=self.target_id,authorization_digest=self.authorization_digest)


@dataclass(frozen=True)
class IndexRefreshReport:
    scanned_files:int
    indexed_files:int
    unchanged_files:int
    skipped_files:int
    removed_files:int
    total_files:int
    text_bytes:int
    chunks:int
    complete:bool
    stopped:bool
    budget_limited:bool
    mode:str
    errors:tuple=()


@dataclass(frozen=True)
class IndexSearchPage:
    hits:tuple
    mode:str
    scanned_files:int=0
    stale_files:int=0
    truncated:bool=False
    stopped:bool=False
    budget_limited:bool=False
    errors:tuple=()


def _ref(value):
    if type(value) is not str or not 1<=len(value.encode())<=1024 or any(ord(c)<32 for c in value):
        raise ValueError('Bounded accepted reference required.')
    return value


def _observation(value,ref_id):
    fields={'ref_id','path','sha256','size','text','location','source_refs','extraction_version'}
    if (type(value) is not dict or set(value)!=fields or value['ref_id']!=ref_id
            or type(value['text']) is not str or '\x00' in value['text']
            or len(value['text'].encode())>SOURCE_BYTES
            or type(value['size']) is not int or not 0<=value['size']<=SOURCE_BYTES
            or type(value['path']) is not str or not 1<=len(value['path'].encode())<=1024
            or type(value['location']) is not dict or len(encoded(value['location']))>2048
            or type(value['source_refs']) is not list or not 1<=len(value['source_refs'])<=64
            or any(type(ref) is not str or not 1<=len(ref.encode())<=256 for ref in value['source_refs'])
            or len(encoded(value['source_refs']))>8192
            or type(value['extraction_version']) is not str or not 1<=len(value['extraction_version'])<=128):
        raise ValueError('Actual bounded source observation required.')
    sha(value['sha256'])
    return json.loads(encoded(value))


class IndexStore:
    def __init__(self,private_root,scope,*,reader=None):
        if not isinstance(scope,IndexScope):raise PermissionError('Trusted index scope required.')
        if reader is not None and not callable(reader):raise ValueError('Guarded reader required.')
        self.scope=scope;self.reader=reader
        self.storage=PrivateStore(check_path(Path(private_root).absolute())/('index-'+digest(scope.identity)))
        self.database_path=self.storage.directory/'content.sqlite'

    def _admit(self,size=0):
        capacity=capture_capacity(self.storage.directory)
        require_capacity(capacity,RunLimits(memory_mib=512))
        # deserialize, in-memory database and serialize may coexist. Keep the
        # original 4GiB desktop reserve even for the largest bounded cache.
        if capacity.free_memory_bytes<4*GIB+max(512*1024**2,3*size+64*1024**2):
            raise ResourceSafetyError('Index operation would reduce reserved host memory margin.')

    def _create_fts(self,connection):
        try:
            connection.execute('CREATE VIRTUAL TABLE IF NOT EXISTS search_fts USING fts5(ref_id UNINDEXED,text)')
            return True
        except sqlite3.OperationalError as error:
            if 'no such module' not in str(error).lower():raise
            return False

    def _new(self):
        connection=sqlite3.connect(':memory:')
        connection.execute('PRAGMA page_size=4096')
        connection.execute('PRAGMA trusted_schema=OFF')
        connection.execute('CREATE TABLE cache_scope (binding TEXT NOT NULL)')
        connection.execute('INSERT INTO cache_scope VALUES (?)',(digest(self.scope.identity),))
        connection.execute('CREATE TABLE sources (ref_id TEXT PRIMARY KEY, text TEXT NOT NULL, metadata TEXT NOT NULL, text_bytes INTEGER NOT NULL)')
        self._create_fts(connection);connection.commit()
        return connection

    def _load(self):
        self._admit(self.database_path.stat().st_size if self.database_path.exists() else 0)
        connection=None
        try:
            if not self.database_path.exists():return self._new()
            raw=_read_bytes(self.database_path,MAX_DATABASE_BYTES)
            connection=sqlite3.connect(':memory:');connection.deserialize(raw);del raw
            connection.execute('PRAGMA trusted_schema=OFF')
            if connection.execute('PRAGMA quick_check').fetchone()!=('ok',):raise sqlite3.DatabaseError('Corrupt cache.')
            if connection.execute('SELECT binding FROM cache_scope').fetchall()!=[(digest(self.scope.identity),)]:
                raise sqlite3.DatabaseError('Cache scope mismatch.')
            count,total=connection.execute('SELECT COUNT(*),COALESCE(SUM(text_bytes),0) FROM sources').fetchone()
            if count>MAX_FILES or total>MAX_TEXT_BYTES:raise sqlite3.DatabaseError('Cache bounds changed.')
            return connection
        except (sqlite3.DatabaseError,UnicodeError,ValueError):
            if connection is not None:connection.close()
            return self._new()

    def _mode(self,connection):
        return 'fts5' if connection.execute("SELECT 1 FROM sqlite_master WHERE name='search_fts' AND type='table'").fetchone() else 'literal_scan'

    def _save(self,connection):
        connection.commit()
        size=connection.execute('PRAGMA page_count').fetchone()[0]*4096
        self._admit(size)
        raw=connection.serialize()
        if len(raw)>MAX_DATABASE_BYTES:raise ValueError('Index database size exceeded.')
        temp=self.storage.directory/('.index-'+secrets.token_hex(12)+'.tmp')
        with pinned_directory(self.storage.directory,mutable=True) as parent:
            try:
                with pinned_file(temp,create=True) as fd:
                    offset=0
                    while offset<len(raw):
                        count=os.write(fd,memoryview(raw)[offset:])
                        if count<=0:raise OSError('Index cache write made no progress.')
                        offset+=count
                    os.fsync(fd)
                if self.database_path.exists():
                    with pinned_file(self.database_path):pass
                if os.name=='nt':os.replace(temp,self.database_path)
                else:
                    os.replace(temp.name,self.database_path.name,src_dir_fd=parent,dst_dir_fd=parent);os.fsync(parent)
            finally:
                if temp.exists():check_path(temp).unlink()

    @contextmanager
    def _database(self):
        with self.storage.locked():
            connection=self._load()
            try:
                connection.execute('PRAGMA max_page_count='+str(MAX_DATABASE_BYTES//4096))
                yield connection
            finally:connection.close()

    def _bind_reader(self,reader=None):
        if reader is not None:
            if not callable(reader):raise ValueError('Guarded reader required.')
            if self.reader is not None and self.reader is not reader:raise PermissionError('Index reader cannot change within a live host.')
            self.reader=reader
        if self.reader is None:raise PermissionError('Current guarded reader required; cache is not authority.')
        return self.reader

    @staticmethod
    def _error(errors,ref_id,error):
        if len(errors)<8:errors.append(dict(ref_id=ref_id,reason=type(error).__name__))

    @staticmethod
    def _delete(connection,ref_id,mode):
        connection.execute('DELETE FROM sources WHERE ref_id=?',(ref_id,))
        if mode=='fts5':connection.execute('DELETE FROM search_fts WHERE ref_id=?',(ref_id,))

    def refresh(self,accepted_refs,reader=None,stop=None):
        reader=self._bind_reader(reader)
        # Consume at most one extra ref, including when the host supplies a
        # generator. An incomplete inventory must never claim full coverage.
        refs=[];seen=set();inventory_limited=False
        for inventory_count,ref_id in enumerate(accepted_refs):
            if inventory_count>=MAX_FILES:inventory_limited=True;break
            _ref(ref_id)
            if ref_id in seen:continue
            seen.add(ref_id);refs.append(ref_id)
        scanned=indexed=unchanged=skipped=removed=0;stopped=budget_limited=False;errors=[]
        with self._database() as connection:
            mode=self._mode(connection)
            existing={r[0] for r in connection.execute('SELECT ref_id FROM sources')}
            for ref_id in existing-seen:self._delete(connection,ref_id,mode);removed+=1
            connection.commit()
            for ref_id in refs:
                if stop is not None and stop.is_set():stopped=True;break
                try:
                    value=_observation(reader(self.scope.context,ref_id),ref_id);scanned+=1
                except BudgetExceeded:budget_limited=True;break
                except ChatStreamError:raise
                except (OSError,UnicodeError,ValueError) as error:
                    scanned+=1;skipped+=1;self._delete(connection,ref_id,mode);self._error(errors,ref_id,error);continue
                text=value.pop('text');text_size=len(text.encode())
                previous=connection.execute('SELECT text_bytes,metadata FROM sources WHERE ref_id=?',(ref_id,)).fetchone()
                total=connection.execute('SELECT COALESCE(SUM(text_bytes),0) FROM sources').fetchone()[0]
                if total-(previous[0] if previous else 0)+text_size>MAX_TEXT_BYTES:
                    skipped+=1;self._delete(connection,ref_id,mode);self._error(errors,ref_id,ValueError());continue
                value['indexed_at']=time.time()
                if previous and all(json.loads(previous[1]).get(k)==value[k] for k in ('sha256','path','extraction_version')):
                    unchanged+=1
                try:
                    self._admit(connection.execute('PRAGMA page_count').fetchone()[0]*4096)
                    connection.execute('SAVEPOINT cache_row')
                    self._delete(connection,ref_id,mode)
                    connection.execute('INSERT INTO sources VALUES (?,?,?,?)',(ref_id,text,encoded(value).decode(),text_size))
                    if mode=='fts5':connection.execute('INSERT INTO search_fts VALUES (?,?)',(ref_id,text))
                    connection.execute('RELEASE cache_row');indexed+=1
                except sqlite3.DatabaseError as error:
                    # SQLITE_FULL can roll back the whole transaction, so
                    # previously accepted rows are committed independently.
                    if connection.in_transaction:connection.rollback()
                    skipped+=1;self._error(errors,ref_id,error)
                connection.commit()
            count,total=connection.execute('SELECT COUNT(*),COALESCE(SUM(text_bytes),0) FROM sources').fetchone()
            self._save(connection)
        return IndexRefreshReport(scanned,indexed,unchanged,skipped,removed,count,total,count,
            not (inventory_limited or stopped or budget_limited or skipped),stopped,budget_limited,mode,tuple(errors))

    def search(self,query,limit=8,*,stop=None):
        reader=self._bind_reader()
        if type(query) is not str or not 1<=len(query)<=200 or any(c in query for c in '\r\n\x00'):
            raise ValueError('Need 1 to 200 characters of single-line literal text.')
        if type(limit) is not int or limit<1:raise ValueError('Positive result limit required.')
        limit=min(limit,8);hits=[];errors=[];scanned=stale=0;stopped=budget_limited=truncated=False
        with self._database() as connection:
            mode=self._mode(connection)
            # FTS syntax is always escaped inside one phrase and parameterized.
            # instr supplies bounded substring/CJK coverage omitted by token FTS.
            matches=[]
            if mode=='fts5':
                literal='"'+query.replace('"','""')+'"'
                matches=[r[0] for r in connection.execute('SELECT ref_id FROM search_fts WHERE search_fts MATCH ? LIMIT ?',(literal,MAX_FILES))]
            candidates=connection.execute('SELECT ref_id,metadata FROM sources WHERE instr(text,?)>0 ORDER BY ref_id LIMIT ?',(query,MAX_FILES)).fetchall()
            priority=set(matches);candidates.sort(key=lambda row:(row[0] not in priority,row[0]))
            for ref_id,metadata in candidates:
                if stop is not None and stop.is_set():stopped=True;truncated=True;break
                if len(hits)>=limit:truncated=True;break
                scanned+=1
                try:
                    current=_observation(reader(self.scope.context,ref_id),ref_id);cached=json.loads(metadata)
                    if any(current[k]!=cached.get(k) for k in ('ref_id','sha256','path','extraction_version')):
                        raise ValueError('Original source changed.')
                    at=current['text'].find(query)
                    if at<0:raise ValueError('Current source no longer matches.')
                except BudgetExceeded:budget_limited=True;truncated=True;break
                except ChatStreamError:raise
                except (OSError,UnicodeError,ValueError) as error:
                    stale+=1;self._error(errors,ref_id,error);continue
                start=max(0,at-80);end=min(len(current['text']),at+len(query)+240)
                location=dict(current['location'])
                if type(location.get('line')) is int:location['line']+=current['text'][:start].count('\n')
                hit=dict(ref_id=ref_id,path=current['path'],sha256=current['sha256'],text=current['text'][start:end],
                         location=location,source_refs=current['source_refs'],extraction_version=current['extraction_version'])
                if len(encoded(hits+[hit]))>RESULT_BYTES:truncated=True;break
                hits.append(hit)
            if stop is not None and stop.is_set():stopped=True
        return IndexSearchPage(tuple(hits),mode,scanned,stale,truncated,stopped,budget_limited,tuple(errors))

    def remove(self,ref_id):
        _ref(ref_id)
        with self._database() as connection:
            self._delete(connection,ref_id,self._mode(connection));self._save(connection)
