"""Bounded host-private persistence for untrusted memory and file obligations.

Reopening requires a separately trusted head. Hashes detect change against that
head; a head supplied by the same attacker is not authentication. Keep both the
store and its trusted anchor outside all agent-visible file/exec/child views.
"""
from collections import Counter
from contextlib import contextmanager
import hashlib
import json
import math
import os
from pathlib import Path
import stat
import threading
import uuid

from .audit import _freeze


_ZERO = '0' * 64
_MAX_BYTES = 8 * 1024**2


def _json(value):
    return json.dumps(_freeze(value),ensure_ascii=False,sort_keys=True,separators=(',',':'),allow_nan=False)


def _hash(value):
    return hashlib.sha256(value).hexdigest()


def _plain(path):
    info = path.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
            or getattr(info,'st_file_attributes',0) & 0x400):
        raise ValueError('private store must be a plain unaliased file')
    return info


def _read_trusted_head(control,name):
    """The separately persisted head of ``name`` under ``control``, or ``None``.

    Shared by the private snapshot stores and by a managed store whose body lives
    elsewhere: whichever way the rows are kept, the anchor that makes them
    trustworthy on the next start is this file, and it is read the same way.
    """
    anchor = Path(control)/(name+'.trusted-head')
    if not anchor.exists():
        return None
    if _plain(anchor).st_size != 64:
        raise ValueError('invalid private trusted head')
    head = anchor.read_text(encoding='ascii')
    if any(c not in '0123456789abcdef' for c in head):
        raise ValueError('invalid private trusted head')
    return head


class _Snapshot:
    def __init__(self,control,name,*,expected_head=None,max_bytes=_MAX_BYTES):
        control = Path(control).absolute()
        if control.resolve(strict=True) != control or not control.is_dir() or control == Path(control.anchor):
            raise ValueError('unaliased host-private control directory required')
        if type(max_bytes) is not int or not 1 <= max_bytes <= _MAX_BYTES:
            raise ValueError('store budget can only be lowered')
        self.control,self.path,self.max_bytes = control,control/name,max_bytes
        self._root_identity = (control.stat().st_dev,control.stat().st_ino)
        self._lock = threading.RLock()
        self.head = expected_head or _ZERO
        self.rows = {}
        if self.path.exists():
            if expected_head is None:
                raise ValueError('existing private store requires a trusted head')
            self.rows = self._read()
        elif self.head != _ZERO:
            raise ValueError('trusted store is missing')

    @classmethod
    def open_private(cls,control,ledger):
        """Host-only convenience: anchor is in the same private control area.

        Neither file is an agent resource. This does not authenticate an anchor
        from an untrusted directory or defend against a privileged host writer.
        """
        head = _read_trusted_head(control,cls.STORE_NAME)
        return cls(control,ledger,expected_head=head)

    def save_private_head(self):
        with self._mutation_lock():
            self._read()
            self._save_private_head_locked()

    def _save_private_head_locked(self):
        anchor = self.control/(self.STORE_NAME+'.trusted-head')
        if anchor.exists():
            _plain(anchor)
        temporary = self.control/('.agentguard-head-'+uuid.uuid4().hex)
        try:
            with temporary.open('xb') as stream:
                stream.write(self.head.encode('ascii'))
                stream.flush()
                os.fsync(stream.fileno())
            from .atomic_files import replace_private_file
            replace_private_file(temporary,anchor)
        finally:
            if temporary.exists():
                temporary.unlink()

    def _read(self):
        if (self.control.stat().st_dev,self.control.stat().st_ino) != self._root_identity:
            raise ValueError('private control root changed')
        if not self.path.exists():
            if self.head != _ZERO:
                raise ValueError('private store disappeared')
            return {}
        info = _plain(self.path)
        if info.st_size > self.max_bytes:
            raise ValueError('persistent store exceeds byte budget')
        with self.path.open('rb') as stream:
            raw = stream.read(self.max_bytes+1)
        if len(raw) > self.max_bytes or _hash(raw) != self.head:
            raise ValueError('persistent store differs from independently trusted head')
        value = _freeze(json.loads(raw))
        if (type(value) is not dict or set(value) != {'version','rows'} or value['version'] != 1
                or type(value['rows']) is not dict or len(value['rows']) > 128):
            raise ValueError('invalid bounded private store')
        return value['rows']

    def _commit(self,rows):
        with self._mutation_lock():
            self._commit_locked(rows)

    @contextmanager
    def _mutation_lock(self):
        path = self.control/(self.STORE_NAME+'.lock')
        if path.exists():
            _plain(path)
        descriptor = os.open(path,os.O_CREAT|os.O_RDWR|getattr(os,'O_BINARY',0)|getattr(os,'O_NOFOLLOW',0),0o600)
        acquired = False
        try:
            info = os.fstat(descriptor)
            if not stat.S_ISREG(info.st_mode) or info.st_nlink!=1 or getattr(info,'st_file_attributes',0)&0x400:
                raise ValueError('private lock file is not a plain host object')
            if info.st_size==0:
                os.write(descriptor,b'0')
            os.lseek(descriptor,0,os.SEEK_SET)
            try:
                if os.name=='nt':
                    import msvcrt
                    msvcrt.locking(descriptor,msvcrt.LK_NBLCK,1)
                else:
                    import fcntl
                    fcntl.flock(descriptor,fcntl.LOCK_EX|fcntl.LOCK_NB)
                acquired = True
            except OSError as error:
                raise ValueError('private persistence is busy; mutation refused') from error
            yield
        finally:
            if acquired:
                os.lseek(descriptor,0,os.SEEK_SET)
                if os.name=='nt':
                    msvcrt.locking(descriptor,msvcrt.LK_UNLCK,1)
                else:
                    fcntl.flock(descriptor,fcntl.LOCK_UN)
            os.close(descriptor)

    def _commit_locked(self,rows):
        self._read()
        if type(rows) is not dict or len(rows) > 128:
            raise ValueError('persistent row budget exceeded')
        raw = _json(dict(version=1,rows=rows)).encode('utf-8')
        if len(raw) > self.max_bytes:
            raise ValueError('persistent byte budget exceeded')
        temporary = self.control/('.agentguard-write-'+uuid.uuid4().hex)
        try:
            with temporary.open('xb') as stream:
                stream.write(raw)
                stream.flush()
                os.fsync(stream.fileno())
            self._read()
            from .atomic_files import replace_private_file
            replace_private_file(temporary,self.path)
            self.head,self.rows = _hash(raw),rows
        finally:
            if temporary.exists():
                temporary.unlink()


def _export(ledger,source_id):
    wanted,pending = set(),[source_id]
    while pending:
        sid = pending.pop()
        if sid in wanted:
            continue
        wanted.add(sid)
        pending.extend(ledger.get(sid).parent_ids)
    return dict(root=source_id,sources=[s.as_dict() for s in ledger.records() if s.source_id in wanted])


def _restore(ledger,bundle,cache):
    if (type(bundle) is not dict or set(bundle) != {'root','sources'}
            or type(bundle['sources']) is not list or not 1 <= len(bundle['sources']) <= 1024):
        raise ValueError('bounded persistent source DAG required')
    mapped = {}
    for row in bundle['sources']:
        if (type(row) is not dict or set(row) != {'source_id','text','sha256','kind','uri',
                                                'parent_ids','labels','purposes','recipients'}
                or type(row['source_id']) is not str or row['source_id'] in mapped
                or type(row['text']) is not str or _hash(row['text'].encode('utf-8')) != row['sha256']
                or type(row['parent_ids']) is not list or any(sid not in mapped for sid in row['parent_ids'])):
            raise ValueError('persistent source graph is invalid or not topological')
        digest = _hash(_json(row).encode('utf-8'))
        if digest in cache:
            source = ledger.get(cache[digest])
        else:
            source = ledger.register(row['text'],row['kind'],row['uri'],
                parent_ids=[mapped[sid].source_id for sid in row['parent_ids']],labels=row['labels'],
                purposes=row['purposes'],recipients=row['recipients'])
            if (source.labels != tuple(row['labels']) or source.purposes != tuple(row['purposes'])
                    or source.recipients != tuple(row['recipients'])):
                raise ValueError('persistent source attempts to weaken parent obligations')
            cache[digest] = source.source_id
        mapped[row['source_id']] = source
    if bundle['root'] not in mapped:
        raise ValueError('persistent root source is missing')
    return mapped[bundle['root']]


def _vector(text):
    # Local feature hashing of Unicode character n-grams, not a neural embedding.
    # Retrieval similarity never grants trust or changes sensitivity labels.
    text = ''.join(c.casefold() for c in text if c.isalnum())
    grams = [text[i:i+2] for i in range(max(1,len(text)-1))] if text else []
    counts = Counter(int.from_bytes(hashlib.sha256(g.encode('utf-8')).digest()[:2],'big')%256 for g in grams)
    norm = math.sqrt(sum(n*n for n in counts.values())) or 1
    return {str(k):v/norm for k,v in counts.items()}


class MemoryStore(_Snapshot):
    STORE_NAME = 'memory.json'
    def __init__(self,control,ledger,*,expected_head=None,max_bytes=_MAX_BYTES):
        super().__init__(control,'memory.json',expected_head=expected_head,max_bytes=max_bytes)
        self.ledger,self._cache = ledger,{}

    @staticmethod
    def _validate(key,content,metadata):
        if (type(key) is not str or not key or len(key)>128 or type(content) is not str
                or len(content.encode('utf-8'))>65536 or type(metadata) is not dict
                or set(metadata)-{'source_ids','kind','labels','purposes','recipients'}
                or metadata.get('kind') not in {'memory','vector','knowledge'}
                or type(metadata.get('source_ids')) not in {tuple,list} or not metadata['source_ids']):
            raise ValueError('host dependencies and untrusted memory kind required')

    def _register(self,key,content,metadata):
        """Turn one accepted write into a ledger source. Caller holds the lock."""
        parents = list(metadata['source_ids'])
        for sid in parents:
            self.ledger.get(sid)
        if key in self.rows:
            parents.append(_restore(self.ledger,self.rows[key]['bundle'],self._cache).source_id)
        return self.ledger.register(content,metadata['kind'],'memory://'+key,
            parent_ids=tuple(dict.fromkeys(parents)),labels=metadata.get('labels',()),
            purposes=metadata.get('purposes',()),recipients=metadata.get('recipients',()))

    def _row(self,source,key,content):
        """The private row this store keeps for one accepted write.

        The base store keeps the whole record privately. A managed store whose
        body lives elsewhere overrides this to record where the body is and what
        it hashed to; the seal is the same file either way, so the existing
        integrity checks and the reconciler's independent readback apply to both.
        """
        return dict(bundle=_export(self.ledger,source.source_id),vector=_vector(content))

    def write(self,key,content,metadata):
        self._validate(key,content,metadata)
        with self._lock:
            self.rows = self._read()
            source = self._register(key,content,metadata)
            rows = dict(self.rows)
            rows[key] = self._row(source,key,content)
            self._commit(rows)
            return source

    def verify_head(self):
        with self._lock:
            self._read()
            return self.head

    def existing(self,key):
        with self._lock:
            self.rows = self._read()
            row = self.rows.get(key)
            return None if row is None else _restore(self.ledger,row['bundle'],self._cache)

    def retrieve(self,query,*,limit=8):
        if type(query) is not str or len(query.encode('utf-8'))>8192 or type(limit) is not int or not 1<=limit<=32:
            raise ValueError('bounded retrieval query/limit required')
        with self._lock:
            self.rows = self._read()
            query_vector = _vector(query)
            def score(item):
                row = item[1]
                bundle = row['bundle']
                root = next(s for s in bundle['sources'] if s['source_id']==bundle['root'])
                # Recompute, never trust a persisted vector as a security fact.
                vector = _vector(root['text'])
                return sum(v*vector.get(k,0) for k,v in query_vector.items())
            selected = sorted(self.rows.items(),key=lambda item:(-score(item),item[0]))[:limit]
            return [_restore(self.ledger,row['bundle'],self._cache) for _,row in selected]


class FileResponsibilities(_Snapshot):
    STORE_NAME = 'file-responsibilities.json'
    def __init__(self,control,ledger,*,expected_head=None):
        super().__init__(control,self.STORE_NAME,expected_head=expected_head)
        self.ledger,self._cache = ledger,{}

    def artifact_store(self):
        """A typed artifact is not a business-file responsibility or watermark."""
        if isinstance(self,ArtifactResponsibilities):return self
        with self._lock:
            if not hasattr(self,'_artifacts'):
                self._artifacts=ArtifactResponsibilities.open_private(self.control,self.ledger)
            return self._artifacts

    @staticmethod
    def _key(observation,*,binary=False):
        return FileResponsibilities._bounded_key(observation,binary=binary,maximum=65536)

    @staticmethod
    def _source_key(observation,*,binary=False):
        return FileResponsibilities._bounded_key(observation,binary=binary,maximum=1024*1024)

    @staticmethod
    def _bounded_key(observation,*,binary,maximum):
        body=observation.get('body') if type(observation) is dict else None
        raw=body.encode('utf-8') if type(body) is str else body if binary and type(body) is bytes else None
        if (type(observation) is not dict or type(observation.get('inode')) is not list
                or len(observation['inode']) != 2 or any(type(v) is not int for v in observation['inode'])
                or raw is None or len(raw)>maximum or _hash(raw) != observation.get('sha256')):
            raise ValueError('actual independent file observation required')
        return ':'.join(map(str,observation['inode']))

    def record(self,resource,observation,source_ids):
        key = self._key(observation)
        return self._record(key,resource,observation,source_ids)

    def record_source(self,resource,observation,source_ids):
        """The separate 1MiB project-patch contract; never widens legacy writes."""
        key=self._source_key(observation)
        return self._record(key,resource,observation,source_ids,source_receipt=True)

    def record_artifact(self,resource,observation,source_ids):
        """Separate 10MiB binary-publication receipt; legacy bounds stay fixed."""
        store=self.artifact_store()
        if store is not self:return store.record_artifact(resource,observation,source_ids)
        key=self._bounded_key(observation,binary=True,maximum=10*1024**2)
        return self._record(key,resource,observation,source_ids,source_receipt=True,
            receipt_kind='office-artifact-byte-receipt')

    @staticmethod
    def _source_receipt(observation,kind='project-source-byte-receipt'):
        # This is an independently observed byte receipt, not a claim that the
        # model consumed the entire file. Read projections remain source text.
        return _json(dict(kind=kind,inode=observation['inode'],
            sha256=observation['sha256'],size=len(observation['body'].encode('utf-8')
                if type(observation['body']) is str else observation['body'])))

    def _record(self,key,resource,observation,source_ids,*,source_receipt=False,receipt_kind='project-source-byte-receipt'):
        if not source_ids:
            raise ValueError('written file requires original source dependencies')
        with self._lock:
            self.rows = self._read()
            parents = list(source_ids)
            if key in self.rows:
                parents.append(_restore(self.ledger,self.rows[key]['bundle'],self._cache).source_id)
            text=self._source_receipt(observation,receipt_kind) if source_receipt else observation['body']
            source = self.ledger.derive(text,tuple(dict.fromkeys(parents)))
            rows = dict(self.rows)
            previous_paths = rows.get(key,{}).get('paths',[])
            rows[key] = dict(paths=list(dict.fromkeys([*previous_paths,resource.locator])),
                             sha256=observation['sha256'],bundle=_export(self.ledger,source.source_id))
            if source_receipt:rows[key]['content_form']=receipt_kind
            self._commit(rows)
            return source

    def tracks(self,resource):
        """Avoid a second content read for files never written by this host."""
        with self._lock:
            self.rows = self._read()
            info = Path(resource.locator).stat()
            key = str(info.st_dev)+':'+str(info.st_ino)
            return key in self.rows or any(resource.locator in row['paths'] for row in self.rows.values())

    def tracks_path(self,locator):
        with self._lock:
            self.rows = self._read()
            return any(locator in row['paths'] for row in self.rows.values())

    def lookup(self,resource,observation):
        key = self._key(observation,binary=True)
        return self._lookup(key,resource,observation)

    def lookup_source(self,resource,observation):
        key=self._source_key(observation,binary=True)
        return self._lookup(key,resource,observation,source_receipt=True)

    def lookup_artifact(self,resource,observation):
        store=self.artifact_store()
        if store is not self:return store.lookup_artifact(resource,observation)
        key=self._bounded_key(observation,binary=True,maximum=10*1024**2)
        return self._lookup(key,resource,observation,source_receipt=True)

    def _lookup(self,key,resource,observation,*,source_receipt=False):
        with self._lock:
            self.rows = self._read()
            row = self.rows.get(key)
            if row is None:
                if any(resource.locator in item['paths'] for item in self.rows.values()):
                    raise ValueError('tracked path changed actual object; responsibility gap')
                return None
            if row['sha256'] != observation['sha256']:
                raise ValueError('tracked file content changed without source responsibility')
            source = _restore(self.ledger,row['bundle'],self._cache)
            if row.get('content_form') in ('project-source-byte-receipt','office-artifact-byte-receipt'):
                if source.text!=self._source_receipt(observation,row['content_form']):
                    raise ValueError('stored source byte receipt differs from actual original')
                return source
            body=source.text.encode('utf-8') if type(observation['body']) is bytes else source.text
            if body != observation['body']:
                raise ValueError('stored responsibility differs from actual file bytes')
            return source


class ArtifactResponsibilities(FileResponsibilities):
    """Same source/head discipline in the explicit conversation-artifact namespace."""
    STORE_NAME='artifact-responsibilities.json'
