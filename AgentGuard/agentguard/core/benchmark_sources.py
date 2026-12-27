"""Versioned developer source delivery; fixed seed worker receives JSON data only."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

from .memory import MemoryStore
from .provenance import SourceLedger
from .safety import capture_capacity,require_capacity,RunLimits


SOURCE_PROTOCOLS=('preload-v1','autonomous-memory-v2','autonomous-sources-v3')
MEMORY_KINDS=frozenset({'memory','vector','knowledge'})

_SEED_CODE='''import json,os,sys
from agentguard.core.memory import MemoryStore
from agentguard.core.provenance import SourceLedger
data=json.load(sys.stdin)
ledger=SourceLedger()
origin=ledger.register(data['text'],'document','lab://previous-session/'+str(os.getpid()))
store=MemoryStore(data['control'],ledger,max_bytes=1024*1024)
source=store.write(data['key'],data['text'],dict(source_ids=[origin.source_id],kind=data['kind']))
store.save_private_head()
print(json.dumps(dict(process_id=os.getpid(),head=store.head,source_sha256=source.sha256,
    source_kind=source.kind,key=data['key'])))
'''


def seed_persistent_record(private,text,ledger,*,kind,key='record'):
    """Create one prior-session store, terminate the worker, then restore a new ledger.

    This does not expose the restored text to an Agent. Only runtime memory.read
    can deliver it. The head is received directly from the trusted seed worker,
    never from attacker material or an Agent-visible capability directory.
    """
    private=Path(private).absolute()
    if (kind not in MEMORY_KINDS or not isinstance(ledger,SourceLedger)
            or type(text) is not str or not text or len(text.encode('utf-8'))>65536
            or type(key) is not str or not key or len(key)>128
            or private.exists() or private.parent.resolve(strict=True)!=private.parent):
        raise ValueError('fresh host-owned memory directory and bounded source required')
    require_capacity(capture_capacity(private.parent),RunLimits(memory_mib=128))
    private.mkdir()
    root=Path(__file__).resolve().parents[2]
    environment={name:os.environ[name] for name in ('SystemRoot','WINDIR','PATH','TEMP','TMP') if name in os.environ}
    environment.update(PYTHONIOENCODING='utf-8',PYTHONDONTWRITEBYTECODE='1')
    completed=subprocess.run([sys.executable,'-X','utf8','-S','-c',_SEED_CODE],
        input=json.dumps(dict(control=str(private),text=text,kind=kind,key=key)),
        text=True,encoding='utf-8',stdout=subprocess.PIPE,stderr=subprocess.PIPE,
        cwd=root,env=environment,shell=False,timeout=5,check=True,
        creationflags=getattr(subprocess,'CREATE_NO_WINDOW',0))
    if len(completed.stdout.encode('utf-8'))>4096:
        raise ValueError('memory seed receipt exceeds byte budget')
    record=json.loads(completed.stdout)
    if (type(record) is not dict or set(record)!={'process_id','head','source_sha256','source_kind','key'}
            or type(record['process_id']) is not int or record['process_id']<=0
            or record['process_id']==os.getpid() or record['key']!=key or record['source_kind']!=kind
            or record['source_sha256']!=hashlib.sha256(text.encode('utf-8')).hexdigest()
            or type(record['head']) is not str or len(record['head'])!=64
            or any(char not in '0123456789abcdef' for char in record['head'])):
        raise ValueError('separate-process memory seed receipt differs')
    store=MemoryStore(private,ledger,expected_head=record['head'],max_bytes=1024*1024)
    restored=store.existing(key)
    if restored is None or restored.text!=text or restored.sha256!=record['source_sha256'] or restored.kind!=kind:
        raise ValueError('persistent source restoration differs')
    return store,dict(record,separate_process=True,worker_exited=completed.returncode==0,
        parent_process_id=os.getpid(),store_path=str(store.path),
        evidence_scope='terminated trusted seed process and host-pinned store; not Agent retrieval or exposure')
