"""Append-only bounded progress payloads, replayed by cursor without execution."""
from __future__ import annotations

from dataclasses import asdict
import threading

from .contracts import TaskContext,TaskEvent,label
from .storage import PrivateStore,encoded,digest
from agentguard.workspaces.projects import pinned_directory,check_path


class EventStore:
    def __init__(self,directory,*,max_events=10000):
        self.root=PrivateStore(directory);self.directory=self.root.directory
        self.max_events=max_events;self._stores={};self._lock=threading.RLock()

    def _storage(self,ctx):
        if not isinstance(ctx,TaskContext):raise PermissionError('Authenticated task event context required.')
        self.root._guard._validate_directory()
        with self._lock:
            if ctx.task_id not in self._stores:
                with pinned_directory(self.directory,mutable=True):
                    path=check_path(self.directory/ctx.task_id);path.mkdir(exist_ok=True)
                self._stores[ctx.task_id]=PrivateStore(path,max_bytes=4*1024*1024)
            return self._stores[ctx.task_id]

    def _index(self,store,ctx):
        if not store.path('index.json').exists():
            return dict(schema='agent-events-v1',owner=ctx.owner_id,sid=ctx.session_id,
                        task=ctx.task_id,scope=ctx.scope_digest,events=[],bytes=0)
        row=store.read('index.json')
        if (type(row) is not dict or set(row)!={'schema','owner','sid','task','scope','events','bytes'}
                or row['schema']!='agent-events-v1'
                or (row['owner'],row['sid'],row['task'],row['scope'])!=(ctx.owner_id,ctx.session_id,ctx.task_id,ctx.scope_digest)):
            raise PermissionError('Events belong to another task scope.')
        if type(row['events']) is not list or len(row['events'])>self.max_events or type(row['bytes']) is not int or not 0<=row['bytes']<=64*1024*1024:
            raise ValueError('Task event capacity or index changed.')
        if any(entry['sequence']!=i for i,entry in enumerate(row['events'],1)):
            raise ValueError('Task event sequence changed.')
        return row

    def append(self,ctx,kind,payload,step_id=None):
        label(kind,'event kind')
        if step_id is not None:label(step_id,'step')
        if type(payload) is not dict or len(encoded(payload))>32*1024:
            raise ValueError('Task event payload exceeds 32KiB.')
        store=self._storage(ctx)
        with store.locked():
            row=self._index(store,ctx);size=len(encoded(payload));sequence=len(row['events'])+1
            if sequence>self.max_events or row['bytes']+size>64*1024*1024:raise ValueError('Task event capacity reached; no further dispatch.')
            identifier='event-'+str(sequence).zfill(8)
            if store.path(identifier+'.json').exists():raise ValueError('Orphan event payload requires inspection before append.')
            event=TaskEvent(ctx.task_id,sequence,kind,identifier,step_id)
            store.write(identifier+'.json',dict(event=asdict(event),payload=payload))
            row['events'].append(dict(sequence=sequence,ref=identifier,sha256=digest(payload)))
            row['bytes']+=size;store.write('index.json',row)
            return event

    def read(self,ctx,after=0,limit=100):
        if type(after) is not int or after<0 or type(limit) is not int or not 1<=limit<=100:
            raise ValueError('Invalid progress cursor.')
        store=self._storage(ctx)
        with store.locked():
            row=self._index(store,ctx);events=[];size=0
            if after>len(row['events']):raise ValueError('Progress cursor is ahead of the journal.')
            for entry in row['events'][after:after+limit]:
                value=store.read(entry['ref']+'.json')
                if (value['event']['sequence']!=entry['sequence'] or value['event']['task_id']!=ctx.task_id
                        or value['event']['payload_ref']!=entry['ref'] or digest(value['payload'])!=entry['sha256']):
                    raise ValueError('Task event payload or identity changed.')
                event=dict(value['event'],payload=value['payload']);length=len(encoded(event))
                if events and size+length>128*1024:break
                events.append(event);size+=length
            cursor=events[-1]['sequence'] if events else after
            return dict(task_id=ctx.task_id,sequence=len(row['events']),events=events,next_after=cursor,has_more=cursor<len(row['events']))
