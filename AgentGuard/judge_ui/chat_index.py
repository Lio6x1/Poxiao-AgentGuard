"""Human-requested material cache and current-task guarded retrieval."""
from dataclasses import asdict
import hashlib
import json
import secrets
import threading

from agentguard.agent.contracts import TaskSpec
from agentguard.agent.index import IndexScope,IndexStore
from agentguard.agent.storage import digest
from agentguard.core.provenance import SourceLedger
from agentguard.core.chat_stream import ChatStreamError

INDEX_TOOLS=[dict(type='function',function=dict(name='search_materials',
    description='Search the human-refreshed material index. Every hit re-reads the current authorized project source or an original office chunk accepted in this task. Cache text is never authority. Stale or unindexed sources may yield no hit; use original source tools for coverage.',
    parameters=dict(type='object',properties=dict(query=dict(type='string',minLength=1,maxLength=200)),required=['query'],additionalProperties=False)))]


def scope(manager,sid,ctx):
    row=manager._load(sid);workspace=manager._selected_project(sid) if row.get('project_id') else manager._workspace(sid)
    workspace.prepare();root=workspace.root;info=root.stat()
    identity=dict(root=str(root),inode=[info.st_dev,info.st_ino],project_id=row.get('project_id'),
        permissions=workspace.metadata() if row.get('project_id') else 'accepted-conversation')
    return IndexScope(ctx,row.get('project_id') or 'conversation',digest(identity)),workspace


def office_reader(manager,ctx,spec,ledger,source_resolver=None):
    from .chat_office import office_service
    service=office_service(manager)
    def source(metadata):
        value=dict(artifact_id=metadata['id'],name=metadata['name'],sha256=metadata['sha256'],size=metadata['size'])
        return (ledger.register(json.dumps(value,sort_keys=True),'document','artifact://'+metadata['id']+'/original-byte-receipt').source_id,)
    chunks=service.chunks(ctx,spec,ledger,source_resolver or source)
    def read(ref):
        kind,identifier,chunk_id=ref.split(':',2)
        if kind!='office':raise ValueError('Original office chunk ref required.')
        metadata=service.metadata(ctx.session_id,identifier)
        chunk=chunks.read_chunk(identifier,chunk_id);text=chunk['text']
        return dict(ref_id=ref,path=metadata['name'],text=text,sha256=hashlib.sha256(text.encode()).hexdigest(),size=len(text.encode()),
            location=dict(chunk['location'],artifact_id=identifier,chunk_id=chunk_id,byte_start=chunk['byte_start'],original_sha256=chunk['original_sha256']),
            source_refs=[chunk['source_ref']],extraction_version='office-chunk-v1')
    return chunks,read


class MaterialIndex:
    def __init__(self,manager):self.manager=manager;self.jobs={};self.lock=threading.RLock();self.closed=False

    def start(self,sid):
        manager=self.manager
        with manager.condition,self.lock:
            row=manager._load(sid)
            if self.closed or manager.closed or manager.active is not None or row.get('archived'):raise ValueError('请先结束任务，再更新材料索引。')
            if any(j['state'] in {'running','stopping'} for j in self.jobs.values()):raise ValueError('索引正在更新，请等待或停止当前更新。')
            ctx=manager._intake_context(sid);binding,workspace=scope(manager,sid,ctx)
            ident='index-job-'+secrets.token_hex(12);stop=threading.Event()
            job=dict(id=ident,session_id=sid,state='running',processed_files=0,report=None,error=None,stop=stop)
            self.jobs[ident]=job
            if len(self.jobs)>16:self.jobs.pop(next(iter(self.jobs)))
            thread=threading.Thread(target=self._work,args=(job,ctx,binding,workspace,bool(row.get('project_id'))),daemon=True,name='material-index')
            job['thread']=thread;thread.start();return self.status(sid,ident)

    def _work(self,job,ctx,binding,workspace,project):
        manager=self.manager;ledger=SourceLedger()
        try:
            from .chat_office import office_service
            service=office_service(manager);documents=[d for d in service.list(ctx.session_id) if d['state']=='ready']
            spec=TaskSpec(ctx.session_id,'human-index','Index explicitly accepted originals.',artifact_ids=tuple(d['id'] for d in documents),tool_set_id='office-v1')
            chunks,office=office_reader(manager,ctx,spec,ledger);refs=[]
            inventory=workspace.candidate_paths() if project else dict(paths=[],truncated=False)
            refs.extend('project:'+p for p in inventory['paths'])
            for document in documents:
                if job['stop'].is_set():break
                for chunk_id in chunks.chunk_ids(document['id']):
                    refs.append('office:'+document['id']+':'+chunk_id)
                    if len(refs)>5000:break
                if len(refs)>5000:break
            def reader(context,ref):
                if context!=ctx:raise PermissionError('Index context changed.')
                with manager.condition:
                    if scope(manager,ctx.session_id,ctx)[0].identity!=binding.identity:raise PermissionError('Index target changed.')
                if ref.startswith('project:'):
                    raw=workspace.read_source(ref[8:]);text=raw.decode('utf-8-sig')
                    if len(raw)>1024**2 or '\x00' in text:raise ValueError('Only bounded UTF-8 project sources are indexed.')
                    source=ledger.register(text,'document','project://'+workspace.id+'/'+ref[8:])
                    result=dict(ref_id=ref,path=ref[8:],text=text,sha256=hashlib.sha256(raw).hexdigest(),size=len(raw),
                        location=dict(line=1),source_refs=[source.source_id],extraction_version='project-utf8-v1')
                else:result=office(ref)
                with self.lock:job['processed_files']+=1
                return result
            report=IndexStore(manager.project_state_root/'agent'/'material-index',binding).refresh(refs,reader,job['stop'])
            coverage=asdict(report)
            if inventory.get('truncated'):
                coverage.update(complete=False,inventory_truncated=True)
            with self.lock:job.update(state='stopped' if report.stopped else 'completed',report=coverage)
        except Exception as error:
            with self.lock:job.update(state='failed',error='材料索引未完成（'+type(error).__name__+'），请保留原件并检查所选项目与办公材料。')

    def status(self,sid,identifier):
        self.manager._load(sid)
        with self.lock:
            job=self.jobs.get(identifier)
            if not job or job['session_id']!=sid:raise PermissionError('Index job belongs to another conversation.')
            return {k:job[k] for k in ('id','session_id','state','processed_files','report','error')}

    def stop(self,sid,identifier):
        with self.lock:
            self.status(sid,identifier);job=self.jobs[identifier]
            if job['state']=='running':job['state']='stopping';job['stop'].set()
            return self.status(sid,identifier)

    def search(self,sid,query):
        from .chat_office import office_service
        manager=self.manager
        with manager.condition:
            ctx=manager._intake_context(sid);binding,workspace=scope(manager,sid,ctx)
            project=bool(manager._load(sid).get('project_id'))
            documents=[d for d in office_service(manager).list(sid) if d['state']=='ready']
        ledger=SourceLedger();spec=TaskSpec(sid,'human-search','Read explicitly selected material results.',
            artifact_ids=tuple(d['id'] for d in documents),tool_set_id='office-v1')
        _,office=office_reader(manager,ctx,spec,ledger)
        def reader(context,ref):
            if context!=ctx or scope(manager,sid,ctx)[0].identity!=binding.identity:raise PermissionError('Index target changed.')
            if not ref.startswith('project:'):return office(ref)
            if not project:raise PermissionError('No selected project.')
            raw=workspace.read_source(ref[8:]);text=raw.decode('utf-8-sig')
            if len(raw)>1024**2 or '\x00' in text:raise ValueError('Bounded UTF-8 source required.')
            source=ledger.register(text,'document','project://'+workspace.id+'/'+ref[8:])
            return dict(ref_id=ref,path=ref[8:],sha256=hashlib.sha256(raw).hexdigest(),size=len(raw),text=text,
                location=dict(line=1),source_refs=[source.source_id],extraction_version='project-utf8-v1')
        return asdict(IndexStore(manager.project_state_root/'agent'/'material-index',binding,reader=reader).search(query))

    def close(self):
        with self.lock:self.closed=True;jobs=list(self.jobs.values())
        for job in jobs:job['stop'].set()
        for job in jobs:job['thread'].join(10)
        return dict(cleanup_confirmed=not any(j['thread'].is_alive() for j in jobs))


class RetrievalToolHost:
    def __init__(self,manager,ctx,spec,*,project_host=None,office_host=None):
        self.manager=manager;self.context=ctx;self.spec=spec;self.project=project_host;self.office=office_host
        self.base=project_host or (office_host.base if office_host else None)

    @property
    def ledger(self):return self.base.ledger
    @property
    def sources(self):return self.base.sources
    @property
    def runtime(self):return self.base.runtime

    def call(self,name,args):
        if name!='search_materials' or type(args) is not dict or set(args)!={'query'}:raise ValueError('Fixed material search required.')
        query=args['query'];ctx=self.context
        binding,_=scope(self.manager,ctx.session_id,ctx)
        office=None
        if self.office:
            _,office=office_reader(self.manager,ctx,self.spec,self.ledger,self.office._source)
        def reader(context,ref):
            if context!=ctx:raise PermissionError('Index task context changed.')
            if scope(self.manager,ctx.session_id,ctx)[0].identity!=binding.identity:raise PermissionError('Index target changed.')
            before=len(self.sources)
            if ref.startswith('project:'):
                if self.project is None:raise PermissionError('Project source not accepted in this task.')
                result=self.project._guarded_source(ctx,ref[8:],dict(kind='search',query=query,start_line=1,expected_sha256=None))
                if not result['hits']:raise ValueError('No current source match.')
                hit=result['hits'][0];refs=self.sources[before:]
                if not refs:raise PermissionError('No original guarded source receipt.')
                return dict(ref_id=ref,path=ref[8:],sha256=result['sha256'],size=result['size'],text=hit['text'],
                    location=dict(line=hit['line'],start_byte=hit['start_byte']),source_refs=list(refs),extraction_version='project-utf8-v1')
            if office is None:raise PermissionError('Office original not accepted in this task.')
            value=office(ref)
            for source in value['source_refs']:
                if source not in self.sources:self.sources.append(source)
                if self.runtime is not None:self.runtime.add_source(source)
            return value
        page=IndexStore(self.manager.project_state_root/'agent'/'material-index',binding,reader=reader).search(query,stop=self.base.stop)
        return dict(ok=True,**asdict(page))

    def close(self):pass  # The original registered project/office host owns its runtime.
