"""Conversation drafts and original-runtime, independently observed publication."""
from dataclasses import asdict
from io import BytesIO
from pathlib import Path
import copy
import hashlib
import json
import re
import secrets
import time

from .contracts import TaskContext,TaskSpec
from .storage import PrivateStore,digest,encoded
from .office_render import validate_spec,MIMES
from agentguard.core.artifact_outputs import install,canonical,EXECUTOR_ID,observe_artifact
from agentguard.core.chat_stream import ChatStreamError
from agentguard.workspaces.projects import check_path,pinned_file,_read_bytes


def _frontier(ledger,identifiers):
    identifiers=tuple(dict.fromkeys(identifiers));ancestors=set();pending=[]
    for sid in identifiers:pending.extend(ledger.get(sid).parent_ids)
    while pending:
        sid=pending.pop()
        if sid in ancestors:continue
        ancestors.add(sid);pending.extend(ledger.get(sid).parent_ids)
    return tuple(sid for sid in identifiers if sid not in ancestors)


class OfficeOutputs:
    def __init__(self,base,*,context,task_spec,service,table_service):
        if not isinstance(context,TaskContext) or not isinstance(task_spec,TaskSpec) or context.session_id!=task_spec.session_id:
            raise ValueError('Original office task context required.')
        self.base=base;self.context=context;self.task_spec=task_spec;self.service=service;self.table_service=table_service
        self.workspace=service.manager._workspace(context.session_id);self.workspace.prepare()
        self.root=self.workspace.root
        check_path(self.root/'office_outputs').mkdir(exist_ok=True)
        self.storage=PrivateStore(self.workspace.control/'office-output-preparations',max_bytes=4*1024**2)
        self.pending=self.workspace.control/'unresolved-office-publication.json'
        self._active=None;self._installed=None;self._restored_sources={}
        previous=base.configure_runtime
        def configure(runtime):
            previous(runtime);self._installed=install(runtime,executor=self._execute,observer=self._observe,output_root=self.root)
        base.configure_runtime=configure
        if base.runtime is not None:self._installed=install(base.runtime,executor=self._execute,observer=self._observe,output_root=self.root)

    @property
    def ledger(self):return self.base.ledger
    @property
    def runtime(self):return self.base.runtime

    def _add(self,source):
        if source not in self.base.sources:self.base.sources.append(source)
        if self.runtime is not None:self.runtime.add_source(source)

    @staticmethod
    def _id(identifier):
        if type(identifier) is not str or re.fullmatch('prepared-[0-9a-f]{24}',identifier) is None:raise ValueError('Original prepared document ID required.')
        return identifier

    def _checked(self,identifier,*,states=('ready',)):
        self._id(identifier);row=self.storage.read(identifier+'.json')
        if (row.get('schema')!='office-output-v1' or row.get('id')!=identifier or row.get('context')!=asdict(self.context)
                or row.get('task_spec_sha256')!=digest(self.task_spec.as_dict()) or row.get('state') not in states):
            raise PermissionError('Document is not an active preparation of this accepted task.')
        raw=_read_bytes(self.storage.directory/(identifier+'.bin'),10*1024**2)
        if len(raw)!=row['size'] or hashlib.sha256(raw).hexdigest()!=row['sha256']:
            raise ValueError('Prepared original changed after generation.')
        for preview in row['previews']:
            data=_read_bytes(self.storage.directory/(identifier+'-'+preview['name']),4*1024**2)
            if len(data)!=preview['size'] or hashlib.sha256(data).hexdigest()!=preview['sha256']:
                raise ValueError('Prepared preview changed after generation.')
        if 'input_bindings' in row and row['input_bindings']!=self._current_inputs():
            raise ValueError('Accepted report inputs changed after preparation.')
        return row,raw

    def _current_inputs(self):
        result=[]
        for identifier in self.task_spec.artifact_ids:
            metadata=self.service.artifacts.metadata(self.context,identifier)
            with self.service.artifacts.open_read(self.context,identifier):pass
            result.append(metadata)
        return result

    def _publication_source(self,row):
        from agentguard.core.memory import _restore,_json
        bundle=row.get('source_bundle')
        if (type(bundle) is not dict or set(bundle)!={'root','sources'} or bundle.get('root')!=row['source_ref']
                or type(bundle['sources']) is not list or not 1<=len(bundle['sources'])<=1024
                or any(type(source) is not dict for source in bundle['sources']) or 'input_bindings' not in row):
            raise ValueError('旧草稿缺少原来源证明，请重新明确读取并生成；原件仍可下载。')
        roots=[source for source in bundle.get('sources',[]) if source.get('source_id')==bundle['root']]
        if len(roots)!=1 or roots[0].get('kind')!='derived' or roots[0].get('uri')!='office://'+self.context.task_id+'/report-spec':
            raise ValueError('Original prepared source root required.')
        original=json.loads(roots[0]['text'])
        if (type(original) is not dict or set(original)!={'format','name','spec'} or original['format']!=row['format']
                or original['name']!=row['name'] or digest(original['spec'])!=row['spec_sha256']):
            raise ValueError('Restored report source differs from original preparation.')
        for item in bundle['sources']:
            try:live=self.ledger.get(item['source_id'])
            except ValueError:continue  # SourceLedger.get's explicit "not registered" result.
            if live.as_dict()!=item:raise ValueError('Live source differs from its original persisted DAG.')
            self._restored_sources[hashlib.sha256(_json(item).encode('utf-8')).hexdigest()]=live.source_id
        source=_restore(self.ledger,bundle,self._restored_sources);self._add(source.source_id)
        return source.source_id

    @staticmethod
    def _view(row):
        return {key:copy.deepcopy(row[key]) for key in ('id','name','format','state','size','sha256','quality','previews')}

    def _ready(self):
        if self.base.stop.is_set():raise ChatStreamError('cancelled')
        self.base.workspace.require_resolved()
        if self.pending.exists():raise ChatStreamError('file_unknown')
        if self.runtime is not None:self.runtime.effect_reconciler.require_resolved()

    def _render_spec(self,request):
        if type(request) is not dict or set(request)!={'title','sections','tables','charts','source_refs'}:
            raise ValueError('Fixed report fields required.')
        if type(request['tables']) is not list or len(request['tables'])>20 or type(request['source_refs']) is not list or len(request['source_refs'])>40:
            raise ValueError('Bounded calculations and current sources required.')
        for source in request['source_refs']:
            if source not in self.base.sources:raise PermissionError('Report source was not read in this task.')
            self.ledger.get(source)
        tables=[]
        for table in request['tables']:
            if type(table) is not dict or set(table)!={'id','title','calculation_id'} or self.table_service is None:
                raise ValueError('Report tables must name a verified host calculation, not model-supplied values.')
            service=self.table_service() if callable(self.table_service) else self.table_service
            record=service.calculation(table['calculation_id']);result=record['result']
            page=service.read_calculation(table['calculation_id']);self._add(page['source_ref'])
            tables.append(dict(id=table['id'],title=table['title'],**{key:result[key] for key in ('schema','rows','source_cells','calculation_receipt')}))
        value=dict(title=request['title'],sections=request['sections'],tables=tables,charts=request['charts'],source_refs=request['source_refs'])
        validate_spec(value)
        return copy.deepcopy(value)

    def _generator(self):
        generator=getattr(self.service,'generator',None)
        if generator is None:
            from scripts.prepare_agent_office import plan
            from .office_generation import OfficeGenerator
            folder=Path(self.service.manager.project_root)/'.agentguard-private'/'office-preparation'
            store=PrivateStore(folder);record=store.read('office-image.json')
            if record.get('status')!='image_prepared' or record.get('plan')!=plan():
                raise ValueError('Office component changed; prepare the fixed office image again.')
            generator=OfficeGenerator(self.service.root/'office-generation',image_id=record['image_id'],font_sha256=record['font_sha256'])
            self.service.generator=generator
        return generator

    def prepare(self,request,*,format,name):
        from agentguard.core.memory import _export
        from .artifacts import safe_name
        self._ready();safe_name(name)
        if format not in MIMES or not name.endswith('.'+format):raise ValueError('Known report format and matching filename required.')
        spec=self._render_spec(request)
        goal=self.ledger.register(self.task_spec.goal,'user','task://'+self.context.task_id+'/accepted-goal');self._add(goal.source_id)
        parents=_frontier(self.ledger,(*self.base.sources,*(self.runtime.context_sources if self.runtime is not None else ())))
        source=self.ledger.register(canonical(dict(format=format,name=name,spec=spec)),'derived',
            'office://'+self.context.task_id+'/report-spec',parent_ids=parents);self._add(source.source_id)
        source_bundle=_export(self.ledger,source.source_id);input_bindings=self._current_inputs()
        if len(source_bundle['sources'])>1024 or len(encoded(source_bundle))>2*1024**2:
            raise ValueError('Report source recovery bundle exceeds the existing bounded DAG contract.')
        self.base.report(dict(phase='office_generate',format=format,name=name))
        result=self._generator().generate(self.context,format,spec,stop=self.base.stop)
        raw=result['content'];proof=result['receipt'];worker=proof['worker_receipt']
        if (type(raw) is not bytes or not 0<len(raw)<=10*1024**2 or result['mime']!=MIMES[format]
                or proof.get('kind')!='office-generation-v1' or proof.get('context')!=asdict(self.context)
                or proof.get('cleanup_confirmed') is not True or worker.get('spec_sha256')!=digest(spec)
                or worker.get('content_sha256')!=hashlib.sha256(raw).hexdigest() or worker.get('format')!=format
                or worker.get('size')!=len(raw) or worker.get('mime')!=MIMES[format]):
            raise ValueError('Original generation byte/format/context receipt required.')
        with self.service.artifacts.storage.locked():self.service.artifacts._quota(self.context,len(raw))
        previews=[];preview_bytes={}
        for page in result['previews']:
            descriptor={key:page[key] for key in ('name','mime','page','sha256','size')}
            if (descriptor['mime']!='image/png' or type(descriptor['page']) is not int or not 1<=descriptor['page']<=100
                    or descriptor['name']!='preview-'+str(descriptor['page'])+'.png' or descriptor['name'] in preview_bytes
                    or len(previews)>=100 or type(page['content']) is not bytes
                    or descriptor['size']!=len(page['content']) or not 0<descriptor['size']<=4*1024**2
                    or hashlib.sha256(page['content']).hexdigest()!=descriptor['sha256']
                    or not page['content'].startswith(b'\x89PNG\r\n\x1a\n')):raise ValueError('Original bounded PNG preview required.')
            preview_bytes[descriptor['name']]=page['content'];previews.append(descriptor)
        if len(raw)+sum(map(len,preview_bytes.values()))>16*1024**2 or len(encoded(result['quality']))>8192:
            raise ValueError('Bounded original, previews and quality report required.')
        with self.storage.locked():
            rows=[self.storage.read(n) for n in self.storage.names('prepared-')]
            total=sum(r['size']+sum(p['size'] for p in r['previews']) for r in rows)
            if len(rows)>=40 or total+len(raw)+sum(map(len,preview_bytes.values()))>100*1024**2:raise ValueError('Conversation draft quota reached.')
            identifier='prepared-'+secrets.token_hex(12)
            row=dict(schema='office-output-v1',id=identifier,context=asdict(self.context),task_spec_sha256=digest(self.task_spec.as_dict()),
                state='ready',name=name,format=format,mime=result['mime'].split(';',1)[0],size=len(raw),sha256=hashlib.sha256(raw).hexdigest(),
                spec_sha256=digest(spec),generation_sha256=digest(proof),previews=previews,quality=result['quality'],
                source_ref=source.source_id,parent_ids=list(self.task_spec.artifact_ids),expires_at=int(time.time())+900)
            row.update(source_bundle=source_bundle,input_bindings=input_bindings)
            created=[]
            try:
                target=self.storage.directory/(identifier+'.bin');created.append(target);self._write(target,raw)
                for preview_name,data in preview_bytes.items():
                    target=self.storage.directory/(identifier+'-'+preview_name);created.append(target);self._write(target,data)
                self.storage.write(identifier+'.json',row)
            except Exception:
                # Only this newly allocated private draft; accepted originals and
                # prior/unknown publications are never removed on a failure.
                for target in reversed(created):
                    if target.exists():check_path(target).unlink()
                raise
        return self._view(row)

    @staticmethod
    def _write(path,raw):
        import os
        with pinned_file(path,create=True) as descriptor:
            offset=0
            while offset<len(raw):
                size=os.write(descriptor,raw[offset:])
                if size<=0:raise OSError('Office publication write made no progress.')
                offset+=size
            os.fsync(descriptor)

    def publish(self,identifier):
        from agentguard.tools.project_host import ensure_project_runtime
        from agentguard.core.authority import Grant,TaskContract
        from agentguard.core.api_capacity import capacity_scope
        self._ready();row,_=self._checked(identifier)
        if row['expires_at']<=time.time():raise ValueError('Document preparation expired; generate a fresh preview.')
        publication_source=self._publication_source(row)
        runtime=ensure_project_runtime(self.base,'.')
        if self._installed is None or runtime.executors.resolve(EXECUTOR_ID) is not self._installed:
            raise PermissionError('Original publication binding unavailable.')
        info=(self.root/'office_outputs').stat()
        value=dict(version=1,context=asdict(self.context),prepared_id=identifier,path='office_outputs/output-'+secrets.token_hex(12)+'.'+row['format'],
            name=row['name'],format=row['format'],sha256=row['sha256'],size=row['size'],spec_sha256=row['spec_sha256'],
            preview_sha256=digest(row['previews']),generation_sha256=row['generation_sha256'],
            directory_identity=[info.st_dev,info.st_ino],expires_at=row['expires_at'])
        arguments=dict(path=value['path'],publish_contract=canonical(value))
        resource=runtime.authority.objects.register_artifact(value['path'],identity=digest(value),owner='user')
        old=runtime.authority.contract
        runtime.authority.update_contract(TaskContract(old.task_id,old.agent_id,old.goal,old.purpose,old.version+1,
            (*old.grants,Grant('write',(resource.resource_id,),(old.purpose,),('user',),require_confirmation=True,max_uses=1))))
        context=runtime.mint_operation_context(sdk_call_id='artifact-publish-'+secrets.token_hex(12),agent_id=old.agent_id,
            origin='model_tool',parent_event_id=runtime.trace.head,source_ids=tuple(runtime.context_sources))
        self._active=dict(contract=value,row=row,source_ref=publication_source)
        try:
            self.base.report(dict(phase='tool_review'))
            with capacity_scope('provider-v1'):
                outcome=runtime.call_bound_operation('artifact.publish',arguments,context=context,executor_id=EXECUTOR_ID)
                if outcome['state']=='ask':
                    proposal=dict(tool='publish_document',request_id=outcome['request_id'],prepared_id=identifier,
                        name=row['name'],format=row['format'],size=row['size'],sha256=row['sha256'],
                        previews=copy.deepcopy(row['previews']),quality=copy.deepcopy(row['quality']),guard_reasons=list(outcome.get('reasons',[])))
                    proposal['digest']=digest(proposal)
                    if self.base.confirm(proposal) is not True:raise ChatStreamError('rejected')
                    self._ready();self._checked(identifier)
                    ticket=runtime.authority.approve(outcome['request_id'])
                    outcome=runtime.call_bound_operation('artifact.publish',arguments,context=context,executor_id=EXECUTOR_ID,
                        approval=dict(request_id=outcome['request_id'],ticket=ticket))
            if outcome['state']!='allow':
                if outcome['state']=='unknown' or outcome.get('fenced'):raise ChatStreamError('file_unknown')
                return dict(ok=False,state=outcome['state'],error='防护检查未允许保存这份产物。')
            runtime.effect_reconciler.require_resolved()
            row,_=self._checked(identifier,states=('publishing',));row['state']='published';self.storage.write(identifier+'.json',row)
            self.pending.unlink(missing_ok=True)
            return dict(ok=True,artifact=self.service.artifacts.metadata(self.context,row['artifact_id']),prepared_id=identifier)
        finally:self._active=None

    def _execute(self,frame):
        if self._active is None or frame.request.arguments()['publish_contract']!=canonical(self._active['contract']):
            raise PermissionError('Original active document publication required.')
        value=self._active['contract'];row,raw=self._checked(value['prepared_id'])
        if (any(row[key]!=value[key] for key in ('name','format','sha256','size','spec_sha256','generation_sha256','expires_at'))
                or digest(row['previews'])!=value['preview_sha256']):raise PermissionError('Prepared metadata differs from the exact confirmed contract.')
        with self.service.artifacts.storage.locked():self.service.artifacts._quota(self.context,len(raw))
        self._write(self.pending,encoded(dict(prepared_id=row['id'],request_id=frame.request.request_id,context=asdict(self.context))))
        row['state']='publishing';self.storage.write(row['id']+'.json',row)
        self._write(check_path(self.root/value['path']),raw)
        ref=self.service.artifacts.ingest(self.context,BytesIO(raw),name=row['name'],mime=row['mime'],
            source_refs=(self._active['source_ref'],),parent_ids=tuple(row['parent_ids']))
        row.update(artifact_id=ref.id,publication_path=value['path'],publication_source_ref=self._active['source_ref']);self.storage.write(row['id']+'.json',row)
        return dict(isError=False,content=[dict(type='text',text='Published exact document bytes.')],
            structuredContent=dict(body=canonical(dict(prepared_id=row['id'],artifact_id=ref.id,sha256=row['sha256'],size=row['size'])),
                state='completed',prepared_id=row['id'],artifact_id=ref.id,sha256=row['sha256'],size=row['size']))

    def _observe(self,frame,result):
        value=self._active['contract'];row,raw=self._checked(value['prepared_id'],states=('publishing',))
        metadata=self.service.artifacts.metadata(self.context,row['artifact_id'])
        with self.service.artifacts.open_read(self.context,row['artifact_id']) as original:actual=original.read()
        if (actual!=raw or metadata['sha256']!=row['sha256'] or metadata['size']!=row['size'] or metadata['task_id']!=self.context.task_id
                or metadata['name']!=row['name'] or metadata['mime']!=row['mime'] or tuple(metadata['source_refs'])!=(row['publication_source_ref'],)
                or tuple(metadata['parent_ids'])!=tuple(row['parent_ids'])):raise ValueError('Independent catalog observation differs from the prepared original.')
        observation=observe_artifact(self.root,value['path']);observation.pop('body')
        return dict(observation,request_id=frame.request.request_id,prepared_id=row['id'])

    def verify(self,identifier):
        self._ready()
        metadata=self.service.artifacts.metadata(self.context,identifier)
        if metadata['task_id']!=self.context.task_id:raise PermissionError('Output belongs to another task or is an intake original.')
        with self.storage.locked():
            rows=[self.storage.read(n) for n in self.storage.names('prepared-')]
            matches=[r for r in rows if r.get('artifact_id')==identifier and r.get('context')==asdict(self.context)]
        if len(matches)!=1:raise ValueError('Original published preparation required.')
        row,raw=self._checked(matches[0]['id'],states=('published',))
        with self.service.artifacts.open_read(self.context,identifier) as original:actual=original.read()
        observed=observe_artifact(self.root,row['publication_path'])
        if (actual!=raw or observed['body']!=raw or metadata['sha256']!=row['sha256']
                or metadata['size']!=row['size'] or metadata['name']!=row['name'] or metadata['mime']!=row['mime']
                or tuple(metadata['source_refs'])!=(row.get('publication_source_ref',row['source_ref']),) or tuple(metadata['parent_ids'])!=tuple(row['parent_ids'])):
            raise ValueError('Published original no longer matches its independently observed preparation.')
        checks=copy.deepcopy(row['quality']['checks'])
        checks.append(dict(name='fresh_published_byte_observation',passed=True,details='Catalog and conversation file equal the approved original.'))
        return dict(ok=True,artifact_id=identifier,format=row['format'],sha256=row['sha256'],size=row['size'],
            checks=checks,warnings=copy.deepcopy(row['quality']['warnings']),visual_verified=False,previews=copy.deepcopy(row['previews']))


def inspect_publication(manager,context,task_spec,marker,*,finalize=False,expected=None,allow_finalized=False):
    """Observe an existing publication only. Never render, ingest or dispatch."""
    from judge_ui.chat_office import office_service
    from agentguard.core.artifact_outputs import validate_arguments,bound_output_root
    from agentguard.core.memory import _restore
    from agentguard.core.provenance import SourceLedger
    from agentguard.core.reconciliation import _fingerprints
    value=validate_arguments(json.loads(marker['request']['arguments_json']))
    if value['context']!=asdict(context):raise PermissionError('Publication belongs to a different task.')
    workspace=manager._workspace(context.session_id)
    if bound_output_root(marker['artifact_binding'])!=workspace.root:raise PermissionError('Original conversation output root differs.')
    service=office_service(manager)
    _,raw=service.output(context.session_id,value['prepared_id'])  # Original bytes and every preview.
    store=PrivateStore(workspace.control/'office-output-preparations',max_bytes=4*1024**2)
    row=store.read(value['prepared_id']+'.json')
    if (row.get('context')!=asdict(context) or row.get('task_spec_sha256')!=digest(task_spec.as_dict())
            or row.get('state') not in {'publishing','published'} or row.get('publication_path')!=value['path']
            or any(row.get(k)!=value[k] for k in ('name','format','sha256','size','spec_sha256','generation_sha256','expires_at'))
            or digest(row['previews'])!=value['preview_sha256']):raise ValueError('Prepared publication differs from original confirmation.')
    inputs=[]
    for identifier in task_spec.artifact_ids:
        inputs.append(service.artifacts.metadata(context,identifier))
        with service.artifacts.open_read(context,identifier):pass
    if row.get('input_bindings')!=inputs:raise ValueError('Accepted input bindings changed.')
    bundle=row.get('source_bundle');ledger=SourceLedger();source=_restore(ledger,bundle,{})
    original=json.loads(source.text)
    if (source.kind!='derived' or source.uri!='office://'+context.task_id+'/report-spec'
            or original.get('format')!=value['format'] or original.get('name')!=value['name']
            or digest(original.get('spec'))!=value['spec_sha256']
            or not set(_fingerprints(bundle)).issubset(_fingerprints(marker['history_source_bundle']))):
        raise ValueError('Original report source responsibility is not present in the pending effect.')
    metadata=service.artifacts.metadata(context,row['artifact_id'])
    with service.artifacts.open_read(context,row['artifact_id']) as stream:catalog=stream.read()
    if (catalog!=raw or metadata['task_id']!=context.task_id or metadata['sha256']!=value['sha256']
            or metadata['size']!=value['size'] or metadata['name']!=value['name'] or metadata['mime']!=row['mime']
            or metadata['source_refs']!=[row['publication_source_ref']] or metadata['parent_ids']!=row['parent_ids']):
        raise ValueError('Actual original artifact catalog differs from the publication.')
    pending=workspace.control/'unresolved-office-publication.json'
    pending_value=dict(prepared_id=row['id'],request_id=marker['request']['request_id'],context=asdict(context))
    if pending.exists():
        if json.loads(_read_bytes(pending,4096))!=pending_value:raise ValueError('Original publication wrapper marker differs.')
    elif not (allow_finalized and row['state']=='published'):raise ValueError('Original publication wrapper marker is missing.')
    proof=dict(prepared_id=row['id'],artifact_id=row['artifact_id'],sha256=value['sha256'],size=value['size'],
        preparation_sha256=digest(row),catalog_sha256=digest(metadata),source_sha256=digest(bundle),pending_sha256=digest(pending_value))
    if expected is not None and proof!=expected:raise ValueError('Publication changed after the exact inspection.')
    if finalize:
        row['state']='published';store.write(row['id']+'.json',row);pending.unlink(missing_ok=allow_finalized)
    return proof
