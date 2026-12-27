"""Publish observed device originals through the same live Guard, then transfer.

Model arguments select a guarded project read or an observed command candidate.
They never supply publication bytes, locators, source permissions or receipts.
"""
from dataclasses import asdict
import base64
import copy
import hashlib
from pathlib import Path
import re
import secrets
import time

from agentguard.agent.artifacts import safe_name
from agentguard.agent.office_render import MIMES
from agentguard.agent.storage import PrivateStore,digest,encoded
from agentguard.core.artifact_outputs import install,canonical,EXECUTOR_ID,observe_artifact,FORMATS
from agentguard.core.chat_stream import ChatStreamError
from agentguard.workspaces.projects import check_path,pinned_file,_read_bytes


def definitions(commands=False):
    def tool(name,description,properties):
        return dict(type='function',function=dict(name=name,description=description,
            parameters=dict(type='object',properties=properties,required=list(properties),additionalProperties=False)))
    result=[tool('prepare_remote_file','Read an authorized project text file through Guard and prepare its exact original snapshot for download. Does not transfer yet.',{'path':{'type':'string'}}),
        tool('publish_remote_download','After exact user and local consent, publish a prepared original through Guard and transfer it to this conversation. A failed transfer must not rerun the producer.',{'prepared_id':{'type':'string'}})]
    if commands:result.append(tool('prepare_remote_command_output','Prepare a retained original from a completed, independently observed command. Names must match that command output manifest. No arbitrary device paths.',
        dict(run_id={'type':'string'},origin={'type':'string','enum':['workspace','outputs']},path={'type':'string'})))
    return result


class DeviceDownloads:
    def __init__(self,base,context):
        from agentguard.agent.contracts import TaskContext
        if not isinstance(context,TaskContext) or base.task_context!=context:
            raise PermissionError('Original accepted device task context required.')
        self.base=base;self.context=context;self._active=None;self._installed=None
        parent=base.workspace.registry.state_root
        self.storage=PrivateStore(parent/'remote-download-preparations'/context.task_id,max_bytes=512*1024)
        output=PrivateStore(parent/'remote-download-originals'/context.task_id)
        self.root=output.directory;check_path(self.root/'office_outputs').mkdir(exist_ok=True)
        previous=base.configure_runtime
        def configure(runtime):
            previous(runtime);self._installed=install(runtime,executor=self._execute,observer=self._observe,output_root=self.root)
        base.configure_runtime=configure
        if base.runtime is not None:raise PermissionError('Device publication must bind before the first guarded operation.')

    def _ready(self):
        if self.base.stop.is_set():raise ChatStreamError('cancelled')
        self.base.workspace.require_resolved()
        if self.base.runtime is not None:self.base.runtime.effect_reconciler.require_resolved()

    def _checked(self,identifier,*,states=('ready',)):
        if type(identifier) is not str or re.fullmatch('prepared-[0-9a-f]{24}',identifier) is None:
            raise ValueError('Original prepared device download required.')
        try:row=self.storage.read(identifier+'.json')
        except FileNotFoundError:raise PermissionError('No original preparation in this device task.') from None
        if (row.get('context')!=asdict(self.context) or row.get('state') not in states or row.get('id')!=identifier
                or row.get('schema')!='device-download-v1'):
            raise PermissionError('Prepared device original is not active in this task.')
        raw=_read_bytes(check_path(self.storage.directory/(identifier+'.bin')),10*1024**2,private_state=True)
        if len(raw)!=row['size'] or hashlib.sha256(raw).hexdigest()!=row['sha256']:
            raise ValueError('Prepared original bytes changed.')
        return row,raw

    @staticmethod
    def _write(path,raw):
        import os
        with pinned_file(check_path(path),create=True,private_state=True) as fd:
            offset=0
            while offset<len(raw):
                count=os.write(fd,raw[offset:])
                if count<=0:raise OSError('Device original write made no progress.')
                offset+=count
            os.fsync(fd)

    def _prepare(self,name,raw,producer,*,source=None):
        from agentguard.core.memory import _export
        self._ready();safe_name(name)
        if type(raw) is not bytes or not 1<=len(raw)<=10*1024**2:raise ValueError('Device original is empty or exceeds 10MiB.')
        format=Path(name).suffix.lstrip('.').lower()
        if format not in FORMATS:raise ValueError('Unsupported original download format.')
        name=Path(name).stem+'.'+format
        ledger=self.base.ledger;runtime=self.base.runtime
        if runtime is None or self._installed is None:raise PermissionError('An actual guarded producer is required.')
        if source is not None:
            ledger.get(source)
            if source not in self.base.sources:self.base.sources.append(source)
            runtime.add_source(source)
        producer=copy.deepcopy(producer)
        spec=dict(kind='remote-download',name=name,sha256=hashlib.sha256(raw).hexdigest(),size=len(raw),producer=producer)
        parents=tuple(dict.fromkeys([*self.base.sources,*runtime.context_sources]))
        root=ledger.derive(canonical(spec),parents);self.base.sources.append(root.source_id);runtime.add_source(root.source_id)
        bundle=_export(ledger,root.source_id)
        if len(bundle['sources'])>1024 or len(encoded(bundle))>256*1024:
            raise ValueError('Original source graph exceeds the bounded transfer contract.')
        names=self.storage.names('prepared-')
        rows=[self.storage.read(n) for n in names]
        if len(rows)>=20 or sum(r['size'] for r in rows)+len(raw)>20*1024**2:
            raise ValueError('Original device task download quota reached.')
        identifier='prepared-'+secrets.token_hex(12)
        row=dict(schema='device-download-v1',id=identifier,context=asdict(self.context),state='ready',
            name=name,format=format,mime=MIMES[format],size=len(raw),sha256=spec['sha256'],producer=producer,
            source_bundle=bundle,spec_sha256=digest(spec),source_ref=root.source_id,
            expires_at=int(min(self.base.stop.deadline,time.time()+600)))
        self._write(self.storage.directory/(identifier+'.bin'),raw);self.storage.write(identifier+'.json',row)
        return dict(ok=True,prepared={k:row[k] for k in ('id','name','format','size','sha256','state')})

    def prepare_file(self,path):
        self._ready();content,checksum=self.base._read(path)
        raw=self.base.workspace.download(path)
        if hashlib.sha256(raw).hexdigest()!=checksum or raw.decode('utf-8-sig')!=content and raw.decode('utf-8')!=content:
            raise ValueError('Project original changed after its actual guarded read.')
        name=Path(path).name
        # Source-code snapshots remain text. A .txt suffix is explicit in both
        # confirmation surfaces and does not claim an unsupported binary type.
        if Path(name).suffix.lower().lstrip('.') not in {'txt','md','csv','json'}:name+='.txt'
        producer=dict(kind='guarded-project-read',receipt_sha256=digest(dict(tool='read_project_file',
            path=path,sha256=checksum,trace_head=self.base.runtime.trace.head)))
        return self._prepare(name,raw,producer)

    def prepare_command(self,run_id,origin,path):
        from agentguard.workspaces.command_outputs import CommandOutputs
        self._ready()
        outputs=CommandOutputs(self.base.workspace,self.base.command_runner)
        row,raw,source=outputs.admit_original(run_id,origin,path,self.context,self.base.ledger)
        receipt,_=outputs.proof(run_id,self.context)
        if receipt['context']!=asdict(self.context):raise PermissionError('Only the original current task producer can prepare a download.')
        if raw is None:raise ValueError('This command candidate has no retained original bytes.')
        return self._prepare(Path(path).name,raw,dict(kind='guarded-command-output',receipt_sha256=digest(receipt)),source=source)

    def publish(self,identifier,request):
        from agentguard.core.authority import TaskContract,Grant
        from agentguard.core.api_capacity import capacity_scope
        self._ready();row,raw=self._checked(identifier)
        if time.time()>=row['expires_at']:raise PermissionError('Original device preparation expired.')
        runtime=self.base.runtime
        if runtime is None or runtime.executors.resolve(EXECUTOR_ID) is not self._installed:
            raise PermissionError('Original live device publication binding required.')
        info=(self.root/'office_outputs').stat()
        contract=dict(version=1,context=asdict(self.context),prepared_id=identifier,
            path='office_outputs/output-'+secrets.token_hex(12)+'.'+row['format'],name=row['name'],format=row['format'],
            sha256=row['sha256'],size=row['size'],spec_sha256=row['spec_sha256'],preview_sha256=digest([]),
            generation_sha256=digest(row['producer']),directory_identity=[info.st_dev,info.st_ino],expires_at=row['expires_at'])
        arguments=dict(path=contract['path'],publish_contract=canonical(contract))
        resource=runtime.authority.objects.register_artifact(contract['path'],identity=digest(contract),owner='user')
        old=runtime.authority.contract
        runtime.authority.update_contract(TaskContract(old.task_id,old.agent_id,old.goal,old.purpose,old.version+1,
            (*old.grants,Grant('write',(resource.resource_id,),(old.purpose,),('user',),require_confirmation=True,max_uses=1))))
        context=runtime.mint_operation_context(sdk_call_id='remote-publish-'+secrets.token_hex(12),agent_id=old.agent_id,
            origin='model_tool',parent_event_id=runtime.trace.head,source_ids=tuple(runtime.context_sources))
        self._active=dict(row=row,raw=raw,contract=contract)
        try:
            with capacity_scope('provider-v1'):
                outcome=runtime.call_bound_operation('artifact.publish',arguments,context=context,executor_id=EXECUTOR_ID)
                if outcome['state']=='ask':
                    preview=dict(tool='publish_remote_download',request_id=outcome['request_id'],name=row['name'],
                        size=row['size'],sha256=row['sha256'],format=row['format'],source_refs=[row['source_ref']],
                        source_labels=list(self.base.ledger.get(row['source_ref']).labels),content_preview=raw[:2048].decode('utf-8',errors='replace') if row['format'] in {'md','txt','csv','json'} else None,
                        guard_reasons=list(outcome.get('reasons',[])))
                    preview['digest']=digest(preview)
                    if self.base.confirm(preview) is not True:raise ChatStreamError('rejected')
                    self._ready();self._checked(identifier)
                    ticket=runtime.authority.approve(outcome['request_id'])
                    outcome=runtime.call_bound_operation('artifact.publish',arguments,context=context,executor_id=EXECUTOR_ID,
                        approval=dict(request_id=outcome['request_id'],ticket=ticket))
            if outcome['state']!='allow':
                if outcome['state']=='unknown' or outcome.get('fenced'):raise ChatStreamError('file_unknown')
                row['state']='blocked';self.storage.write(identifier+'.json',row)
                return dict(ok=False,state=outcome['state'],error='原来源用途或接收范围未允许传送此文件。')
            runtime.effect_reconciler.require_resolved()
            observed=observe_artifact(self.root,contract['path']);actual=observed.pop('body')
            if actual!=raw:raise ValueError('Published device bytes differ from the approved original.')
            observation=dict(observed,request_id=outcome['request_id'],prepared_id=identifier)
            descriptor={k:copy.deepcopy(row[k]) for k in ('name','format','mime','size','sha256','source_bundle','producer')}
            descriptor.update(schema='remote-artifact-v1',publication=dict(contract=arguments,request_id=outcome['request_id'],state='allow',observation=observation))
            row['state']='transferring';self.storage.write(identifier+'.json',row)
            reply=request('artifact',dict(op='begin',descriptor=descriptor))
            if (type(reply) is not dict or set(reply)!={'transfer_id','offset','size'} or type(reply['transfer_id']) is not str
                    or re.fullmatch('transfer-[0-9a-f]{24}',reply['transfer_id']) is None or reply['offset']!=0 or reply['size']!=len(raw)):
                raise PermissionError('Original transfer acknowledgement changed.')
            transfer=reply['transfer_id']
            for offset in range(0,len(raw),256*1024):
                self._ready();data=raw[offset:offset+256*1024]
                reply=request('artifact',dict(op='chunk',transfer_id=transfer,offset=offset,data=base64.b64encode(data).decode('ascii')))
                if reply!=dict(transfer_id=transfer,offset=offset+len(data),size=len(raw)):
                    raise PermissionError('Original transfer byte acknowledgement changed.')
            self._ready();result=request('artifact',dict(op='finish',transfer_id=transfer))
            artifact=result.get('artifact') if type(result) is dict and set(result)=={'artifact'} else None
            if type(artifact) is not dict or artifact.get('sha256')!=row['sha256'] or artifact.get('size')!=row['size']:
                raise PermissionError('Complete server artifact acknowledgement required.')
            row.update(state='transferred',artifact=artifact);self.storage.write(identifier+'.json',row)
            return dict(ok=True,artifact=artifact)
        finally:self._active=None

    def _execute(self,frame):
        value=self._active
        if value is None or frame.request.arguments()['publish_contract']!=canonical(value['contract']):
            raise PermissionError('No original active device publication.')
        row,raw=self._checked(value['row']['id'])
        self._write(self.root/value['contract']['path'],raw)
        return dict(isError=False,content=[dict(type='text',text='Published exact device original.')],
            structuredContent=dict(body=canonical(dict(prepared_id=row['id'],sha256=row['sha256'],size=row['size'])),
                state='completed',prepared_id=row['id'],sha256=row['sha256'],size=row['size']))

    def _observe(self,frame,result):
        value=self._active;observed=observe_artifact(self.root,value['contract']['path']);raw=observed.pop('body')
        if raw!=value['raw']:raise ValueError('Independent device publication differs.')
        return dict(observed,request_id=frame.request.request_id,prepared_id=value['row']['id'])

    def call(self,name,arguments,request):
        if name=='prepare_remote_file':return self.prepare_file(arguments['path'])
        if name=='prepare_remote_command_output':return self.prepare_command(**arguments)
        if name=='publish_remote_download':return self.publish(arguments['prepared_id'],request)
        raise PermissionError('Unregistered remote download tool.')
