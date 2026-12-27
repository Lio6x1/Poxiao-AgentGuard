"""Explicit binary recovery for fixed office jobs on existing owned Docker volumes.

The legacy runner keeps 1MiB UTF-8 admission. This host-selected subclass alone
admits office originals up to 10MiB; kernel memory, PID, network and volume
quotas, ownership inspection, leases and cleanup are inherited unchanged.
"""
from pathlib import Path
from dataclasses import asdict
import hashlib
import json
import os
import re
import secrets
import stat

from .storage import digest
from .storage import PrivateStore,encoded
from .contracts import TaskContext
from agentguard.workspaces.execution import WorkspaceRunner
from agentguard.workspaces.execution_storage import recover_archive
from agentguard.workspaces.projects import check_path,pinned_directory,_read_bytes
from agentguard.workspaces.files import relative_parts,path_allowed

OFFICE_PROFILE='office-binary-v1'
BUNDLE_BYTES=16*1024**2


class OfficeInputs:
    """Host-owned fixed JSON input; never a human project registration."""
    def __init__(self,root,control):
        self.root=check_path(Path(root).absolute());self.root.mkdir(parents=True,exist_ok=True)
        self.state=PrivateStore(control);self.control=self.state.directory
        info=self.root.stat();self._identity=(info.st_dev,info.st_ino)
        with self.state.locked():
            if self.state.path('input.json').exists():
                row=self.state.read('input.json')
            else:
                row=dict(id='project-'+secrets.token_hex(12),root=str(self.root),identity=list(self._identity))
                self.state.write('input.json',row)
        if (type(row) is not dict or set(row)!={'id','root','identity'} or row['root']!=str(self.root)
                or row['identity']!=list(self._identity) or type(row['id']) is not str
                or re.fullmatch('project-[0-9a-f]{24}',row['id']) is None):
            raise PermissionError('Original office input directory changed.')
        self.id=row['id'];self.validate()

    def validate(self):
        with pinned_directory(self.root) as descriptor:
            info=os.fstat(descriptor)
            row=self.state.read('input.json')
            if (info.st_dev,info.st_ino)!=self._identity or row!={'id':self.id,'root':str(self.root),'identity':list(self._identity)}:
                raise PermissionError('Office input identity changed.')
        return row

    def prepare(self):self.validate()

    def require_resolved(self):
        self.validate()
        if check_path(self.control/'unresolved-project-execution.json').exists():
            raise RuntimeError('Previous office worker execution remains unresolved.')

    def read_source(self,relative):
        if relative!='inputs/spec.json':raise PermissionError('Only the fixed office JSON input is supported.')
        self.validate();raw=_read_bytes(self.root/relative,1024**2);raw.decode('utf-8')
        if not raw or b'\0' in raw:raise ValueError('Bounded original JSON specification required.')
        self.validate();return raw


class OfficeRunner(WorkspaceRunner):
    @staticmethod
    def _scan(root,*,inputs=False,max_files=5000,max_bytes=64*1024**2):
        if inputs:return WorkspaceRunner._scan(root,inputs=True,max_files=max_files,max_bytes=max_bytes)
        root=check_path(root);pending=[root];files=[];entries=0;total=0
        while pending:
            folder=pending.pop()
            with pinned_directory(folder):
                for name in sorted(os.listdir(folder)):
                    entries+=1
                    if entries>15000:raise ValueError('Office copy traversal exceeds limits.')
                    path=check_path(folder/name);info=path.lstat();isdir=stat.S_ISDIR(info.st_mode)
                    relative=path.relative_to(root).as_posix()
                    if not path_allowed(relative_parts(relative),directory=isdir):raise PermissionError('Private office output path.')
                    if stat.S_ISLNK(info.st_mode) or getattr(info,'st_file_attributes',0)&0x400:
                        raise PermissionError('Office output links are unsupported.')
                    if isdir:pending.append(path);continue
                    if not stat.S_ISREG(info.st_mode) or info.st_nlink!=1:raise PermissionError('Ordinary single-link office output required.')
                    if len(files)>=max_files or info.st_size>10*1024**2:raise ValueError('Office file recovery exceeds limits.')
                    raw=_read_bytes(path,10*1024**2);total+=len(raw)
                    if total>max_bytes:raise ValueError('Office recovered bytes exceed limits.')
                    files.append(dict(path=relative,size=len(raw),sha256=hashlib.sha256(raw).hexdigest(),identity=[info.st_dev,info.st_ino]))
        return sorted(files,key=lambda r:r['path'])

    def prepare(self,ctx,spec):
        value=super().prepare(ctx,spec)
        value['admission_profile']=OFFICE_PROFILE
        value['approval_digest']=digest({k:v for k,v in value.items() if k!='approval_digest'})
        with self.state.locked():self.state.write(value['id']+'.json',value)
        return value

    def observe_prepared(self,value,*,check_project=True):
        if value.get('admission_profile')!=OFFICE_PROFILE:raise PermissionError('Original office recovery profile required.')
        return super().observe_prepared(value,check_project=check_project)

    def _recover_archive(self,raw,target,*,max_files,max_bytes,admission_profile='text-v1'):
        # The parent passes its generic profile. Office recovery stays bound
        # to the dedicated profile checked by observe_prepared.
        if admission_profile != 'text-v1':
            raise ValueError('Unexpected workspace profile for office recovery.')
        return recover_archive(raw,target,max_files=102 if max_files==100 else max_files,
            max_bytes=max_bytes,admission_profile='office-v1')

    def _read_collected(self,path):
        limit=10*1024**2 if Path(path).name=='output.bin' else 4*1024**2 if re.fullmatch(r'preview-[0-9]{1,3}\.png',Path(path).name) else 1024**2
        return _read_bytes(path,limit)

    def _collect(self,p,*,work_root=None,output_root=None):
        work_root=Path(work_root or p['work_dir']);output_root=Path(output_root or p['output_dir'])
        baseline=[{k:row[k] for k in ('path','size','sha256')} for row in p['manifest']]
        work=[{k:row[k] for k in ('path','size','sha256')} for row in self._scan(work_root)]
        if work!=baseline:raise ValueError('Fixed office worker modified an input or created an unexpected workspace file.')
        files=self._scan(output_root,max_files=102,max_bytes=BUNDLE_BYTES)
        for row in files:
            if row['path'] not in ('output.bin','quality.json') and re.fullmatch(r'preview-[0-9]{1,3}\.png',row['path']) is None:
                raise ValueError('Unexpected file from fixed office worker.')
        rows=[];base=Path(p['snapshot_dir']).parent
        for row in files:
            raw=self._read_collected(output_root/row['path'])
            if hashlib.sha256(raw).hexdigest()!=row['sha256']:raise PermissionError('Office result changed during collection.')
            target=base/'collected'/'outputs'/row['path'];target.parent.mkdir(parents=True,exist_ok=True)
            self._write_bytes(target,raw)
            rows.append(dict(path=row['path'],origin='outputs',change='created',sha256=row['sha256'],
                size=row['size'],artifact_path=str(target),base_sha256=None))
        return rows

    def observe(self,run_id):
        value=super().observe(run_id)
        row=self.state.read(run_id+'.json')
        if row['prepared'].get('admission_profile')!=OFFICE_PROFILE:raise PermissionError('Office execution profile changed.')
        return value


class OfficeGenerator:
    """Host-only fixed renderer on a private input project; no user code argv."""
    def __init__(self,directory,*,image_id,font_sha256=None,cli=None,capacity=None):
        from agentguard.workspaces.execution import IMAGE
        if type(image_id) is not str or IMAGE.fullmatch(image_id) is None:raise ValueError('Prepared immutable office image required.')
        if font_sha256 is not None and (type(font_sha256) is not str or re.fullmatch('[0-9a-f]{64}',font_sha256) is None):
            raise ValueError('Fixed office font digest required.')
        self.directory=PrivateStore(directory).directory;self.state=PrivateStore(self.directory/'generations')
        self.image_id=image_id;self.font_sha256=font_sha256
        self.inputs=check_path(self.directory/'render-inputs'/'inputs');self.inputs.mkdir(parents=True,exist_ok=True)
        self.project=OfficeInputs(self.inputs.parent,self.directory/'input-control')
        self.runner=OfficeRunner(self.project,self.directory/'runner-state',cli=cli,capacity=capacity)

    def _input(self,raw):
        from agentguard.workspaces.projects import pinned_file
        self.project.validate()
        path=self.inputs/'spec.json';temporary=self.inputs/('.spec-'+secrets.token_hex(12)+'.tmp')
        try:
            self.runner._write_bytes(temporary,raw)
            with pinned_directory(self.inputs,mutable=True):
                if path.exists():
                    with pinned_file(path):pass
                os.replace(temporary,path)
        finally:
            if temporary.exists():check_path(temporary).unlink()

    def generate(self,ctx,format,spec,*,stop=None):
        from .office_render import validate_spec,MIMES,SPEC_BYTES
        from agentguard.workspaces.execution import ExecutionSpec
        if not isinstance(ctx,TaskContext) or type(format) is not str or format not in MIMES:
            raise ValueError('Original task and fixed document format required.')
        validate_spec(spec);raw=encoded(spec)
        if len(raw)>SPEC_BYTES:raise ValueError('Office specification exceeds limits.')
        if stop is not None and stop.is_set():raise InterruptedError('Office generation cancelled before preparation.')
        with self.state.locked():
            self.project.require_resolved()
            if self.runner.marker.exists():raise RuntimeError('Previous office generation requires reconciliation.')
            if len(self.state.names('generation-'))>=4000:raise ValueError('Office generation receipt capacity reached.')
            identifier='generation-'+secrets.token_hex(12);self._input(raw)
            command=ExecutionSpec(self.image_id,('python3','-I','-B','-X','utf8',
                '/app/agentguard/agent/office_render_worker.py',format,'/workspace/inputs/spec.json',
                hashlib.sha256(raw).hexdigest(),'/outputs/output.bin'))
            prepared=self.runner.prepare(ctx,command)
            record=dict(id=identifier,context=asdict(ctx),format=format,spec_sha256=hashlib.sha256(raw).hexdigest(),
                image_id=self.image_id,font_sha256=self.font_sha256,prepared_id=prepared['id'],state='prepared',
                authorization='accepted-fixed-office-render; publication-requires-separate-confirmation')
            self.state.write(identifier+'.json',record)
            try:
                receipt=self.runner.run(prepared,approval=prepared['approval_digest'],stop=stop,emit=lambda _:None)
                record.update(run_id=receipt['run_id'],state='generated')
                result=self._verified(ctx,record,receipt)
                record.update(state='complete',content_sha256=hashlib.sha256(result['content']).hexdigest())
                self.state.write(identifier+'.json',record)
                return result
            except Exception as error:
                record.update(state='failed' if not self.runner.marker.exists() else 'unknown',error_type=type(error).__name__)
                self.state.write(identifier+'.json',record)
                raise

    def _verified(self,ctx,record,receipt):
        from .office_render import MIMES
        from agentguard.workspaces.projects import _unique
        if (receipt.get('context')!=asdict(ctx) or receipt.get('cleanup_confirmed') is not True
                or receipt.get('status')!='completed' or receipt.get('exit_code')!=0):
            raise ValueError('Office worker did not complete with confirmed cleanup.')
        stdout=receipt['stdout_ref'];stderr=receipt['stderr_ref']
        if stdout.get('truncated') or stderr.get('truncated') or stdout['size']>128*1024:
            raise ValueError('Office worker receipt is incomplete or oversized.')
        raw=_read_bytes(Path(stdout['path']),128*1024)
        reply=json.loads(raw.decode('utf-8'),object_pairs_hook=_unique,
            parse_constant=lambda _:(_ for _ in ()).throw(ValueError('Invalid worker number.')))
        keys={'ok','format','spec_sha256','content_sha256','size','mime','quality_sha256','previews','font_sha256'}
        if (type(reply) is not dict or set(reply)!=keys or reply['ok'] is not True
                or reply['format']!=record['format'] or reply['spec_sha256']!=record['spec_sha256']
                or reply['mime']!=MIMES[record['format']] or reply['font_sha256']!=self.font_sha256
                or type(reply['size']) is not int or not 0<reply['size']<=10*1024**2
                or type(reply['previews']) is not list or len(reply['previews'])>100):
            raise ValueError('Office worker differs from its original fixed input, font or format.')
        files={}
        for item in receipt['output_manifest']:
            if item['origin']!='outputs' or item['change']!='created' or item['path'] in files:raise ValueError('Unexpected office output origin.')
            files[item['path']]=_read_bytes(Path(item['artifact_path']),10*1024**2)
        previews=[];expected={'output.bin','quality.json'}
        for item in reply['previews']:
            if (type(item) is not dict or set(item)!={'name','mime','page','sha256','size'}
                    or type(item['page']) is not int or not 1<=item['page']<=100
                    or item['name']!='preview-'+str(item['page'])+'.png' or item['name'] in expected
                    or item['mime']!='image/png' or type(item['size']) is not int or not 0<item['size']<=4*1024**2):
                raise ValueError('Bounded original preview receipt required.')
            expected.add(item['name']);data=files.get(item['name'],b'')
            if len(data)!=item['size'] or hashlib.sha256(data).hexdigest()!=item['sha256'] or not data.startswith(b'\x89PNG\r\n\x1a\n'):
                raise ValueError('Actual preview differs from its original receipt.')
            previews.append(dict(item,content=data))
        if set(files)!=expected or sum(map(len,files.values()))>BUNDLE_BYTES:raise ValueError('Office output bundle differs from the fixed manifest.')
        content=files['output.bin'];quality_raw=files['quality.json']
        if (len(content)!=reply['size'] or hashlib.sha256(content).hexdigest()!=reply['content_sha256']
                or hashlib.sha256(quality_raw).hexdigest()!=reply['quality_sha256']):
            raise ValueError('Actual original or quality receipt changed.')
        quality=json.loads(quality_raw.decode('utf-8'),object_pairs_hook=_unique)
        if (type(quality) is not dict or set(quality)!={'checks','warnings','visual_verified','preview_refs'}
                or quality['visual_verified'] is not False or quality['preview_refs']!=reply['previews']
                or type(quality['checks']) is not list or not quality['checks']
                or any(type(c) is not dict or c.get('passed') is not True for c in quality['checks'])
                or type(quality['warnings']) is not list or any(type(w) is not str or len(w)>1024 for w in quality['warnings'])):
            raise ValueError('Office quality coverage is incomplete or inconsistent.')
        proof=dict(kind='office-generation-v1',context=asdict(ctx),generation_id=record['id'],
            image_id=self.image_id,command_receipt=receipt,worker_receipt=reply,cleanup_confirmed=True)
        return dict(content=content,mime=reply['mime'],quality=quality,previews=previews,receipt=proof)

