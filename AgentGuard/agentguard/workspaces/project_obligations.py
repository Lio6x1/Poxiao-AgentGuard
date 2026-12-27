"""Host-private current provenance for one revocable project.

Per-operation stores/receipts remain intact. Publication is a second, explicit
durable boundary: an observed write without publication stays pending, never
becomes an untracked public file when a new chat host opens the project.
"""
from contextlib import contextmanager
import copy
import hashlib
import json
import os
import re
import secrets
from pathlib import Path

from agentguard.core.memory import _Snapshot,_read_trusted_head,_restore,FileResponsibilities
from agentguard.core.provenance import SourceLedger
from agentguard.core.reconciliation import EffectReconciler
from agentguard.agent.storage import digest
from .projects import check_path,pinned_directory,pinned_file,_read_bytes,_unique


class _Index(_Snapshot):
    STORE_NAME='project-obligations.json'
    def __init__(self,control,*,expected_head=None):super().__init__(control,self.STORE_NAME,expected_head=expected_head)

    def _encoded(self,value):
        # This is the separately bounded project catalog, not a trace payload.
        # Keep audit._freeze and its old structural/byte ceilings untouched.
        pending=[(value,0)];nodes=0
        while pending:
            item,depth=pending.pop();nodes+=1
            if nodes>262144 or depth>24:raise ValueError('项目责任索引结构超出上限。')
            if type(item) is dict:
                if any(type(k) is not str for k in item):raise ValueError('项目索引键必须为文本。')
                pending.extend((v,depth+1) for v in item.values())
                nodes+=len(item)
            elif type(item) in (list,tuple):pending.extend((v,depth+1) for v in item)
            elif item is not None and type(item) not in (str,int,bool):raise ValueError('项目索引包含非JSON值。')
        raw=json.dumps(value,ensure_ascii=False,sort_keys=True,separators=(',',':'),allow_nan=False).encode()
        if len(raw)>self.max_bytes:raise ValueError('项目责任索引超过8MiB。')
        return raw

    def _read(self):
        if (self.control.stat().st_dev,self.control.stat().st_ino)!=self._root_identity:raise ValueError('项目责任控制根已变化。')
        if not self.path.exists():
            if self.head!='0'*64:raise ValueError('项目责任索引丢失。')
            return {}
        raw=_read_bytes(self.path,self.max_bytes)
        if hashlib.sha256(raw).hexdigest()!=self.head:raise ValueError('项目责任索引与可信head不同。')
        value=json.loads(raw.decode(),object_pairs_hook=_unique,parse_constant=lambda _:(_ for _ in ()).throw(ValueError('Invalid index number.')))
        self._encoded(value)
        if type(value) is not dict or set(value)!={'version','rows'} or value['version']!=1 or type(value['rows']) is not dict or set(value['rows'])!={'state'}:
            raise ValueError('项目责任索引外层格式无效。')
        return value['rows']

    def _commit_locked(self,rows):
        self._read()
        if type(rows) is not dict or set(rows)!={'state'}:raise ValueError('项目索引只接受当前状态。')
        raw=self._encoded(dict(version=1,rows=rows));temporary=self.control/('.index-'+secrets.token_hex(12)+'.tmp')
        with pinned_directory(self.control,mutable=True) as parent:
            try:
                with pinned_file(temporary,create=True) as fd:
                    offset=0
                    while offset<len(raw):
                        count=os.write(fd,raw[offset:])
                        if count<=0:raise OSError('Project index write made no progress.')
                        offset+=count
                    os.fsync(fd)
                self._read()
                if os.name=='nt':os.replace(temporary,self.path)
                else:
                    os.replace(temporary.name,self.path.name,src_dir_fd=parent,dst_dir_fd=parent);os.fsync(parent)
                self.head=hashlib.sha256(raw).hexdigest();self.rows=rows
            finally:
                if temporary.exists():check_path(temporary).unlink()


class ProjectObligations:
    def __init__(self,workspace):
        self.workspace=workspace;self.seen={};self.cache={}
        workspace.prepare();self.control=workspace.control
        self.pending_path=self.control/'project-obligations.pending.json'

    def _open(self):return _Index(self.control,expected_head=_read_trusted_head(self.control,_Index.STORE_NAME))

    def _operations(self):
        self.workspace.validate();result={};total=0
        for folder in self.control.iterdir():
            if not re.fullmatch('file-[0-9a-f]{24}',folder.name):continue
            check_path(folder)
            if not folder.is_dir():raise ValueError('责任控制目录不是目录。')
            path=folder/FileResponsibilities.STORE_NAME
            if not path.exists():
                if (folder/(FileResponsibilities.STORE_NAME+'.trusted-head')).exists():raise ValueError('旧责任原件丢失。')
                continue
            total+=check_path(path).stat().st_size
            if total>16*1024*1024 or len(result)>=128:raise ValueError('历史责任核查超过上限，不能静默丢弃。')
            store=FileResponsibilities.open_private(folder,SourceLedger())
            receipts=EffectReconciler(folder,self.workspace.root).require_resolved()
            result[folder.name]=dict(store=store,receipts=receipts,head=store.head)
        return result

    def _proof(self,operation,*,request_id=None,inode=None,sha256=None):
        folder=self.control/operation
        reconciler=EffectReconciler(folder,self.workspace.root)
        candidates=[]
        for receipt in reconciler.require_resolved():
            if receipt['state']!='completed' or receipt['past_result']!='completed':continue
            marker_path,marker,_=reconciler._marker(receipt['marker_name'],pending=False)
            request=marker['request'];tool=request['tool'];args=json.loads(request['arguments_json'])
            if request_id is not None and request['request_id']!=request_id:continue
            if tool not in {'fs.write','fs.patch','project.patch','fs.delete','fs.import','project.path_action'}:continue
            if inode is not None:
                obligation=receipt.get('responsibility')
                if obligation is None or obligation['inode']!=inode:continue
                events,unknown=reconciler._bound_trace(marker,receipt['trace_name'],receipt['trace_head'],allow_suffix=True)
                observed=[e.get('observation') for e in events if e['type']=='file_observation' and e.get('request_id')==request['request_id']]
                if tool=='project.path_action':
                    observed=[dict(inode=item['identity'],sha256=item['sha256']) for e in events
                        if e['type']=='path_observation' and e.get('request_id')==request['request_id']
                        for item in e.get('observation',{}).get('after',[]) if item['kind']=='file']
                if unknown or len(observed)!=1 or observed[0].get('sha256')!=sha256 or observed[0].get('inode')!=inode:continue
            raw=reconciler._read_private(receipt['receipt_name'])
            candidates.append(dict(operation=operation,request_id=request['request_id'],receipt_name=receipt['receipt_name'],
                receipt_sha256=hashlib.sha256(raw).hexdigest(),trace_name=receipt['trace_name'],trace_head=receipt['trace_head']))
        if not candidates:raise ValueError('文件责任没有可证明的已完成宿主收据。')
        if request_id is not None and len(candidates)!=1:raise ValueError('责任发布收据不唯一。')
        return candidates[-1]  # All candidates bind the same exact inode/SHA, never choose by time.

    def _validate_state(self,state):
        if (type(state) is not dict or set(state)!={'schema','project_id','root_identity','generation','paths','operation_heads','pending'}
                or state['schema']!='project-obligations-v1' or state['project_id']!=self.workspace.id
                or state['root_identity']!=list(self.workspace._identity) or type(state['generation']) is not int or state['generation']<0
                or type(state['paths']) is not dict or len(state['paths'])>128
                or type(state['operation_heads']) is not dict or len(state['operation_heads'])>128):raise ValueError('项目责任索引无效。')
        for relative,row in state['paths'].items():
            from .files import relative_parts,path_allowed
            if not path_allowed(relative_parts(relative)):raise ValueError('责任索引路径越界。')
            if (type(row) is not dict or not {'identity','sha256','size','bundle','bundle_sha256','proof'}<=set(row)
                    or set(row)-{'identity','sha256','size','bundle','bundle_sha256','proof','kind'}
                    or row['bundle_sha256']!=digest(row['bundle']) or type(row['size']) is not int or not 0<=row['size']<=1024*1024
                    or row.get('kind','absent' if row['identity'] is None else 'file') not in {'absent','file','directory'}):raise ValueError('项目责任对象绑定无效。')
            kind=row.get('kind','absent' if row['identity'] is None else 'file')
            if kind=='absent' and (row['identity'] is not None or row['sha256'] is not None or row['size']!=0):raise ValueError('缺席路径责任无效。')
            if kind=='directory' and (row['identity'] is None or row['sha256'] is not None or row['size']!=0):raise ValueError('目录责任无效。')
            if row['identity'] is not None and (type(row['identity']) is not list or len(row['identity'])!=2
                    or any(type(v) is not int or v<0 for v in row['identity'])
                    or kind=='file' and (type(row['sha256']) is not str or re.fullmatch('[0-9a-f]{64}',row['sha256']) is None)):raise ValueError('项目责任inode/SHA无效。')
            proof=row['proof']
            if (type(proof) is not dict or set(proof)!={'operation','request_id','receipt_name','receipt_sha256','trace_name','trace_head'}
                    or type(proof['operation']) is not str or re.fullmatch('file-[0-9a-f]{24}',proof['operation']) is None
                    or type(proof['request_id']) is not str or re.fullmatch('[a-zA-Z0-9_.:-]{1,128}',proof['request_id']) is None
                    or type(proof['receipt_name']) is not str or re.fullmatch('effect-receipt-[0-9a-f]{32}\\.json',proof['receipt_name']) is None
                    or type(proof['trace_name']) is not str or re.fullmatch('trace-[0-9a-f]{32}\\.jsonl',proof['trace_name']) is None
                    or any(type(proof[k]) is not str or re.fullmatch('[0-9a-f]{64}',proof[k]) is None for k in ('receipt_sha256','trace_head'))):
                raise ValueError('责任证明必须留在项目宿主控制目录。')
        for name,head in state['operation_heads'].items():
            if re.fullmatch('file-[0-9a-f]{24}',name) is None or type(head) is not str or re.fullmatch('[0-9a-f]{64}',head) is None:
                raise ValueError('项目责任水位无效。')
        return state

    def _migrate(self,operations):
        state=dict(schema='project-obligations-v1',project_id=self.workspace.id,root_identity=list(self.workspace._identity),generation=0,paths={},
            operation_heads={name:value['head'] for name,value in operations.items()},pending=None)
        for name,operation in operations.items():
            for inode,row in operation['store']._read().items():
                identity=[int(part) for part in inode.split(':')]
                proof=self._proof(name,inode=identity,sha256=row['sha256'])
                for locator in row['paths']:
                    path=Path(locator)
                    if not path.is_relative_to(self.workspace.root):raise ValueError('旧责任不是当前项目的对象。')
                    relative=path.relative_to(self.workspace.root).as_posix()
                    previous=state['paths'].get(relative)
                    if previous is not None and (previous['identity']!=identity or previous['sha256']!=row['sha256']):
                        raise ValueError('旧责任存在无法证明顺序的多代原件，需显式对账。')
                    bundle=copy.deepcopy(row['bundle'])
                    original_root=next(s for s in bundle['sources'] if s['source_id']==bundle['root'])
                    size=(json.loads(original_root['text'])['size'] if row.get('content_form')=='project-source-byte-receipt'
                        else len(original_root['text'].encode()))
                    if previous is not None and previous['bundle_sha256']!=digest(bundle):
                        ledger=SourceLedger();left=_restore(ledger,previous['bundle'],{});right=_restore(ledger,bundle,{})
                        from agentguard.core.memory import _export
                        joined=ledger.derive('Conservative responsibility merge for the same exact observed original.',(left.source_id,right.source_id))
                        bundle=_export(ledger,joined.source_id)
                    # Size is checked against the independently observed bytes at resolution.
                    state['paths'][relative]=dict(identity=identity,sha256=row['sha256'],size=size,bundle=bundle,bundle_sha256=digest(bundle),proof=proof)
        return self._validate_state(state)

    @contextmanager
    def _transaction(self,*,allow_pending=False):
        self.workspace.validate();check_path(self.control)
        initial=self._open()
        with initial._mutation_lock():
            store=self._open();operations=self._operations();rows=store._read()
            if not rows:
                state=self._migrate(operations);store._commit_locked({'state':state});store._save_private_head_locked()
            elif set(rows)!={'state'}:raise ValueError('项目责任索引行不匹配。')
            else:state=self._validate_state(copy.deepcopy(rows['state']))
            pending=state['pending']
            if (pending is not None or self.pending_path.exists()) and not allow_pending:raise ValueError('项目有未完成的责任发布，不能重复执行。')
            for name,operation in operations.items():
                if state['operation_heads'].get(name)!=operation['head'] and not (allow_pending and pending and pending['operation']==name):
                    raise ValueError('发现未纳入项目索引的文件责任更新，需对账。')
            if set(state['operation_heads'])-set(operations):raise ValueError('旧责任控制目录丢失。')
            yield store,state

    def observe(self,resource):
        from agentguard.core.project_patches import observe_source
        path=check_path(Path(resource.locator));relative=path.relative_to(self.workspace.root).as_posix()
        self.workspace._path(relative,write=not path.exists(),maximum=1024*1024)
        with pinned_directory(path.parent):
            try:info=path.lstat()
            except FileNotFoundError:return dict(kind='absent',identity=None,sha256=None,size=0)
            if path.is_dir():
                with pinned_directory(path) as fd:
                    info=os.fstat(fd)
                    return dict(kind='directory',identity=[info.st_dev,info.st_ino],sha256=None,size=0)
        actual=observe_source(self.workspace.root,resource)
        return dict(kind='file',identity=actual['inode'],sha256=actual['sha256'],size=actual['size'])

    @staticmethod
    def _match(row,actual):
        if row is not None and any(row[k]!=actual[k] for k in ('identity','sha256','size')):raise ValueError('项目责任原件已变化，不能降为未跟踪文件。')
        if row is not None and row.get('kind','absent' if row['identity'] is None else 'file')!=actual['kind']:raise ValueError('项目责任对象类型已变化。')

    def resolve(self,resource,ledger):
        relative=Path(resource.locator).relative_to(self.workspace.root).as_posix()
        with self._transaction() as (store,state):
            self.seen[resource.locator]=state['generation'];row=state['paths'].get(relative)
            if row is None:return None
            self._match(row,self.observe(resource));proof=row['proof']
            verified=self._proof(proof['operation'],request_id=proof['request_id'])
            if verified!=proof:raise ValueError('旧责任封存收据被替换。')
            return _restore(ledger,row['bundle'],self.cache)

    def _reserve_publication(self,store,state,source_ids,*,copies):
        wanted=set();ancestors=list(source_ids)
        while ancestors:
            sid=ancestors.pop()
            if sid in wanted:continue
            wanted.add(sid)
            if len(wanted)>1024:raise ValueError('待发布责任父链超过上限，未开始写入。')
            ancestors.extend(self.ledger.get(sid).parent_ids)
        ancestry=json.dumps([self.ledger.get(sid).as_dict() for sid in sorted(wanted)],ensure_ascii=False,separators=(',',':')).encode()
        current_bytes=len(store._encoded(dict(version=1,rows={'state':state})))
        if current_bytes+copies*(2*len(ancestry)+128*1024)>store.max_bytes:raise ValueError('项目责任发布容量不足，未开始写入。')

    def begin(self,frame):
        if frame.request.tool not in {'fs.write','fs.patch','fs.delete','fs.import','project.patch'}:raise ValueError('不是文件效果。')
        resource=frame.resource;relative=Path(resource.locator).relative_to(self.workspace.root).as_posix()
        with self._transaction() as (store,state):
            if self.seen.get(resource.locator)!=state['generation']:raise ValueError('项目责任代际已变化，请重新审查。')
            if relative not in state['paths'] and len(state['paths'])>=128:raise ValueError('项目责任索引容量已满，未开始写入。')
            self._reserve_publication(store,state,frame.source_ids,copies=1)
            actual=self.observe(resource);self._match(state['paths'].get(relative),actual)
            pending=dict(operation=self.operation,request_id=frame.request.request_id,
                tool=frame.request.tool,path=relative,generation=state['generation'],before=actual)
            # Operation directory is supplied by the bound host, never by frame JSON.
            if not re.fullmatch('file-[0-9a-f]{24}',pending['operation']):raise ValueError('无效的宿主运行身份。')
            state['pending']=pending
            store._encoded(dict(version=1,rows={'state':state}))
            with pinned_file(self.pending_path,create=True) as fd:
                raw=json.dumps(pending,sort_keys=True).encode();written=0
                while written<len(raw):
                    count=os.write(fd,raw[written:])
                    if count<=0:raise OSError('Responsibility pending write made no progress.')
                    written+=count
                os.fsync(fd)
            store._commit_locked({'state':state});store._save_private_head_locked()
            return copy.deepcopy(pending)

    def publish(self,runtime,outcome):
        if outcome.get('state')!='allow' or outcome.get('fenced'):raise ValueError('未确认效果不能发布责任。')
        with self._transaction(allow_pending=True) as (store,state):
            pending=state['pending']
            if not pending or pending['operation']!=self.operation or pending['request_id']!=outcome.get('request_id') or pending['generation']!=state['generation']:
                raise ValueError('责任发布不属于当前效果。')
            if json.loads(_read_bytes(self.pending_path,8192).decode('utf-8'))!=pending:raise ValueError('项目责任pending不匹配。')
            proof=self._proof(self.operation,request_id=outcome['request_id'])
            resource=runtime.authority.objects.resolve('file',pending['path']);actual=self.observe(resource)
            local=FileResponsibilities.open_private(runtime.control_root,runtime.authority.ledger)
            if actual['identity'] is None:
                if pending['tool']!='fs.delete':raise ValueError('写后原件消失。')
                from agentguard.core.memory import _export
                prior=state['paths'].get(pending['path']);parents=list(runtime.context_sources)
                if prior:parents.append(_restore(runtime.authority.ledger,prior['bundle'],{}).source_id)
                source=runtime.authority.ledger.derive('Confirmed deletion of '+pending['path'],tuple(dict.fromkeys(parents)))
                bundle=_export(runtime.authority.ledger,source.source_id)
            else:
                row=local._read().get(':'.join(map(str,actual['identity'])))
                if row is None or row['sha256']!=actual['sha256'] or resource.locator not in row['paths']:raise ValueError('独立原件与本地责任不同。')
                bundle=copy.deepcopy(row['bundle'])
            entry=dict(actual,bundle=bundle,bundle_sha256=digest(bundle),proof=proof)
            state['paths'][pending['path']]=entry
            if local.path.exists():state['operation_heads'][self.operation]=local.head
            state['generation']+=1;state['pending']=None
            self._validate_state(state);store._commit_locked({'state':state});store._save_private_head_locked()
            check_path(self.pending_path).unlink()
            self.seen[resource.locator]=state['generation']

    def reserve_paths(self,frame):
        from agentguard.core.project_paths import validate_path_arguments
        contract=validate_path_arguments(frame.request.arguments());objects=self.objects
        with self._transaction() as (store,state):
            targets={}
            for before in contract['before']:
                resource=objects.resolve('file',before['path']);relative=before['path']
                if self.seen.get(resource.locator)!=state['generation']:raise ValueError('路径责任代际已变化，请重新审查。')
                actual=self.observe(resource);expected=dict(kind='directory' if before['kind']=='empty-directory' else before['kind'],
                    identity=before['identity'],sha256=before['sha256'],size=before['size'])
                if actual!=expected:raise ValueError('路径原件在责任预留前变化。')
                self._match(state['paths'].get(relative),actual);targets[relative]=actual
            if len(set(state['paths'])|set(targets))>128:raise ValueError('路径责任索引容量不足，未开始执行。')
            self._reserve_publication(store,state,frame.source_ids,copies=len(targets))
            pending=dict(operation=self.operation,request_id=frame.request.request_id,tool=frame.request.tool,
                generation=state['generation'],targets=targets)
            state['pending']=pending;store._encoded(dict(version=1,rows={'state':state}))
            with pinned_file(self.pending_path,create=True) as fd:
                raw=json.dumps(pending,sort_keys=True).encode();offset=0
                while offset<len(raw):
                    count=os.write(fd,raw[offset:])
                    if count<=0:raise OSError('Path responsibility pending made no progress.')
                    offset+=count
                os.fsync(fd)
            store._commit_locked({'state':state});store._save_private_head_locked()

    def publish_paths(self,runtime,outcome):
        from agentguard.core.project_paths import validate_completion
        from agentguard.core.memory import _export
        if outcome.get('state')!='allow' or outcome.get('fenced'):raise ValueError('路径效果未确认，不能发布。')
        with self._transaction(allow_pending=True) as (store,state):
            pending=state['pending']
            if (not pending or pending.get('tool')!='project.path_action' or pending['operation']!=self.operation
                    or pending['request_id']!=outcome.get('request_id') or pending['generation']!=state['generation']
                    or json.loads(_read_bytes(self.pending_path,8192).decode())!=pending):raise ValueError('路径责任发布与pending不匹配。')
            call=runtime._call_records[outcome['request_id']]
            actual=validate_completion(call.request.arguments(),root=self.workspace.root,result=outcome['result'],observation=outcome['observation'])
            proof=self._proof(self.operation,request_id=outcome['request_id'])
            local=FileResponsibilities.open_private(runtime.control_root,runtime.authority.ledger)
            for after in actual['after']:
                resource=runtime.authority.objects.resolve('file',after['path']);current=self.observe(resource)
                if current['identity']!=after['identity'] or current['sha256']!=after['sha256'] or current['size']!=after['size']:
                    raise ValueError('路径效果在发布前变化。')
                if current['kind']=='file':
                    row=local._read().get(':'.join(map(str,current['identity'])))
                    if row is None or row['sha256']!=current['sha256'] or resource.locator not in row['paths']:raise ValueError('路径文件缺少真实责任。')
                    bundle=copy.deepcopy(row['bundle'])
                else:
                    parents=tuple(dict.fromkeys(runtime.context_sources))
                    source=runtime.authority.ledger.derive(json.dumps(dict(kind='project-path-effect-receipt',path=after['path'],
                        observation=current,request_id=outcome['request_id']),ensure_ascii=False,sort_keys=True),parents)
                    bundle=_export(runtime.authority.ledger,source.source_id)
                state['paths'][after['path']]=dict(current,bundle=bundle,bundle_sha256=digest(bundle),proof=proof)
                self.seen[resource.locator]=state['generation']+1
            if local.path.exists():state['operation_heads'][self.operation]=local.head
            state['pending']=None;state['generation']+=1
            self._validate_state(state);store._commit_locked({'state':state});store._save_private_head_locked();check_path(self.pending_path).unlink()
