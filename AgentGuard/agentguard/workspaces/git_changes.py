"""Exact local commits with private preparation and durable partial facts.

Only trusted hosts use this helper. A model-facing commit needs the separately
installed authority binding and fresh human confirmation as well.
"""
from contextlib import ExitStack
import copy
import difflib
import hashlib
import os
from pathlib import Path
import re
import secrets
import time

from agentguard.agent.storage import PrivateStore,digest,encoded
from agentguard.tools.git import GitTools,OID
from .projects import check_path,pinned_file,pinned_directory,_read_bytes


def sha(raw):return hashlib.sha256(raw).hexdigest()


class GitCommitStore:
    def __init__(self,project,*,stop=None):
        project.prepare()
        self.project=project;self.stop=stop;self.running=None;self.dispatch_guard=None
        self.tools=GitTools(project,stop=stop,fence_check=self._fence)
        self.store=self.tools.state
        self.marker=project.control/'unresolved-project-git.json'
        self.base=check_path(self.store.directory/'proposals');self.base.mkdir(exist_ok=True)

    def _fence(self):
        if self.running is None:
            return self.project.require_resolved() if self.dispatch_guard is None else self.dispatch_guard()
        self.project.validate()
        expected=dict(proposal_id=self.running[0],digest=self.running[1])
        import json
        if json.loads(_read_bytes(self.marker,2048))!=expected:raise ValueError('Git执行围栏与当前精确提案不同。')
        from .files import PROJECT_PENDING_FILES
        for name in PROJECT_PENDING_FILES:
            if name==self.marker.name:continue
            if (self.project.control/name).exists():raise ValueError('存在其它未确认的项目效果。')
        if self.dispatch_guard is not None:self.dispatch_guard()
        else:
            from .files import require_resolved_effects
            require_resolved_effects(self.project.control,self.project.root)

    @staticmethod
    def _write(path,raw):
        path=check_path(path);temporary=path.parent/('.git-'+secrets.token_hex(12)+'.tmp')
        with pinned_directory(path.parent,mutable=True):
            try:
                with pinned_file(temporary,create=True) as fd:
                    offset=0
                    while offset<len(raw):
                        count=os.write(fd,raw[offset:offset+65536])
                        if count<=0:raise OSError('Git private write made no progress.')
                        offset+=count
                    os.fsync(fd)
                check_path(path);os.replace(temporary,path)
            finally:
                if temporary.exists():check_path(temporary).unlink()

    def _head(self):
        ref=self.tools._run(['symbolic-ref','--quiet','HEAD']).strip().decode('utf-8')
        if not ref.startswith('refs/heads/') or len(ref)>1024 or any(c in ref for c in '\r\n\x00 '):raise ValueError('请先切换到普通本地分支。')
        self.tools._run(['check-ref-format',ref])
        oid=self.tools._run(['rev-parse','--verify','HEAD']).strip().decode('ascii')
        if OID.fullmatch(oid) is None:raise ValueError('需要已有SHA1提交的本地分支。')
        return ref,oid

    def _index(self):
        path=self.project.root/'.git/index';raw=_read_bytes(path,2*1024*1024);info=check_path(path).stat()
        return raw,dict(identity=[info.st_dev,info.st_ino],sha256=sha(raw))

    def _file(self,path):
        candidate=check_path(self.project.root/path)
        if not candidate.exists():return dict(path=path,identity=None,sha256=None,size=0)
        before=self.project.source_path(path).stat();raw=self.project.read_source(path);after=self.project.source_path(path).stat()
        if (before.st_dev,before.st_ino)!=(after.st_dev,after.st_ino):raise ValueError('提交文件在读取期间被替换。')
        return dict(path=path,identity=[after.st_dev,after.st_ino],sha256=sha(raw),size=len(raw))

    def _mode(self,path):
        raw=self.tools._run(['ls-files','--stage','-z','--',path]);rows=[v for v in raw.split(b'\0') if v]
        if not rows:return '100644',False
        if len(rows)!=1:raise ValueError('提交文件存在未解决的合并冲突。')
        metadata,name=rows[0].split(b'\t',1);mode,oid,stage=metadata.split(b' ')
        if stage!=b'0' or mode not in (b'100644',b'100755') or name.decode('utf-8')!=path:raise ValueError('仅支持普通文本文件的明确提交。')
        return mode.decode(),True

    def _build(self,folder,files,identity,message,head_oid,*,private_objects):
        index=folder/'active-index';self._write(index,_read_bytes(folder/'base-index',2*1024*1024))
        options=dict(private_index=index,private_objects=private_objects)
        self.tools._run(['read-tree',head_oid],**options)
        for row in files:
            if row['identity'] is None:self.tools._run(['update-index','--force-remove','--',row['path']],**options);continue
            source=folder/'files'/row['path'];raw=_read_bytes(source,1024*1024)
            if sha(raw)!=row['sha256'] or len(raw)!=row['size']:raise ValueError('提交快照已变化。')
            oid=self.tools._run(['hash-object','-w','--no-filters','--',str(source)],**options).strip().decode('ascii')
            if OID.fullmatch(oid) is None:raise ValueError('缺少实际Git blob标识。')
            self.tools._run(['update-index','--add','--cacheinfo',row['mode']+','+oid+','+row['path']],**options)
        tree=self.tools._run(['write-tree'],**options).strip().decode('ascii')
        commit=self.tools._run(['commit-tree',tree,'-p',head_oid],input_bytes=message.encode('utf-8'),identity=identity,**options).strip().decode('ascii')
        if OID.fullmatch(tree) is None or OID.fullmatch(commit) is None:raise ValueError('Git目标tree或commit不完整。')
        return tree,commit

    def _verify_selected_objects(self,p,folder,*,private_objects=None):
        """Check only selected blobs and their ancestor trees, not all history.

        A Git object's filename is not evidence of its contents. Do not use a
        whole-repository fsck here: it would read unrelated excluded payloads.
        """
        trees={}
        def object_id(kind,raw):return hashlib.sha1(kind+b' '+str(len(raw)).encode()+b'\x00'+raw).hexdigest()
        def entries(oid):
            if oid in trees:return trees[oid]
            if len(trees)>=100:raise ValueError('提交对象核查超过100个祖先树。')
            raw=self.tools._run(['cat-file','tree',oid],private_objects=private_objects)
            if object_id(b'tree',raw)!=oid:raise ValueError('Git祖先树正文与标识不同。')
            result={};position=0
            while position<len(raw):
                space=raw.find(b' ',position);zero=raw.find(b'\x00',space+1)
                if space<position or zero<space or zero+21>len(raw):raise ValueError('Git树对象格式不完整。')
                mode=raw[position:space];name=raw[space+1:zero];child=raw[zero+1:zero+21].hex()
                if not name or name in result or b'/' in name or mode not in {b'40000',b'100644',b'100755',b'120000',b'160000'}:
                    raise ValueError('Git树对象包含不支持的条目。')
                result[name]=(mode,child);position=zero+21
            trees[oid]=result;return result
        for row in p['files']:
            parts=row['path'].split('/')
            if len(parts)>32:raise ValueError('提交文件最多32层路径。')
            oid=p['tree_oid'];missing=False;found=None
            for index,part in enumerate(parts):
                found=entries(oid).get(part.encode('utf-8'))
                if found is None:missing=True;break
                if index<len(parts)-1:
                    if found[0]!=b'40000':raise ValueError('提交祖先不是普通Git树。')
                    oid=found[1]
            if row['identity'] is None:
                if not missing:raise ValueError('已选择删除的路径仍在目标提交中。')
                continue
            expected=_read_bytes(folder/'files'/row['path'],1024*1024)
            blob=object_id(b'blob',expected)
            if missing or found!=(row['mode'].encode(),blob) or sha(expected)!=row['sha256']:raise ValueError('目标提交的所选文件与预览不同。')
            actual=self.tools._read_source_blob(blob,private_objects=private_objects)
            if actual!=expected or object_id(b'blob',actual)!=blob:raise ValueError('Git blob正文与批准的实际源文件不同。')

    def prepare_commit(self,paths,message,author):
        self.project.require_resolved()
        if not self.project.metadata()['allow_write']:raise PermissionError('项目只读，不能准备提交。')
        if (type(message) is not str or not message.strip() or '\x00' in message or len(message.encode())>4096
                or type(author) is not dict or set(author)!={'name','email'} or any(type(v) is not str or not v.strip() or len(v.encode())>200
                    or any(ord(c)<32 or c in '<>' for c in v) for v in author.values())
                or re.fullmatch(r'[^\s@<>]+@[^\s@<>]+',author['email']) is None):raise ValueError('请明确填写提交说明、作者姓名和邮箱。')
        paths=self.tools._paths(paths)
        if len(paths)>10:raise ValueError('一次最多明确提交10个文件。')
        if (self.project.root/'.git/index.lock').exists():raise ValueError('Git正在被其它进程使用，请完成后再预览。')
        if self.tools._run(['diff','--cached','--no-renames','--no-ext-diff','--no-textconv','--name-only','-z']) or self.tools._run(['ls-files','--unmerged','-z']):
            raise ValueError('存在已暂存内容或合并冲突；本入口不会重置或夹带这些内容。')
        head_ref,head_oid=self._head();index,index_ref=self._index();files=[];total=0
        for path in paths:
            row=self._file(path);mode,tracked=self._mode(path);row.update(mode=mode,tracked=tracked)
            if row['identity'] is None and not tracked:raise ValueError('没有这个可提交文件。')
            total+=row['size']
            if total>8*1024*1024:raise ValueError('提交输入合计最多8MiB。')
            files.append(row)
        identifier='commit-'+secrets.token_hex(12);folder=self.base/identifier;folder.mkdir();(folder/'files').mkdir();(folder/'objects').mkdir()
        self._write(folder/'base-index',index)
        options=dict(private_index=folder/'base-index',private_objects=folder/'objects')
        parent_tree=self.tools._run(['rev-parse',head_oid+'^{tree}']).strip().decode('ascii')
        if self.tools._run(['write-tree'],**options).strip().decode('ascii')!=parent_tree:
            raise ValueError('捕获的暂存区含有其他变更，请先自行处理后重新预览。')
        for row in files:
            if row['identity'] is None:continue
            target=folder/'files'/row['path'];target.parent.mkdir(parents=True,exist_ok=True)
            raw=self.project.read_source(row['path'])
            if sha(raw)!=row['sha256']:raise ValueError('提交输入在准备期间变化。')
            self._write(target,raw)
        created=int(time.time());identity=dict(author,date=str(created)+' +0000')
        tree,commit=self._build(folder,files,identity,message,head_oid,private_objects=folder/'objects')
        self._verify_selected_objects(dict(files=files,tree_oid=tree),folder,private_objects=folder/'objects')
        changed=self.tools._run(['diff-tree','--no-commit-id','--name-only','-r','-z','--no-renames',parent_tree,tree],**options)
        if not changed:raise ValueError('所选文件没有可提交的变更。')
        if not {p.decode('utf-8') for p in changed.split(b'\x00') if p}<=set(paths):raise ValueError('目标提交包含未批准文件，拒绝预览。')
        diff=self.tools._run(['diff','--no-ext-diff','--no-textconv','--no-renames','--no-color',parent_tree,tree,'--',*paths],**options).decode('utf-8')
        if len(diff.encode())>32768:raise ValueError('差异预览超过32KiB，请缩小本次提交范围。')
        proposal=dict(id=identifier,version=1,project_id=self.project.id,root_identity=list(self.project._identity),head_ref=head_ref,head_oid=head_oid,
            index=index_ref,files=files,message=message,author_sha256=digest(author),created=created,expires=created+900,
            tree_oid=tree,commit_oid=commit,diff=diff)
        proposal['digest']=digest(proposal)
        if self._head()!=(head_ref,head_oid) or self._index()[1]!=index_ref or any(self._file(r['path'])!={k:v for k,v in r.items() if k not in {'mode','tracked'}} for r in files):
            raise ValueError('准备期间原项目或Git状态发生变化，请重新预览。')
        self.store.write(identifier+'.json',dict(proposal=proposal,identity=identity,state='proposed',phase='prepared'))
        return copy.deepcopy(proposal)

    def _proposal(self,identifier):
        if type(identifier) is not str or re.fullmatch('commit-[0-9a-f]{24}',identifier) is None:raise ValueError('提交提案编号无效。')
        row=self.store.read(identifier+'.json');p=row['proposal']
        if (p['id']!=identifier or p['project_id']!=self.project.id or p['root_identity']!=list(self.project._identity)
                or p['digest']!=digest({k:v for k,v in p.items() if k!='digest'})
                or digest({k:v for k,v in row['identity'].items() if k!='date'})!=p['author_sha256']):raise ValueError('提交提案或作者已变化。')
        return row

    def _current(self,p):
        self.project.validate()
        if (time.time()>p['expires'] or self._head()!=(p['head_ref'],p['head_oid']) or self._index()[1]!=p['index']
                or any(self._file(r['path'])!={k:v for k,v in r.items() if k not in {'mode','tracked'}} for r in p['files'])):
            raise PermissionError('预览后分支、暂存区或文件已变化，请重新准备；不会覆盖人工修改。')

    def _replace_index(self,source,target):os.replace(source,target)

    def commit(self,identifier,*,approval,dispatch_guard=None):
        if dispatch_guard is not None and not callable(dispatch_guard):raise ValueError('需要可信宿主的执行检查器。')
        previous=self.dispatch_guard;self.dispatch_guard=dispatch_guard
        try:return self._commit(identifier,approval=approval,dispatch_guard=dispatch_guard)
        finally:self.dispatch_guard=previous

    def _commit(self,identifier,*,approval,dispatch_guard=None):
        with self.store.locked():
            row=self._proposal(identifier);p=row['proposal']
            if row['state']!='proposed':raise ValueError('这个提交提案已使用或需要对账，不能自动重放。')
            if approval!=p['digest']:raise PermissionError('需要与提交预览完全匹配的确认。')
            if dispatch_guard is None:self.project.require_resolved()
            else:dispatch_guard()
            self._current(p)
            folder=self.base/identifier;metadata=self.project.root/'.git';lock_path=metadata/'index.lock'
            # Create the standard exclusive lock before any original object/ref
            # changes. External Git writers must also respect this lock.
            with ExitStack() as pins:
                for path in (metadata/'config',metadata/'HEAD',metadata/'index'):pins.enter_context(pinned_file(path))
                lock_fd=pins.enter_context(pinned_file(lock_path,create=True));self._current(p)
                self._write(self.marker,encoded(dict(proposal_id=identifier,digest=p['digest'])))
                self.running=(identifier,p['digest']);self.dispatch_guard=dispatch_guard
                row.update(state='running',phase='dispatch_started');self.store.write(identifier+'.json',row)
                try:
                    tree,commit=self._build(folder,p['files'],row['identity'],p['message'],p['head_oid'],private_objects=None)
                    if (tree,commit)!=(p['tree_oid'],p['commit_oid']):raise ValueError('实际提交对象与预览不同。')
                    row['phase']='objects_written';self.store.write(identifier+'.json',row);self._current(p)
                    self._verify_selected_objects(p,folder)
                    index=_read_bytes(folder/'active-index',2*1024*1024);offset=0
                    while offset<len(index):
                        count=os.write(lock_fd,index[offset:offset+65536])
                        if count<=0:raise OSError('Git index lock write made no progress.')
                        offset+=count
                    os.fsync(lock_fd)
                    commands=f'start\nupdate {p["head_ref"]} {commit} {p["head_oid"]}\nprepare\ncommit\n'.encode('utf-8')
                    self.tools._run(['update-ref','--stdin'],input_bytes=commands)
                    row.update(phase='ref_updated',index_target_sha256=sha(index));self.store.write(identifier+'.json',row)
                except Exception as error:
                    row.update(state='unknown',error_type=type(error).__name__)
                    if hasattr(error,'git_diagnostics'):row['diagnostics']=error.git_diagnostics
                    self.store.write(identifier+'.json',row);self.running=None;self.dispatch_guard=None
                    raise RuntimeError('Git提交未完整确认，保留当前分支、索引锁和执行证据；请勿自动重跑。') from error
            try:
                self._replace_index(lock_path,metadata/'index');row['phase']='index_updated';self.store.write(identifier+'.json',row)
                self._fence()
                if (self._head()!=(p['head_ref'],p['commit_oid']) or sha(_read_bytes(metadata/'index',2*1024*1024))!=row['index_target_sha256']
                        or self.tools._run(['diff','--cached','--no-renames','--no-ext-diff','--no-textconv','--name-only','-z'])):raise ValueError('提交或索引独立观察不一致。')
                row.update(state='completed',receipt=dict(status='completed',proposal_id=identifier,digest=p['digest'],
                    head_ref=p['head_ref'],parent_oid=p['head_oid'],commit_oid=p['commit_oid'],tree_oid=p['tree_oid'],
                    index_sha256=row['index_target_sha256'],paths=[r['path'] for r in p['files']]))
                self.store.write(identifier+'.json',row)
                actual=self._observe(identifier)
                self.marker.unlink();return actual
            except Exception as error:
                row.update(state='unknown',error_type=type(error).__name__);self.store.write(identifier+'.json',row)
                raise RuntimeError('Git引用可能已更新，但索引或收尾尚未确认；保留UNKNOWN，不回滚分支。') from error
            finally:self.running=None;self.dispatch_guard=None

    def observe(self,identifier,*,dispatch_guard=None):
        with self.store.locked():
            previous=self.dispatch_guard;self.dispatch_guard=dispatch_guard
            try:return self._observe(identifier)
            finally:self.dispatch_guard=previous

    def _observe(self,identifier):
        row=self._proposal(identifier);p=row['proposal'];receipt=row.get('receipt')
        if row['state']!='completed' or row['phase']!='index_updated' or type(receipt) is not dict:
            raise ValueError('没有完整的提交收据。')
        if self.running is None and self.marker.exists():raise ValueError('Git提交仍需对账。')
        if (self._head()!=(p['head_ref'],p['commit_oid']) or sha(_read_bytes(self.project.root/'.git/index',2*1024*1024))!=receipt['index_sha256']):
            raise ValueError('当前分支或索引与提交收据不同。')
        body=self.tools._run(['cat-file','commit',p['commit_oid']])
        tree=self.tools._run(['cat-file','tree',p['tree_oid']])
        def object_id(kind,raw):return hashlib.sha1(kind+b' '+str(len(raw)).encode()+b'\x00'+raw).hexdigest()
        headers=body.split(b'\n\n',1)[0].splitlines()
        if (object_id(b'commit',body)!=p['commit_oid'] or object_id(b'tree',tree)!=p['tree_oid']
                or headers[:2]!=[b'tree '+p['tree_oid'].encode(),b'parent '+p['head_oid'].encode()]
                or receipt!=dict(status='completed',proposal_id=identifier,digest=p['digest'],head_ref=p['head_ref'],
                    parent_oid=p['head_oid'],commit_oid=p['commit_oid'],tree_oid=p['tree_oid'],index_sha256=row['index_target_sha256'],
                    paths=[r['path'] for r in p['files']])):raise ValueError('提交对象与预览或独立收据不同。')
        self._verify_selected_objects(p,self.base/identifier)
        return copy.deepcopy(receipt)
