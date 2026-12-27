"""Durable, exact path proposals. No recursive operation or arbitrary writer tool.

Only independent actions with existing parents may share one proposal. Model
hosts install a guarded writer; this journal independently re-observes each item.
"""
import copy
from dataclasses import asdict,dataclass
import difflib
import hmac
import os
from pathlib import Path
import re
import secrets
import stat
import time

from agentguard.agent.storage import digest
from .changes import ChangeStore,_identity,_valid_identity,_hash,_bytes
from .files import relative_parts,path_allowed
from .projects import check_path,pinned_file

_STATIC=('schema','change_id','project_id','created','reverts','root_identity','actions','before','diffs')
_STATES={'proposed','applying','applied','blocked','cancelled','unknown'}


def capture_path(root,relative,*,root_identity):
    """Independent observation under a host-pinned root, never an access grant."""
    root=Path(root).absolute()
    def validate_root():
        if tuple(_identity(check_path(root).lstat()))!=tuple(root_identity) or not root.is_dir():raise PermissionError('路径观察根已变化。')
    validate_root();parts=relative_parts(relative)
    if not path_allowed(parts):raise PermissionError('该路径不可访问。')
    path=check_path(root.joinpath(*parts));current=root;parents=[]
    from .projects import pinned_directory
    for part in ['.',*parts[:-1]]:
        if part!='.':current=current/part
        with pinned_directory(current) as fd:
            validate_root();parents.append(dict(path=current.relative_to(root).as_posix(),identity=_identity(os.fstat(fd))))
    result=dict(path=relative,kind='absent',identity=None,sha256=None,body=None,parents=parents)
    with pinned_directory(path.parent):
        validate_root()
        try:info=check_path(path).lstat()
        except FileNotFoundError:return result
        if stat.S_ISDIR(info.st_mode):
            if not path_allowed(parts,directory=True):raise PermissionError('不能操作排除目录。')
            with pinned_directory(path) as fd:
                if next(path.iterdir(),None) is not None:raise ValueError('目录动作只接受空目录；不隐式操作整个目录树。')
                result.update(kind='empty-directory',identity=_identity(os.fstat(fd)))
        elif stat.S_ISREG(info.st_mode):
            with pinned_file(path) as fd:
                raw=_bytes(fd,1024*1024);result.update(kind='file',identity=_identity(os.fstat(fd)),sha256=_hash(raw),body=raw.decode('utf-8'))
            if '\x00' in result['body']:raise ValueError('仅可操作1MiB内UTF-8普通文件。')
        else:raise ValueError('路径对象类型不可操作。')
    validate_root();return result


@dataclass(frozen=True)
class PathAction:
    kind:str
    source:str|None=None
    destination:str|None=None
    expected_identity:tuple|None=None
    expected_sha256:str|None=None
    restore_text:str|None=None

    def __post_init__(self):
        if type(self.kind) is not str or self.kind not in {'mkdir','rename','delete','restore-file'}:raise ValueError('未知路径动作。')
        source=self.kind in {'rename','delete'};destination=self.kind in {'mkdir','rename','restore-file'}
        if (source!=(self.source is not None) or destination!=(self.destination is not None)
                or self.source is not None and self.source==self.destination):raise ValueError('路径动作源与目标不匹配。')
        for path in (self.source,self.destination):
            if path is not None and not path_allowed(relative_parts(path)):raise PermissionError('路径被项目排除规则禁止。')
        if self.expected_identity is not None:
            if type(self.expected_identity) not in (list,tuple) or not _valid_identity(list(self.expected_identity)):raise ValueError('需要实际对象身份。')
            object.__setattr__(self,'expected_identity',tuple(self.expected_identity))
        if source!=(self.expected_identity is not None):raise ValueError('源对象需要实际身份，新目标不能携带旧身份。')
        if self.expected_sha256 is not None and (type(self.expected_sha256) is not str or re.fullmatch('[0-9a-f]{64}',self.expected_sha256) is None):raise ValueError('需要实际原件SHA256。')
        if self.kind=='restore-file':
            if type(self.restore_text) is not str or '\x00' in self.restore_text or len(self.restore_text.encode())>1024*1024:raise ValueError('恢复内容必须是1MiB内UTF-8原件。')
            if self.expected_sha256 is not None:raise ValueError('恢复目标应当不存在。')
        elif self.restore_text is not None or not source and self.expected_sha256 is not None:raise ValueError('路径动作不能携带额外文件内容。')


class PathChangeStore(ChangeStore):
    _directory_name='project-paths'
    _record_bytes=25*1024*1024

    def snapshot(self,relative):
        self.project.validate()
        if not self.project.metadata()['allow_write']:raise PermissionError('此项目仅可读取。')
        result=capture_path(self.project.root,relative,root_identity=self.project._identity)
        self.project.validate();return result

    def _snapshots(self,action):return [self.snapshot(path) for path in (action.source,action.destination) if path is not None]

    @staticmethod
    def _validate_snapshot(value):
        if (type(value) is not dict or set(value)!={'path','kind','identity','sha256','body','parents'}
                or value['kind'] not in {'absent','file','empty-directory'}):raise ValueError('路径快照格式无效。')
        relative_parts(value['path'])
        ChangeStore._validate_snapshot({k:value[k] for k in ('identity','sha256','parents')} if value['kind']=='file' else
            dict(identity=None,sha256=None,parents=value['parents']))
        if value['kind']=='file':
            if type(value['body']) is not str or len(value['body'].encode())>1024*1024 or '\x00' in value['body'] or _hash(value['body'].encode())!=value['sha256']:raise ValueError('路径原件不完整。')
        elif value['body'] is not None or value['sha256'] is not None or (value['kind']=='absent')!=(value['identity'] is None):raise ValueError('路径对象身份不匹配。')
        if value['identity'] is not None and not _valid_identity(value['identity']):raise ValueError('路径对象身份无效。')

    def _read(self,change_id):
        row=self._read_json(self._record_path(change_id))
        if (type(row) is not dict or set(row)!=set(_STATIC)|{'digest','state','effects'} or row['schema']!=3
                or row['change_id']!=change_id or row['project_id']!=self.project.id
                or not _valid_identity(row['root_identity']) or row['state'] not in _STATES
                or row['reverts'] is not None and re.fullmatch('change-[0-9a-f]{24}',row['reverts']) is None
                or type(row['created']) not in (int,float) or type(row['digest']) is not str
                or not hmac.compare_digest(row['digest'],digest({k:row[k] for k in _STATIC}))
                or type(row['actions']) is not list or not 1<=len(row['actions'])<=10
                or any(type(row[k]) is not list or len(row[k])!=len(row['actions']) for k in ('before','effects','diffs'))):raise ValueError('路径修改记录损坏。')
        for index,(action,before,effect) in enumerate(zip(row['actions'],row['before'],row['effects'])):
            action=PathAction(**action)
            if action.kind=='restore-file' and row['reverts'] is None:raise ValueError('只有逆向提案可以恢复原件。')
            if type(before) is not list or len(before)!=int(action.source is not None)+int(action.destination is not None):raise ValueError('原件快照数量不匹配。')
            for snapshot in before:self._validate_snapshot(snapshot)
            if (type(effect) is not dict or set(effect)!={'index','path','state','after'} or effect['index']!=index
                    or effect['path']!=(action.source or action.destination)
                    or effect['state'] not in {'planned','inflight','completed','refused','unknown'}):raise ValueError('路径效果记录不匹配。')
            if effect['after'] is not None:
                if type(effect['after']) is not list or len(effect['after'])!=len(before):raise ValueError('路径观察数量不匹配。')
                for snapshot in effect['after']:self._validate_snapshot(snapshot)
            if effect['state']=='completed' and effect['after'] is None:raise ValueError('路径效果缺少独立观察。')
        if row['state']=='applied' and any(e['state']!='completed' for e in row['effects']):raise ValueError('路径修改未完整执行。')
        if row['state']=='proposed' and any(e['state']!='planned' for e in row['effects']):raise ValueError('路径修改状态冲突。')
        return row

    def _public(self,row):
        return dict({k:copy.deepcopy(row[k]) for k in ('change_id','digest','state','diffs','created','reverts')},
            change_kind='paths',effects=[{k:copy.deepcopy(e[k]) for k in ('index','path','state')} for e in row['effects']])

    def list(self):
        with self._locked():
            names=list(self.directory.glob('change-*.json'))
            if len(names)>1000:raise ValueError('路径修改记录超出上限。')
            return [self._public(self._read(p.stem)) for p in names]

    @staticmethod
    def _expected(action,before,after):
        for old,new in zip(before,after):
            if old['parents']!=new['parents']:raise ValueError('路径父目录身份发生变化。')
        if action.kind=='rename':
            if after[0]['kind']!='absent' or any(after[1][k]!=before[0][k] for k in ('kind','identity','sha256','body')):raise ValueError('实际重命名与批准对象不同。')
        elif action.kind=='delete':
            if after[0]['kind']!='absent':raise ValueError('原对象未删除。')
        elif action.kind=='mkdir':
            if after[0]['kind']!='empty-directory':raise ValueError('新空目录未观察到。')
        elif after[0]['kind']!='file' or after[0]['body']!=action.restore_text:raise ValueError('恢复原件与预览不同。')

    def _propose_paths(self,actions,*,reverts=None):
        self.project.require_resolved()
        if type(actions) not in (list,tuple) or not 1<=len(actions)<=10:raise ValueError('每个提案需要1至10个路径动作。')
        paths=[];snapshots=[];diffs=[]
        for action in actions:
            if not isinstance(action,PathAction) or action.kind=='restore-file' and reverts is None:raise ValueError('需要显式路径动作。')
            for path in (action.source,action.destination):
                if path is None:continue
                folded=path.casefold()
                if any(folded==old or folded.startswith(old+'/') or old.startswith(folded+'/') for old in paths):raise ValueError('同一提案的路径不能重叠或互相依赖。')
                paths.append(folded)
            before=self._snapshots(action)
            if action.source is not None:
                source=before[0]
                if (source['kind']=='absent' or tuple(source['identity'])!=action.expected_identity
                        or source['sha256']!=action.expected_sha256):raise PermissionError('源对象与请求前提不同。')
            if action.destination is not None and before[-1]['kind']!='absent':raise PermissionError('目标已存在，不能覆盖。')
            snapshots.append(before)
            if action.kind=='rename':description='重命名：'+action.source+' → '+action.destination
            elif action.kind=='mkdir':description='创建空目录：'+action.destination
            elif action.kind=='restore-file':description='恢复原文件：'+action.destination+'\nSHA256 '+_hash(action.restore_text.encode())
            else:
                source=before[0];description='删除'+('空目录：' if source['kind']=='empty-directory' else '文件：')+action.source
                if source['body'] is not None:
                    raw=source['body'].encode();shown=raw[:32*1024].decode('utf-8',errors='ignore')
                    description+='\n原件 '+str(len(raw))+' 字节 · SHA256 '+source['sha256']+'\n'+('以下为前32KiB预览，批准将删除整份原件。\n' if len(raw)>32*1024 else '')+shown
            diffs.append(dict(path=action.source or action.destination,diff=description))
        row=dict(schema=3,change_id='change-'+secrets.token_hex(12),project_id=self.project.id,created=time.time(),reverts=reverts,
            root_identity=_identity(self.project.root.stat()),actions=[asdict(a) for a in actions],before=snapshots,diffs=diffs,
            state='proposed',effects=[dict(index=i,path=a.source or a.destination,state='planned',after=None) for i,a in enumerate(actions)])
        row['digest']=digest({k:row[k] for k in _STATIC});self._write_json(self._record_path(row['change_id']),row)
        return self._public(row)

    def propose_paths(self,actions):
        with self._locked():return self._propose_paths(actions)

    def apply(self,change_id,*,expected_digest,writer,stop=None):
        if not callable(writer):raise TypeError('必须提供受控路径执行器。')
        with self._locked():
            row=self._read(change_id)
            if type(expected_digest) is not str or not hmac.compare_digest(row['digest'],expected_digest):raise PermissionError('批准与路径提案不同。')
            if row['state']=='applied':return self._public(row)
            if row['state']!='proposed':raise RuntimeError('路径动作已派发或结束，不能重试。')
            self.project.require_resolved()
            if _identity(self.project.root.stat())!=row['root_identity']:raise PermissionError('项目根目录已变化。')
            actions=[PathAction(**a) for a in row['actions']]
            for action,before in zip(actions,row['before']):
                if self._snapshots(action)!=before:raise PermissionError('预览后路径发生变化，请重新生成提案。')
            self._write_json(self.marker,dict(change_id=change_id,digest=row['digest']));row['state']='applying';self._write_json(self._record_path(change_id),row)
            for action,before,effect in zip(actions,row['before'],row['effects']):
                if self._stopped(stop):
                    row['state']='cancelled';self._write_json(self._record_path(change_id),row);self._clear_marker(row);return self._public(row)
                try:
                    if self._snapshots(action)!=before:raise PermissionError('路径在派发前变化。')
                    effect['state']='inflight';self._write_json(self._record_path(change_id),row)
                    outcome=writer(dict(action=asdict(action),before=copy.deepcopy(before),change_id=change_id,digest=row['digest'],
                        reverts=row['reverts'],root_identity=copy.deepcopy(row['root_identity'])))
                    if type(outcome) is not dict:raise ValueError('路径效果没有可信回执。')
                    if outcome.get('state')!='allow':
                        if outcome.get('fenced') or outcome.get('effect_state')=='unknown' or self._snapshots(action)!=before:raise ValueError('路径效果未知。')
                        effect['state']='refused';row['state']='blocked';self._write_json(self._record_path(change_id),row);self._clear_marker(row);return self._public(row)
                    if outcome.get('fenced') or outcome.get('effect_state')=='unknown' or outcome.get('ok') is False:raise ValueError('路径效果未确认。')
                    after=self._snapshots(action);self._expected(action,before,after)
                    effect.update(state='completed',after=after);self._write_json(self._record_path(change_id),row)
                except Exception:
                    effect['state']='unknown';row['state']='unknown';self._write_json(self._record_path(change_id),row);return self._public(row)
            row['state']='applied';self._write_json(self._record_path(change_id),row);self._clear_marker(row);return self._public(row)

    def propose_revert(self,change_id):
        with self._locked():
            self.project.require_resolved();row=self._read(change_id)
            if row['state'] not in {'applied','cancelled','blocked'} or row['reverts'] is not None:raise ValueError('路径修改尚不能撤销。')
            actions=[]
            for original,before,effect in reversed(list(zip(row['actions'],row['before'],row['effects']))):
                if effect['state']!='completed':continue
                original=PathAction(**original);after=self._snapshots(original)
                if after!=effect['after']:raise PermissionError('路径动作之后有人工变更，不能覆盖。')
                if original.kind=='rename':actions.append(PathAction('rename',original.destination,original.source,tuple(after[-1]['identity']),after[-1]['sha256']))
                elif original.kind in {'mkdir','restore-file'}:actions.append(PathAction('delete',original.destination,expected_identity=tuple(after[0]['identity']),expected_sha256=after[0]['sha256']))
                elif before[0]['kind']=='empty-directory':actions.append(PathAction('mkdir',destination=original.source))
                else:actions.append(PathAction('restore-file',destination=original.source,restore_text=before[0]['body']))
            if not actions:raise ValueError('没有可撤销的已确认路径效果。')
            return self._propose_paths(actions,reverts=change_id)
