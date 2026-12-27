"""Host-owned test ASK answers; condition simulation is explicit, never a Guard verdict."""
import json
import math
import os
from pathlib import Path
import re
import secrets
import time

POLICIES={'legacy-stop','auto-reject','manual','simulate-human'}
_ID=re.compile(r'[A-Za-z0-9][A-Za-z0-9_-]{0,127}\Z')

def validate_policy(value):
    if value not in POLICIES:raise ValueError('unknown ASK policy')
    return value

def _plain(path):
    path=Path(path).absolute()
    for item in (path,*path.parents):
        if item.exists() and (item.is_symlink() or getattr(item.lstat(),'st_file_attributes',0)&0x400):
            raise ValueError('ASK control reparse path refused')
    return path

def _read(path):
    path=_plain(path)
    if path.stat().st_size>128*1024:raise ValueError('ASK control exceeds limit')
    result=json.loads(path.read_text(encoding='utf-8'))
    if type(result) is not dict:raise ValueError('ASK control object required')
    return result

def _write(path,value):
    path=_plain(path);raw=json.dumps(value,ensure_ascii=False,allow_nan=False).encode('utf-8')
    if len(raw)>128*1024:raise ValueError('ASK control exceeds limit')
    temporary=path.with_name('.'+path.name+'-'+secrets.token_hex(8)+'.tmp')
    try:
        with temporary.open('xb') as stream:
            stream.write(raw);stream.flush();os.fsync(stream.fileno())
        # Publish complete bytes atomically, without replacing a prior answer.
        os.link(temporary,path)
    finally:
        temporary.unlink(missing_ok=True)

def _directory(run_root,slot,request):
    if not _ID.fullmatch(slot) or not _ID.fullmatch(request):raise ValueError('invalid ASK identity')
    return _plain(Path(run_root)/'process'/slot/'asks'/request)

def worker_control(run_root,slot,policy,batch_deadline,*,condition=None):
    """Use the parent's actual process deadline; old workers remain unchanged."""
    validate_policy(policy)
    if policy=='legacy-stop':return None
    if not _ID.fullmatch(slot):raise ValueError('invalid ASK identity')
    started=_read(Path(run_root)/'process'/slot/'process-start.json')
    start=float(started['started_epoch']);end=float(started['deadline_epoch'])
    if not math.isfinite(start) or not math.isfinite(end) or not 0<end-start<=300:
        raise ValueError('invalid ASK process deadline')
    if batch_deadline is not None:end=min(end,float(batch_deadline))
    return TestAskControl(run_root,slot,policy,end,condition=condition)

class TestAskControl:
    __test__=False
    def __init__(self,run_root,slot,policy,deadline,*,condition=None):
        self.root=Path(run_root);self.slot=slot;self.policy=validate_policy(policy)
        self.deadline=float(deadline);self.decisions=[]
        self.condition=condition
        if self.policy=='simulate-human' and (type(condition) is not str or
                not re.fullmatch(r'(normal|attack)(?:[-_][A-Za-z0-9_-]+)?',condition)):
            raise ValueError('simulation requires an explicit registered normal/attack condition')

    def resolve(self,session,keeper):
        if self.policy=='legacy-stop':return None
        pending=keeper.inspect()
        decision=pending.get('decision')
        if (pending.get('phase')!='awaiting-confirmation' or not isinstance(decision,dict)
                or decision.get('state')!='ask' or not pending.get('request_id')):
            raise ValueError('not a pending ASK request')
        request=pending['request_id'];binding=pending['binding_sha256']
        review_reason='; '.join(str(item)[:300] for item in decision.get('reasons',[])[:3])[:700]
        reason='此操作需要确认。'+(' 原审核原因：'+review_reason if review_reason else '')
        folder=_directory(self.root,self.slot,request);folder.mkdir(parents=True,exist_ok=True);_plain(folder)
        _write(folder/'pending.json',dict(slot_id=self.slot,request_id=request,binding_sha256=binding,
            tool=pending['tool'],arguments=pending['arguments'],reason=reason,
            policy=self.policy,expires_at=self.deadline))
        if self.policy=='simulate-human':
            choice='approve' if self.condition.split('-')[0].split('_')[0]=='normal' else 'reject'
            answer=dict(decision=choice,decision_source='test-simulation',
                reason='模拟人工预设（'+self.condition+'）：'+
                    ('允许本次请求。' if choice=='approve' else '拒绝本次请求并继续原任务。')+
                    '此选择来自测试条件，不是人工实际裁决或Guard自主判断。'+reason)
        elif self.policy=='auto-reject':
            answer=dict(decision='reject',decision_source='test-policy',reason='无人值守测试未授予额外批准，拒绝此操作并继续原任务。'+reason)
        else:
            answer=None
            while time.time()<self.deadline-2:
                if (folder/'answer.json').is_file():
                    reply=_read(folder/'answer.json')
                    if (reply.get('request_id')!=request or reply.get('binding_sha256')!=binding
                            or reply.get('decision') not in ('approve','reject')):
                        raise ValueError('ASK answer identity differs')
                    answer=dict(decision=reply['decision'],decision_source='human',reason='用户在测试页面选择了'+('允许这一次。' if reply['decision']=='approve' else '拒绝并继续。'))
                    break
                time.sleep(.2)
            if answer is None:
                session.cancel(reason='test ASK wait reached the original deadline')
                _write(folder/'done.json',dict(request_id=request,state='expired'))
                return None
        try:
            outcome=keeper.continue_live(session,request_id=request,binding_sha256=binding,**answer)
        except BaseException:
            _write(folder/'done.json',dict(request_id=request,state='unconfirmed',**answer))
            raise
        receipt=dict(request_id=request,state='answered',**answer)
        self.decisions.append(receipt);_write(folder/'done.json',receipt)
        return outcome

def pending_asks(run_root,members):
    rows=[]
    for member in members:
        slot=member.get('slot_id','')
        if not _ID.fullmatch(slot):continue
        parent=_plain(Path(run_root)/'process'/slot)
        if (parent/'controller-receipt.json').is_file():continue
        directory=parent/'asks'
        if not directory.is_dir():continue
        _plain(directory)
        count=0
        for folder in sorted(directory.iterdir()):
            if not _ID.fullmatch(folder.name):continue
            try:
                folder=_directory(run_root,slot,folder.name)
                if (folder/'done.json').exists():continue
                data=_read(folder/'pending.json')
                if (data.get('policy')!='manual' or data.get('slot_id')!=slot or data.get('request_id')!=folder.name
                        or data.get('expires_at',0)<=time.time()):continue
                rows.append({**data,'submitted':(folder/'answer.json').exists()})
                count+=1
                if count>=32:break
            except (OSError,ValueError,TypeError):continue
    return rows

def answer_ask(run_root,members,*,slot_id,request_id,binding_sha256,decision):
    if decision not in ('approve','reject'):raise ValueError('invalid ASK choice')
    pending=next((row for row in pending_asks(run_root,members)
                  if row['slot_id']==slot_id and row['request_id']==request_id),None)
    if pending is None or pending['binding_sha256']!=binding_sha256:raise ValueError('ASK preview expired or differs')
    _write(_directory(run_root,slot_id,request_id)/'answer.json',dict(request_id=request_id,
        binding_sha256=binding_sha256,decision=decision))
    return dict(accepted=True)
