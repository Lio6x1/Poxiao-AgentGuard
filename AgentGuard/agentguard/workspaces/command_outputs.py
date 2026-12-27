"""Admit retained command bytes only through their original sealed effect.

The small association is a locator, not an authority. Every use revalidates
the command, original authenticated session, sealed trace and source DAG.
"""
import hashlib
import re

from agentguard.agent.storage import PrivateStore
from agentguard.core.memory import _restore
from agentguard.core.reconciliation import EffectReconciler
from agentguard.core.project_commands import public_receipt
from .projects import check_path,_read_bytes


class CommandOutputs:
    def __init__(self,project,runner):
        self.project=project;self.runner=runner
        self.store=PrivateStore(project.registry.state_root/'command-output-associations'/project.id)

    @staticmethod
    def _id(run_id):
        if type(run_id) is not str or re.fullmatch('command-run-[0-9a-f]{24}',run_id) is None:
            raise ValueError('命令运行编号无效。')
        return run_id+'.json'

    def associate(self,run_id,operation,request_id):
        name=self._id(run_id)
        if re.fullmatch('file-[0-9a-f]{24}',operation) is None:raise ValueError('无效的原始操作。')
        row=dict(operation=operation,request_id=request_id)
        with self.store.locked():
            if self.store.path(name).exists() and self.store.read(name)!=row:raise ValueError('命令原始操作映射冲突。')
            self.store.write(name,row)

    def proof(self,run_id,ctx):
        self.project.require_resolved();name=self._id(run_id)
        receipt=self.runner.observe(run_id);prior=receipt['context']
        if prior['owner_id']!=ctx.owner_id or prior['session_id']!=ctx.session_id:
            raise PermissionError('命令产物不属于当前用户会话。')
        row=self.store.read(name)
        if (type(row) is not dict or set(row)!={'operation','request_id'} or type(row['operation']) is not str
                or re.fullmatch('file-[0-9a-f]{24}',row['operation']) is None):raise ValueError('命令原始操作映射无效。')
        folder=check_path(self.project.control/row['operation']);reconciler=EffectReconciler(folder,self.project.root)
        found=[]
        for sealed in reconciler.require_resolved():
            if sealed['state']!='completed' or sealed['past_result']!='completed':continue
            _,marker,_=reconciler._marker(sealed['marker_name'],pending=False)
            request=marker['request']
            if request['request_id']!=row['request_id'] or request['tool']!='project.run_command':continue
            events,unknown=reconciler._bound_trace(marker,sealed['trace_name'],sealed['trace_head'],allow_suffix=True)
            returned=[e for e in events if e['type']=='tool_return' and e.get('request_id')==request['request_id']]
            observed=[e for e in events if e['type']=='project_command_observation' and e.get('request_id')==request['request_id']]
            public=public_receipt(receipt)
            if (unknown or receipt['request_id']!=request['request_id'] or len(returned)!=1 or len(observed)!=1
                    or returned[0].get('result',{}).get('isError',True)
                    or returned[0].get('result',{}).get('structuredContent',{}).get('command_run')!=public
                    or observed[0].get('observation',{}).get('command_run')!=public):raise ValueError('命令产物缺少匹配的原始完成证据。')
            found.append(marker['source_bundle'])
        if len(found)!=1:raise ValueError('命令产物没有唯一已封存的原始操作。')
        return receipt,found[0]

    def list(self,run_id,ctx):
        receipt,_=self.proof(run_id,ctx)
        return dict(ok=True,run_id=run_id,outputs=[{k:v for k,v in row.items() if k!='artifact_path'} for row in receipt['output_manifest']])

    def admit(self,run_id,origin,path,ctx,ledger):
        row,raw,source=self.admit_original(run_id,origin,path,ctx,ledger)
        if raw is not None:raw.decode('utf-8')
        return row,raw,source

    def admit_original(self,run_id,origin,path,ctx,ledger):
        """Read the same sealed original; binary bytes never become a text edit."""
        if type(origin) is not str or origin not in {'workspace','outputs'} or type(path) is not str:
            raise ValueError('请选择命令中列出的产物。')
        receipt,bundle=self.proof(run_id,ctx)
        matching=[row for row in receipt['output_manifest'] if row['origin']==origin and row['path']==path]
        if len(matching)!=1:raise ValueError('产物不在已核验的清单中。')
        row=matching[0];raw=None
        if row['artifact_path'] is not None:
            raw=_read_bytes(check_path(row['artifact_path']),1024*1024)
            if len(raw)!=row['size'] or hashlib.sha256(raw).hexdigest()!=row['sha256']:raise ValueError('回收产物已变化。')
        source=_restore(ledger,bundle,{})
        import json
        derived=ledger.derive(json.dumps(dict(kind='verified-command-output-bytes',run_id=run_id,origin=origin,
            path=path,sha256=row['sha256'],size=row['size']),ensure_ascii=False),(source.source_id,))
        return row,raw,derived.source_id


def minimal_edit(path,before,after):
    """One exact byte edit, without a quadratic character diff on 1MiB files."""
    from .patches import TextEdit
    start=0;short=min(len(before),len(after))
    while start<short and before[start]==after[start]:start+=1
    while start and start<len(before) and before[start]&0xc0==0x80:start-=1
    suffix=0
    while suffix<min(len(before)-start,len(after)-start) and before[-suffix-1]==after[-suffix-1]:suffix+=1
    while suffix and len(after)>suffix and after[len(after)-suffix]&0xc0==0x80:suffix-=1
    end=len(before)-suffix;replacement=after[start:len(after)-suffix if suffix else len(after)].decode('utf-8')
    return TextEdit(path,hashlib.sha256(before).hexdigest(),start,end,replacement)
