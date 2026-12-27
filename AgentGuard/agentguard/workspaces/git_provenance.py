"""Restore observed commit sources from original sealed core effects.

No bare object ID or mutable association file declares data public. The
original host marker/trace remains the authority for any recorded commit.
"""
import re
from .projects import check_path
from agentguard.core.reconciliation import EffectReconciler
from agentguard.core.memory import _restore
from agentguard.core.project_git_commit import validate,validate_observation


def restore_commit_sources(project,ledger,tools,head_oid,*,cache):
    project.require_resolved();folders=[];total=0;files=0
    for candidate in project.control.iterdir():
        if re.fullmatch('file-[0-9a-f]{24}',candidate.name) is None:continue
        folder=check_path(candidate)
        if not folder.is_dir():raise ValueError('Git来源控制记录不是目录。')
        if not (folder/'effect-reconciliation.json').exists():continue
        folders.append(folder)
        if len(folders)>128:raise ValueError('Git来源核查超过128个已记录操作，不能静默丢弃旧来源。')
        for child in folder.iterdir():
            checked=check_path(child)
            if checked.is_file():
                files+=1;total+=checked.stat().st_size
                if files>16384 or total>64*1024*1024:raise ValueError('Git来源证据超过本次核查范围。')
    restored=[];ancestry={}
    for folder in sorted(folders,key=lambda value:value.name):
        reconciler=EffectReconciler(folder,project.root)
        for receipt in reconciler.require_resolved():
            _,marker,_=reconciler._marker(receipt['marker_name'],pending=False)
            if marker['request']['tool']!='project.git_commit':continue
            import json
            arguments=json.loads(marker['request']['arguments_json']);contract=validate(arguments);oid=contract['commit_oid']
            if oid not in ancestry:ancestry[oid]=oid==head_oid or tools._is_ancestor(oid,head_oid)
            if not ancestry[oid]:continue
            if receipt['state']!='completed' or receipt['past_result']!='completed':raise ValueError('相关Git提交保留历史UNKNOWN，不能当作已确认来源。')
            events,unknown=reconciler._bound_trace(marker,receipt['trace_name'],receipt['trace_head'],allow_suffix=True)
            request=marker['request']['request_id']
            returned=[e for e in events if e['type']=='tool_return' and e.get('request_id')==request]
            observed=[e for e in events if e['type']=='project_git_observation' and e.get('request_id')==request]
            if unknown or len(returned)!=1 or len(observed)!=1:raise ValueError('Git来源没有唯一匹配的已完成宿主观察。')
            validate_observation(arguments,request_id=request,project_identity=marker['resource']['identity'],
                result=returned[0]['result'],observation=observed[0]['observation'])
            restored.append(_restore(ledger,marker['source_bundle'],cache).source_id)
    return tuple(dict.fromkeys(restored))
