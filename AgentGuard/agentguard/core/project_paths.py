"""An exact, confirmed path operation under one host-owned project root."""
import json
from pathlib import Path
import re

from .project_reads import canonical,_unique
from .guarded_operations import ExecutorBinding,ExecutorRegistry,GuardedOperationError

TOOL='project.path_action'
EXECUTOR_ID='bound-project-path-action'
DESCRIPTION=('Apply one exact host-previewed mkdir, no-overwrite rename, single-file/empty-directory delete '
    'or exact inverse restoration. Never recurse, overwrite a destination or run a shell. '
    'The canonical path_contract binds source/destination, inode/SHA, parents, original root and the accepted journal. '
    'Requires the exact root grant, separate source/destination grants and human confirmation. '
    'The host independently observes every affected name; an uncertain effect cannot be replayed.')


def metadata(snapshot):
    return dict({k:snapshot[k] for k in ('path','kind','identity','sha256','parents')},
        size=len(snapshot['body'].encode()) if snapshot['body'] is not None else 0)


def contract_for(row):
    from hashlib import sha256
    action=dict(row['action']);body=action.pop('restore_text')
    action.update(restore_sha256=None if body is None else sha256(body.encode()).hexdigest(),restore_size=0 if body is None else len(body.encode()))
    value=dict(change_id=row['change_id'],change_digest=row['digest'],reverts=row['reverts'],root_identity=row['root_identity'],
        action=action,before=[metadata(v) for v in row['before']])
    return json.loads(canonical(value))  # Internal immutable tuples use the same JSON form as reviewed input.


def validate_path_arguments(arguments):
    from agentguard.workspaces.files import relative_parts,path_allowed
    from agentguard.workspaces.changes import ChangeStore,_valid_identity
    if (type(arguments) is not dict or set(arguments)!={'project','path_contract'} or arguments['project']!='.'
            or type(arguments['path_contract']) is not str or len(arguments['path_contract'].encode())>16384):raise ValueError('需要精确路径合同。')
    value=json.loads(arguments['path_contract'],object_pairs_hook=_unique,parse_constant=lambda _:(_ for _ in ()).throw(ValueError('Invalid path number.')))
    if (type(value) is not dict or set(value)!={'change_id','change_digest','reverts','root_identity','action','before'}
            or canonical(value)!=arguments['path_contract'] or not _valid_identity(value['root_identity'])
            or type(value['change_id']) is not str or re.fullmatch('change-[0-9a-f]{24}',value['change_id']) is None
            or type(value['change_digest']) is not str or re.fullmatch('[0-9a-f]{64}',value['change_digest']) is None
            or value['reverts'] is not None and (type(value['reverts']) is not str or re.fullmatch('change-[0-9a-f]{24}',value['reverts']) is None)):
        raise ValueError('路径合同与修改提案不匹配。')
    action=value['action']
    if (type(action) is not dict or set(action)!={'kind','source','destination','expected_identity','expected_sha256','restore_sha256','restore_size'}
            or action['kind'] not in {'mkdir','rename','delete','restore-file'}):raise ValueError('未知路径动作。')
    kind=action['kind'];source=kind in {'rename','delete'};destination=kind in {'mkdir','rename','restore-file'}
    if source!=(action['source'] is not None) or destination!=(action['destination'] is not None):raise ValueError('路径源或目标字段错误。')
    paths=[p for p in (action['source'],action['destination']) if p is not None]
    if len(set(paths))!=len(paths):raise ValueError('路径源与目标不能相同。')
    for path in paths:
        if not path_allowed(relative_parts(path)):raise ValueError('路径属于排除范围。')
    if type(value['before']) is not list or len(value['before'])!=len(paths):raise ValueError('路径原件快照不匹配。')
    for path,snapshot in zip(paths,value['before']):
        if (type(snapshot) is not dict or set(snapshot)!={'path','kind','identity','sha256','parents','size'} or snapshot['path']!=path
                or snapshot['kind'] not in {'absent','file','empty-directory'} or type(snapshot['size']) is not int or not 0<=snapshot['size']<=1024*1024):raise ValueError('路径快照格式不匹配。')
        ChangeStore._validate_snapshot(dict(identity=None,sha256=None,parents=snapshot['parents']))
        for parent in snapshot['parents']:
            if parent['path']!='.':relative_parts(parent['path'])
        if snapshot['kind']=='file':
            if not _valid_identity(snapshot['identity']) or type(snapshot['sha256']) is not str or re.fullmatch('[0-9a-f]{64}',snapshot['sha256']) is None:raise ValueError('文件快照缺少实际身份。')
        elif snapshot['sha256'] is not None or snapshot['size']!=0 or (snapshot['kind']=='absent')!=(snapshot['identity'] is None):raise ValueError('目录或新名字状态不匹配。')
        if snapshot['identity'] is not None and not _valid_identity(snapshot['identity']):raise ValueError('路径身份无效。')
    if source:
        old=value['before'][0]
        if old['kind']=='absent' or old['identity']!=action['expected_identity'] or old['sha256']!=action['expected_sha256']:raise ValueError('源对象前提不匹配。')
    elif action['expected_identity'] is not None or action['expected_sha256'] is not None:raise ValueError('创建目标应为新名字。')
    if destination and value['before'][-1]['kind']!='absent':raise ValueError('不能覆盖已有目标。')
    if kind=='restore-file':
        if value['reverts'] is None or type(action['restore_sha256']) is not str or re.fullmatch('[0-9a-f]{64}',action['restore_sha256']) is None or type(action['restore_size']) is not int or not 0<=action['restore_size']<=1024*1024:raise ValueError('恢复必须绑定已确认原件的逆向提案。')
    elif action['restore_sha256'] is not None or action['restore_size']!=0:raise ValueError('路径动作不能携带隐含恢复内容。')
    return value


def validate_secondary_grants(runtime,arguments):
    value=validate_path_arguments(arguments);action=value['action'];requirements=[]
    if action['source'] is not None:
        requirements.append((action['source'],'delete'))
        if value['before'][0]['kind']=='file':requirements.append((action['source'],'read'))
    if action['destination'] is not None:requirements.append((action['destination'],'write'))
    with runtime.authority._lock:
        for path,operation in requirements:
            resource=runtime.authority.objects.resolve('file',path)
            if runtime.authority._grant_indices(resource,operation) is None:raise PermissionError('路径动作缺少精确源/目标许可。')


def observe_paths(root,arguments):
    from agentguard.workspaces.path_changes import capture_path
    value=validate_path_arguments(arguments);action=value['action']
    after=[metadata(capture_path(root,p,root_identity=value['root_identity'])) for p in (action['source'],action['destination']) if p is not None]
    before=value['before']
    for old,new in zip(before,after):
        if old['parents']!=new['parents']:raise ValueError('路径父目录身份与批准时不同。')
    if action['kind']=='rename':
        if after[0]['kind']!='absent' or any(after[1][k]!=before[0][k] for k in ('kind','identity','sha256','size')):raise ValueError('重命名未形成同一对象。')
    elif action['kind']=='delete':
        if after[0]['kind']!='absent':raise ValueError('删除未形成缺席观察。')
    elif action['kind']=='mkdir':
        if after[0]['kind']!='empty-directory':raise ValueError('新空目录未被独立观察。')
    elif after[0]['kind']!='file' or after[0]['sha256']!=action['restore_sha256'] or after[0]['size']!=action['restore_size']:
        raise ValueError('恢复原件与批准摘要不同。')
    return dict(change_id=value['change_id'],change_digest=value['change_digest'],root_identity=value['root_identity'],action=action,before=before,after=after)


def validate_completion(arguments,*,root,result,observation):
    actual=observe_paths(root,arguments)
    if (observation!=actual or type(result) is not dict or result.get('isError') is not False
            or result.get('structuredContent',{}).get('path_effect')!=actual):raise ValueError('路径回执与独立观察不同。')
    return actual


def install_project_path_executor(runtime,*,executor,observer):
    from .runtime import AgentRuntime
    if not isinstance(runtime,AgentRuntime) or not all(callable(v) for v in (executor,observer)):raise ValueError('需要真实路径宿主。')
    with runtime._lock:
        if runtime._closed or runtime._failed or runtime._operation_contexts or runtime._call_records or runtime.executors.for_tool(TOOL):raise GuardedOperationError('Path binding must be installed before calls.')
        def execute(frame):
            validate_path_arguments(frame.request.arguments())
            if frame.request.tool!=TOOL:raise GuardedOperationError('Path executor cannot serve another tool.')
            return executor(frame)
        def observe(frame,result):
            actual=observer(frame,result)
            return validate_completion(frame.request.arguments(),root=runtime.authority.objects.root,result=result,observation=actual)
        binding=ExecutorBinding(EXECUTOR_ID,TOOL,'file',execute,observe)
        registry=ExecutorRegistry();registry.register(*runtime.executors.bindings(),binding);registry.freeze()
        schema={'type':'object','properties':{k:{'type':'string'} for k in ('project','path_contract')},'required':['project','path_contract'],'additionalProperties':False}
        source=runtime.authority.ledger.register(DESCRIPTION,'system','sdk://host-sdk/'+TOOL)
        event=runtime._event('tool_registration',server='host-sdk',tool=TOOL,description=DESCRIPTION,input_schema=schema,
            source_id=source.source_id,source_kind=source.kind,uri=source.uri,sha256=source.sha256,labels=list(source.labels),purposes=list(source.purposes),recipients=list(source.recipients),parent_ids=list(source.parent_ids))
        runtime.catalog=(*runtime.catalog,dict(name=TOOL,server='host-sdk',description=DESCRIPTION,inputSchema=schema))
        runtime.catalog_sources.append(source.source_id);runtime.context_sources.append(source.source_id)
        runtime._source_events[source.source_id]=event;runtime.executors=registry;runtime._project_path_binding=binding
        return binding
