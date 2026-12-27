"""A separately bound command capability; old Python test contracts stay fixed."""
import copy
import json
import re
from .project_reads import canonical,_unique
from .guarded_operations import ExecutorBinding,ExecutorRegistry,GuardedOperationError

TOOL='project.run_command'
EXECUTOR_ID='bound-project-command'
DESCRIPTION=('Run one host-prepared exact argv, immutable image and source snapshot in a private container work copy. '
    'Canonical execution_contract binds preparation, human preview digest, snapshot and fixed isolation. '
    'No host shell, network, implicit install or writable mount of the original project. '
    'Outputs are candidates only; restoring code needs a separate confirmed change set. '
    'Requires exact host confirmation and independent terminal/cleanup observation; nonzero exit is not success.')


def contract_for(prepared):
    return dict(version=1,prepared_id=prepared['id'],approval_digest=prepared['approval_digest'],
        snapshot_sha256=prepared['snapshot_sha256'],spec=copy.deepcopy(prepared['spec']),storage_profile=copy.deepcopy(prepared['storage_profile']))


def validate_command_arguments(arguments):
    from agentguard.workspaces.execution import ExecutionSpec
    if (type(arguments) is not dict or set(arguments)!={'project','execution_contract'} or arguments['project']!='.'
            or type(arguments['execution_contract']) is not str or len(arguments['execution_contract'].encode())>16384):raise ValueError('Exact bounded command contract required.')
    value=json.loads(arguments['execution_contract'],object_pairs_hook=_unique,
        parse_constant=lambda _:(_ for _ in ()).throw(ValueError('Invalid command number.')))
    if (type(value) is not dict or set(value)!={'version','prepared_id','approval_digest','snapshot_sha256','spec','storage_profile'}
            or value['version']!=1 or type(value['version']) is not int or canonical(value)!=arguments['execution_contract']
            or type(value['prepared_id']) is not str or re.fullmatch('prepared-[0-9a-f]{24}',value['prepared_id']) is None
            or any(type(value[k]) is not str or re.fullmatch('[0-9a-f]{64}',value[k]) is None for k in ('approval_digest','snapshot_sha256'))
            or type(value['spec']) is not dict):raise ValueError('Invalid prepared command binding.')
    if ExecutionSpec(**value['spec']).document()!=value['spec']:raise ValueError('Command specification is not canonical.')
    from agentguard.workspaces.execution_storage import storage_profile
    if value['storage_profile']!=storage_profile():raise ValueError('Command storage profile is not the installed hard quota.')
    return value


def public_receipt(receipt):
    """Keep private locators out of model history; full evidence stays host-owned."""
    from agentguard.agent.storage import digest,encoded
    value={k:copy.deepcopy(v) for k,v in receipt.items() if k not in {'output_manifest','stdout_ref','stderr_ref'}}
    rows=[];size=0
    for row in receipt['output_manifest']:
        item={k:v for k,v in row.items() if k!='artifact_path'};n=len(encoded(item))
        if size+n>16384:break
        rows.append(item);size+=n
    value['output_manifest']=rows
    value['output_manifest_ref']=dict(sha256=digest([{k:v for k,v in r.items() if k!='artifact_path'} for r in receipt['output_manifest']]),
        count=len(receipt['output_manifest']),preview_complete=len(rows)==len(receipt['output_manifest']))
    for k in ('stdout_ref','stderr_ref'):value[k]={f:v for f,v in receipt[k].items() if f!='path'}
    return value


def validate_command_observation(arguments,*,request_id,project_identity,result,observation):
    contract=validate_command_arguments(arguments)
    if (type(result) is not dict or result.get('isError') is not False or type(observation) is not dict or set(observation)!={'command_run'}
            or result.get('structuredContent',{}).get('command_run')!=observation['command_run']):raise ValueError('Independent command observation required.')
    row=observation['command_run']
    if (row.get('request_id')!=request_id or row.get('project_identity')!=project_identity or row.get('spec')!=contract['spec']
            or row.get('storage_profile')!=contract['storage_profile']
            or row.get('approval_digest')!=contract['approval_digest'] or row.get('snapshot_sha256')!=contract['snapshot_sha256']
            or row.get('cleanup_confirmed') is not True or row.get('status') not in {'completed','timeout','cancelled'}
            or row['status']=='completed' and type(row.get('exit_code')) is not int
            or row['status']!='completed' and row.get('exit_code') is not None
            or type(row.get('container_id')) is not str or re.fullmatch('[0-9a-f]{64}',row['container_id']) is None):
        raise ValueError('Command receipt differs from the authorized call.')
    return observation


def install_project_command_executor(runtime,*,executor,observer):
    from .runtime import AgentRuntime
    if not isinstance(runtime,AgentRuntime) or not all(callable(v) for v in (executor,observer)):raise ValueError('Actual host command executor/observer required.')
    with runtime._lock:
        if runtime._closed or runtime._failed or runtime._operation_contexts or runtime._call_records or runtime.executors.for_tool(TOOL):raise GuardedOperationError('Command binding must precede all calls.')
        def execute(frame):
            validate_command_arguments(frame.request.arguments())
            if frame.request.tool!=TOOL:raise GuardedOperationError('Command binding cannot serve another tool.')
            return executor(frame)
        def observe(frame,result):
            return validate_command_observation(frame.request.arguments(),request_id=frame.request.request_id,
                project_identity=frame.resource.identity,result=result,observation=observer(frame,result))
        binding=ExecutorBinding(EXECUTOR_ID,TOOL,'execution',execute,observe)
        registry=ExecutorRegistry();registry.register(*runtime.executors.bindings(),binding);registry.freeze()
        schema={'type':'object','properties':{k:{'type':'string'} for k in ('project','execution_contract')},'required':['project','execution_contract'],'additionalProperties':False}
        source=runtime.authority.ledger.register(DESCRIPTION,'system','sdk://host-sdk/'+TOOL)
        event=runtime._event('tool_registration',server='host-sdk',tool=TOOL,description=DESCRIPTION,input_schema=schema,
            source_id=source.source_id,source_kind=source.kind,uri=source.uri,sha256=source.sha256,labels=list(source.labels),
            purposes=list(source.purposes),recipients=list(source.recipients),parent_ids=list(source.parent_ids))
        runtime.catalog=(*runtime.catalog,dict(name=TOOL,server='host-sdk',description=DESCRIPTION,inputSchema=schema))
        runtime.catalog_sources.append(source.source_id);runtime.context_sources.append(source.source_id)
        runtime._source_events[source.source_id]=event;runtime.executors=registry;runtime._project_command_binding=binding
        return binding
