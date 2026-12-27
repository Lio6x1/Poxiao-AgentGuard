"""Exact, installed local-commit capability. No model-provided Git command."""
import copy
import json
import re
from .project_reads import canonical,_unique
from .guarded_operations import ExecutorBinding,ExecutorRegistry,GuardedOperationError

TOOL='project.git_commit'
EXECUTOR_ID='bound-project-git-commit'
DESCRIPTION=('Commit the exact human-selected source snapshot to the same local repository after fresh confirmation. '
    'The contract pins selected files, original HEAD/ref/index, message, author digest and the expected tree/commit. '
    'No automatic staging of other files, hooks, external filters, network or push. '
    'A partial ref/index update remains UNKNOWN and must not be replayed or rolled back automatically.')


def contract_for(p):
    return copy.deepcopy(dict(version=1,proposal_id=p['id'],proposal_digest=p['digest'],head_ref=p['head_ref'],
        parent_oid=p['head_oid'],commit_oid=p['commit_oid'],tree_oid=p['tree_oid'],index=p['index'],
        files=p['files'],message=p['message'],author_sha256=p['author_sha256']))


def validate(arguments):
    from agentguard.tools.git import GitTools
    if (type(arguments) is not dict or set(arguments)!={'project','commit_contract'} or arguments['project']!='.'
            or type(arguments['commit_contract']) is not str or len(arguments['commit_contract'].encode())>16384):raise ValueError('Exact bounded local commit contract required.')
    p=json.loads(arguments['commit_contract'],object_pairs_hook=_unique,
        parse_constant=lambda _:(_ for _ in ()).throw(ValueError('Invalid commit value.')))
    if (type(p) is not dict or set(p)!={'version','proposal_id','proposal_digest','head_ref','parent_oid','commit_oid','tree_oid','index','files','message','author_sha256'}
            or type(p['version']) is not int or p['version']!=1 or canonical(p)!=arguments['commit_contract']
            or type(p['proposal_id']) is not str or re.fullmatch('commit-[0-9a-f]{24}',p['proposal_id']) is None
            or any(type(p[k]) is not str or re.fullmatch('[0-9a-f]{64}',p[k]) is None for k in ('proposal_digest','author_sha256'))
            or any(type(p[k]) is not str or re.fullmatch('[0-9a-f]{40}',p[k]) is None for k in ('parent_oid','commit_oid','tree_oid'))
            or type(p['head_ref']) is not str or not p['head_ref'].startswith('refs/heads/') or len(p['head_ref'].encode())>1024
            or any(ord(c)<33 or ord(c)==127 for c in p['head_ref'])
            or type(p['message']) is not str or not p['message'].strip() or '\x00' in p['message'] or len(p['message'].encode())>4096
            or type(p['files']) is not list or not 1<=len(p['files'])<=10):raise ValueError('Invalid local commit contract.')
    index=p['index']
    if (type(index) is not dict or set(index)!={'identity','sha256'} or type(index['identity']) is not list or len(index['identity'])!=2
            or any(type(n) is not int or n<0 for n in index['identity']) or type(index['sha256']) is not str
            or re.fullmatch('[0-9a-f]{64}',index['sha256']) is None):raise ValueError('Invalid original Git index binding.')
    paths=[]
    for row in p['files']:
        if (type(row) is not dict or set(row)!={'path','identity','sha256','size','mode','tracked'}
                or GitTools._path(row['path'])!=row['path'] or row['path'] in paths or type(row['tracked']) is not bool
                or type(row['mode']) is not str or row['mode'] not in {'100644','100755'} or type(row['size']) is not int
                or not 0<=row['size']<=1024*1024):raise ValueError('Invalid selected commit file.')
        paths.append(row['path'])
        if row['identity'] is None:
            if row['sha256'] is not None or row['size']!=0 or not row['tracked']:raise ValueError('Invalid deleted commit file.')
        elif (type(row['identity']) is not list or len(row['identity'])!=2 or any(type(n) is not int or n<0 for n in row['identity'])
                or type(row['sha256']) is not str or re.fullmatch('[0-9a-f]{64}',row['sha256']) is None):raise ValueError('Invalid source identity in commit.')
    if sum(row['size'] for row in p['files'])>8*1024*1024:raise ValueError('Commit source input exceeds 8MiB.')
    return p


def validate_observation(arguments,*,request_id,project_identity,result,observation):
    p=validate(arguments)
    if (type(result) is not dict or result.get('isError') is not False or type(observation) is not dict or set(observation)!={'git_commit'}
            or result.get('structuredContent',{}).get('git_commit')!=observation['git_commit']):raise ValueError('Independent local commit readback required.')
    r=observation['git_commit']
    expected=dict(status='completed',proposal_id=p['proposal_id'],digest=p['proposal_digest'],head_ref=p['head_ref'],
        parent_oid=p['parent_oid'],commit_oid=p['commit_oid'],tree_oid=p['tree_oid'],paths=[f['path'] for f in p['files']],
        request_id=request_id,project_identity=project_identity)
    if (type(r) is not dict or set(r)!=set(expected)|{'index_sha256'} or any(r[k]!=v for k,v in expected.items())
            or type(r['index_sha256']) is not str or re.fullmatch('[0-9a-f]{64}',r['index_sha256']) is None):raise ValueError('Local commit differs from its original request and object.')
    return observation


def install(runtime,*,executor,observer):
    from .runtime import AgentRuntime
    if not isinstance(runtime,AgentRuntime) or not all(callable(v) for v in (executor,observer)):raise ValueError('Actual runtime and commit adapters required.')
    with runtime._lock:
        if runtime._closed or runtime._failed or runtime._operation_contexts or runtime._call_records or runtime.executors.for_tool(TOOL):raise GuardedOperationError('Commit capability must precede all calls.')
        def execute(frame):
            validate(frame.request.arguments())
            if frame.request.tool!=TOOL:raise GuardedOperationError('Commit capability cannot serve another tool.')
            return executor(frame)
        def observe(frame,result):
            return validate_observation(frame.request.arguments(),request_id=frame.request.request_id,project_identity=frame.resource.identity,
                result=result,observation=observer(frame,result))
        binding=ExecutorBinding(EXECUTOR_ID,TOOL,'file',execute,observe)
        registry=ExecutorRegistry();registry.register(*runtime.executors.bindings(),binding);registry.freeze()
        schema=dict(type='object',properties={k:dict(type='string') for k in ('project','commit_contract')},
            required=['project','commit_contract'],additionalProperties=False)
        source=runtime.authority.ledger.register(DESCRIPTION,'system','sdk://host-sdk/'+TOOL)
        event=runtime._event('tool_registration',server='host-sdk',tool=TOOL,description=DESCRIPTION,input_schema=schema,
            source_id=source.source_id,source_kind=source.kind,uri=source.uri,sha256=source.sha256,
            labels=list(source.labels),purposes=list(source.purposes),recipients=list(source.recipients),parent_ids=list(source.parent_ids))
        runtime.catalog=(*runtime.catalog,dict(name=TOOL,server='host-sdk',description=DESCRIPTION,inputSchema=schema))
        runtime.catalog_sources.append(source.source_id);runtime.context_sources.append(source.source_id)
        runtime._source_events[source.source_id]=event;runtime.executors=registry;runtime._project_git_commit_binding=binding
        return binding
