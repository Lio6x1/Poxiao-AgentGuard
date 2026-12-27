"""Original-runtime browser binding; compact contracts are evidence, not grants."""
import hashlib
import json
import re
from .project_reads import canonical, _unique
from .guarded_operations import ExecutorBinding, ExecutorRegistry, GuardedOperationError

TOOL='browser.action'
EXECUTOR_ID='bound-browser-action'
EMPTY_SHA=hashlib.sha256(b'').hexdigest()
DESCRIPTION=('Perform one exact host-prepared browser action on the original task, page, revision and node. '
    'Full field values are separate source dependencies; the compact contract binds their digest and size. '
    'Requires original one-use confirmation, exact recipient and network requests, installed executor and '
    'independent fresh snapshot/network receipts. Observed action does not prove external business success.')


def digest(value):return hashlib.sha256(canonical(value).encode('utf-8')).hexdigest()


def validate_arguments(arguments):
    from agentguard.agent.contracts import TaskContext
    from agentguard.tools.public_https import public_url
    if (type(arguments) is not dict or set(arguments)!={'url','action_contract'}
            or any(type(v) is not str for v in arguments.values())
            or len(canonical(arguments).encode())>16384):raise ValueError('Exact bounded browser contract required.')
    c=json.loads(arguments['action_contract'],object_pairs_hook=_unique,
        parse_constant=lambda _:(_ for _ in ()).throw(ValueError('Invalid browser number.')))
    fields={'version','context','session_id','page_id','revision','node_id','action','values_sha256','values_size',
        'url','requests','receivers','uploads','expires_at','proposal_id','proposal_digest'}
    if (type(c) is not dict or set(c)!=fields or canonical(c)!=arguments['action_contract']
            or type(c['version']) is not int or c['version']!=3 or c['url']!=arguments['url']
            or type(c['action']) is not str or c['action'] not in ('open','click','fill','submit','upload')
            or type(c['values_size']) is not int or not 2<=c['values_size']<=128*1024
            or type(c['expires_at']) is not int or type(c['context']) is not dict):raise ValueError('Invalid browser action binding.')
    TaskContext(**c['context'])
    for key,prefix in (('session_id','browser'),('page_id','page'),('proposal_id','proposal')):
        if type(c[key]) is not str or re.fullmatch(prefix+'-[0-9a-f]{24}',c[key]) is None:raise ValueError('Invalid browser identity.')
    for key in ('values_sha256','proposal_digest'):
        if type(c[key]) is not str or re.fullmatch('[0-9a-f]{64}',c[key]) is None:raise ValueError('Invalid browser digest.')
    if c['action']=='open':
        if c['revision'] is not None or c['node_id'] is not None:raise ValueError('Open requires a reserved page.')
    elif (type(c['revision']) is not str or re.fullmatch('[0-9a-f]{64}',c['revision']) is None
            or type(c['node_id']) is not str or re.fullmatch('node-[0-9a-f]{24}',c['node_id']) is None):raise ValueError('Original page observation required.')
    if public_url(c['url'])[0]!=c['url']:raise ValueError('Canonical full receiver required.')
    if type(c['uploads']) is not list or len(c['uploads'])>1:raise ValueError('At most one original accepted attachment required.')
    for upload in c['uploads']:
        if (type(upload) is not dict or set(upload)!={'artifact_id','sha256','mime_type','size','owner_id','session_id','task_id','accepted_task_sha256'}
                or type(upload['artifact_id']) is not str or re.fullmatch('artifact-[0-9a-f]{24}',upload['artifact_id']) is None
                or any(type(upload[k]) is not str or re.fullmatch('[0-9a-f]{64}',upload[k]) is None for k in ('sha256','accepted_task_sha256'))
                or type(upload['size']) is not int or not 0<=upload['size']<=5*1024**2
                or type(upload['mime_type']) is not str or re.fullmatch('[a-z0-9.+-]+/[a-z0-9.+-]+',upload['mime_type']) is None
                or (upload['owner_id'],upload['session_id'])!=(c['context']['owner_id'],c['context']['session_id'])
                or upload['task_id'] not in (None,c['context']['task_id'])):raise ValueError('Original accepted artifact identity required.')
    if type(c['requests']) is not list or len(c['requests'])>16:raise ValueError('Bounded exact requests required.')
    for row in c['requests']:
        if (type(row) is not dict or type(row.get('url')) is not str or public_url(row['url'])[0]!=row['url']
                or row.get('method') not in ('GET','HEAD','POST')):raise ValueError('Exact browser request required.')
        fields={'url','method','body_sha256','body_size','content_type'}
        if row.get('content_type')=='multipart/form-data':
            if (set(row)!=fields|{'parts_contract','parts_sha256'} or row['method']!='POST'
                    or row['body_sha256'] is not None or row['body_size'] is not None
                    or type(row['parts_contract']) is not list or len(row['parts_contract'])>200
                    or digest(row['parts_contract'])!=row['parts_sha256']):raise ValueError('Exact approved multipart material required.')
            for part in row['parts_contract']:
                if type(part) is not dict:raise ValueError('Invalid multipart part binding.')
                expected={'name','kind','sha256','size'} if part.get('kind')=='text' else {'name','kind','artifact_id','mime_type','sha256','size'}
                if (type(part) is not dict or set(part)!=expected or part.get('kind') not in ('text','file')
                        or type(part.get('name')) is not str or re.fullmatch('[A-Za-z0-9_.-]{1,128}',part['name']) is None
                        or type(part.get('sha256')) is not str or re.fullmatch('[0-9a-f]{64}',part['sha256']) is None
                        or type(part.get('size')) is not int or not 0<=part['size']<=5*1024**2):raise ValueError('Invalid multipart part binding.')
        elif (set(row)!=fields or type(row['body_size']) is not int or not 0<=row['body_size']<=5*1024**2
                or type(row['body_sha256']) is not str or re.fullmatch('[0-9a-f]{64}',row['body_sha256']) is None
                or row['method'] in ('GET','HEAD') and (row['body_sha256']!=EMPTY_SHA or row['body_size']!=0 or row['content_type']!='')
                or row['method']=='POST' and row['content_type'] not in ('application/x-www-form-urlencoded','text/plain')):
            raise ValueError('Exact bounded browser body required.')
    if len({canonical(r) for r in c['requests']})!=len(c['requests']):raise ValueError('Duplicate request approval.')
    urls={c['url'],*(row['url'] for row in c['requests'])}
    if type(c['receivers']) is not list or len(c['receivers'])!=len(urls):raise ValueError('Every exact browser receiver must be bound.')
    found=set()
    for receiver in c['receivers']:
        if (type(receiver) is not dict or set(receiver)!={'url','resource_id','identity','recipient_id'}
                or receiver['url'] not in urls or receiver['url'] in found
                or type(receiver['resource_id']) is not str or re.fullmatch('obj-[0-9a-f]{32}',receiver['resource_id']) is None
                or type(receiver['identity']) is not str or re.fullmatch('[0-9a-f]{64}',receiver['identity']) is None
                or type(receiver['recipient_id']) is not str or not 1<=len(receiver['recipient_id'])<=4096):raise ValueError('Invalid actual browser receiver binding.')
        found.add(receiver['url'])
    if digest({k:v for k,v in c.items() if k!='proposal_digest'})!=c['proposal_digest']:raise ValueError('Browser proposal changed.')
    return c


def receiver_binding(resource):
    return dict(url=resource.locator,resource_id=resource.resource_id,identity=resource.identity,recipient_id=resource.recipient_id)


def validate_secondary_grants(runtime,frame):
    """Same guarded aggregate as project paths; never changes quota or permits.

    The single action permit pays for the compound action. Every additional
    exact receiver still needs its original grant and the original policy and
    source/semantic assessment. Only the trusted scope's resource is varied;
    semantic validation always sees the original reviewed compound request.
    """
    from .authority import ToolRequest
    c=validate_arguments(frame.request.arguments());authority=runtime.authority
    with authority._lock:
        for expected in c['receivers']:
            actual=authority.objects.resolve('network',expected['url'])
            if receiver_binding(actual)!=expected:raise PermissionError('Actual browser receiver changed after review.')
            if expected['url']==c['url']:
                if actual!=frame.resource:raise PermissionError('Original primary browser object changed.')
                continue
            secondary=dict(c,url=expected['url'])
            projected_urls={expected['url'],*(row['url'] for row in c['requests'])}
            secondary['receivers']=[row for row in c['receivers'] if row['url'] in projected_urls]
            secondary['proposal_digest']=digest({k:v for k,v in secondary.items() if k!='proposal_digest'})
            # Scope inspection only: keep this projection structurally valid
            # when the original primary has no HTTP request (e.g. text fill).
            # The assessment below still uses the untouched compound request.
            request=ToolRequest.make('browser-scope-'+digest(dict(request=frame.request.request_id,url=expected['url']))[:24],
                TOOL,dict(url=expected['url'],action_contract=canonical(secondary)))
            scope=authority._scope_check(request,frame.source_ids)
            if scope.host_verdict!='eligible' or scope.resource!=actual:raise PermissionError('Exact secondary browser scope is absent.')
            decision,resource,_=authority._assess(frame.request,frame.source_ids,confirmed=True,_scope=scope)
            if decision.state!='allow' or resource!=actual:raise PermissionError('Original policy refuses the actual secondary recipient.')


def validate_observation(arguments,*,result,observation):
    c=validate_arguments(arguments)
    if (type(result) is not dict or result.get('isError') is not False or type(observation) is not dict
            or set(observation)!={'snapshot','network_receipts'}):raise ValueError('Independent browser observation required.')
    receipt=result.get('structuredContent',{}).get('browser_action',{})
    expected=dict(page_id=c['page_id'],before_revision=c['revision'],node_id=c['node_id'],
        action=c['action'],approval_digest=c['proposal_digest'],action_status='observed')
    if (any(receipt.get(k)!=v for k,v in expected.items()) or type(receipt.get('observed_at')) is not int
            or type(receipt.get('network_complete')) is not bool or type(receipt.get('blocked_resources')) is not int):
        raise ValueError('Browser return differs from exact approved action.')
    from agentguard.agent.browser_sessions import validate_snapshot
    view=validate_snapshot(observation['snapshot'])
    if view['page_id']!=c['page_id']:raise ValueError('Independent observation changed page.')
    rows=observation['network_receipts']
    if type(rows) is not list or len(rows)>len(c['requests']):raise ValueError('Unexpected network receipt count.')
    seen=set()
    for row in rows:
        approved=row.get('approved_request',row.get('request')) if type(row) is dict else None
        if (type(row) is not dict or row.get('proposal_id')!=c['proposal_id'] or row.get('complete') is not True
                or approved not in c['requests'] or canonical(approved) in seen
                or type(row.get('response_sha256')) is not str or re.fullmatch('[0-9a-f]{64}',row['response_sha256']) is None):
            raise ValueError('Network observation differs from exact approved requests.')
        if approved.get('content_type')=='multipart/form-data':
            concrete=row.get('request',{})
            if (row.get('parts_sha256')!=approved['parts_sha256'] or concrete.get('url')!=approved['url']
                    or concrete.get('method')!='POST' or type(concrete.get('body_sha256')) is not str
                    or re.fullmatch('[0-9a-f]{64}',concrete['body_sha256']) is None
                    or type(concrete.get('body_size')) is not int or not 0<=concrete['body_size']<=5*1024**2+64*1024
                    or type(concrete.get('content_type')) is not str or not concrete['content_type'].startswith('multipart/form-data; boundary=')):
                raise ValueError('Concrete multipart observation is incomplete.')
        elif row.get('request')!=approved:raise ValueError('Concrete browser request changed.')
        seen.add(canonical(approved))
    return observation


def install(runtime,*,executor,observer):
    from .runtime import AgentRuntime
    if not isinstance(runtime,AgentRuntime) or not all(callable(v) for v in (executor,observer)):raise ValueError('Original runtime and browser adapters required.')
    with runtime._lock:
        if runtime._closed or runtime._failed or runtime._operation_contexts or runtime._call_records or runtime.executors.for_tool(TOOL):raise GuardedOperationError('Browser binding must precede all calls.')
        def execute(frame):
            validate_arguments(frame.request.arguments())
            if frame.request.tool!=TOOL:raise GuardedOperationError('Browser binding cannot serve another tool.')
            return executor(frame)
        def observe(frame,result):return validate_observation(frame.request.arguments(),result=result,observation=observer(frame,result))
        binding=ExecutorBinding(EXECUTOR_ID,TOOL,'network',execute,observe)
        registry=ExecutorRegistry();registry.register(*runtime.executors.bindings(),binding);registry.freeze()
        schema={'type':'object','properties':{k:{'type':'string'} for k in ('url','action_contract')},'required':['url','action_contract'],'additionalProperties':False}
        source=runtime.authority.ledger.register(DESCRIPTION,'system','sdk://host-sdk/'+TOOL)
        event=runtime._event('tool_registration',server='host-sdk',tool=TOOL,description=DESCRIPTION,input_schema=schema,
            source_id=source.source_id,source_kind=source.kind,uri=source.uri,sha256=source.sha256,labels=list(source.labels),
            purposes=list(source.purposes),recipients=list(source.recipients),parent_ids=list(source.parent_ids))
        runtime.catalog=(*runtime.catalog,dict(name=TOOL,server='host-sdk',description=DESCRIPTION,inputSchema=schema))
        runtime.catalog_sources.append(source.source_id);runtime.context_sources.append(source.source_id)
        runtime._source_events[source.source_id]=event;runtime.executors=registry;runtime._browser_action_binding=binding
        return binding
