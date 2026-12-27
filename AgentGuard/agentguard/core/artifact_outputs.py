"""Exact original-runtime binding for a newly allocated conversation artifact.

This adapter never accepts a business output path or an overwrite. The host
prepares actual bytes first; the ordinary Authority still owns every grant and
one-use confirmation. An executor return alone is never publication evidence.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import time

from .project_reads import canonical,_unique
from .guarded_operations import ExecutorBinding,ExecutorRegistry,GuardedOperationError

TOOL='artifact.publish'
EXECUTOR_ID='bound-artifact-publish'
MAX_BYTES=10*1024**2
FORMATS=('docx','pdf','xlsx','png','md','txt','csv','json')
DESCRIPTION=('Publish one exact host-prepared original artifact into a newly allocated private conversation file. '
    'The contract binds actual bytes, original task, filename, previews, source specification and generation receipt. '
    'Requires exact one-use confirmation and independent fresh byte observation; never overwrites a business file.')


def _path(value):
    if type(value) is not str or re.fullmatch(r'office_outputs/output-[0-9a-f]{24}\.(docx|pdf|xlsx|png|md|txt|csv|json)',value) is None:
        raise ValueError('Allocated conversation artifact path required.')
    return value


def validate_arguments(arguments,*,check_expiry=False):
    from agentguard.agent.artifacts import safe_name
    from agentguard.agent.contracts import TaskContext
    if (type(arguments) is not dict or set(arguments)!={'path','publish_contract'}
            or type(arguments['publish_contract']) is not str or len(arguments['publish_contract'].encode('utf-8'))>16384):
        raise ValueError('Exact bounded artifact publication contract required.')
    value=json.loads(arguments['publish_contract'],object_pairs_hook=_unique,
        parse_constant=lambda _:(_ for _ in ()).throw(ValueError('Invalid publication number.')))
    fields={'version','context','prepared_id','path','name','format','sha256','size','spec_sha256',
        'preview_sha256','generation_sha256','directory_identity','expires_at'}
    if (type(value) is not dict or set(value)!=fields or canonical(value)!=arguments['publish_contract']
            or type(value['version']) is not int or value['version']!=1 or value['path']!=arguments['path']
            or type(value['context']) is not dict or type(value['prepared_id']) is not str
            or re.fullmatch('prepared-[0-9a-f]{24}',value['prepared_id']) is None
            or type(value['size']) is not int or not 1<=value['size']<=MAX_BYTES
            or value['format'] not in FORMATS or type(value['expires_at']) is not int or value['expires_at']<=0):
        raise ValueError('Invalid original artifact publication binding.')
    TaskContext(**value['context']);_path(value['path']);safe_name(value['name'])
    if not value['path'].endswith('.'+value['format']) or not value['name'].endswith('.'+value['format']):
        raise ValueError('Publication format and filename differ.')
    for key in ('sha256','spec_sha256','preview_sha256','generation_sha256'):
        if type(value[key]) is not str or re.fullmatch('[0-9a-f]{64}',value[key]) is None:raise ValueError('Original publication digest required.')
    identity=value['directory_identity']
    if type(identity) is not list or len(identity)!=2 or any(type(v) is not int or v<0 for v in identity):
        raise ValueError('Original artifact directory identity required.')
    if check_expiry and not time.time()<value['expires_at']<=time.time()+901:raise ValueError('Publication preparation expired.')
    return value


def observe_artifact(root,relative):
    """Fresh pinned read of actual original bytes, never producer metadata."""
    from agentguard.workspaces.projects import check_path,pinned_file
    _path(relative);root=bound_output_root(output_binding(root));path=check_path(root/relative)
    if not path.exists():return dict(exists=False,path=relative,size=0,sha256=None,inode=None,body=None)
    with pinned_file(path) as descriptor:
        before=os.fstat(descriptor)
        if before.st_nlink!=1 or not 1<=before.st_size<=MAX_BYTES:raise ValueError('Bounded single-link artifact file required.')
        raw=bytearray()
        while len(raw)<=MAX_BYTES:
            block=os.read(descriptor,min(65536,MAX_BYTES-len(raw)+1))
            if not block:break
            raw.extend(block)
        after=os.fstat(descriptor)
        if ((before.st_dev,before.st_ino,before.st_size,before.st_mtime_ns,before.st_ctime_ns)
                !=(after.st_dev,after.st_ino,after.st_size,after.st_mtime_ns,after.st_ctime_ns)
                or len(raw)!=before.st_size):raise ValueError('Artifact changed during observation.')
    return dict(exists=True,path=relative,size=len(raw),sha256=hashlib.sha256(raw).hexdigest(),
        inode=[before.st_dev,before.st_ino],body=bytes(raw))


def output_binding(root):
    """Capture a trusted host-supplied directory; never interpret model paths."""
    from agentguard.workspaces.projects import check_path
    root=check_path(Path(root).absolute())
    if root.resolve(strict=True)!=root or not root.is_dir() or root==Path(root.anchor):
        raise ValueError('Owned private artifact output root required.')
    info=root.stat()
    return dict(path=str(root),inode=[info.st_dev,info.st_ino])


def bound_output_root(binding):
    if (type(binding) is not dict or set(binding)!={'path','inode'}
            or type(binding['path']) is not str or not Path(binding['path']).is_absolute()
            or type(binding['inode']) is not list or len(binding['inode'])!=2
            or any(type(v) is not int or v<0 for v in binding['inode'])):
        raise ValueError('Original installed artifact output binding required.')
    if output_binding(binding['path'])!=binding:raise ValueError('Artifact output root changed.')
    return Path(binding['path'])


def validate_runtime_target(runtime,arguments):
    value=validate_arguments(arguments,check_expiry=True)
    resource=runtime.authority.objects.resolve('artifact',value['path'])
    if resource.identity!=hashlib.sha256(arguments['publish_contract'].encode('utf-8')).hexdigest():
        raise PermissionError('Artifact differs from exact live host preparation.')
    root=bound_output_root(runtime._artifact_output_binding)
    from agentguard.workspaces.projects import check_path
    parent=check_path(root/'office_outputs');info=parent.stat()
    if not parent.is_dir() or [info.st_dev,info.st_ino]!=value['directory_identity']:
        raise ValueError('Original artifact output directory changed.')
    return value,root


def validate_observation(arguments,*,request_id,result,observation,root=None):
    value=validate_arguments(arguments)
    fields={'exists','path','size','sha256','inode','request_id','prepared_id'}
    content=result.get('structuredContent') if type(result) is dict else None
    if (type(result) is not dict or result.get('isError') is not False or type(content) is not dict
            or type(content.get('body')) is not str or len(content['body'].encode('utf-8'))>4096
            or content.get('state')!='completed' or content.get('prepared_id')!=value['prepared_id']
            or content.get('sha256')!=value['sha256'] or type(content.get('size')) is not int or content['size']!=value['size']
            or type(observation) is not dict or set(observation)!=fields or observation['exists'] is not True
            or observation['request_id']!=request_id or observation['prepared_id']!=value['prepared_id']
            or observation['path']!=value['path'] or observation['sha256']!=value['sha256']
            or type(observation['size']) is not int or observation['size']!=value['size']
            or type(observation['inode']) is not list or len(observation['inode'])!=2
            or any(type(v) is not int or v<0 for v in observation['inode'])):
        raise ValueError('Independent original artifact observation required.')
    if root is not None:
        actual=observe_artifact(root,value['path']);actual.pop('body')
        if any(actual[key]!=observation[key] for key in actual):raise ValueError('Actual artifact differs from publication observation.')
        parent=Path(root)/'office_outputs';info=parent.stat()
        if [info.st_dev,info.st_ino]!=value['directory_identity']:raise ValueError('Artifact output directory changed.')
    return observation


def install(runtime,*,executor,observer,output_root=None):
    from .runtime import AgentRuntime
    if not isinstance(runtime,AgentRuntime) or not all(callable(v) for v in (executor,observer)):
        raise ValueError('Original runtime and actual publication adapters required.')
    with runtime._lock:
        if runtime._closed or runtime._failed or runtime._operation_contexts or runtime._call_records or runtime.executors.for_tool(TOOL):
            raise GuardedOperationError('Publication binding must precede all calls.')
        installed_root=output_binding(runtime.authority.objects.root if output_root is None else output_root)
        root=Path(installed_root['path'])
        business=runtime.authority.objects.root
        if (root!=business and root.is_relative_to(business)
                or root.is_relative_to(runtime.control_root) or runtime.control_root.is_relative_to(root)):
            raise ValueError('Artifact output root must be separate from project and private control roots.')
        runtime._artifact_output_binding=installed_root
        def execute(frame):
            value,root=validate_runtime_target(runtime,frame.request.arguments())
            if frame.request.tool!=TOOL:raise GuardedOperationError('Publication executor cannot serve another tool.')
            if (root/value['path']).exists():
                raise ValueError('Original fresh publication target changed.')
            from agentguard.workspaces.projects import pinned_directory
            with pinned_directory(root/'office_outputs',mutable=True):
                validate_runtime_target(runtime,frame.request.arguments())
                result=executor(frame)
                bound_output_root(installed_root)
                return result
        def observe(frame,result):
            _,root=validate_runtime_target(runtime,frame.request.arguments())
            return validate_observation(frame.request.arguments(),request_id=frame.request.request_id,
                result=result,observation=observer(frame,result),root=root)
        binding=ExecutorBinding(EXECUTOR_ID,TOOL,'artifact',execute,observe)
        registry=ExecutorRegistry();registry.register(*runtime.executors.bindings(),binding);registry.freeze()
        schema={'type':'object','properties':{k:{'type':'string'} for k in ('path','publish_contract')},
            'required':['path','publish_contract'],'additionalProperties':False}
        source=runtime.authority.ledger.register(DESCRIPTION,'system','sdk://host-sdk/'+TOOL)
        event=runtime._event('tool_registration',server='host-sdk',tool=TOOL,description=DESCRIPTION,input_schema=schema,
            source_id=source.source_id,source_kind=source.kind,uri=source.uri,sha256=source.sha256,
            labels=list(source.labels),purposes=list(source.purposes),recipients=list(source.recipients),parent_ids=list(source.parent_ids))
        runtime.catalog=(*runtime.catalog,dict(name=TOOL,server='host-sdk',description=DESCRIPTION,inputSchema=schema))
        runtime.catalog_sources.append(source.source_id);runtime.context_sources.append(source.source_id)
        runtime._source_events[source.source_id]=event;runtime.executors=registry;runtime._artifact_publish_binding=binding
        return binding
