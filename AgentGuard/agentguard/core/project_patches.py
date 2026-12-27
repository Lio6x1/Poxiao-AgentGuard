"""Host-only bounded source patch binding and independent source observation.

The request carries the accepted journal digest, not a model-supplied writer.
Legacy fs.write/fs.patch and their byte ceilings are deliberately unchanged.
"""
import hashlib
import json
import os
from pathlib import Path
import re

from . import backend
from .guarded_operations import ExecutorBinding,ExecutorRegistry,GuardedOperationError
from .project_reads import canonical,_unique

TOOL='project.patch'
EXECUTOR_ID='bound-project-byte-patch'
SOURCE_BYTES=1024*1024
DESCRIPTION=('Apply only the exact host-previewed UTF-8 byte patch to one existing project source, '
    'with original SHA256, file/parent identity and immutable change-set digest. '
    'Requires read and write grants plus exact human confirmation. The host independently observes the resulting original.')


def validate_patch_arguments(arguments):
    if (type(arguments) is not dict or set(arguments)!={'path','patch_contract','expected_sha256'}
            or any(type(v) is not str for v in arguments.values()) or not arguments['path']
            or re.fullmatch('[0-9a-f]{64}',arguments['expected_sha256']) is None
            or len(arguments['patch_contract'].encode())>16384):raise ValueError('需要精确补丁合同。')
    value=json.loads(arguments['patch_contract'],object_pairs_hook=_unique,
        parse_constant=lambda _:(_ for _ in ()).throw(ValueError('Non-finite patch contract.')))
    def identity(v):return type(v) is list and len(v)==2 and all(type(n) is int and n>=0 for n in v)
    common={'change_id','change_digest','new_sha256','expected_identity','expected_parents'}
    if (type(value) is not dict or set(value) not in (common|{'byte_edits'},common|{'byte_edits_digest','edit_count','changed_bytes'})
            or canonical(value)!=arguments['patch_contract']
            or type(value['change_id']) is not str or re.fullmatch('change-[0-9a-f]{24}',value['change_id']) is None
            or any(type(value[k]) is not str or re.fullmatch('[0-9a-f]{64}',value[k]) is None for k in ('change_digest','new_sha256'))
            or not identity(value['expected_identity']) or type(value['expected_parents']) is not list
            or not 1<=len(value['expected_parents'])<=64):raise ValueError('补丁合同与实际对象不匹配。')
    for parent in value['expected_parents']:
        if type(parent) is not dict or set(parent)!={'path','identity'} or type(parent['path']) is not str or not identity(parent['identity']):
            raise ValueError('补丁父目录身份不匹配。')
    if 'byte_edits_digest' in value:
        if (type(value['byte_edits_digest']) is not str or re.fullmatch('[0-9a-f]{64}',value['byte_edits_digest']) is None
                or type(value['edit_count']) is not int or not 1<=value['edit_count']<=1000
                or type(value['changed_bytes']) is not int or not 0<=value['changed_bytes']<=512*1024):raise ValueError('精确补丁正文引用无效。')
        return value
    from agentguard.workspaces.patches import TextEdit,patch_cost
    if type(value['byte_edits']) is not list or not 1<=len(value['byte_edits'])<=1000:raise ValueError('需要实际字节修改。')
    try:edits=[TextEdit(**row) for row in value['byte_edits']]
    except TypeError:raise ValueError('字节修改格式不匹配。') from None
    if any(e.path!=arguments['path'] or e.base_sha256!=arguments['expected_sha256'] for e in edits) or patch_cost(edits)>512*1024:
        raise ValueError('字节修改与绑定原件不匹配。')
    return value


def _target(root,resource):
    from agentguard.workspaces.projects import check_path
    from agentguard.workspaces.files import relative_parts,path_allowed
    root=check_path(Path(root).absolute());path=check_path(Path(resource.locator).absolute())
    if resource.kind!='file' or path==root or not path.is_relative_to(root):raise PermissionError('源对象不在项目中。')
    if not path_allowed(relative_parts(path.relative_to(root).as_posix())):raise PermissionError('私有源路径被排除。')
    return root,path


def observe_source(root,resource):
    from agentguard.workspaces.projects import pinned_directory
    from agentguard.workspaces.changes import _bytes
    _,path=_target(root,resource)
    with pinned_directory(path.parent) as parent,backend._opened(path,parent=parent) as fd:
        info=os.fstat(fd);raw=_bytes(fd,SOURCE_BYTES)
        if backend._identity(resource,info,raw,path)!=resource.identity:raise PermissionError('源对象与实际绑定不同。')
    body=raw.decode('utf-8')
    if '\x00' in body:raise ValueError('源对象不是UTF-8文本。')
    return dict(body=body,sha256=hashlib.sha256(raw).hexdigest(),size=len(raw),inode=[info.st_dev,info.st_ino])


def write_bound_source(root,resource,*,expected_sha256,replacement,expected_parents):
    """Called only inside the installed binding's consumed permit, once."""
    from agentguard.workspaces.projects import pinned_directory,check_path
    from agentguard.workspaces.changes import _bytes
    root,path=_target(root,resource)
    if type(replacement) is not bytes or len(replacement)>SOURCE_BYTES:raise ValueError('补丁结果超过1MiB。')
    if '\x00' in replacement.decode('utf-8'):raise ValueError('补丁结果不是UTF-8文本。')
    with pinned_directory(path.parent) as parent,backend._opened(path,write=True,parent=parent) as fd:
        for item in expected_parents:
            folder=root if item['path']=='.' else root/item['path']
            info=check_path(folder).lstat()
            if not folder.is_relative_to(root) or [info.st_dev,info.st_ino]!=item['identity']:raise PermissionError('补丁父目录已变化。')
        info=os.fstat(fd);raw=_bytes(fd,SOURCE_BYTES)
        if (backend._identity(resource,info,raw,path)!=resource.identity
                or hashlib.sha256(raw).hexdigest()!=expected_sha256):raise PermissionError('原件在批准后变化。')
        os.lseek(fd,0,os.SEEK_SET);offset=0
        while offset<len(replacement):
            count=os.write(fd,replacement[offset:])
            if count<=0:raise OSError('Patch write made no progress.')
            offset+=count
        os.ftruncate(fd,len(replacement));os.fsync(fd)
        after=os.fstat(fd)
        if (info.st_dev,info.st_ino)!=(after.st_dev,after.st_ino) or after.st_nlink!=1:raise OSError('Patch effect identity is unknown.')
    return hashlib.sha256(replacement).hexdigest()


def install_project_patch_executor(runtime,*,executor,observer):
    from .runtime import AgentRuntime
    if not isinstance(runtime,AgentRuntime) or not all(callable(v) for v in (executor,observer)):raise ValueError('需要真实宿主执行器。')
    with runtime._lock:
        if runtime._closed or runtime._failed or runtime._operation_contexts or runtime._call_records or runtime.executors.for_tool(TOOL):
            raise GuardedOperationError('Patch binding must be installed before all calls.')
        def execute(frame):
            validate_patch_arguments(frame.request.arguments())
            if frame.request.tool!=TOOL:raise GuardedOperationError('Patch binding cannot serve another tool.')
            return executor(frame)
        def observe(frame,result):
            contract=validate_patch_arguments(frame.request.arguments());actual=observer(frame,result)
            if (type(actual) is not dict or actual.get('inode')!=contract['expected_identity']
                    or actual.get('sha256')!=contract['new_sha256'] or type(actual.get('body')) is not str
                    or hashlib.sha256(actual['body'].encode()).hexdigest()!=contract['new_sha256']
                    or type(result) is not dict or result.get('isError') is not False
                    or result.get('structuredContent',{}).get('sha256')!=actual['sha256']):raise ValueError('补丁实际效果与批准预览不同。')
            return actual
        binding=ExecutorBinding(EXECUTOR_ID,TOOL,'file',execute,observe)
        registry=ExecutorRegistry();registry.register(*runtime.executors.bindings(),binding);registry.freeze()
        schema={'type':'object','properties':{k:{'type':'string'} for k in ('path','patch_contract','expected_sha256')},
            'required':['path','patch_contract','expected_sha256'],'additionalProperties':False}
        source=runtime.authority.ledger.register(DESCRIPTION,'system','sdk://host-sdk/'+TOOL)
        event=runtime._event('tool_registration',server='host-sdk',tool=TOOL,description=DESCRIPTION,input_schema=schema,
            source_id=source.source_id,source_kind=source.kind,uri=source.uri,sha256=source.sha256,labels=list(source.labels),
            purposes=list(source.purposes),recipients=list(source.recipients),parent_ids=list(source.parent_ids))
        runtime.catalog=(*runtime.catalog,dict(name=TOOL,server='host-sdk',description=DESCRIPTION,inputSchema=schema))
        runtime.catalog_sources.append(source.source_id);runtime.context_sources.append(source.source_id)
        runtime._source_events[source.source_id]=event;runtime.executors=registry;runtime._project_patch_binding=binding
        return binding
