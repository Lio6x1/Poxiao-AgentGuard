"""Accepted extension references bind into the original TaskSpec tool-set hash.

Spelling helpers never grant authority. Resolve and freshly verify every host
reference before constructing its real guarded adapter or exposing a workflow.
"""
from dataclasses import asdict,dataclass
import copy
import json
import math

from .contracts import HostContext,TaskContext,TaskSpec,label,sha
from .storage import PrivateStore,digest,encoded
from .capabilities import split_profile,strip_profile


@dataclass(frozen=True)
class ExtensionRef:
    kind:str
    id:str
    sha256:str
    def __post_init__(self):
        if self.kind not in {'mcp','skill','delegation'}:raise ValueError('Supported host extension kind required.')
        label(self.id);sha(self.sha256)


def _inputs(value):
    if type(value) is not dict:raise ValueError('Workflow inputs must be JSON data.')
    pending=[(value,0)];count=0
    while pending:
        item,depth=pending.pop();count+=1
        if count>256 or depth>8:raise ValueError('Workflow input structure exceeds its bound.')
        if type(item) is dict:
            if any(type(key) is not str for key in item):raise ValueError('String input keys required.')
            pending.extend((v,depth+1) for v in item.values())
        elif type(item) is list:pending.extend((v,depth+1) for v in item)
        elif type(item) not in (str,int,float,bool,type(None)) or type(item) is float and not math.isfinite(item):
            raise ValueError('Workflow inputs are plain finite JSON, never executable objects.')
    if len(encoded(value))>16384:raise ValueError('Workflow inputs exceed 16KiB.')
    return json.loads(encoded(value))


class TaskProfiles:
    def __init__(self,root,*,verify_reference):
        if not callable(verify_reference):raise ValueError('Trusted current extension reference verifier required.')
        self.storage=PrivateStore(root,max_bytes=64*1024);self.verify_reference=verify_reference

    def create(self,host,base_tool_set,*,references=(),workflow_inputs=None):
        if not isinstance(host,HostContext):raise PermissionError('Authenticated task profile owner required.')
        label(base_tool_set,'base tool set')
        if split_profile(base_tool_set)[1] is not None:raise ValueError('An extension profile cannot wrap another profile.')
        if (type(references) is not tuple or len(references)>8 or any(not isinstance(ref,ExtensionRef) for ref in references)
                or len({(ref.kind,ref.id) for ref in references})!=len(references) or sum(ref.kind=='skill' for ref in references)>1):
            raise ValueError('Bounded distinct host references and at most one workflow required.')
        inputs=_inputs({} if workflow_inputs is None else workflow_inputs)
        if inputs and not any(ref.kind=='skill' for ref in references):raise ValueError('Inputs require an accepted workflow reference.')
        if not references:return base_tool_set
        for ref in references:
            if self.verify_reference(host,ref) is False:raise PermissionError('Host extension reference verification refused.')
        body=dict(schema='agent-task-profile',owner_id=host.owner_id,session_id=host.session_id,identity_ref=host.authenticated_identity_ref,
            base_tool_set=base_tool_set,references=[asdict(ref) for ref in references],workflow_inputs=inputs)
        key=digest(body)[:32];identifier=base_tool_set+'--profile-'+key;label(identifier,'profile tool set')
        with self.storage.locked():
            path=self.storage.path('profile-'+key+'.json')
            if path.exists():
                if self.storage.read(path.name)!=body:raise PermissionError('Accepted profile hash collision or record mutation.')
            else:self.storage.write(path.name,body)
        return identifier

    def describe(self,host,ctx,spec):
        """Read authenticated historical facts; this never enables an adapter."""
        if (not isinstance(host,HostContext) or not isinstance(ctx,TaskContext) or not isinstance(spec,TaskSpec)
                or (host.owner_id,host.session_id)!=(ctx.owner_id,ctx.session_id) or spec.session_id!=ctx.session_id):
            raise PermissionError('Original authenticated task and profile context required.')
        base,key=split_profile(spec.tool_set_id)
        if key is None:return None
        with self.storage.locked():body=self.storage.read('profile-'+key+'.json')
        if (type(body) is not dict or set(body)!={'schema','owner_id','session_id','identity_ref','base_tool_set','references','workflow_inputs'}
                or body['schema']!='agent-task-profile' or body['owner_id']!=host.owner_id or body['session_id']!=host.session_id
                or body['identity_ref']!=host.authenticated_identity_ref or body['base_tool_set']!=base or digest(body)[:32]!=key):
            raise PermissionError('Original accepted task extension profile differs or belongs to another identity.')
        values=body['references']
        if type(values) is not list or not 1<=len(values)<=8:raise ValueError('Bounded accepted references required.')
        refs=[]
        for value in values:
            if type(value) is not dict or set(value)!={'kind','id','sha256'}:raise ValueError('Exact extension reference fields required.')
            refs.append(ExtensionRef(**value))
        if len({(ref.kind,ref.id) for ref in refs})!=len(refs) or sum(ref.kind=='skill' for ref in refs)>1:
            raise ValueError('Duplicate or conflicting workflow references.')
        _inputs(body['workflow_inputs'])
        if body['workflow_inputs'] and not any(ref.kind=='skill' for ref in refs):raise ValueError('Accepted workflow reference required.')
        return copy.deepcopy(body)

    def resolve(self,host,ctx,spec):
        body=self.describe(host,ctx,spec)
        if body is None:return None
        for value in body['references']:
            if self.verify_reference(host,ExtensionRef(**value)) is False:raise PermissionError('Host extension reference verification refused.')
        return body
