"""Immutable product contracts. Only authenticated host code builds contexts."""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
import re


def label(value, field_name='identifier'):
    if type(value) is not str or not re.fullmatch(r'[A-Za-z0-9_.:-]{1,128}', value):
        raise ValueError('Invalid ' + field_name + '.')
    return value


def sha(value):
    if type(value) is not str or not re.fullmatch('[0-9a-f]{64}', value):
        raise ValueError('Invalid host digest.')
    return value


@dataclass(frozen=True)
class HostContext:
    owner_id: str
    session_id: str
    authenticated_identity_ref: str

    def __post_init__(self):
        for value in (self.owner_id, self.session_id, self.authenticated_identity_ref):
            label(value)


@dataclass(frozen=True)
class TaskContext:
    owner_id: str
    session_id: str
    task_id: str
    root_task_id: str
    scope_digest: str

    def __post_init__(self):
        label(self.owner_id); label(self.session_id); sha(self.scope_digest)
        for value in (self.task_id, self.root_task_id):
            if type(value) is not str or not re.fullmatch('task-[0-9a-f]{24}', value):
                raise ValueError('Invalid task identity.')


@dataclass(frozen=True)
class TaskBudget:
    api_requests: int = 32
    tool_calls: int = 32
    deadline_seconds: int = 900

    def __post_init__(self):
        for key, maximum in (('api_requests',128),('tool_calls',512),('deadline_seconds',86400)):
            value=getattr(self,key)
            if type(value) is not int or not 1 <= value <= maximum:
                raise ValueError('Invalid task budget: '+key)


@dataclass(frozen=True)
class ExecutionTarget:
    kind: str = 'conversation'
    project_id: str | None = None
    device_id: str | None = None

    def __post_init__(self):
        if self.kind not in ('conversation','local_project','remote_project'):
            raise ValueError('Invalid execution target.')
        if self.kind == 'conversation':
            if self.project_id is not None or self.device_id is not None:
                raise ValueError('Conversation target cannot include a project or device.')
        else:
            if type(self.project_id) is not str or not re.fullmatch('project-[0-9a-f]{24}',self.project_id):
                raise ValueError('Invalid project target.')
            if self.kind == 'remote_project':
                label(self.device_id,'device')
            elif self.device_id is not None:
                raise ValueError('Local target cannot include a remote device.')


@dataclass(frozen=True)
class TaskSpec:
    session_id: str
    request_id: str
    goal: str
    target: ExecutionTarget = field(default_factory=ExecutionTarget)
    artifact_ids: tuple[str,...] = ()
    tool_set_id: str = 'none'
    budget: TaskBudget = field(default_factory=TaskBudget)

    def __post_init__(self):
        label(self.session_id)
        if type(self.request_id) is not str or not re.fullmatch('[a-zA-Z0-9_-]{1,80}',self.request_id):
            raise ValueError('Invalid request ID.')
        if type(self.goal) is not str or not self.goal.strip() or len(self.goal.encode('utf-8'))>16384:
            raise ValueError('Invalid accepted goal.')
        if not isinstance(self.target,ExecutionTarget) or not isinstance(self.budget,TaskBudget):
            raise ValueError('Validated task target and budget required.')
        label(self.tool_set_id,'tool set')
        if type(self.artifact_ids) is not tuple or len(self.artifact_ids)>40 or len(set(self.artifact_ids))!=len(self.artifact_ids):
            raise ValueError('Invalid artifact references.')
        for identifier in self.artifact_ids: label(identifier,'artifact')

    def as_dict(self):
        value=asdict(self); value['artifact_ids']=list(self.artifact_ids)
        return value

    @classmethod
    def from_dict(cls,value):
        allowed={'session_id','request_id','goal','target','artifact_ids','tool_set_id','budget'}
        if type(value) is not dict or set(value)-allowed or not {'session_id','request_id','goal'} <= set(value):
            raise ValueError('Invalid task fields; authority is host-owned.')
        parts=dict(value)
        try:
            raw=parts.pop('target',{})
            if type(raw) is not dict: raise ValueError('Invalid target.')
            parts['target']=ExecutionTarget(**raw)
            raw=parts.pop('budget',{})
            if type(raw) is not dict: raise ValueError('Invalid budget.')
            parts['budget']=TaskBudget(**raw)
            raw=parts.get('artifact_ids',[])
            if type(raw) is not list: raise ValueError('Invalid attachments.')
            parts['artifact_ids']=tuple(raw)
            return cls(**parts)
        except TypeError:
            raise ValueError('Invalid task contract fields.') from None


@dataclass(frozen=True)
class TaskStep:
    id: str
    title: str
    state: str
    evidence_refs: tuple[str,...] = ()


@dataclass(frozen=True)
class ToolResult:
    state: str
    content_ref: str | None = None
    artifact_ids: tuple[str,...] = ()
    receipt_refs: tuple[str,...] = ()
    error_code: str | None = None


@dataclass(frozen=True)
class ArtifactRef:
    id: str
    owner_id: str
    session_id: str
    task_id: str | None
    mime: str
    size: int
    sha256: str
    source_refs: tuple[str,...] = ()
    parent_ids: tuple[str,...] = ()


@dataclass(frozen=True)
class TaskEvent:
    task_id: str
    sequence: int
    kind: str
    payload_ref: str
    step_id: str | None = None


@dataclass(frozen=True)
class TaskView:
    id: str
    state: str
    steps: tuple[TaskStep,...] = ()
    budget: dict = field(default_factory=dict)
    artifact_ids: tuple[str,...] = ()
    pending_approval: dict | None = None
    requires_reconciliation: bool = False
