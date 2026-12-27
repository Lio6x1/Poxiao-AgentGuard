"""Host-only child identity binding, separate from the unchanged task journal.

This is bookkeeping, not a delegation permit. The caller must already be inside
the original guarded prepare adapter, and must retain the actual child Authority.
No model, task, authority or root budget is created here. A pending record is a
crash fence; it is never recovered by silently re-binding a new live instance.
"""
from dataclasses import asdict
import copy
import re

from .contracts import HostContext,TaskContext,TaskSpec
from .storage import PrivateStore,digest

_ALLOWED=frozenset({'list_files','read_file','write_file'})
_FIELDS={'schema','state','host','parent_context','context','parent_spec','child_spec',
    'parent_created','parent_deadline','child_created','child_deadline','tool_ids','parent_tool_ids','tool_digest'}


def _tools(value,*,child=False):
    if (type(value) is not tuple or not 1<=len(value)<=(3 if child else 64)
            or any(type(v) is not str or not re.fullmatch('[A-Za-z0-9_-]{1,64}',v) for v in value)
            or len(set(value))!=len(value) or child and not set(value)<=_ALLOWED):
        raise ValueError('Distinct bounded host-frozen tool IDs required; children cannot delegate.')
    return tuple(sorted(value))


def child_tool_set(tool_ids):
    return 'child-files-'+digest(list(_tools(tool_ids,child=True)))[:32]


def _identity(row):
    return {key:row[key] for key in ('id','sid','owner_id','identity_ref','scope_digest','spec','created','deadline')}


def _root_context(row,host):
    return TaskContext(host.owner_id,row['sid'],row['id'],row['id'],row['scope_digest'])


class ChildTasks:
    def __init__(self,root,task_store,budget):
        self.storage=PrivateStore(root,max_bytes=192*1024);self.tasks=task_store;self.budget=budget
        if self.storage.directory in (task_store.directory,budget.directory):
            raise ValueError('Child bindings require a disjoint private record directory.')

    def _actor(self,host):
        if not isinstance(host,HostContext):raise PermissionError('Original authenticated child task owner required.')
        return asdict(host)

    def _row(self,task_id,host,*,validate_scope=True):
        self._actor(host)
        row=self.tasks.get_general(task_id,host,validate_scope=validate_scope)
        if row.get('schema')!='agent-task-v2':raise PermissionError('Only accepted product tasks can be bound to children.')
        return row

    def _child_name(self,task_id):return 'child-'+task_id[5:]+'.json'
    def _root_name(self,task_id):return 'root-'+task_id[5:]+'.json'

    def _index(self,parent,host):
        name=self._root_name(parent.task_id)
        if not self.storage.path(name).exists():return dict(schema='agent-child-index',parent_context=asdict(parent),host=asdict(host),children=[])
        row=self.storage.read(name)
        if (type(row) is not dict or set(row)!={'schema','parent_context','host','children'}
                or row['schema']!='agent-child-index' or row['parent_context']!=asdict(parent) or row['host']!=asdict(host)
                or type(row['children']) is not list or len(row['children'])>2
                or any(type(key) is not str or not re.fullmatch('task-[0-9a-f]{24}',key) for key in row['children'])
                or len(set(row['children']))!=len(row['children'])):
            raise PermissionError('Original root child membership changed.')
        return row

    def _parent(self,parent,host,*,validate_scope=True):
        if not isinstance(parent,TaskContext) or parent.task_id!=parent.root_task_id:
            raise PermissionError('Only the original root may delegate; child depth is one.')
        row=self._row(parent.task_id,host,validate_scope=validate_scope)
        if _root_context(row,host)!=parent or row['spec']['tool_set_id'].startswith('child-files-'):
            raise PermissionError('Original root context or authority changed.')
        if self.storage.path(self._child_name(parent.task_id)).exists():raise PermissionError('A child cannot be promoted to a root.')
        return row

    def _scope(self,parent,child,tool_ids,parent_tool_ids):
        parent_spec=TaskSpec.from_dict(parent['spec']);child_spec=TaskSpec.from_dict(child['spec'])
        tools=_tools(tool_ids,child=True);parent_tools=_tools(parent_tool_ids)
        if (child['id']==parent['id'] or child['sid']!=parent['sid'] or child['owner_id']!=parent['owner_id']
                or child['identity_ref']!=parent['identity_ref'] or child_spec.target!=parent_spec.target
                or not set(child_spec.artifact_ids)<=set(parent_spec.artifact_ids)
                or not set(tools)<=set(parent_tools) or child_spec.tool_set_id!=child_tool_set(tools)
                or child['created']!=parent['created'] or child['deadline']>parent['deadline']
                or child['budget']!=parent['budget']):
            raise PermissionError('Child target, source, deadline, budget or tools exceed the original parent scope.')
        return tools,parent_tools

    def _validate(self,value,host,*,ctx=None,validate_scope=True):
        if (type(value) is not dict or set(value)!=_FIELDS or value.get('schema')!='agent-child-binding'
                or value.get('state')!='bound' or value['host']!=self._actor(host)):
            raise PermissionError('Child binding is pending, changed or belongs to another owner.')
        try:
            parent=TaskContext(**value['parent_context']);child=TaskContext(**value['context'])
            actual_parent=self._parent(parent,host,validate_scope=validate_scope);actual_child=self._row(child.task_id,host,validate_scope=validate_scope)
            tools,parent_tools=self._scope(actual_parent,actual_child,tuple(value['tool_ids']),tuple(value['parent_tool_ids']))
        except (TypeError,KeyError,ValueError):raise PermissionError('Original child binding fields changed.') from None
        expected=TaskContext(host.owner_id,actual_child['sid'],actual_child['id'],parent.root_task_id,actual_child['scope_digest'])
        if (child!=expected or ctx is not None and ctx!=child or value['parent_spec']!=actual_parent['spec']
                or value['child_spec']!=actual_child['spec'] or value['parent_created']!=actual_parent['created']
                or value['parent_deadline']!=actual_parent['deadline'] or value['child_created']!=actual_child['created']
                or value['child_deadline']!=actual_child['deadline'] or value['tool_ids']!=list(tools)
                or value['parent_tool_ids']!=list(parent_tools) or value['tool_digest']!=digest(list(tools))):
            raise PermissionError('Original immutable child task binding changed.')
        if child.task_id not in self._index(parent,host)['children']:
            raise PermissionError('Child no longer belongs to its original root membership.')
        self.budget.view(child)  # Actual original budget must also know this exact scope.
        return copy.deepcopy(value)

    def register(self,parent_ctx,child_task_id,host,*,tool_ids,parent_tool_ids):
        parent=self._parent(parent_ctx,host);child=self._row(child_task_id,host)
        tools,parent_tools=self._scope(parent,child,tool_ids,parent_tool_ids)
        ctx=TaskContext(host.owner_id,child['sid'],child['id'],parent_ctx.root_task_id,child['scope_digest'])
        name=self._child_name(child['id'])
        with self.storage.locked():
            if self.storage.path(name).exists():
                previous=self._validate(self.storage.read(name),host,ctx=ctx)
                if previous['tool_ids']!=list(tools) or previous['parent_tool_ids']!=list(parent_tools):
                    raise PermissionError('Original child registration cannot be rebound.')
                return ctx
            index=self._index(parent_ctx,host)
            if child['id'] in index['children']:raise PermissionError('A pending child registration requires explicit investigation, not replay.')
            if len(index['children'])>=2:raise PermissionError('The original root already reserved its two child slots.')
            if parent['state']!='running' or parent['requires_reconciliation'] or child['state']!='running' or child['events'] or child['pending']:
                raise PermissionError('Only fresh child tasks of a live reconciled parent may be bound.')
            # Root membership reserves capacity before any budget binding. A
            # crash at either write leaves a fence and never frees/replays a slot.
            index['children'].append(child['id']);self.storage.write(self._root_name(parent_ctx.task_id),index)
            row=dict(schema='agent-child-binding',state='pending',host=asdict(host),parent_context=asdict(parent_ctx),context=asdict(ctx),
                parent_spec=copy.deepcopy(parent['spec']),child_spec=copy.deepcopy(child['spec']),
                parent_created=parent['created'],parent_deadline=parent['deadline'],child_created=child['created'],child_deadline=child['deadline'],
                tool_ids=list(tools),parent_tool_ids=list(parent_tools),tool_digest=digest(list(tools)))
            self.storage.write(name,row)
            self.budget.bind_child(parent_ctx,ctx)
            row['state']='bound';self.storage.write(name,row)
        return ctx

    def context(self,row,host):
        if type(row) is not dict or 'id' not in row:raise PermissionError('Actual task row required.')
        # Resolving historical identity grants no execution: Engine.run and
        # record() separately require the current target. Detached projects
        # must retain readable task/budget history for the same owner.
        actual=self._row(row['id'],host,validate_scope=False)
        try:same=_identity(actual)==_identity(row)
        except KeyError:same=False
        if not same:raise PermissionError('Supplied task row differs from its accepted original.')
        with self.storage.locked():
            name=self._child_name(actual['id'])
            if self.storage.path(name).exists():return TaskContext(**self._validate(self.storage.read(name),host,validate_scope=False)['context'])
            if actual['spec']['tool_set_id'].startswith('child-files-'):
                raise PermissionError('An orphan or pending child cannot become a new root task.')
        return _root_context(actual,host)

    def record(self,ctx,host):
        if not isinstance(ctx,TaskContext) or ctx.task_id==ctx.root_task_id:raise PermissionError('Original bound child context required.')
        with self.storage.locked():return self._validate(self.storage.read(self._child_name(ctx.task_id)),host,ctx=ctx)

    def children(self,parent_ctx,host,*,validate_scope=True):
        self._parent(parent_ctx,host,validate_scope=validate_scope)
        with self.storage.locked():
            index=self._index(parent_ctx,host)
            return [self._validate(self.storage.read(self._child_name(key)),host,validate_scope=validate_scope) for key in index['children']]
