"""Durable root-task accounting, independent of the single tool checkpoint.

Reservations are never refunds or authority. Unknown sends consume capacity.
The caller must also hold the actual task/tool/runtime permission.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass
import math
import secrets
import time

from .contracts import TaskBudget, TaskContext, label, sha
from .storage import PrivateStore

ROLES=frozenset({'planner','reviewer','summary','child'})


class BudgetExceeded(ValueError):
    pass


@dataclass(frozen=True)
class Reservation:
    id: str
    root_task_id: str
    role: str
    state: str


@dataclass(frozen=True)
class ToolReservation:
    id: str
    root_task_id: str
    call_id: str


@dataclass(frozen=True)
class BudgetView:
    api_reserved: int
    api_completed: int
    api_unknown: int
    api_pending: int
    tool_used: int
    input_tokens: int
    output_tokens: int
    usage_complete: bool
    deadline: float
    limits: dict
    roles: dict


def usage_values(value):
    if value is None:return None
    if type(value) is not dict or set(value)!={'input_tokens','output_tokens'} or any(
            type(v) is not int or not 0<=v<2**53 for v in value.values()):
        raise ValueError('Invalid observed token usage.')
    return dict(value)


class BudgetLedger:
    def __init__(self,directory,*,clock=time.time):
        self.storage=PrivateStore(directory)
        self.directory=self.storage.directory
        self.clock=clock

    def _now(self):
        value=self.clock()
        if type(value) not in (float,int) or not math.isfinite(value) or value<0:
            raise ValueError('Invalid host clock.')
        return value

    def _name(self,ctx):
        if not isinstance(ctx,TaskContext):raise PermissionError('Host task context required.')
        return ctx.root_task_id+'.json'

    def _row(self,ctx):
        row=self.storage.read(self._name(ctx))
        if (type(row) is not dict or set(row)!={'schema','owner','session','root','scope','limits','created','deadline','children','calls','tools'}
                or row['schema']!='agent-budget-v1' or row['root']!=ctx.root_task_id
                or row['owner']!=ctx.owner_id or row['session']!=ctx.session_id):
            raise PermissionError('Budget does not belong to this task context.')
        expected=row['scope'] if ctx.task_id==ctx.root_task_id else row['children'].get(ctx.task_id)
        if expected!=ctx.scope_digest:raise PermissionError('Unregistered child or changed scope.')
        TaskBudget(**row['limits']);sha(row['scope'])
        if (type(row['calls']) is not list or len(row['calls'])>row['limits']['api_requests']
                or type(row['tools']) is not list or len(row['tools'])>row['limits']['tool_calls']
                or type(row['children']) is not dict or len(row['children'])>2
                or type(row['deadline']) not in (int,float) or not math.isfinite(row['deadline'])
                or type(row['created']) not in (int,float) or not math.isfinite(row['created'])
                or row['created']<0 or row['deadline']>row['created']+row['limits']['deadline_seconds']):
            raise ValueError('Budget bounds or accounting changed.')
        identifiers=set()
        for item in row['calls']:
            if (type(item) is not dict or set(item)!={'id','task_id','role','request_digest','state','usage'}
                    or item['id'] in identifiers or not isinstance(item['id'],str)
                    or not item['id'].startswith(row['root']+':') or item['role'] not in ROLES
                    or item['state'] not in {'reserved','sent','completed','failed','unknown'}
                    or item['task_id']!=row['root'] and item['task_id'] not in row['children']):
                raise ValueError('Budget reservation changed.')
            identifiers.add(item['id']);sha(item['request_digest']);usage_values(item['usage'])
        keys=set()
        for item in row['tools']:
            if (type(item) is not dict or set(item)!={'id','task_id','call_id'}
                    or item['task_id']!=row['root'] and item['task_id'] not in row['children']):
                raise ValueError('Tool budget reservation changed.')
            label(item['call_id']);key=(item['task_id'],item['call_id'])
            if key in keys:raise ValueError('Duplicate tool reservation.')
            keys.add(key)
        return row

    def open_root(self,ctx,budget,*,deadline=None):
        if not isinstance(budget,TaskBudget) or ctx.task_id!=ctx.root_task_id:
            raise PermissionError('Only a root task can establish a budget.')
        name=self._name(ctx)
        with self.storage.locked():
            if self.storage.path(name).exists():
                row=self._row(ctx)
                if row['limits']!=asdict(budget) or deadline is not None and row['deadline']!=deadline:
                    raise PermissionError('Accepted task budget cannot be reset.')
            else:
                now=self._now();end=now+budget.deadline_seconds if deadline is None else deadline
                if type(end) not in (int,float) or not math.isfinite(end) or end<0 or end>now+budget.deadline_seconds:
                    raise ValueError('Invalid accepted deadline.')
                row=dict(schema='agent-budget-v1',owner=ctx.owner_id,session=ctx.session_id,
                    root=ctx.root_task_id,scope=ctx.scope_digest,limits=asdict(budget),
                    created=now,deadline=end,children={},calls=[],tools=[])
                self.storage.write(name,row)
            return self._view(row)

    def bind_child(self,parent,child):
        if parent.task_id!=parent.root_task_id or child.root_task_id!=parent.root_task_id or (child.owner_id,child.session_id)!=(parent.owner_id,parent.session_id) or child.task_id==parent.task_id:
            raise PermissionError('Child must belong to its authenticated root.')
        with self.storage.locked():
            row=self._row(parent)
            previous=row['children'].get(child.task_id)
            if previous and previous!=child.scope_digest:raise PermissionError('Child scope changed.')
            if not previous and len(row['children'])>=2:raise BudgetExceeded('Child task limit reached.')
            row['children'][child.task_id]=child.scope_digest
            self.storage.write(self._name(parent),row)

    def _check_time(self,row):
        if self._now()>=row['deadline']:raise BudgetExceeded('Task deadline reached.')

    def reserve(self,ctx,*,role,request_digest):
        sha(request_digest)
        if role not in ROLES:raise ValueError('Unknown model role.')
        with self.storage.locked():
            row=self._row(ctx);self._check_time(row)
            if len(row['calls'])>=row['limits']['api_requests']:raise BudgetExceeded('Total API budget reached.')
            identifier=ctx.root_task_id+':'+secrets.token_hex(16)
            item=dict(id=identifier,task_id=ctx.task_id,role=role,request_digest=request_digest,state='reserved',usage=None)
            row['calls'].append(item);self.storage.write(self._name(ctx),row)
            return Reservation(identifier,ctx.root_task_id,role,'reserved')

    def _reservation(self,identifier):
        if type(identifier) is not str:raise ValueError('Invalid reservation ID.')
        parts=identifier.split(':')
        if len(parts)!=2 or len(parts[1])!=32 or any(c not in '0123456789abcdef' for c in parts[1]):
            raise ValueError('Invalid reservation ID.')
        # The opaque token is held by trusted sender code, never in model schemas.
        row=self.storage.read(parts[0]+'.json')
        ctx=TaskContext(row['owner'],row['session'],row['root'],row['root'],row['scope'])
        row=self._row(ctx)
        found=next((item for item in row['calls'] if item['id']==identifier),None)
        if found is None:raise PermissionError('Unknown send reservation.')
        return ctx,row,found

    def mark_sent(self,identifier):
        with self.storage.locked():
            ctx,row,item=self._reservation(identifier);self._check_time(row)
            if item['state']!='reserved':raise PermissionError('Send reservation was already consumed.')
            item['state']='sent';self.storage.write(self._name(ctx),row)

    def settle(self,identifier,*,state,usage):
        if state not in {'completed','failed','unknown'}:raise ValueError('Invalid send outcome.')
        usage=usage_values(usage)
        with self.storage.locked():
            ctx,row,item=self._reservation(identifier)
            if item['state'] in {'completed','failed','unknown'}:
                if item['state']!=state or item['usage']!=usage:raise ValueError('Conflicting send settlement.')
                return self._view(row)
            if item['state']!='sent':raise PermissionError('A send must be durably marked before settlement.')
            item.update(state=state,usage=usage);self.storage.write(self._name(ctx),row)
            return self._view(row)

    def reserve_tool(self,ctx,call_id):
        label(call_id,'tool call')
        with self.storage.locked():
            row=self._row(ctx);self._check_time(row)
            if any(item['task_id']==ctx.task_id and item['call_id']==call_id for item in row['tools']):
                raise PermissionError('Tool call was already reserved.')
            if len(row['tools'])>=row['limits']['tool_calls']:raise BudgetExceeded('Root tool budget reached.')
            identifier='tool-'+secrets.token_hex(12)
            row['tools'].append(dict(id=identifier,task_id=ctx.task_id,call_id=call_id))
            self.storage.write(self._name(ctx),row)
            return ToolReservation(identifier,ctx.root_task_id,call_id)

    def _view(self,row):
        calls=row['calls'];usages=[item['usage'] for item in calls if item['usage'] is not None]
        return BudgetView(api_reserved=len(calls),api_completed=sum(c['state']=='completed' for c in calls),
            api_unknown=sum(c['state']=='unknown' for c in calls),api_pending=sum(c['state'] in {'reserved','sent'} for c in calls),
            tool_used=len(row['tools']),input_tokens=sum(v['input_tokens'] for v in usages),
            output_tokens=sum(v['output_tokens'] for v in usages),usage_complete=len(usages)==len(calls),
            deadline=row['deadline'],limits=dict(row['limits']),roles={role:sum(c['role']==role for c in calls) for role in sorted(ROLES) if any(c['role']==role for c in calls)})

    def view(self,ctx):
        with self.storage.locked():return self._view(self._row(ctx))
