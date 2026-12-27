"""Host-frozen tool schemas and adapters; not a second effect authority."""
from __future__ import annotations

import copy
import json
import math
import re

from .storage import digest,encoded

# This is the original engine's per-response structural ceiling. The task's
# independently accepted total budget is still checked before any dispatch.
MAX_TOOL_CALLS_PER_RESPONSE = 32


def validate_value(schema,value,depth=0):
    if depth>16 or type(schema) is not dict:raise ValueError('Bounded tool schema required.')
    kind=schema.get('type')
    kinds=kind if type(kind) is list else [kind]
    checks={'string':lambda v:type(v) is str,'integer':lambda v:type(v) is int,
        'number':lambda v:type(v) in (int,float) and math.isfinite(v),'object':lambda v:type(v) is dict,
        'array':lambda v:type(v) is list,'boolean':lambda v:type(v) is bool,'null':lambda v:v is None}
    if not kinds or any(k not in checks for k in kinds) or not any(checks[k](value) for k in kinds):
        raise ValueError('Tool argument type mismatch.')
    if 'enum' in schema and value not in schema['enum']:raise ValueError('Tool argument enum mismatch.')
    if type(value) is dict:
        props=schema.get('properties',{})
        if not set(schema.get('required',[]))<=set(value) or schema.get('additionalProperties',False) is False and set(value)-set(props):
            raise ValueError('Tool argument fields mismatch.')
        for key,item in value.items():
            if key in props:validate_value(props[key],item,depth+1)
    elif type(value) is list:
        if not schema.get('minItems',0)<=len(value)<=schema.get('maxItems',1024):raise ValueError('Tool array bound.')
        for item in value:validate_value(schema.get('items',{}),item,depth+1)
    elif type(value) is str:
        if not schema.get('minLength',0)<=len(value)<=schema.get('maxLength',98304):raise ValueError('Tool string bound.')
    elif type(value) in (int,float):
        if value<schema.get('minimum',-math.inf) or value>schema.get('maximum',math.inf):raise ValueError('Tool numeric bound.')


class BoundToolSchemas(list):
    """Only host Python can mint this type; JSON from HTTP/model is a plain list."""
    def __init__(self,definitions,ctx):
        super().__init__(copy.deepcopy(definitions));self.context=ctx;self.sha256=digest(list(self))
    def verify(self):
        if digest(list(self))!=self.sha256:raise ValueError('Host tool catalog changed after binding.')
        if len(self)>64 or len(encoded(list(self)))>128*1024:raise ValueError('Tool catalog capacity exceeded.')
        return self
    def validate_call(self,name,arguments):
        self.verify()
        definition=next((r['function'] for r in self if r['function']['name']==name),None)
        if definition is None or len(encoded(arguments))>96*1024:raise ValueError('Unregistered or oversized tool call.')
        validate_value(definition['parameters'],arguments)


class ToolCatalog:
    def __init__(self,ctx,*,before_dispatch=None,after_dispatch=None):
        self.ctx=ctx;self._definitions={};self._hosts={};self._registered_hosts={};self._shared=None;self._closed=False;self._frozen=False
        self.before_dispatch=before_dispatch
        self.after_dispatch=after_dispatch
    def register(self,definition,host_adapter):
        if self._closed or self._frozen or type(definition) is not dict or set(definition)!={'type','function'} or definition['type']!='function':
            raise ValueError('Trusted tool definition required.')
        value=definition['function'];name=value.get('name')
        if type(name) is not str or not re.fullmatch('[A-Za-z0-9_-]{1,64}',name) or name in self._definitions or type(value.get('parameters')) is not dict:
            raise ValueError('Invalid or duplicate host tool.')
        self._definitions[name]=copy.deepcopy(definition);self._hosts[name]=host_adapter
        self._registered_hosts[id(host_adapter)]=host_adapter
        if hasattr(host_adapter,'ledger') and hasattr(host_adapter,'sources'):
            if self._shared is None:self._shared=host_adapter
            elif host_adapter.ledger is not self._shared.ledger:
                # Constructors only registered identical host history; share the
                # actual ledger before any model/tool dispatch, not after effects.
                if getattr(host_adapter,'runtime',None) is not None:raise PermissionError('Cannot replace a live source ledger.')
                host_adapter.ledger=self._shared.ledger;host_adapter.sources=self._shared.sources
    def schemas(self,ctx):
        if ctx!=self.ctx:raise PermissionError('Tool catalog belongs to another task.')
        return BoundToolSchemas(list(self._definitions.values()),ctx).verify()
    def freeze(self,ctx,definitions):
        if ctx!=self.ctx or self._closed or self._frozen:raise PermissionError('Original open tool catalog required.')
        original=BoundToolSchemas(definitions,ctx).verify();names=[]
        for definition in original:
            if type(definition) is not dict or type(definition.get('function')) is not dict:
                raise ValueError('Original host tool definition required.')
            name=definition.get('function',{}).get('name')
            if name in names or name not in self._definitions or self._definitions[name]!=definition:
                raise ValueError('原任务的工具定义已变化，请新建任务。')
            names.append(name)
        self._definitions={name:self._definitions[name] for name in names}
        self._hosts={name:self._hosts[name] for name in names};self._frozen=True
        return self.schemas(ctx)
    def dispatch(self,ctx,call,*,stop):
        if ctx!=self.ctx or self._closed:raise PermissionError('Tool scope changed or closed.')
        if stop is not None and stop.is_set():raise ValueError('Task cancelled before tool dispatch.')
        name,args=call['name'],call['arguments'];self.schemas(ctx).validate_call(name,args)
        if self.before_dispatch is not None:self.before_dispatch(ctx,name,args)
        for host in {id(v):v for v in self._hosts.values()}.values():
            if getattr(host,'runtime',None) is not None:
                for sid in getattr(host,'sources',()):
                    if sid not in host.runtime.context_sources:host.runtime.add_source(sid)
        result=self._hosts[name].call(name,args)
        if self.after_dispatch is not None:self.after_dispatch(ctx,name,args,result)
        return result
    def call(self,name,args):return self.dispatch(self.ctx,dict(name=name,arguments=args),stop=None)
    def prepare_completion(self):
        if self._closed:raise PermissionError('Cannot complete a closed tool catalog.')
        for host in self._registered_hosts.values():
            hook=getattr(host,'prepare_completion',None)
            if hook is not None:hook()
    def close(self):
        self._closed=True
        first=None
        for host in self._registered_hosts.values():
            try:host.close()
            except Exception as error:first=first or error
        if first is not None:raise first
