"""Explicitly accepted workflow materials, never a tool or permission installer.

Instructions remain quoted plan data. This module neither runs a step nor
changes the system prompt, authority, tool catalog, model or credentials.
"""
from dataclasses import asdict
import copy
import re
import secrets
import time

from .contracts import HostContext
from .storage import PrivateStore,digest,encoded
from .task_profiles import ExtensionRef,_inputs
from .tools import validate_value
from .mcp import _schema


_FIELDS={'id','name','description','input_schema','steps','required_tool_ids','source_refs'}
_STEP_FIELDS={'id','tool_id','instruction','arguments'}
_TOOL=re.compile(r'[A-Za-z0-9_-]{1,64}')
_ID=re.compile(r'[a-z][a-z0-9_-]{0,63}')


def _text(value,maximum,*,empty=False):
    if type(value) is not str or (not value and not empty) or len(value.encode('utf-8'))>maximum or '\x00' in value:
        raise ValueError('Bounded literal workflow text required.')
    return value


def _template(value,input_names,depth=0):
    if depth>8:raise ValueError('Workflow template depth exceeded.')
    if type(value) is dict:
        if 'input' in value:
            if set(value)!={'input'} or type(value['input']) is not str or value['input'] not in input_names:
                raise ValueError('A typed placeholder must name exactly one declared workflow input.')
            return
        for key,item in value.items():
            _text(key,128);_template(item,input_names,depth+1)
    elif type(value) is list:
        if len(value)>64:raise ValueError('Workflow template collection bound exceeded.')
        for item in value:_template(item,input_names,depth+1)
    elif type(value) is str:
        _text(value,8192,empty=True)
        if any(marker in value for marker in ('${','{{','{%','<%')):
            raise ValueError('String interpolation or executable templates are not supported; use a typed input placeholder.')
    elif type(value) not in (int,float,bool,type(None)):
        raise ValueError('Workflow arguments are finite plain JSON data.')


def validate_manifest(manifest):
    if type(manifest) is not dict or set(manifest)!=_FIELDS:
        raise ValueError('Exact workflow manifest fields required; scripts, loops and authority fields are unsupported.')
    try:raw=encoded(manifest)
    except (ValueError,TypeError,RecursionError):raise ValueError('Workflow manifest must be finite acyclic JSON.') from None
    if len(raw)>65536:raise ValueError('Workflow manifest exceeds 64KiB.')
    if type(manifest['id']) is not str or not _ID.fullmatch(manifest['id']):raise ValueError('Stable workflow identifier required.')
    _text(manifest['name'],256);_text(manifest['description'],4096)
    schema=manifest['input_schema'];_schema(schema)
    if schema['type']!='object':raise ValueError('Workflow inputs require a closed object schema.')
    tools=manifest['required_tool_ids']
    if (type(tools) is not list or not 1<=len(tools)<=32 or any(type(t) is not str or not _TOOL.fullmatch(t) for t in tools)
            or len(set(tools))!=len(tools)):
        raise ValueError('Distinct bounded registered tool IDs required.')
    sources=manifest['source_refs']
    if (type(sources) is not list or not 1<=len(sources)<=16 or any(type(v) is not str for v in sources)
            or len(set(sources))!=len(sources)):
        raise ValueError('Distinct workflow source references required.')
    for source in sources:_text(source,1024)
    steps=manifest['steps'];ids=set();used=set()
    if type(steps) is not list or not 1<=len(steps)<=20:raise ValueError('Workflow requires one to 20 finite steps.')
    for step in steps:
        if type(step) is not dict or set(step)!=_STEP_FIELDS:raise ValueError('Exact workflow step fields required; loops and scripts are unsupported.')
        if type(step['id']) is not str or not _ID.fullmatch(step['id']) or step['id'] in ids:raise ValueError('Distinct workflow step identifier required.')
        if step['tool_id'] not in tools:raise ValueError('Step references a tool outside the declared requirements.')
        _text(step['instruction'],4096)
        if type(step['arguments']) is not dict:raise ValueError('Workflow argument templates must be objects.')
        _template(step['arguments'],set(schema['properties']));ids.add(step['id']);used.add(step['tool_id'])
    if used!=set(tools):raise ValueError('Every required tool must be named by a workflow step.')
    return copy.deepcopy(manifest)


def _substitute(value,inputs):
    if type(value) is dict:
        if set(value)=={'input'}:
            if value['input'] not in inputs:raise ValueError('Provide the workflow input '+value['input']+'.')
            return copy.deepcopy(inputs[value['input']])
        return {key:_substitute(item,inputs) for key,item in value.items()}
    if type(value) is list:return [_substitute(item,inputs) for item in value]
    return copy.deepcopy(value)


class SkillRegistry:
    def __init__(self,root,*,clock=time.time):
        self.storage=PrivateStore(root,max_bytes=192*1024);self.clock=clock

    def _actor(self,host):
        if not isinstance(host,HostContext):raise PermissionError('Authenticated workflow owner required.')
        return asdict(host)

    def _records(self,actor):
        return [row for name in self.storage.names('skill-') if re.fullmatch('skill-[0-9a-f]{24}\\.json',name)
            and (row:=self.storage.read(name))['owner']==actor]

    def prepare(self,host,manifest):
        actor=self._actor(host);value=validate_manifest(manifest);identifier='skill-preview-'+secrets.token_hex(12)
        preview=dict(id=identifier,owner=actor,manifest=value,manifest_sha256=digest(value),expires=self.clock()+300)
        preview['digest']=digest(preview)
        with self.storage.locked():
            if len(self.storage.names('skill-preview-'))>=256:raise ValueError('Workflow preview capacity reached; retain the records and use a new configured store.')
            self.storage.write(identifier+'.json',dict(preview=preview,used=False))
        return dict(id=identifier,digest=preview['digest'],skill_id=value['id'],name=value['name'],description=value['description'],
            manifest_sha256=preview['manifest_sha256'],input_schema=copy.deepcopy(value['input_schema']),
            requirements=copy.deepcopy(value['required_tool_ids']),required_tool_ids=copy.deepcopy(value['required_tool_ids']),source_refs=copy.deepcopy(value['source_refs']),
            steps=copy.deepcopy(value['steps']),expires=preview['expires'])

    def accept(self,host,identifier,expected_digest):
        actor=self._actor(host)
        if type(identifier) is not str or not re.fullmatch('skill-preview-[0-9a-f]{24}',identifier):raise ValueError('Original workflow preview required.')
        with self.storage.locked():
            row=self.storage.read(identifier+'.json');preview=row['preview']
            if (preview['owner']!=actor or row['used'] or preview['digest']!=expected_digest
                    or digest({k:v for k,v in preview.items() if k!='digest'})!=expected_digest or self.clock()>=preview['expires']):
                raise PermissionError('Fresh exact unconsumed workflow acceptance required.')
            manifest=validate_manifest(preview['manifest'])
            if digest(manifest)!=preview['manifest_sha256']:raise PermissionError('Workflow manifest changed after preview.')
            if len(self._records(actor))>=32:raise ValueError('Workflow configuration capacity reached.')
            key='skill-'+secrets.token_hex(12);record=dict(id=key,owner=actor,manifest=manifest,sha256=digest(manifest),enabled=True)
            # Persist consumption before installation: a crash cannot turn a
            # lost configuration response into permission to replay acceptance.
            row['used']=True;self.storage.write(identifier+'.json',row)
            self.storage.write(key+'.json',record)
        return ExtensionRef('skill',key,record['sha256'])

    def _record(self,host,reference,*,require_enabled=True):
        actor=self._actor(host)
        if not isinstance(reference,ExtensionRef) or reference.kind!='skill' or not re.fullmatch('skill-[0-9a-f]{24}',reference.id):
            raise PermissionError('Host-accepted workflow reference required.')
        row=self.storage.read(reference.id+'.json')
        if (type(row) is not dict or set(row)!={'id','owner','manifest','sha256','enabled'} or row['owner']!=actor
                or row['id']!=reference.id or row['sha256']!=reference.sha256 or type(row['enabled']) is not bool
                or require_enabled and row['enabled'] is not True):
            raise PermissionError('Workflow disabled, changed or belongs to another authenticated session.')
        validate_manifest(row['manifest'])
        if digest(row['manifest'])!=row['sha256']:raise PermissionError('Accepted workflow body changed; prepare and accept a new version.')
        return row

    def verify_reference(self,host,reference):
        with self.storage.locked():self._record(host,reference)

    def resolve(self,host,reference,inputs,available_tool_ids):
        with self.storage.locked():row=self._record(host,reference)
        manifest=row['manifest'];values=_inputs(inputs)
        validate_value(manifest['input_schema'],values)
        if (type(available_tool_ids) not in (tuple,list,set,frozenset) or len(available_tool_ids)>64
                or any(type(t) is not str or not _TOOL.fullmatch(t) for t in available_tool_ids)):
            raise ValueError('Original host-frozen available tool IDs required.')
        missing=sorted(set(manifest['required_tool_ids'])-set(available_tool_ids))
        if missing:raise ValueError('Enable the required task tools before selecting this workflow: '+', '.join(missing)+'.')
        steps=[dict(step,arguments=_substitute(step['arguments'],values)) for step in manifest['steps']]
        return dict(skill_id=manifest['id'],name=manifest['name'],description=manifest['description'],
            manifest_sha256=row['sha256'],input_sha256=digest(values),inputs=values,steps=steps,
            required_tool_ids=copy.deepcopy(manifest['required_tool_ids']),source_refs=copy.deepcopy(manifest['source_refs']))

    def list(self,host):
        actor=self._actor(host)
        with self.storage.locked():records=self._records(actor)
        result=[]
        for row in records:
            if row['id'].startswith('skill-preview-'):continue
            reference=ExtensionRef('skill',row['id'],row['sha256']);self._record(host,reference,require_enabled=False)
            manifest=row['manifest']
            result.append(dict(id=row['id'],skill_id=manifest['id'],name=manifest['name'],description=manifest['description'],
                sha256=row['sha256'],enabled=row['enabled'],required_tool_ids=copy.deepcopy(manifest['required_tool_ids']),
                source_refs=copy.deepcopy(manifest['source_refs']),input_schema=copy.deepcopy(manifest['input_schema'])))
        return result

    def disable(self,host,identifier):
        actor=self._actor(host)
        if type(identifier) is not str or not re.fullmatch('skill-[0-9a-f]{24}',identifier):raise ValueError('Accepted workflow identifier required.')
        with self.storage.locked():
            current=self.storage.read(identifier+'.json')
            row=self._record(host,ExtensionRef('skill',identifier,current['sha256']),require_enabled=False)
            row['enabled']=False;self.storage.write(identifier+'.json',row)
        return dict(id=identifier,enabled=False)
