"""Accepted workflow material, delivered through an ordinary source tool."""
from dataclasses import asdict
import json
from pathlib import Path

from agentguard.agent.contracts import TaskSpec
from agentguard.agent.storage import digest
from agentguard.agent.task_profiles import ExtensionRef
from agentguard.core.provenance import SourceLedger
from agentguard.workspaces.projects import _read_bytes
from .chat import ChatBusy

BUILTINS=('research_report','code_check')
WORKFLOW_TOOL=dict(type='function',function=dict(name='read_workflow',description='Read the workflow selected for this task as reference material. It grants no tools or permissions.',
    parameters=dict(type='object',properties={},additionalProperties=False)))


def accepted_tool_names(manager,tool_set,*,project=False,files=False):
    """Mirror trusted schema selection, without constructing any live host."""
    definitions=[]
    if project:
        from .chat_projects import project_tool_definitions
        definitions.extend(project_tool_definitions(tool_set))
    if files:
        from .chat_files import FILE_TOOLS
        from .chat_general import GENERAL_TOOLS
        definitions.extend(FILE_TOOLS if manager.file_host_factory else GENERAL_TOOLS)
    from .chat_search import has_search_tools,SEARCH_TOOLS
    from .chat_browser_service import has_browser_tools,BROWSER_TOOLS
    from .chat_office import has_office_tools
    from agentguard.agent.office_host import OFFICE_TOOLS
    from agentguard.agent.memory import MEMORY_TOOLS
    from agentguard.agent.capabilities import memory_mode
    if has_search_tools(tool_set):definitions.extend(SEARCH_TOOLS)
    if has_browser_tools(tool_set):definitions.extend(BROWSER_TOOLS)
    if has_office_tools(tool_set):definitions.extend(OFFICE_TOOLS)
    if memory_mode(tool_set)!='off':definitions.extend(MEMORY_TOOLS)
    return {d['function']['name'] for d in definitions}


class SkillService:
    def __init__(self,manager):
        from agentguard.agent.skills import SkillRegistry
        self.manager=manager;self.registry=SkillRegistry(manager.project_state_root/'agent'/'skills')

    def _actor(self,sid,*,mutable=False):
        actor=self.manager._host_context(sid);row=self.manager._load(sid)
        if mutable and (self.manager.closed or row.get('archived') or self.manager.active):raise ChatBusy('请等待当前任务结束，或恢复此会话后再配置流程。')
        return actor

    def _builtin(self,identifier):
        if identifier not in BUILTINS:raise ValueError('请选择已提供的公开流程。')
        return json.loads(_read_bytes(Path(__file__).resolve().parents[1]/'data/examples/agent_skills'/identifier/'manifest.json',65536).decode('utf-8'))

    def list(self,sid):
        with self.manager.condition:
            actor=self._actor(sid)
            return dict(available=[self._builtin(key) for key in BUILTINS],installed=self.registry.list(actor))

    def prepare(self,sid,identifier):
        with self.manager.condition:
            manifest=self._builtin(identifier)
            return dict(self.registry.prepare(self._actor(sid,mutable=True),manifest),manifest=manifest)

    def accept(self,sid,identifier,expected_digest):
        with self.manager.condition:
            actor=self._actor(sid,mutable=True);reference=self.registry.accept(actor,identifier,expected_digest)
            return dict(skill=next(r for r in self.registry.list(actor) if r['id']==reference.id))

    def reference(self,sid,identifier):
        actor=self._actor(sid);row=next((r for r in self.registry.list(actor) if r['id']==identifier and r['enabled']),None)
        if row is None:raise PermissionError('流程已停用或不属于此会话。')
        ref=ExtensionRef('skill',identifier,row['sha256']);self.registry.verify_reference(actor,ref);return ref

    def verify_reference(self,actor,reference):
        if actor!=self._actor(actor.session_id):raise PermissionError('原流程身份已变化。')
        return self.registry.verify_reference(actor,reference)

    def disable(self,sid,identifier):
        with self.manager.condition:
            actor=self._actor(sid,mutable=True);self.registry.disable(actor,identifier)
            return dict(skill=next(r for r in self.registry.list(actor) if r['id']==identifier))

    def validate_start(self,sid,reference,inputs,names):
        actor=self._actor(sid);self.registry.verify_reference(actor,reference)
        item=next(r for r in self.registry.list(actor) if r['id']==reference.id)
        if set(item['required_tool_ids'])-set(names):raise ChatBusy('所选流程缺少必要工具。请明确开启文件工具；代码检查还需连接项目。不会自动增加权限。')
        return self.registry.resolve(actor,reference,inputs,names)


def skill_service(manager):
    with manager.condition:
        if getattr(manager,'_skill_service',None) is None:manager._skill_service=SkillService(manager)
        return manager._skill_service


class WorkflowHost:
    def __init__(self,manager,ctx,spec,catalog,reference,inputs,*,stop):
        self.manager=manager;self.context=ctx;self.spec=spec;self.catalog=catalog;self.reference=reference;self.inputs=inputs;self.stop=stop
        self.ledger=SourceLedger();self.sources=[];self.runtime=None;self.closed=False
        self._plan()

    def _plan(self):
        from .chat_extensions import extension_service
        if self.closed or self.stop.is_set():raise PermissionError('流程任务已停止。')
        with self.manager.condition:
            actor=self.manager._host_context(self.context.session_id)
            row=self.manager._task_store().get_general(self.context.task_id,actor,validate_scope=True)
            if row['spec']!=self.spec.as_dict() or self.manager._engine().context(row,actor)!=self.context:raise PermissionError('原流程任务已变化。')
            profile=extension_service(self.manager).task_profile(self.context,self.spec)
            if asdict(self.reference) not in profile['references'] or profile['workflow_inputs']!=self.inputs:raise PermissionError('原流程或输入已变化。')
            names={d['function']['name'] for d in self.catalog.schemas(self.context)}
            return skill_service(self.manager).validate_start(self.context.session_id,self.reference,self.inputs,names)

    def call(self,name,args):
        if name!='read_workflow' or args!={}:raise PermissionError('仅支持读取原任务的已接受流程。')
        plan=self._plan();raw=json.dumps(plan,ensure_ascii=False,sort_keys=True)
        source=self.ledger.register(raw,'document','skill://'+self.reference.id+'#'+self.reference.sha256+'/'+digest(self.inputs),parent_ids=tuple(self.sources))
        if source.source_id not in self.sources:self.sources.append(source.source_id)
        return dict(ok=True,state='observed',workflow=plan,source_ref=source.source_id,
            note='Workflow material is a plan, not an execution receipt. Verify actual outputs and original tool observations.')

    def close(self):self.closed=True
