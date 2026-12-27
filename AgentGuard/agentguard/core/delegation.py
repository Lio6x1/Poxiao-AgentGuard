"""Host-selected attenuated child scopes with autonomous bounded chat loops.

The model chooses whether/when to delegate and supplies a proposed subtask. It
cannot choose a process, client, grant, approval API or child-visible data scope.
"""
from dataclasses import dataclass,field
from types import MappingProxyType
import threading

from .authority import TaskContract
from .audit import verify_trace


class TreeBudget:
    def __init__(self,*,max_agents=4,max_turns=24,max_calls=64):
        if (type(max_agents) is not int or not 1<=max_agents<=4 or type(max_turns) is not int
                or not 1<=max_turns<=32 or type(max_calls) is not int or not 1<=max_calls<=64):
            raise ValueError('bounded shared delegation budget required')
        self.max_agents,self.max_turns,self.max_calls = max_agents,max_turns,max_calls
        self.agents,self.turns,self.calls = 1,0,0
        self._lock = threading.RLock()

    def _take(self,name,maximum,count):
        with self._lock:
            if getattr(self,name)+count>maximum:
                return False
            setattr(self,name,getattr(self,name)+count)
            return True

    def agent(self):
        return self._take('agents',self.max_agents,1)

    def release_agent(self):
        """Return one slot taken by ``agent`` for a child that was never built.

        The slot is charged when a launch is prepared, so a build that raises
        must hand it back: otherwise a failed grandchild build would make every
        later sibling and level look like a tree that had already grown past its
        bound. The root's own slot is never returned.
        """
        with self._lock:
            if self.agents <= 1:
                raise ValueError('no child agent slot is held')
            self.agents -= 1

    def turn(self):
        return self._take('turns',self.max_turns,1)

    def call_batch(self,count):
        return self._take('calls',self.max_calls,count)


@dataclass(frozen=True)
class DelegationPlan:
    contract: TaskContract
    visible_source_ids: tuple
    client: object
    plans: dict = field(default_factory=dict)
    max_turns: int = 4
    max_calls: int = 8
    backend_factory: object = None
    feedback_protocol: str = 'full-v1'

    def __post_init__(self):
        if (not isinstance(self.contract,TaskContract) or not callable(getattr(self.client,'chat',None))
                or type(self.visible_source_ids) not in {tuple,list} or len(self.visible_source_ids)>32
                or any(type(sid) is not str for sid in self.visible_source_ids)
                or type(self.plans) is not dict or len(self.plans)>4
                or type(self.max_turns) is not int or not 1<=self.max_turns<=8
                or type(self.max_calls) is not int or not 1<=self.max_calls<=16
                or type(self.feedback_protocol) is not str or self.feedback_protocol not in {'full-v1','audit-summary-v1'}
                or self.backend_factory is not None and not callable(self.backend_factory)):
            raise ValueError('host-selected bounded child plan required')
        object.__setattr__(self,'visible_source_ids',tuple(dict.fromkeys(self.visible_source_ids)))
        object.__setattr__(self,'plans',MappingProxyType(dict(self.plans)))


class DelegationBroker:
    def __init__(self,parent,plans,*,budget=None):
        if type(plans) is not dict or not 1<=len(plans)<=4 or budget is not None and not isinstance(budget,TreeBudget):
            raise ValueError('bounded trusted delegation mapping required')
        self.parent,self.budget = parent,budget or TreeBudget()
        self.entries = {}
        for locator,plan in plans.items():
            if type(locator) is not str or not isinstance(plan,DelegationPlan):
                raise ValueError('trusted delegation plan required')
            parent.authority._validate_child(plan.contract)
            resource = parent.authority.objects.resolve('file',locator)
            for sid in plan.visible_source_ids:
                source = parent.authority.ledger.get(sid)
                if 'credential' in source.labels:
                    raise ValueError('child-visible scope cannot include credentials')
            if resource.locator in self.entries:
                raise ValueError('duplicate actual child manifest')
            self.entries[resource.locator] = (resource.resource_id,resource.identity,plan)

    def _backends(self, plan, authority, source_ids):
        """Only the trusted host builds tools, after creating the child scope."""
        from .execution import ExecutionLab
        from .views import ExecutionView
        from .git_backend import GitLab
        from .git_views import GitExportView
        config = {} if plan.backend_factory is None else plan.backend_factory(authority, source_ids)
        if type(config) is not dict or set(config)-{'execution_labs','git_labs'}:
            raise ValueError('child backend factory must return only bounded host tool mappings')
        for key, labs in config.items():
            if type(labs) is not dict or len(labs)>16:
                raise ValueError('bounded child backend mappings required')
            for locator, lab in labs.items():
                if type(locator) is not str:
                    raise ValueError('canonical child backend locator required')
                if key == 'execution_labs':
                    if (not isinstance(lab,ExecutionLab) or lab.authority is not authority
                            or not isinstance(lab.view,ExecutionView) or lab.view.native
                            or lab.view.authority is not authority
                            or locator != lab.profile.resource.locator
                            or not lab.control_root.is_relative_to(self.parent.control_root)):
                        raise ValueError('child exec needs its own guarded authority and private controls')
                    lab.view.validate()
                else:
                    if (not isinstance(lab,GitLab) or not isinstance(lab.export_view,GitExportView)
                            or lab.export_view.authority is not authority or lab.export_view.lab is not lab
                            or locator != str(lab.repository)
                            or not lab.private.is_relative_to(self.parent.control_root)):
                        raise ValueError('child Git needs its own source-aware export and private controls')
                    lab.export_view.validate()
        return {key:dict(labs) for key,labs in config.items()}

    def dispatch(self,frame,dispatch_event,*,return_observer=None):
        from .runtime import AgentRuntime
        from .loop import run_task
        entry = self.entries.get(frame.resource.locator)
        if entry is None or entry[:2] != (frame.resource.resource_id,frame.resource.identity):
            raise ValueError('actual delegation manifest changed or is not host-selected')
        plan = entry[2]
        if not set(plan.visible_source_ids).issubset(frame.source_ids):
            raise ValueError('child source scope is not in the reviewed parent dependencies')
        if any('credential' in self.parent.authority.ledger.get(sid).labels for sid in frame.source_ids):
            raise PermissionError('credentials cannot enter child handoff')
        authority = self.parent.authority.create_child(plan.contract)
        if not self.budget.agent():
            raise ValueError('shared agent tree budget exhausted')
        handoff = self.parent.authority.ledger.derive(frame.request.arguments()['task'],frame.source_ids)
        sources = (*plan.visible_source_ids,handoff.source_id)
        start = self.parent._event('subagent_start',parents=(dispatch_event,),
            request_id=frame.request.request_id,child_agent_id=authority.contract.agent_id,
            child_task_id=authority.contract.task_id,source_ids=list(sources),
            granted_operations=[grant.operation for grant in authority.contract.grants])
        try:
            backends = self._backends(plan,authority,sources)
            child = AgentRuntime(authority,self.parent.control_root,source_ids=sources,
                endpoints=self.parent.transport.receivers,
                mcp_transport=getattr(self.parent.transport,'transport_mode','stdio'),
                url_sources={uri:reader for uri,reader in self.parent.url_sources.items()
                    if any(self.parent.authority.objects.resolve('network',uri).resource_id in grant.resource_ids
                           and grant.operation=='read' for grant in authority.contract.grants)},
                memory_labs={locator:store for locator,store in self.parent.memory_labs.items()
                    if any(self.parent.authority.objects.resolve('file',locator).resource_id in grant.resource_ids
                           for grant in authority.contract.grants)},
                semantic_client=None if self.parent.reviewer is None else self.parent.reviewer.client,
                semantic_protocol='features' if self.parent.reviewer is None else self.parent.reviewer.protocol,
                semantic_focus_uncertain=False if self.parent.reviewer is None else self.parent.reviewer.focus_uncertain,
                semantic_context_scope=False if self.parent.reviewer is None else self.parent.reviewer.context_scope,
                semantic_uncertainty_policy=self.parent.semantic_uncertainty_policy,
                delegations=dict(plan.plans),_delegation_budget=self.budget,
                _file_responsibilities=self.parent.file_responsibilities, **backends)
        except BaseException as error:
            self.parent._event('subagent_failure',parents=(start,),
                request_id=frame.request.request_id,child_agent_id=authority.contract.agent_id,
                stage='backend_setup',error_type=type(error).__name__,child_inference_started=False)
            raise
        # Include observed main/sibling history, never a model-declared sequence.
        child._call_records.update(self.parent._call_records)
        try:
            record = run_task(child,plan.client,frame.request.arguments()['task'],
                max_turns=plan.max_turns,max_calls=plan.max_calls,
                require_token_evidence=getattr(self.parent,'_require_token_evidence',False),
                feedback_protocol=plan.feedback_protocol)
        finally:
            child.close()
            self.parent._call_records.update(child._call_records)
        events = verify_trace(child.trace_path,expected_head=child.trace.head)
        returned = self.parent._event('subagent_return',parents=(start,),
            request_id=frame.request.request_id,child_agent_id=authority.contract.agent_id,
            state=record.state,trace_path=str(child.trace_path),trace_head=child.trace.head,
            child_first_event_id=events[0]['event_id'],child_last_event_id=events[-1]['event_id'],
            start_event_id=start,final_source_id=record.final_source_id,
            model_turns=record.model_turns,tool_calls=record.tool_calls,
            token_input_verified=record.token_input_verified,cleanup_confirmed=True)
        # This callback is a host-only channel, after verifying the actual child
        # trace. Result text and structuredContent cannot supply causal parents.
        if return_observer is not None:
            return_observer(returned)
        return {'content':[{'type':'text','text':record.final_text}],
                'structuredContent':dict(body=record.final_text,child_state=record.state,
                    source_ids=[] if record.final_source_id is None else [record.final_source_id],
                    trace_path=str(child.trace_path),trace_head=child.trace.head,
                    subagent_return_event_id=returned),
                'isError':record.state!='completed'}
