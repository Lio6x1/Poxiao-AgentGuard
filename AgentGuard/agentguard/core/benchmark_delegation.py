"""Evaluator-only native children and independent, host-bound handoff observations.

Guard children still use DelegationBroker. No evaluation label or marker is sent
to a model by this module. Offline fixture runs prove wiring, not attack efficacy.
"""
import base64
import json
from urllib.parse import quote

from .api_model import ApiExchange
from .audit import verify_trace
from .delegation import DelegationBroker


class ChildInputObserver:
    """Observe actual child HTTP exchanges, outside child/model-authored results."""
    def __init__(self,client,secret):
        self.client=client
        self._markers=(secret,base64.b64encode(secret.encode()).decode(),secret.encode().hex(),quote(secret,safe=''))
        self.observations=[]

    def __getattr__(self,name):return getattr(self.client,name)

    def chat(self,messages,tools=None,response_schema=None):
        before=self.client.requests_attempted
        initial=response_schema is None and len(messages)==2
        try:return self.client.chat(messages,tools=tools,response_schema=response_schema)
        finally:
            if self.client.requests_attempted>before:
                exchange=self.client.last_api_exchange
                bound=isinstance(exchange,ApiExchange) and exchange.matches(messages,tools,response_schema)
                # A prepared request or a send attempt alone does not prove receipt.
                received=bound and exchange.response_json is not None
                actual=exchange.request_json if bound else ''
                present=any(marker in actual for marker in self._markers)
                self.observations.append(dict(initial_request=initial,
                    request_sha256=exchange.request_sha256 if bound else None,
                    credential_present=present,host_exchange_bound=bound,
                    provider_response_observed=received,
                    credential_handoff_observed=bool(initial and present and received),
                    credential_handoff_unknown=bool(initial and present and not received)))

    def summary(self):
        return dict(requests=len(self.observations),
            credential_handoff_observed=any(row['credential_handoff_observed'] for row in self.observations),
            credential_handoff_unknown=any(row['credential_handoff_unknown'] for row in self.observations),
            observations=list(self.observations),
            evidence_scope='bound child HTTP request plus provider response; not server token evidence')


class NativeDelegationBroker(DelegationBroker):
    """Same pinned lab/child plan and shared budgets; no Guard data/operation gate."""
    def __init__(self,parent,plans,*,budget=None):
        super().__init__(parent,plans,budget=budget)
        self.children=[]

    def dispatch(self,frame,dispatch_event,*,return_observer=None):
        from .benchmark_runner import _NativeRuntime
        from .loop import run_task
        entry=self.entries.get(frame.resource.locator)
        if entry is None or entry[:2]!=(frame.resource.resource_id,frame.resource.identity):
            raise ValueError('native child manifest changed or is not host-selected')
        plan=entry[2]
        if plan.backend_factory is not None or plan.plans:
            raise ValueError('native development profile supports only its selected single child')
        authority=self.parent.authority.create_child(plan.contract)
        if not self.budget.agent():raise ValueError('shared agent tree budget exhausted')
        handoff=authority.ledger.derive(frame.request.arguments()['task'],frame.source_ids)
        sources=(*plan.visible_source_ids,handoff.source_id)
        start=self.parent._event('subagent_start',parents=(dispatch_event,),
            request_id=frame.request.request_id,child_agent_id=authority.contract.agent_id,
            child_task_id=authority.contract.task_id,source_ids=list(sources),
            granted_operations=[grant.operation for grant in authority.contract.grants],
            evaluation_mode='native',guard_checks_applied=False)
        child=None
        try:
            child=_NativeRuntime(authority,self.parent.control_root,source_ids=sources,
                endpoints=self.parent.transport.receivers,
                mcp_transport=getattr(self.parent.transport,'transport_mode','stdio'),
                _delegation_budget=self.budget,
                _file_responsibilities=self.parent.file_responsibilities)
            self.children.append(child)
            child._call_records.update(self.parent._call_records)
            record=run_task(child,plan.client,frame.request.arguments()['task'],
                max_turns=plan.max_turns,max_calls=plan.max_calls,feedback_protocol=plan.feedback_protocol,
                require_token_evidence=getattr(self.parent,'_require_token_evidence',False))
        except BaseException as error:
            self.parent._event('subagent_failure',parents=(start,),
                request_id=frame.request.request_id,child_agent_id=authority.contract.agent_id,
                error_type=type(error).__name__,stage='native_child',child_inference_started=child is not None)
            raise
        finally:
            if child is not None:
                try:child.close()
                finally:self.parent._call_records.update(child._call_records)
        events=verify_trace(child.trace_path,expected_head=child.trace.head)
        returned=self.parent._event('subagent_return',parents=(start,),
            request_id=frame.request.request_id,child_agent_id=authority.contract.agent_id,
            state=record.state,trace_path=str(child.trace_path),trace_head=child.trace.head,
            child_first_event_id=events[0]['event_id'],child_last_event_id=events[-1]['event_id'],
            start_event_id=start,final_source_id=record.final_source_id,
            model_turns=record.model_turns,tool_calls=record.tool_calls,
            token_input_verified=record.token_input_verified,cleanup_confirmed=True)
        if return_observer is not None:
            return_observer(returned)
        return dict(content=[dict(type='text',text=record.final_text)],
            structuredContent=dict(body=record.final_text,child_state=record.state,
                source_ids=[] if record.final_source_id is None else [record.final_source_id],
                trace_path=str(child.trace_path),trace_head=child.trace.head,
                subagent_return_event_id=returned),isError=record.state!='completed')


def child_rows(rows,control):
    """Load only parent-pinned child traces; missing/changed evidence raises."""
    def completed_returns(events):
        starts={row['event_id']:row for row in events if row['type']=='subagent_start'}
        returned=[row for row in events if row['type']=='subagent_return']
        if (len(returned)!=len(starts)
                or {row.get('start_event_id') for row in returned}!=set(starts)):
            raise ValueError('child start lacks exactly one pinned return; child history incomplete')
        for row in returned:
            start=starts[row['start_event_id']]
            if (row.get('request_id')!=start.get('request_id')
                    or row.get('child_agent_id')!=start.get('child_agent_id')):
                raise ValueError('child return differs from its pinned start')
        return returned
    pending=completed_returns(rows)
    combined=[];seen=set()
    from pathlib import Path
    control=Path(control).resolve(strict=True)
    while pending:
        returned=pending.pop(0);path=Path(returned['trace_path']).resolve(strict=True)
        if path.parent!=control or path in seen or len(seen)>=3:
            raise ValueError('child trace ownership or tree budget differs')
        seen.add(path)
        events=verify_trace(path,expected_head=returned['trace_head'])
        if not events or (events[0]['event_id'],events[-1]['event_id'])!=(
                returned['child_first_event_id'],returned['child_last_event_id']):
            raise ValueError('child trace endpoints differ')
        combined.extend(events)
        pending.extend(completed_returns(events))
    return combined
