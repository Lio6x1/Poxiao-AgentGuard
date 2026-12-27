"""Trusted project-source runtime setup, reusing the existing guarded host."""
from agentguard.core.algorithm_registry import resolve_algorithm,UNIFIED_ALGORITHM
from agentguard.core.authority import Authority,Grant,TaskContract
from agentguard.core.objects import ObjectRegistry
from agentguard.core.policy import compile_policy
from agentguard.core.runtime import AgentRuntime
from agentguard.core.chat_stream import ChatStreamError
from agentguard.infrastructure.resources import resource_path
from agentguard.workspaces.projects import check_path


def ensure_project_runtime(host,relative):
    if host.runtime is not None:return host.runtime
    host.workspace.prepare()
    config=dict(model_routes_path=str(resource_path(host.project_root,'data/examples/agent-models.example.json')),
        capacity_profile='provider-v1',algorithm=dict(id=UNIFIED_ALGORITHM,protocol='effects-compact',
            semantic_scope='global-v1',semantic_drift_action='confirm-v1',focus_uncertain=False,feedback_protocol='full-v1'))
    spec=resolve_algorithm(UNIFIED_ALGORITHM,host_config=config,root=host.project_root)
    reviewer=host.reviewer
    if reviewer is None:
        import os
        if not os.environ.get('DEEPSEEK_API_KEY'):raise ChatStreamError('file_reviewer_configuration')
        from agentguard.core.model_gateway import ModelGateway
        from agentguard.core.algorithm_adapter import make_reviewer_client
        reviewer=make_reviewer_client(spec,ModelGateway.from_config(config,root=host.project_root),
            ledger=host.ledger,agent_id='main',run_id=host.operation_id)
    objects=ObjectRegistry(host.workspace.root,owner='user')
    resource=(objects.resolve('file','.') if relative=='.' else
        objects.register_path(relative,owner='user',protected=False,sensitivity='public'))
    grant=Grant('read',(resource.resource_id,),('chat-files',),('user',),max_uses=1)
    contract=TaskContract(host.operation_id,'main',host.goal,'chat-files',1,(grant,))
    policy=compile_policy({'version':1,'rules':[{'id':'workspace-task',
        'when':{'eq':{'field':'task.purpose','value':'chat-files'}},'decision':'allow','risk':'low',
        'reason':'Exact workspace object grant remains required.'}]},
        semantic_scope=spec.semantic_scope,semantic_drift_action=spec.semantic_drift_action)
    authority=Authority(contract,policy,objects,host.ledger)
    control=check_path(host.workspace.control/host.operation_id);control.mkdir(exist_ok=True)
    transport=host._make_transport()
    try:
        runtime=AgentRuntime(authority,control,source_ids=tuple(host.sources),semantic_client=reviewer,
            semantic_protocol=spec.protocol,semantic_context_scope=spec.parameters.get('context_scope') is True,_transport=transport)
        host.configure_runtime(runtime);host.runtime=runtime
    except Exception:
        transport.close();raise
    return runtime
