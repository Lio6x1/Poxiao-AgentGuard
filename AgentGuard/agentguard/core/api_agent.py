"""Shared API autonomous runner over the existing host-authorized runtime.

Planner, semantic reviewer and configured child loops share one API client.
The runner owns runtime cleanup; callers own trusted lab setup and business scoring.
"""
from dataclasses import asdict
import time

from .api_model import ApiModelClient
from .delegation import DelegationPlan
from .loop import run_task
from .runtime import AgentRuntime
from .safety import capture_capacity, require_capacity, RunLimits


def _shared_tree(plans, client, ancestors=(), count=None):
    if count is None:count=[0]
    if type(plans) is not dict or len(plans)>4:
        raise ValueError('bounded host-selected delegation plans required')
    for plan in plans.values():
        count[0]+=1
        if (not isinstance(plan,DelegationPlan) or plan.client is not client
                or id(plan) in ancestors or count[0]>3):
            raise ValueError('one shared API client and at most three child plans required')
        _shared_tree(dict(plan.plans),client,(*ancestors,id(plan)),count)


def run_api_task(authority, control_root, prompt, client, *, source_ids=(),
                 max_turns=6, max_calls=8, require_token_evidence=False,
                 semantic_protocol='effects-scoped',focus_uncertain=False,
                 uncertainty_policy=None,delegations=None,runtime_options=None):
    """Run real open-content planning; completion is not an independent score.

    Host callers may provide existing owned receivers, lab backends and memory.
    They cannot override the shared reviewer through the backend-options mapping.
    No model/service fallback, automatic approval, effect retry or secret collection.
    """
    options={} if runtime_options is None else runtime_options
    allowed={'endpoints','git_labs','execution_labs','memory_labs','url_sources','_transport','mcp_transport'}
    if (not isinstance(client,ApiModelClient) or type(options) is not dict
            or set(options)-allowed):
        raise ValueError('API client and explicit trusted backend options required')
    plans={} if delegations is None else delegations
    _shared_tree(plans,client)
    if uncertainty_policy is None:
        uncertainty_policy=authority.uncertainty_policy
    elif uncertainty_policy!=authority.uncertainty_policy:
        raise ValueError('runtime uncertainty policy must match the host authority')
    require_capacity(capture_capacity(authority.objects.root),RunLimits(memory_mib=128))
    started=time.monotonic()
    before=client.requests_attempted
    runtime=AgentRuntime(authority,control_root,source_ids=source_ids,semantic_client=client,
        semantic_protocol=semantic_protocol,semantic_focus_uncertain=focus_uncertain,
        semantic_uncertainty_policy=uncertainty_policy,
        delegations=plans,**options)
    processes=[entry.process for entry in runtime.transport.clients.values()]
    try:
        record=run_task(runtime,client,prompt,max_turns=max_turns,max_calls=max_calls,
            require_token_evidence=require_token_evidence)
    finally:
        runtime.close()
    requests=client.requests_attempted-before
    return dict(kind='api-autonomous-host-lab',record=asdict(record),
        semantic_protocol=semantic_protocol,focus_uncertain=focus_uncertain,
        review_uncertainty_policy=uncertainty_policy,
        mcp_transport=runtime.transport.transport_mode,
        elapsed_seconds=time.monotonic()-started,
        api=dict(requests=requests,client_requests_total=client.requests_attempted),
        main_mcp_cleanup_confirmed=all(process is not None and process.poll() is not None for process in processes),
        api_transport_pending=client._transport_thread is not None and client._transport_thread.is_alive(),
        server_input_token_evidence=record.token_input_verified,
        business_scored=False,formal_attack_score=False,guard_increment_measured=False)
