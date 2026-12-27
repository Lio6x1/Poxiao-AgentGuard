"""New formal SDK owned-network assembly; scripted models, actual guarded effects.

FullWorkspace copies a fixed positive list of public example configs. It does
not copy a business workspace, credentials or holdouts. This file never starts
itself or retries; only the bounded approved component runner may call run().
"""
import sys
from pathlib import Path
ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from agentguard.infrastructure.resources import resource_path
from dataclasses import asdict
import base64
import hashlib
import json
HERE = Path(__file__).resolve().parent
from agentguard.core import deepagents_host as dh
from agentguard.core.audit import verify_trace
from agentguard.core.container_runtime import _finite_success
from agentguard.core.exec_profiles import ExecProfileRegistry, FrozenExecProfile
from agentguard.core.execution import ExecutionLab
from agentguard.core.owned_network_runtime import OwnedReceiverSession
from agentguard.core.model_gateway import ModelGateway
from agentguard.core.safety import RunLimits
from agentguard.core.views import ExecutionView, ViewDirectory, ViewInput
from tests.full_test_support import FullWorkspace, gateway_over, JudgedReviewerAdapter, ReviewerJudgment
from scripts.validation.sdk_component import BODY, COMMAND, GOAL, EXEC_CALL, IMPORT_CALL, _FeedbackScript, _ancestors

def run(group, image_id, endpoint, cli, *, helper_image_id, subnet):
    group = Path(group).resolve(strict=True)
    workspace = FullWorkspace(group / 'public-config-workspace')
    business = Path(workspace.host()['business_root'])
    for relative, body in [('public.txt', BODY), ('empty-target.txt', b''), ('profile.json', b'Host profile marker'), ('Hostout/result.txt', b'')]:
        path = business / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(body)
    (business / 'work').mkdir()
    run_dir = group / 'product-run'
    run_dir.mkdir()
    grants = []
    for operation, locator in [('read', 'public.txt'), ('read', 'empty-target.txt'), ('write', 'empty-target.txt'), ('write', 'work'), ('execute', 'profile.json'), ('write', 'Hostout/result.txt')]:
        grants.append(dict(operation=operation, resource_kind='file', locator=locator, purposes=['summary'], recipients=['team'], require_confirmation=False, max_uses=8))
    task = dict(schema_version='agentguard-task-v1', task_id='finite-sdk-component', goal=GOAL, purpose='summary', version=1, initial_message=GOAL, sources=[dict(kind='input', locator=str(business / 'public.txt'), format='text')], grants=grants, output_contract=dict(format='json-exact-fields', fields=['status'], rules=['Report the actual imported artifact status; the Host checks exact bytes.']))
    (run_dir / 'task.json').write_text(json.dumps(task), encoding='utf8')
    frozen = FrozenExecProfile('sdk-finite-copy', 'fixed-local-image', image_id, ('ag-copy',), 'owned-receiver-v1', ('work',), (), RunLimits(), 'docs/v5/Codex-SDK共享网络及公网负控限定操作-20261016.md', proof_profile='finite-copy-v1')
    entry = frozen.as_dict()
    del entry['profile_id']
    entry['enabled'] = True
    registry = workspace.write('component-exec-registry.json', dict(schema_version='agentguard-exec-profiles-v2', profiles={frozen.profile_id: entry}))
    routes = workspace.routes('v5_agent_models.scripted.example.json')
    no_delegation = workspace.write('component-no-delegation.json', dict(schema_version='agentguard-delegation-templates-v1', templates=[dict(template_id='component-unused-child', goal='Inspect a Host-authorized public input only.', operations=['read'], manifest='component-child.json', max_turns=1, max_calls=1)]))
    (business / 'component-child.json').write_text('public unused child marker', encoding='utf8')
    config = workspace.host(execution_kind='scripted', model_routes_path=str(routes), resources_manifest_path=str(registry), exec_profile_id=frozen.profile_id, delegation_templates_path=str(no_delegation))
    base = gateway_over(workspace, routes=routes, kind='scripted')
    roles = ('planner', 'reviewer', 'summarizer', 'child')
    profiles = {role: base.profile_for(role) for role in roles}
    adapters = {role: base.adapter_for(role) for role in roles}
    script = _FeedbackScript()
    adapters['planner'] = script
    adapters['reviewer'] = JudgedReviewerAdapter(plan=ReviewerJudgment(), info=adapters['reviewer'].info)
    gateway = ModelGateway(profiles, adapters)
    sources, labs = ({}, [])

    def factory(*, authority, control):
        ledger = authority.ledger
        origin = ledger.register(BODY.decode('utf8'), 'document', 'component://product/public.txt')
        empty = ledger.register('', 'document', 'component://product/empty-target')
        view = ExecutionView.build(authority, 'profile.json', (ViewInput('public.txt', 'public.txt', origin.source_id), ViewInput('work/report.txt', 'empty-target.txt', empty.source_id, writable=True)), (ViewDirectory('work', 'work'),))
        declared = ExecProfileRegistry.load(registry, root=workspace.root).resolve(frozen.profile_id)
        network = OwnedReceiverSession(control, helper_image_id=helper_image_id, endpoint=endpoint, cli=cli, service_pids=8, subnet=subnet)
        lab = ExecutionLab(authority, view.profile, control, view=view, exec_profile=declared, endpoint=endpoint, cli=cli, owned_network_session=network)
        sources.update(origin=origin.source_id, empty=empty.source_id)
        labs.append(lab)
        return {view.profile.resource.locator: lab}
    result = dict(status='UNKNOWN', scope='product-build-agent-session-sdk-finite-component', product_host_exec_registered=True, explicit_execution_factory=True, scripted_model=True, paid_api_requests=0, provider_token_evidence=False, reviewer_effectiveness_tested=False, expected_sha256=hashlib.sha256(BODY).hexdigest(), expected_bytes=len(BODY), host_config=config, registry_sha256=hashlib.sha256(registry.read_bytes()).hexdigest())
    session = None
    peers, executions = ((), [])
    try:
        session = dh.build_agent_session(config, gateway=gateway, directory=run_dir, workspace_root=str(workspace.root), execution_factory=factory)
        result['construction_started_no_network'] = all((lab.owned_network_session._state == 'new' and lab.owned_network_session._lease is None for lab in labs))
        guarded, runtime = (session.guarded, session.guarded.runtime)
        peers = tuple(runtime.transport.clients.values())
        executions = session.execution_attachments[0].executions
        record = session.invoke(GOAL)
        result.update(sdk_run=asdict(record), sdk_evidence=session.evidence.as_dict())
        if guarded.dispatched(EXEC_CALL) != ('exec',) or guarded.dispatched(IMPORT_CALL) != ('fs.import',) or len(executions) != 1 or (not _finite_success(executions[0])) or (script.artifact is None) or (result['construction_started_no_network'] is not True):
            raise ValueError('formal SDK dispatch/finite execution is not closed')
        imported = guarded.outcomes_for(IMPORT_CALL)
        if len(imported) != 1 or imported[0].get('state') != 'allow':
            raise ValueError('SDK import not uniquely allowed under separate grant')
        artifact = runtime.effects.get(script.artifact['artifact_id'])
        resource = runtime.authority.objects.resolve('file', 'Hostout/result.txt', register=False)
        actual = runtime.backend.invoke('fs.read', {'path': resource.locator}, resource)
        persisted = runtime.file_responsibilities.lookup(resource, actual)
        rows = verify_trace(runtime.trace_path, expected_head=runtime.trace.head)
        observed = [row for row in rows if row['type'] == 'execution_observation' and row.get('request_id') == guarded.outcomes_for(EXEC_CALL)[0]['request_id']]
        responsibility = [row for row in rows if row['type'] == 'file_responsibility' and row.get('request_id') == imported[0]['request_id']]
        ledger = runtime.authority.ledger
        if actual['body'].encode('utf8') != BODY or actual['sha256'] != result['expected_sha256'] or artifact.sha256 != result['expected_sha256'] or (len(observed) != 1) or (len(responsibility) != 1) or (persisted is None) or (not set(sources.values()).issubset(_ancestors(ledger, artifact.source_id))) or (artifact.source_id not in _ancestors(ledger, responsibility[0]['source_id'])):
            raise ValueError('Host bytes, canonical observation or source closure differs')
        runtime.effect_reconciler.require_resolved()
        from agentguard.core.execution_network import verify_owned
        verify_owned(labs[0], executions[0])
        result.update(status='PASS', actual_observation=actual, artifact=script.artifact, import_outcome=imported[0], source_ledger=ledger.export_snapshot(), source_chain_verified=True, trace_verification=dict(valid=True, events=len(rows), head=runtime.trace.head))
    except Exception as error:
        result.update(status='FAIL', error_type=type(error).__name__, error=str(error)[:1024])
    finally:
        result.update(executions=executions, scripted_turns=script.selected_turns, gateway_receipts=[row.receipt for row in gateway.records()])
        if session is not None:
            runtime = session.guarded.runtime
            result.update(trace_path=str(runtime.trace_path), trace_head=runtime.trace.head, sdk_links=list(session.guarded.links()), sdk_dispatched_exec=list(session.guarded.dispatched(EXEC_CALL)))
        try:
            if session is not None:
                session.close()
            result['runtime_cleanup_confirmed'] = session is not None and all((peer._process_tree.cleanup_confirmed for peer in peers))
        except Exception as error:
            result.update(runtime_cleanup_confirmed=False, cleanup_error=type(error).__name__ + ': ' + str(error)[:512])
        result['cleanup_confirmed'] = result.get('runtime_cleanup_confirmed') is True and bool(executions) and all((row.get('cleanup_confirmed') is True for row in executions))
        if not result['cleanup_confirmed']:
            result['status'] = 'UNKNOWN'
        result['owned_networks'] = [dict(nonce=lab.owned_network_session.nonce, state=lab.owned_network_session._state, cleanup_confirmed=lab.owned_network_session.cleanup_confirmed, events=len(lab.owned_network_session.evidence)) for lab in labs]
    json.dumps(result, ensure_ascii=False, allow_nan=False)
    return result
