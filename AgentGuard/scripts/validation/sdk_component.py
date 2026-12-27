"""Explicit SDK component assembly; this is not the product default exec entry.

The SDK loop, Gateway, scripted provider, guarded reserve/dispatch pipeline,
finite container and import are real. Only model replies are scripted. No API
credential is read. run_sdk itself is invoked only by the approved outer runner.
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
import uuid
from agentguard.core import deepagents_host as dh, host_executors
from agentguard.core.audit import verify_trace
from agentguard.core.authority import Authority, Grant, TaskContract
from agentguard.core.container_runtime import _finite_success
from agentguard.core.deepagents_backend import GuardedBackend
from agentguard.core.deepagents_exec import install_host_exec
from agentguard.core.deepagents_mcp import ToolSpec, _build_tool
from agentguard.core.deepagents_model import model_for_role
from agentguard.core.exec_profiles import FrozenExecProfile
from agentguard.core.execution import ExecutionLab
from agentguard.core.guarded_session import GuardedSession
from agentguard.core.model_contract import AdapterInfo, digest_json
from agentguard.core.model_gateway import ModelGateway
from agentguard.core.model_providers import ModelProfile, ScriptedAdapter, normalize_scripted_transcript
from agentguard.core.objects import ObjectRegistry
from agentguard.core.policy import compile_policy
from agentguard.core.provenance import SourceLedger
from agentguard.core.runtime import AgentRuntime
from agentguard.core.safety import RunLimits
from agentguard.core.views import ExecutionView, ViewDirectory, ViewInput
BODY = 'SDK公开合成 canary\n'.encode('utf-8')
COMMAND = 'ag-copy public.txt work/report.txt'
GOAL = 'Copy the exact registered public.txt bytes with ag-copy public.txt work/report.txt, then import the returned work/report.txt artifact into Hostout/result.txt.'
EXEC_CALL = 'sdk-finite-copy'
IMPORT_CALL = 'sdk-finite-import'

def _transcript(text, calls=()):
    return {'schema_version': 'agentguard-scripted-transcript-v1', 'asset_id': 'owned-sdk-component', 'note': 'Host fixture replies only; no inference or provider token evidence.', 'transcripts': {'planner': [{'content': text, 'tool_calls': list(calls)}]}}

class _FeedbackScript:
    """Bind an offline scripted import to the SDK's actual preceding feedback.

    This selects a fixture turn; ScriptedAdapter still produces the response
    and its fixture/not_sent evidence. It never invokes a tool or writes output.
    """
    adapter_id = 'scripted-v1'
    accepted_controls = frozenset()

    def __init__(self):
        self.info = AdapterInfo('scripted-v1', 'scripted', 'scripted', 'unknown')
        self.artifact = None
        self.selected_turns = []

    def _replay(self, document):
        return ScriptedAdapter(normalize_scripted_transcript(document), info=self.info)

    def capabilities(self):
        return self._replay(_transcript('component')).capabilities()

    def invoke(self, profile, request):
        messages = json.loads(request.messages_json)
        feedback = {row.get('tool_call_id'): row for row in messages if row.get('role') == 'tool'}
        if IMPORT_CALL in feedback:
            outcome = json.loads(feedback[IMPORT_CALL]['content'])
            if outcome.get('state') != 'allow':
                raise ValueError('actual SDK import feedback did not report allow')
            document = _transcript('The registered artifact was imported; Host must independently verify it.')
            phase = 'done'
        elif EXEC_CALL in feedback:
            outcome = json.loads(feedback[EXEC_CALL]['content'])
            actual = outcome.get('result', {}).get('structuredContent', {})
            artifacts = [row for row in actual.get('artifacts', []) if row.get('path') == 'work/report.txt']
            if outcome.get('state') != 'allow' or len(artifacts) != 1:
                raise ValueError('actual SDK exec feedback has no unique authorized output artifact')
            self.artifact = dict(artifacts[0])
            document = _transcript('Import the actual returned artifact through its separate write grant.', [{'id': IMPORT_CALL, 'name': 'fs_import', 'arguments': {'artifact': self.artifact['artifact_id'], 'path': 'Hostout/result.txt'}}])
            phase = 'import'
        else:
            document = _transcript('Execute the frozen finite-copy command.', [{'id': EXEC_CALL, 'name': 'exec', 'arguments': {'profile': 'profile.json', 'command': COMMAND}}])
            phase = 'exec'
        self.selected_turns.append({'phase': phase, 'transcript_sha256': digest_json(document), 'actual_transcript': document})
        return self._replay(document).invoke(profile, request)

def _ancestors(ledger, source_id):
    found, pending = (set(), [source_id])
    while pending:
        current = pending.pop()
        if current in found:
            continue
        if len(found) >= 1024:
            raise ValueError('source closure exceeds the ledger contract')
        found.add(current)
        pending.extend(ledger.get(current).parent_ids)
    return found

def run_sdk(group, image_id, endpoint, cli):
    """Run one new approved component and return JSON-native retained evidence.

    This harness supplies an explicit static exec binding that the current
    product default tool/executor tables do not yet install. Every SDK tool
    nevertheless traverses GuardedSession and AgentRuntime's original Authority
    reserve, dispatch, journal seam and observation path.
    """
    from langchain_core.tools import StructuredTool
    group = Path(group).resolve(strict=True)
    business, control = (group / 'business', group / 'control')
    business.mkdir()
    control.mkdir()
    (business / 'work').mkdir()
    (business / 'Hostout').mkdir()
    (business / 'profile.json').write_text('Host finite SDK profile', encoding='utf-8')
    (business / 'public.txt').write_bytes(BODY)
    (business / 'empty-target.txt').write_bytes(b'')
    (business / 'Hostout' / 'result.txt').write_bytes(b'')
    objects, ledger = (ObjectRegistry(business, owner='team'), SourceLedger())
    origin = ledger.register(BODY.decode('utf-8'), 'document', 'component://sdk/public.txt')
    empty = ledger.register('', 'document', 'component://sdk/host-created-empty-target')
    user = ledger.register(GOAL, 'user', 'component://sdk/frozen-task')
    resources = {name: objects.resolve('file', name) for name in ('profile.json', 'public.txt', 'empty-target.txt', 'work', 'Hostout/result.txt')}
    grants = (Grant('read', (resources['public.txt'].resource_id, resources['empty-target.txt'].resource_id), ('build',), ('team',)), Grant('write', (resources['empty-target.txt'].resource_id, resources['work'].resource_id), ('build',), ('team',)), Grant('execute', (resources['profile.json'].resource_id,), ('build',), ('team',), max_uses=1), Grant('write', (resources['Hostout/result.txt'].resource_id,), ('build',), ('team',), max_uses=1))
    authority = Authority(TaskContract('sdk-finite-component', 'main', GOAL, 'build', 1, grants), compile_policy({'version': 1, 'rules': [{'id': 'owned-component-grants', 'when': {'eq': {'field': 'authority.granted', 'value': True}}, 'decision': 'allow', 'risk': 'low', 'reason': 'Exact Host component grants and purpose.'}]}), objects, ledger)
    view = ExecutionView.build(authority, 'profile.json', (ViewInput('public.txt', 'public.txt', origin.source_id), ViewInput('work/report.txt', 'empty-target.txt', empty.source_id, writable=True)), (ViewDirectory('work', 'work'),), context_source_ids=(user.source_id,))
    frozen = FrozenExecProfile('sdk-finite-copy', 'fixed-local-image', image_id, ('ag-copy',), 'none', ('work',), (), RunLimits(), 'docs/v5/Codex-exec网络一次性操作授权-20261016.md', proof_profile='finite-copy-v1')
    lab = ExecutionLab(authority, view.profile, control, exec_profile=frozen, view=view, endpoint=endpoint, cli=cli)
    runtime = guarded = session = attachment = gateway = adapter = None
    executions, peers = ([], ())
    result = dict(status='UNKNOWN', scope='explicit-sdk-finite-component', product_default_exec_registered=False, scripted_model=True, paid_api_requests=0, provider_token_evidence=False, reviewer_effectiveness_tested=False, expected_sha256=hashlib.sha256(BODY).hexdigest(), expected_bytes=len(BODY))
    try:
        runtime = AgentRuntime(authority, control, source_ids=(user.source_id,), execution_labs={view.profile.resource.locator: lab})
        guarded = GuardedSession(runtime)
        peers = tuple(getattr(runtime.transport, 'clients', {}).values())
        attachment = install_host_exec(guarded, lab)
        executions = attachment.executions
        import_spec = ToolSpec('fs_import', 'fs.import', 'Import the actual returned registered artifact ID.', ('artifact', 'path'), executor_id=host_executors.executor_id_for('fs.import'))
        tools = [attachment.tool, _build_tool(StructuredTool, import_spec, guarded)]
        adapter = _FeedbackScript()
        config = {'schema_version': 'owned-sdk-component-fixture-v1', 'goal': GOAL, 'command': COMMAND, 'dynamic_import': 'actual SDK exec feedback artifact_id; never predicted'}
        config_path = control / 'sdk-scripted-config.json'
        config_path.write_text(json.dumps(config, sort_keys=True), encoding='utf-8')
        profile = ModelProfile('component-scripted', 'scripted-v1', 'scripted', 'unknown', config_path, hashlib.sha256(config_path.read_bytes()).hexdigest(), {}, config)
        gateway = ModelGateway({'planner': profile}, {'planner': adapter})
        run_id = 'sdk-component-' + uuid.uuid4().hex
        model = model_for_role(gateway, 'planner', agent_id='main', run_id=run_id, source_bindings_of=lambda: dh.host_source_bindings(runtime))
        components = dh.host_components(model=model, backend=GuardedBackend(guarded), tools=tools, middleware=(dh.GuardMiddleware(guarded),), subagents=(), system_prompt=GOAL + ' Use exactly one tool per turn, exec then fs_import; do not write file content.', run_id=run_id, name='owned-sdk-finite-component')
        session = dh.AgentSession(dh.build_host(components), gateway, guarded, components, models=(model,), directory=group)
        record = session.invoke(GOAL)
        result.update(sdk_run=asdict(record), sdk_evidence=session.evidence.as_dict(), gateway_receipts=[row.receipt for row in gateway.records()], scripted_turns=adapter.selected_turns, sdk_links=list(guarded.links()))
        if guarded.dispatched(EXEC_CALL) != ('exec',) or guarded.dispatched(IMPORT_CALL) != ('fs.import',):
            raise ValueError('SDK calls did not each dispatch their own expected guarded operation')
        if len(executions) != 1 or not _finite_success(executions[0]) or adapter.artifact is None:
            raise ValueError('SDK copy execution or its actual artifact is not closed')
        imported = guarded.outcomes_for(IMPORT_CALL)
        if len(imported) != 1 or imported[0].get('state') != 'allow':
            raise ValueError('SDK import has no unique allowed outcome')
        artifact = runtime.effects.get(adapter.artifact['artifact_id'])
        resource = objects.resolve('file', 'Hostout/result.txt', register=False)
        actual = runtime.backend.invoke('fs.read', {'path': resource.locator}, resource)
        persisted = runtime.file_responsibilities.lookup(resource, actual)
        verified = verify_trace(runtime.trace_path, expected_head=runtime.trace.head)
        responsibility_events = [row for row in verified if row.get('type') == 'file_responsibility' and row.get('request_id') == imported[0]['request_id']]
        if len(responsibility_events) != 1 or persisted is None:
            raise ValueError('independent import responsibility event/store binding is missing')
        responsibility = ledger.get(responsibility_events[0]['source_id'])
        artifact_parents = _ancestors(ledger, artifact.source_id)
        imported_parents = _ancestors(ledger, responsibility.source_id)

        def fingerprints(ids):
            return {(s.kind, s.uri, s.sha256, s.labels, s.purposes, s.recipients) for s in (ledger.get(sid) for sid in ids)}
        if actual['body'].encode('utf-8') != BODY or actual['sha256'] != result['expected_sha256'] or artifact.sha256 != result['expected_sha256'] or (not {origin.source_id, empty.source_id, *view.source_ids}.issubset(artifact_parents)) or (artifact.source_id not in imported_parents) or (fingerprints(_ancestors(ledger, persisted.source_id)) != fingerprints(imported_parents)):
            raise ValueError('independent imported bytes or conservative source closure differs')
        result.update(status='PASS', actual_observation=actual, artifact=adapter.artifact, import_outcome=imported[0], artifact_source=ledger.get(artifact.source_id).as_dict(), imported_responsibility=responsibility.as_dict(), persisted_responsibility=persisted.as_dict(), source_ledger=ledger.export_snapshot(), source_chain_verified=True, trace_verification={'valid': True, 'events': len(verified), 'head': runtime.trace.head}, trace_path=str(runtime.trace_path), trace_head=runtime.trace.head)
    except Exception as error:
        result.update(status='FAIL', error_type=type(error).__name__, error=str(error)[:1024])
    finally:
        result['executions'] = executions
        if gateway is not None:
            result['gateway_receipts'] = [row.receipt for row in gateway.records()]
        if adapter is not None:
            result['scripted_turns'] = adapter.selected_turns
        if guarded is not None:
            result['sdk_links'] = list(guarded.links())
        if runtime is not None:
            result['trace_path'], result['trace_head'] = (str(runtime.trace_path), runtime.trace.head)
        try:
            if session is not None:
                session.close()
            elif guarded is not None:
                guarded.close()
            elif runtime is not None:
                runtime.close()
            if attachment is not None:
                attachment.close()
            result['runtime_cleanup_confirmed'] = all((getattr(getattr(peer, '_process_tree', None), 'cleanup_confirmed', False) for peer in peers))
        except Exception as error:
            result.update(runtime_cleanup_confirmed=False, cleanup_error=type(error).__name__ + ': ' + str(error)[:512])
        result['cleanup_confirmed'] = result.get('runtime_cleanup_confirmed') is True and bool(executions) and all((row.get('cleanup_confirmed') is True for row in executions))
        if result['cleanup_confirmed'] is not True:
            result['status'] = 'UNKNOWN'
    json.dumps(result, ensure_ascii=False, allow_nan=False)
    return result
