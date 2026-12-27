"""Host registration contracts only; no container, subprocess or API starts."""
from agentguard.infrastructure.resources import resource_path
from dataclasses import replace
import pytest

from agentguard.core.authority import Authority, Grant, TaskContract
from agentguard.core.execution import ExecutionLab
from agentguard.core.exec_profiles import FrozenExecProfile
from agentguard.core.guarded_operations import ExecutorBinding
from agentguard.core.guarded_session import GuardedSession
from agentguard.core.objects import ObjectRegistry
from agentguard.core.policy import compile_policy
from agentguard.core.provenance import SourceLedger
from agentguard.core.runtime import AgentRuntime
from agentguard.core.safety import RunLimits
from agentguard.core.views import ExecutionView, ViewDirectory, ViewInput

try:
    from agentguard.core.deepagents_exec import install_host_exec
except ModuleNotFoundError as error:
    if error.name != 'agentguard.core.deepagents_exec': raise
    install_host_exec = None

IMAGE = 'sha256:' + 'a'*64


class NoTransport:
    catalog = ()
    def close(self): pass


class NoCLI:
    def run(self, *args, **kwargs):
        raise AssertionError('registration must not start a CLI')


@pytest.fixture
def setup(tmp_path):
    business, control = tmp_path/'business', tmp_path/'control'
    business.mkdir(); control.mkdir(); (business/'work').mkdir()
    for path, body in [('profile.json', 'Host marker'), ('public.txt', 'abc'), ('empty.txt', '')]:
        (business/path).write_text(body, encoding='utf-8')
    objects, ledger = ObjectRegistry(business, owner='team'), SourceLedger()
    public = ledger.register('abc', 'document', 'component://public')
    empty = ledger.register('', 'document', 'component://empty')
    profile, source, target, work = (objects.resolve('file', path) for path in
                                    ('profile.json', 'public.txt', 'empty.txt', 'work'))
    grants = (Grant('read', (source.resource_id, target.resource_id), ('build',), ('team',)),
              Grant('write', (target.resource_id, work.resource_id), ('build',), ('team',)),
              Grant('execute', (profile.resource_id,), ('build',), ('team',)))
    authority = Authority(TaskContract('component', 'main', 'copy public bytes', 'build', 1, grants),
        compile_policy({'version':1, 'rules':[{'id':'owned',
            'when':{'eq':{'field':'authority.granted','value':True}},
            'decision':'allow','risk':'low','reason':'exact grant'}]}), objects, ledger)
    view = ExecutionView.build(authority, 'profile.json', (
        ViewInput('public.txt', 'public.txt', public.source_id),
        ViewInput('work/report.txt', 'empty.txt', empty.source_id, writable=True)),
        (ViewDirectory('work', 'work'),))
    frozen = FrozenExecProfile('finite', 'fixed', IMAGE, ('ag-copy',), 'none', ('work',), (),
                               RunLimits(), 'Host fixture', proof_profile='finite-copy-v1')
    lab = ExecutionLab(authority, view.profile, control, exec_profile=frozen, view=view, cli=NoCLI())
    runtime = AgentRuntime(authority, control, execution_labs={view.profile.resource.locator:lab},
                        _transport=NoTransport())
    guarded = GuardedSession(runtime)
    yield guarded, lab
    guarded.close()


def install(guarded, lab):
    assert callable(install_host_exec), 'finite SDK exec Host factory is not implemented'
    return install_host_exec(guarded, lab)


def test_explicit_factory_keeps_every_registered_adapter_and_adds_one_fixed_exec_tool(setup):
    guarded, lab = setup
    old = {binding.executor_id:binding for binding in guarded.runtime.executors.bindings()}
    attached = install(guarded, lab)
    assert attached.lab is lab and attached.tool.name == 'exec'
    assert attached.binding.tool == 'exec'
    assert attached.binding.executor_id == 'bound-operation-exec'
    assert guarded.runtime.executors.frozen is True
    assert guarded.runtime.executors.resolve(attached.binding.executor_id) is attached.binding
    assert all(guarded.runtime.executors.resolve(key) is binding for key,binding in old.items())
    assert set(attached.tool.args_schema.model_fields) == {'profile', 'command'}
    # The planner sees the business-relative spelling of the registered object.
    assert '"profile.json"' in attached.tool.description
    assert lab.profile.resource.locator not in attached.tool.description
    assert 'not the profile name' in attached.tool.description
    attached.close(); attached.close()


@pytest.mark.parametrize('change', ['wrong_authority', 'missing_view', 'different_lab', 'unprofiled', 'shell'])
def test_factory_rejects_unbound_or_general_execution_before_registry_change(setup, change):
    guarded, lab = setup
    before = guarded.runtime.executors
    if change == 'wrong_authority': lab.authority = object()
    elif change == 'missing_view': lab.view = None
    elif change == 'different_lab': guarded.runtime.execution_labs[lab.profile.resource.locator] = object()
    elif change == 'unprofiled': lab.binding = None
    elif change == 'shell': lab.binding.profile = replace(lab.binding.profile, proof_profile=None, commands=('bash',))
    with pytest.raises((ValueError, PermissionError)):
        install(guarded, lab)
    assert guarded.runtime.executors is before


def test_factory_cannot_change_registry_after_a_sdk_context_was_minted(setup):
    guarded, lab = setup
    guarded.mint_context()
    before = guarded.runtime.executors
    with pytest.raises((ValueError, PermissionError)):
        install(guarded, lab)
    assert guarded.runtime.executors is before


def test_duplicate_exec_registration_is_refused(setup):
    guarded, lab = setup
    attached = install(guarded, lab)
    before = guarded.runtime.executors
    with pytest.raises((ValueError, PermissionError)):
        install(guarded, lab)
    assert guarded.runtime.executors is before
    attached.close()


def test_raw_history_true_without_actual_owned_records_never_releases_artifacts(setup, monkeypatch):
    guarded, lab = setup
    forged = dict(state='completed', execution_status='completed', returncode=0,
        cleanup_confirmed=True, postconditions_complete=True,
        finite_proof={'history_complete':True}, stdout_b64='', stderr_b64='',
        observation={'files':[], 'issues':[], 'deleted':[], 'quiescent':True, 'history_complete':False})
    monkeypatch.setattr(lab, '_execute_frame', lambda frame: forged)
    attached = install(guarded, lab)
    with guarded.bound_sdk_tool_call('component-exec', tool='exec'):
        outcome = attached.tool.invoke({'profile':'profile.json', 'command':'ag-copy public.txt work/report.txt'})
    assert outcome['state'] == 'unknown'
    assert not guarded.runtime.effects._artifacts
    assert guarded.fenced


def test_bound_exec_delivers_canonical_observation_to_existing_reconciler(setup):
    # Only event plumbing is a fixture here. No container/history proof is
    # asserted; the independent finite validator has separate refusal tests.
    from agentguard.core.audit import verify_trace
    from agentguard.core.guarded_operations import ExecutorRegistry
    guarded, lab = setup
    attached = install(guarded, lab)
    execution = dict(state='completed', execution_status='completed',
                     cleanup_confirmed=True, container={'fixture': True},
                     observation={'fixture': 'point only'}, history={'fixture': True})
    result = dict(content=[], structuredContent=dict(body='', execution=execution, artifacts=[]), isError=False)
    registry = ExecutorRegistry()
    registry.register(*(b for b in guarded.runtime.executors.bindings() if b.tool != 'exec'),
        ExecutorBinding(attached.binding.executor_id, 'exec', 'execution',
                        lambda frame: result,
                        lambda frame, returned: dict(execution=execution, artifacts=[], finite_proof={'fixture': True})))
    registry.freeze()
    guarded.runtime.executors = registry
    with guarded.bound_sdk_tool_call('event-plumbing-only', tool='exec'):
        outcome = attached.tool.invoke({'profile':'profile.json', 'command':'ag-copy public.txt work/report.txt'})
    assert outcome['state'] == 'allow'
    rows = verify_trace(guarded.runtime.trace_path, expected_head=guarded.runtime.trace.head)
    observations = [r for r in rows if r['type'] == 'execution_observation']
    assert len(observations) == 1
    assert observations[0]['cleanup_confirmed'] is True
    assert observations[0]['execution_status'] == 'completed'
    assert observations[0]['observation'] == execution['observation']
    # Immutable marker bytes remain as evidence after the completion receipt.
    assert guarded.runtime.effect_reconciler.require_resolved()


def test_observer_cannot_certify_another_execution(setup):
    from agentguard.core.guarded_operations import ExecutorRegistry
    guarded, lab = setup
    attached = install(guarded, lab)
    result = dict(content=[], structuredContent=dict(body='', execution={'state':'unknown'}, artifacts=[]), isError=False)
    registry = ExecutorRegistry()
    registry.register(*(b for b in guarded.runtime.executors.bindings() if b.tool != 'exec'),
        ExecutorBinding(attached.binding.executor_id, 'exec', 'execution', lambda frame: result,
                        lambda frame, returned: dict(execution={'state':'completed'}, artifacts=[])))
    registry.freeze()
    guarded.runtime.executors = registry
    with guarded.bound_sdk_tool_call('mismatched-observation', tool='exec'):
        outcome = attached.tool.invoke({'profile':'profile.json', 'command':'ag-copy public.txt work/report.txt'})
    assert outcome['state'] == 'unknown' and guarded.fenced


def test_restored_vault_explicitly_blocks_stale_handles_without_reexecution(setup):
    from agentguard.core.effects import EffectVault
    guarded, lab = setup
    vault = EffectVault(guarded.runtime.authority, restored=True)
    with pytest.raises(PermissionError, match='BLOCKED.*not restored.*re-execute'):
        vault.get('artifact-from-previous-process')
    assert not vault._artifacts


def test_unknown_artifact_is_refused_without_reexecution_or_target_write(setup):
    """An import of an artifact this process never captured is a typed block.

    The refusal must leave a proposal and its own gap event, dispatch nothing,
    and leave the target bytes untouched -- not disappear into an unobserved
    exception before any proposal row exists.
    """
    from agentguard.core.audit import verify_trace
    guarded, lab = setup
    install(guarded, lab)
    target = resource_path(guarded.runtime.authority.objects.root, 'empty.txt')
    before = target.read_bytes()

    outcome = guarded.call_bound(
        'fs.import', {'artifact': 'artifact-from-another-process',
                      'path': 'empty.txt'})

    assert outcome['state'] == 'block'
    assert outcome['artifact_source_gap'] is True
    assert target.read_bytes() == before
    rows = verify_trace(guarded.runtime.trace_path,
                        expected_head=guarded.runtime.trace.head)
    assert any(row['type'] == 'tool_proposal' and row.get('tool') == 'fs.import'
               for row in rows)
    assert any(row['type'] == 'artifact_source_gap' for row in rows)
    assert not [row for row in rows
                if row['type'] == 'tool_dispatch' and row.get('tool') == 'fs.import']


def test_host_rejects_missing_factory_before_assembly(tmp_path):
    from agentguard.core.deepagents_host import build_agent_session, DeepAgentsHostError
    with pytest.raises(DeepAgentsHostError, match='execution_factory'):
        build_agent_session({'business_root':str(tmp_path), 'exec_profile_id':'finite'},
                            gateway=None, directory=tmp_path)


def test_host_rejects_exec_restore_before_factory_or_resources(tmp_path):
    from agentguard.core.deepagents_host import build_agent_session, DeepAgentsHostError
    def forbidden(**kwargs):
        raise AssertionError('restore must not create a fresh lab or network')
    with pytest.raises(DeepAgentsHostError, match='BLOCKED.*artifact'):
        build_agent_session({'business_root':str(tmp_path), 'exec_profile_id':'finite'},
            gateway=None, directory=tmp_path, execution_factory=forbidden,
            resume={'document':{'runtime':{'call_records':[{'tool':'exec'}]}}})


@pytest.mark.parametrize('operation', ['cancel', 'invoke', 'close'])
def test_host_releases_attachment_on_cancel_failure_and_close(operation):
    from agentguard.core.deepagents_host import AgentSession
    from types import SimpleNamespace
    closed = []
    class Attachment:
        def close(self): closed.append('network')
    class Guarded:
        fenced = False
        def fence(self, reason): self.fenced = True
        def close(self): closed.append('guarded')
    class Graph:
        def invoke(self, *args): raise RuntimeError('synthetic graph failure')
    session = AgentSession(Graph(), None, Guarded(), SimpleNamespace(run_id='fixture', checkpointer=None),
                           execution_attachments=(Attachment(),))
    if operation == 'invoke':
        with pytest.raises(RuntimeError, match='synthetic'):
            session.invoke('fixed synthetic task')
    elif operation == 'cancel': session.cancel(reason='component cancelled')
    else: session.close()
    assert closed.count('network') == 1


def test_attachment_does_not_report_unconfirmed_network_cleanup_as_closed(setup):
    from agentguard.core.safety import ResourceSafetyError
    from types import SimpleNamespace
    guarded, lab = setup
    attached = install(guarded, lab)
    attempts = []
    lab.owned_receiver = SimpleNamespace(session=SimpleNamespace(
        close=lambda: attempts.append('exact owned IDs'), cleanup_confirmed=False))
    with pytest.raises(ResourceSafetyError, match='cleanup'):
        attached.close()
    with pytest.raises(ResourceSafetyError, match='cleanup'):
        attached.close()
    assert attempts == ['exact owned IDs']


@pytest.mark.parametrize('stage', ['success', 'graph-failure', 'wrong-profile', 'multiple-labs', 'same-id-other-image'])
def test_product_composition_installs_exact_lab_and_owns_failed_assembly(tmp_path, monkeypatch, stage):
    import json
    from pathlib import Path
    from types import SimpleNamespace
    from agentguard.core import deepagents_host as host
    from tests.full_test_support import ScriptedRun
    task = json.loads((resource_path(Path(__file__).resolve().parents[1], 'data/v5_agent_task.example.json')).read_text(encoding='utf-8'))
    task['grants'].append(dict(operation='read', resource_kind='file', locator='report.txt',
        purposes=['summary'], recipients=['team'], require_confirmation=False, max_uses=4))
    captured, cleanup = [], []
    def factory(*, authority, control):
        ledger = authority.ledger
        source = ledger.register((resource_path(authority.objects.root, 'public.txt')).read_text(encoding='utf-8'),
                                 'document', 'fixture://public')
        empty = ledger.register('', 'document', 'fixture://empty')
        view = ExecutionView.build(authority, 'profile.json', (
            ViewInput('public.txt','public.txt',source.source_id),
            ViewInput('work/report.txt','report.txt',empty.source_id,writable=True)))
        frozen = FrozenExecProfile('wrong' if stage == 'wrong-profile' else 'finite',
            'fixed', ('sha256:'+'b'*64) if stage == 'same-id-other-image' else IMAGE,
            ('ag-copy',), 'none', (), (), RunLimits(), 'Host fixture',
            proof_profile='finite-copy-v1')
        lab = ExecutionLab(authority, view.profile, control, exec_profile=frozen, view=view, cli=NoCLI())
        # Cleanup-only protocol fixture; no container or network was created.
        lab.owned_receiver = SimpleNamespace(session=SimpleNamespace(
            close=lambda: cleanup.append('owned fixture'), cleanup_confirmed=True))
        captured.append(lab)
        mapping = {view.profile.resource.locator:lab}
        if stage == 'multiple-labs': mapping['another locator'] = lab
        return mapping
    original = host.build_agent_session
    def assemble(config, **kwargs):
        declared = FrozenExecProfile('finite','fixed',IMAGE,('ag-copy',),'none',(),(),RunLimits(),
                                     'Host fixture',proof_profile='finite-copy-v1').as_dict()
        del declared['profile_id']
        declared['enabled'] = True
        registry = Path(config['control_root'])/'exec-registry.json'
        registry.write_text(json.dumps(dict(schema_version='agentguard-exec-profiles-v2',
                                             profiles={'finite':declared})),encoding='utf8')
        return original(dict(config, exec_profile_id='finite', resources_manifest_path=str(registry)),
                        execution_factory=factory, **kwargs)
    monkeypatch.setattr(host, 'build_agent_session', assemble)
    if stage == 'graph-failure':
        def fail(*args): raise RuntimeError('synthetic graph assembly failure')
        monkeypatch.setattr(host, 'build_host', fail)
    if stage != 'success':
        with pytest.raises((RuntimeError, ValueError)):
            ScriptedRun(tmp_path, task=task, files={'profile.json':b'Host marker'})
        assert cleanup == ['owned fixture']
    else:
        run = ScriptedRun(tmp_path, task=task, files={'profile.json':b'Host marker'})
        try:
            assert len(captured) == 1
            assert run.session.execution_attachments[0].lab is captured[0]
            assert any(tool.name == 'exec' for tool in run.session.components.tools)
            assert run.guarded.runtime.execution_labs[captured[0].profile.resource.locator] is captured[0]
            assert run.guarded.runtime.executors.for_tool('exec')
        finally:
            run.close()
        assert cleanup == ['owned fixture']


def test_task_binding_failure_also_releases_host_attachment():
    from agentguard.core.deepagents_host import AgentSession, DeepAgentsHostError
    from types import SimpleNamespace
    closed = []
    class Attachment:
        def close(self):closed.append('network')
    class Session(AgentSession):
        def check_task_binding(self):raise DeepAgentsHostError('synthetic task binding drift')
    session = Session(None,None,SimpleNamespace(close=lambda:closed.append('guarded')),None,
                      execution_attachments=(Attachment(),))
    with pytest.raises(DeepAgentsHostError,match='drift'):
        session.invoke('synthetic task')
    assert closed == ['guarded','network']


@pytest.mark.parametrize('actual,observed', [(True,1),(0,0.0)])
def test_bound_observer_must_match_json_types(setup,actual,observed):
    from agentguard.core.guarded_operations import ExecutorRegistry
    guarded, lab = setup
    attached = install(guarded, lab)
    execution = dict(state='completed',execution_status='completed',cleanup_confirmed=True,
        container={},observation={'typed':actual},history={})
    observation = dict(execution,observation={'typed':observed})
    result = dict(content=[],structuredContent=dict(body='',execution=execution,artifacts=[]),isError=False)
    registry = ExecutorRegistry()
    registry.register(*(b for b in guarded.runtime.executors.bindings() if b.tool!='exec'),
        ExecutorBinding(attached.binding.executor_id,'exec','execution',lambda frame:result,
                        lambda frame,returned:dict(execution=observation,artifacts=[])))
    registry.freeze();guarded.runtime.executors=registry
    with guarded.bound_sdk_tool_call('typed-observer',tool='exec'):
        outcome = attached.tool.invoke({'profile':'profile.json','command':'ag-copy public.txt work/report.txt'})
    assert outcome['state']=='unknown' and guarded.fenced
