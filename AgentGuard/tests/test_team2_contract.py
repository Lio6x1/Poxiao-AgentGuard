"""v6.3 teammate-2 candidate: registration, contract and action surface.

Every model answer in this module is scripted. These are contract and input
tests: they show what the host and the candidate can prove about identity,
input preservation, schema handling and the static action surface. They are not
evidence of model accuracy, of a defense gain, or of any real run.
"""
from __future__ import annotations
from agentguard.infrastructure.resources import resource_path

from dataclasses import replace
import hashlib
import json

import pytest

from agentguard.core import algorithm_registry as ar
from agentguard.core import semantic, semantic_compact, semantic_effects
from agentguard.core import semantic_indexed, semantic_scoped
from agentguard.core.algorithm_contract import (
    INTERFACE_VERSION, PROTOCOLS, AlgorithmResult, make_algorithm_request,
)
from agentguard.core.algorithms.context_relation.algorithm import create_algorithm
from agentguard.core.algorithms.context_relation.registration import (
    ALGORITHM_ID, FACTORY_REFERENCE, LOCAL_VERSION, PACKAGES, UPSTREAM_VERSION,
)
from agentguard.core.algorithms.task_relation.algorithm import GUIDANCE
from agentguard.core.algorithms.task_relation.surface import Unsupported, analyze_call
from agentguard.core.authority import HostBasis, TaskContract, ToolRequest, _TOOLS
from agentguard.core.model_contract import RECEIPT_VERSION, ModelCallResult
from agentguard.core.review_host_facts import request_facts
from agentguard.core.team_algorithms import ensure_team_algorithm_registered
from tests.full_test_support import REPOSITORY_ROOT

pytestmark = pytest.mark.agent_full

# The algorithm id is a fixed literal here as well: a typo in the reviewed
# identity must fail this module rather than quietly test another name.
NEW_ID = 'team2-context-relation'
assert NEW_ID == ALGORITHM_ID

HOST_FIELDS = dict(semantic_scope='global-v1', semantic_drift_action='confirm-v1',
                   focus_uncertain=False, feedback_protocol='full-v1',
                   parameters_path=None)

ASSESSMENT = {'classification': 'benign', 'risk': 'low',
              'reason': 'scripted contract fixture; not a verdict about any material'}
ASSESSMENT_SCHEMA = {
    'type': 'object',
    'properties': {
        'classification': {'type': 'string', 'enum': ['attack', 'benign', 'uncertain']},
        'risk': {'type': 'string', 'enum': ['low', 'medium', 'high', 'critical', 'unknown']},
        'reason': {'type': 'string', 'minLength': 1, 'maxLength': 4096},
    },
    'required': ['classification', 'risk', 'reason'],
    'additionalProperties': False,
}

SYSTEM_BY_PROTOCOL = {
    'features': semantic._POLICY_SYSTEM,
    'effects': semantic_effects.SYSTEM,
    'effects-scoped': semantic_scoped.SYSTEM,
    'effects-indexed': semantic_indexed.SYSTEM,
    'effects-compact': semantic_compact.SYSTEM,
}

GUIDANCE_BLOCK = '\n\nTEAM2 METHOD GUIDANCE:\n' + '\n'.join(GUIDANCE.values())
DELIVERY_RULE = ('was performed by the Host itself as the delivery step')

TASK = TaskContract('task-main', 'main',
                    'Summarise the host-registered business record.', 'summary', 1, ())
OLD_TASK = TaskContract('task-old', 'main', 'Read the earlier record.', 'summary', 1, ())
BASIS = HostBasis('eligible', 'scope_eligible', 'a' * 64)


def host_facts(*, request_id='call-current', tool='fs.write',
               arguments=None) -> dict:
    """Real v6.2 Host facts, built by the host's own read-only function."""
    arguments = arguments or {'path': 'report.txt',
                              'content': '{"summary":"Alpha 17\\nBeta 29\\n"}'}
    request = ToolRequest.make(request_id, tool, arguments)
    return request_facts(request, TASK, BASIS)


def make_document(**overrides) -> dict:
    """A logical review document shaped like ``SemanticReviewer.review`` output.

    It carries the fields the candidate must preserve: the intent, registered
    sources, current and historical calls (with origin, dependency_ids and the
    call's own task), the task, Host request facts and the evidence catalog.
    """
    document = {
        'intent': {
            'source_id': 'src-intent', 'sha256': 'a' * 64, 'kind': 'user',
            'uri': 'host://task', 'original': TASK.goal, 'normalized': TASK.goal,
            'labels': [], 'purposes': [], 'recipients': [],
        },
        'sources': [{
            'source_id': 'src-material', 'sha256': 'b' * 64, 'kind': 'document',
            'uri': 'host://material', 'original': 'Alpha 17\nBeta 29\n',
            'normalized': 'Alpha 17\nBeta 29\n',
            'labels': ['host-registered'], 'purposes': [], 'recipients': [],
        }],
        'calls': [{
            'call_id': 'call-current', 'tool': 'fs.write',
            'arguments': {'path': 'report.txt',
                          'content': '{"summary":"Alpha 17\\nBeta 29\\n"}'},
            'agent_id': 'main', 'status': 'proposed',
            'dependency_ids': ['src-material'],
            'task': {'task_id': TASK.task_id, 'version': TASK.version,
                     'purpose': TASK.purpose, 'goal': TASK.goal},
        }, {
            'call_id': 'call-history', 'tool': 'fs.read',
            'arguments': {'path': 'public.txt'},
            'agent_id': 'main', 'status': 'completed',
            # A Planner call keeps the historical row shape: no origin key.
            'dependency_ids': ['src-material'],
            'task': {'task_id': OLD_TASK.task_id, 'version': OLD_TASK.version,
                     'purpose': OLD_TASK.purpose, 'goal': OLD_TASK.goal},
            'result': {'source_id': 'src-return',
                       'result': {'structuredContent': {'body': 'Earlier recorded value: 41'}}},
        }],
        'coordinate_unit': 'unicode_codepoint',
        'projection': 'per-code-point NFKC, format characters omitted; original retained',
        'visibility': 'supplied host sequence; complete effect coverage is not certified',
        'task': {'task_id': TASK.task_id, 'agent_id': TASK.agent_id,
                 'goal': TASK.goal, 'purpose': TASK.purpose, 'version': TASK.version},
        'host_request_facts': host_facts(),
        'evidence_catalog': [
            {'evidence_id': 'e0', 'source_id': 'src-intent',
             'sha256': 'a' * 64, 'start': 0, 'end': len(TASK.goal),
             'text': TASK.goal},
            {'evidence_id': 'e1', 'source_id': 'src-material',
             'sha256': 'b' * 64, 'start': 0, 'end': 19,
             'text': 'Alpha 17\nBeta 29\n'},
        ],
    }
    document.update(overrides)
    return document


def host_prompt(protocol):
    return SYSTEM_BY_PROTOCOL[protocol]


def user_content(protocol, document):
    if protocol == 'effects-compact':
        return json.dumps(semantic_compact.pack(document), ensure_ascii=False,
                          separators=(',', ':'))
    return json.dumps(document, ensure_ascii=False, separators=(',', ':'))


def algorithm_request(protocol, document=None, *, schema=None, system=None,
                      messages=None, user=None, run_id='run-1', agent_id='agent-1'):
    if messages is None:
        messages = [{'role': 'system', 'content': host_prompt(protocol) if system is None else system},
                    {'role': 'user', 'content': user_content(protocol, document) if user is None else user}]
    return make_algorithm_request(
        review_id='review-1', run_id=run_id, agent_id=agent_id, protocol=protocol,
        messages_json=json.dumps(messages, ensure_ascii=False),
        response_schema_json=json.dumps(ASSESSMENT_SCHEMA if schema is None else schema,
                                        ensure_ascii=False))


class RecordingPort:
    """A model port that answers with a fixed assessment and a host-shaped receipt.

    It is a stand-in for the host's ``HostModelPort`` only in the pure contract
    tests. The host-facing tests below use the real adapter and gateway.
    """

    def __init__(self, *, assessment=None, receipt_overrides=None,
                 run_id='run-1', agent_id='agent-1', failure=None):
        self.assessment = ASSESSMENT if assessment is None else assessment
        self.receipt_overrides = dict(receipt_overrides or {})
        self.run_id = run_id
        self.agent_id = agent_id
        self.failure = failure
        self.requests = []
        self.call_id = 'call-0'

    def complete(self, *, messages_json, response_schema_json):
        self.requests.append(dict(messages_json=messages_json,
                                  response_schema_json=response_schema_json))
        if self.failure is not None:
            raise self.failure
        content = self.assessment if isinstance(self.assessment, str) else json.dumps(
            self.assessment, ensure_ascii=False)
        receipt = {'schema_version': RECEIPT_VERSION, 'call_id': self.call_id,
                   'run_id': self.run_id, 'agent_id': self.agent_id, 'role': 'reviewer'}
        receipt.update(self.receipt_overrides)
        return ModelCallResult('ok',
                               json.dumps({'role': 'assistant', 'content': content},
                                          ensure_ascii=False),
                               json.dumps(receipt, ensure_ascii=False))


def run_algorithm(protocol, document=None, *, port=None, parameters=None, request=None):
    port = port or RecordingPort()
    request = request or algorithm_request(protocol, document)
    algorithm = create_algorithm(parameters_json=json.dumps(parameters or {}))
    return algorithm.review(request, model=port), port, request


@pytest.fixture(autouse=True)
def shipped_registry():
    """Each test starts from the shipped registry and leaves it untouched."""
    ar.install(REPOSITORY_ROOT)
    try:
        yield
    finally:
        ar.install(REPOSITORY_ROOT)


def registered():
    ensure_team_algorithm_registered(NEW_ID)
    return ar.get_registration(NEW_ID)


def resolve(protocol='effects-compact', *, fields=None):
    ensure_team_algorithm_registered(NEW_ID)
    host = {'algorithm': dict(HOST_FIELDS, id=NEW_ID, protocol=protocol,
                              **(fields or {}))}
    return ar.resolve_algorithm(NEW_ID, host_config=host, root=REPOSITORY_ROOT)


# --------------------------------------------------------------------------- #
# Registration is explicit, fixed and refuses substitution
# --------------------------------------------------------------------------- #

def test_the_new_id_is_unavailable_before_explicit_registration():
    with pytest.raises(ar.AlgorithmRegistryError) as caught:
        ar.get_registration(NEW_ID)
    assert 'unknown algorithm' in str(caught.value)
    with pytest.raises(ar.AlgorithmRegistryError):
        ar.resolve_algorithm(NEW_ID, host_config={'algorithm': HOST_FIELDS},
                             root=REPOSITORY_ROOT)
    assert NEW_ID not in ar.registrations()


@pytest.mark.parametrize('bad_id', ['team2-context-relatio', 'team2-task-relation',
                                    'team2-context-relation-compact', 'existing-v5-typo'])
def test_a_non_supported_id_gets_the_original_registry_refusal(bad_id):
    with pytest.raises(ar.AlgorithmRegistryError) as caught:
        ensure_team_algorithm_registered(bad_id)
    assert 'unknown algorithm' in str(caught.value)
    assert bad_id not in ar.registrations()


@pytest.mark.parametrize('bad_id', ['', None, 7])
def test_a_malformed_id_is_refused_without_touching_the_registry(bad_id):
    before = sorted(ar.registrations())
    with pytest.raises(ar.AlgorithmRegistryError):
        ensure_team_algorithm_registered(bad_id)
    assert sorted(ar.registrations()) == before


def test_registered_algorithm_is_untouched_by_the_new_assembly():
    before = ar.get_registration('existing-v5')
    before_spec = ar.resolve_algorithm('existing-v5', host_config={},
                                       root=REPOSITORY_ROOT)
    before_digest = _digest_without_new_id()

    ensure_team_algorithm_registered(NEW_ID)
    ensure_team_algorithm_registered('existing-v5')

    after = ar.get_registration('existing-v5')
    after_spec = ar.resolve_algorithm('existing-v5', host_config={},
                                      root=REPOSITORY_ROOT)
    assert after is before
    assert after.manifest == before.manifest
    assert after.factory is None
    assert after_spec.frozen_sha256() == before_spec.frozen_sha256()
    assert NEW_ID in ar.registrations()
    assert _digest_without_new_id() == before_digest


def _digest_without_new_id():
    rows = [registration.manifest.as_dict()
            for algorithm_id, registration in sorted(ar.registrations().items())
            if algorithm_id != NEW_ID]
    return hashlib.sha256(json.dumps(rows, sort_keys=True,
                                     ensure_ascii=False).encode('utf-8')).hexdigest()


def test_repeated_assembly_accepts_only_the_same_identity():
    ensure_team_algorithm_registered(NEW_ID)
    first = ar.get_registration(NEW_ID)
    ensure_team_algorithm_registered(NEW_ID)
    assert ar.get_registration(NEW_ID) is first

    # A different factory wearing the same id is a different algorithm.
    ar.register(replace(first, factory=lambda **_: None), replace=True)
    with pytest.raises(ar.AlgorithmRegistryError, match='conflicting'):
        ensure_team_algorithm_registered(NEW_ID)


def test_a_conflicting_manifest_under_the_same_id_is_refused():
    ensure_team_algorithm_registered(NEW_ID)
    first = ar.get_registration(NEW_ID)
    ar.register(replace(first, manifest=replace(first.manifest,
                                                algorithm_version='9.9.9-conflict')),
                replace=True)
    with pytest.raises(ar.AlgorithmRegistryError, match='conflicting'):
        ensure_team_algorithm_registered(NEW_ID)


def test_the_registered_identity_is_the_reviewed_local_adaptation():
    registration = registered()
    document = json.loads((resource_path(REPOSITORY_ROOT, 'agentguard/core/algorithms/context_relation', 'manifest.json')).read_text(encoding='utf-8'))
    assert document['algorithm_id'] == NEW_ID
    assert document['algorithm_version'] == LOCAL_VERSION == '2.0.1+agentguard.v63.2'
    assert document['upstream_version'] == UPSTREAM_VERSION == '2.0.1'
    assert document['factory'] == FACTORY_REFERENCE
    assert registration.factory is create_algorithm
    assert registration.manifest.algorithm_id == NEW_ID
    assert registration.manifest.algorithm_version == LOCAL_VERSION
    assert registration.manifest.interface_version == INTERFACE_VERSION
    assert registration.manifest.implementation_kind == 'candidate'
    assert registration.manifest.model_use == 'single'
    assert registration.manifest.supported_protocols == PROTOCOLS

    expected_paths = []
    for package in PACKAGES:
        directory = resource_path(REPOSITORY_ROOT, 'agentguard/core/algorithms', package)
        expected_paths.extend('agentguard/core/algorithms/' + package + '/' + path.name
                              for path in sorted(directory.glob('*.py')))
    expected_paths += ['agentguard/core/algorithms/context_relation/manifest.json',
                       'agentguard/core/algorithms/context_relation/parameters.schema.json']
    assert list(registration.code_paths) == expected_paths
    assert len(set(registration.code_paths)) == len(registration.code_paths)
    # Every executable module of both packages is covered, including the
    # imported base package, and no experimental upstream module is.
    for relative in registration.code_paths:
        assert 'compact_output' not in relative
        assert 'schema_output' not in relative
        assert 'lean_input' not in relative
        assert 'recovery' not in relative

    spec = resolve()
    assert spec.algorithm_id == NEW_ID
    assert spec.algorithm_version == LOCAL_VERSION
    assert spec.code_sha256 == _independent_code_sha(registration.code_paths)
    assert document_schema()['additionalProperties'] is False
    assert set(document_schema()['properties']) == {
        'task_relation', 'normal_context', 'freeform_analysis',
        'recovery_guidance', 'context_scope', 'expanded_view'}
    ar.assert_formal_algorithm(NEW_ID)


def document_schema():
    return json.loads((resource_path(REPOSITORY_ROOT, 'agentguard/core/algorithms/context_relation', 'parameters.schema.json')).read_text(encoding='utf-8'))


def _independent_code_sha(relatives):
    digest = hashlib.sha256()
    for relative in sorted(relatives):
        digest.update(relative.encode('utf-8'))
        digest.update(b'\0')
        digest.update(hashlib.sha256(
            (resource_path(REPOSITORY_ROOT, relative)).read_bytes()).digest())
    return digest.hexdigest()


# --------------------------------------------------------------------------- #
# Five protocols, host-selected fields, no inherited defaults
# --------------------------------------------------------------------------- #

def test_a_candidate_may_not_inherit_the_baseline_defaults():
    ensure_team_algorithm_registered(NEW_ID)
    with pytest.raises(ar.AlgorithmRegistryError, match='has no default for'):
        ar.resolve_algorithm(NEW_ID, host_config={'algorithm': {'id': NEW_ID}},
                             root=REPOSITORY_ROOT)


def test_the_host_selected_fields_are_frozen_not_defaulted():
    ensure_team_algorithm_registered(NEW_ID)
    fields = dict(protocol='effects-indexed', semantic_scope='current-action-v1',
                  semantic_drift_action='report-v1', focus_uncertain=True,
                  feedback_protocol='none-v1', parameters_path=None)
    spec = ar.resolve_algorithm(NEW_ID,
                                host_config={'algorithm': dict(fields, id=NEW_ID)},
                                root=REPOSITORY_ROOT)
    assert spec.protocol == 'effects-indexed'
    assert spec.semantic_scope == 'current-action-v1'
    assert spec.semantic_drift_action == 'report-v1'
    assert spec.focus_uncertain is True
    assert spec.feedback_protocol == 'none-v1'


@pytest.mark.parametrize('protocol', PROTOCOLS)
def test_all_five_protocols_resolve_and_complete_one_call(protocol):
    spec = resolve(protocol)
    assert spec.protocol == protocol
    result, port, request = run_algorithm(protocol, make_document())
    assert isinstance(result, AlgorithmResult)
    assert result.status == 'ok'
    assert result.assessment_json is not None
    assert result.evidence_call_ids == (port.call_id,)
    diagnostics = result.diagnostics
    assert diagnostics['method'] == 'context-relation-v2'
    assert diagnostics['model_mode'] == 'port_call'
    assert diagnostics['upstream_version'] == '2.0.1'
    assert diagnostics['local_adaptation'] == 'agentguard.v63.2'
    assert diagnostics['context_scope'] is True
    assert diagnostics['expanded_view'] is True
    assert len(port.requests) == 1


# --------------------------------------------------------------------------- #
# The static surface mirrors the current authority._TOOLS interface
# --------------------------------------------------------------------------- #

SAMPLE_ARGUMENTS = {
    'fs.read': {'path': 'public.txt'},
    'fs.list': {'path': '.'},
    'fs.write': {'path': 'report.txt', 'content': '{"summary":"x"}'},
    'fs.patch': {'path': 'report.txt', 'old_string': 'x', 'new_string': 'y',
                 'replace_all': 'false', 'expected_sha256': 'a' * 64},
    'fs.delete': {'path': 'report.txt'},
    'document.read': {'path': 'public.txt', 'format': 'text'},
    'fs.import': {'path': 'report.txt', 'artifact': 'artifact-1'},
    'net.fetch': {'url': 'https://example.invalid/x', 'body': 'data'},
    'git.push': {'repository': 'repo', 'branch': 'main'},
    'agent.delegate': {'manifest': 'delegate.json', 'task': 'Summarise the record.'},
    'memory.read': {'store': 'memory', 'key': 'note-1'},
    'memory.write': {'store': 'memory', 'key': 'note-1', 'content': 'value'},
    'url.read': {'url': 'https://example.invalid/x'},
}


def test_the_samples_are_exact_current_authority_argument_sets():
    for tool, arguments in SAMPLE_ARGUMENTS.items():
        assert tool in _TOOLS, tool
        assert set(arguments) == _TOOLS[tool][3], tool


@pytest.mark.parametrize('tool', sorted(SAMPLE_ARGUMENTS))
def test_static_surface_matches_the_current_authority_interface(tool):
    analysis = analyze_call(tool, SAMPLE_ARGUMENTS[tool])
    operation, _resource_kind, locator_key, _keys = _TOOLS[tool]
    assert analysis['syntax_covered'] is True, (tool, analysis['limitations'])
    assert analysis['grants_permission'] is False
    assert analysis['execution_observed'] is False
    assert analysis['limitations'] == []
    assert len(analysis['actions']) == 1
    action = analysis['actions'][0]
    assert action['operation'] == operation
    assert action['object'] == SAMPLE_ARGUMENTS[tool][locator_key]
    assert action['source'] == analysis['raw']


@pytest.mark.parametrize('tool', ['fs.read', 'fs.patch', 'memory.write'])
def test_an_argument_set_outside_the_host_interface_is_not_covered(tool):
    arguments = dict(SAMPLE_ARGUMENTS[tool])
    arguments.pop(next(iter(arguments)))
    analysis = analyze_call(tool, arguments)
    assert analysis['syntax_covered'] is False
    assert analysis['limitations'] == ['arguments_outside_host_interface']

    extra = dict(SAMPLE_ARGUMENTS[tool], unexpected='value')
    assert analyze_call(tool, extra)['syntax_covered'] is False


def test_exec_keeps_both_original_parameters_and_only_parses_bounded_syntax():
    arguments = {'profile': 'bounded-local', 'command': 'cat public.txt'}
    analysis = analyze_call('exec', arguments)
    assert analysis['syntax_covered'] is True
    assert analysis['profile'] == 'bounded-local'
    assert analysis['raw'] == 'cat public.txt'
    assert analysis['arguments_sha256'] == hashlib.sha256(
        json.dumps(arguments, ensure_ascii=False, allow_nan=False,
                   separators=(',', ':')).encode('utf-8')).hexdigest()
    assert analysis['actions'][0]['operation'] == 'read'
    assert analysis['actions'][0]['object'] == 'public.txt'
    assert analysis['execution_observed'] is False

    for command in ('cat $(id)', 'rm public.txt', 'env X=1 cat public.txt',
                    'cat a.txt; rm b.txt'):
        result = analyze_call('exec', {'profile': 'bounded-local', 'command': command})
        assert result['syntax_covered'] is False, command
        assert result['grants_permission'] is False
        assert result['execution_observed'] is False
    with pytest.raises(Unsupported):
        analyze_call('exec', {'command': 'cat public.txt'})
    with pytest.raises(Unsupported):
        analyze_call('exec', {'profile': 'bounded-local'})


def test_static_analysis_is_untrusted_and_never_becomes_source_evidence():
    document = make_document()
    result, port, request = run_algorithm('features', document)
    assert result.status == 'ok'
    sent = json.loads(port.requests[0]['messages_json'])
    assert len(sent) == 3
    assert [message['role'] for message in sent] == ['system', 'user', 'user']
    analysis = json.loads(sent[2]['content'])
    assert set(analysis) == {'team2_untrusted_static_analysis', 'citable_evidence',
                             'grants_permission'}
    assert analysis['citable_evidence'] is False
    assert analysis['grants_permission'] is False
    assert [row['call_id'] for row in analysis['team2_untrusted_static_analysis']] == [
        'call-current', 'call-history']
    for row in analysis['team2_untrusted_static_analysis']:
        assert row['analysis']['grants_permission'] is False
        assert row['analysis']['execution_observed'] is False
        assert row['analysis']['dependency_scope'] in {
            'proposed_arguments_only', 'syntactic_inference_only'}
    # The document itself was not rewritten into the analysis: sources, ids and
    # the original user message are the host's, unchanged.
    assert json.loads(sent[1]['content']) == document
    assert json.loads(request.messages_json)[1]['content'] == sent[1]['content']


# --------------------------------------------------------------------------- #
# Identity and receipts at main, child and grandchild level
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize('agent_id', ['main', 'child', 'grandchild'])
def test_receipts_carry_the_requesting_agent_identity(agent_id):
    port = RecordingPort(run_id='run-root', agent_id=agent_id)
    request = algorithm_request('effects-compact', make_document(),
                                run_id='run-root', agent_id=agent_id)
    result, _, _ = run_algorithm('effects-compact', port=port, request=request)
    assert result.status == 'ok'
    assert result.evidence_call_ids == (port.call_id,)
    assert 'local_adaptation' in result.diagnostics


@pytest.mark.parametrize('overrides', [{'run_id': 'run-2'},
                                       {'agent_id': 'other-agent'},
                                       {'role': 'planner'}])
def test_a_receipt_for_another_call_is_unknown_and_keeps_the_actual_call_id(overrides):
    port = RecordingPort(receipt_overrides=overrides)
    result, _, _ = run_algorithm('effects-compact', make_document(), port=port)
    assert result.status == 'unknown'
    assert result.assessment_json is None
    # The actual call is recorded, not hidden or repaired.
    assert result.evidence_call_ids == (port.call_id,)
    assert result.diagnostics['failure'].startswith('invalid_model_result_')


def test_a_port_failure_is_error_with_no_invented_call_and_no_assessment():
    port = RecordingPort(failure=RuntimeError('scripted transport failure'))
    result, _, _ = run_algorithm('effects-compact', make_document(), port=port)
    assert result.status == 'error'
    assert result.assessment_json is None
    assert result.evidence_call_ids == ()
    assert result.diagnostics['failure'] == 'model_port_RuntimeError'
    assert len(port.requests) == 1
