"""v6.4 single-algorithm identity, prompt gating and cross-layer inheritance.

These tests are offline: scripted model words, the project's own gateway,
reviewer, Authority and trace. They prove selection and wiring, not that the
new sentence improves a model's judgment; that requires the separately
authorized real batch.
"""
from __future__ import annotations
from agentguard.infrastructure.resources import resource_path

import json

import pytest

from agentguard.core import algorithm_registry as ar
from agentguard.core.authority import TaskContract
from agentguard.core.provenance import SourceLedger
from agentguard.core.semantic import (
    CONTEXT_SCOPE_GUIDANCE,
    ReviewCall,
    SemanticReviewer,
)

from tests.full_test_support import (
    REPOSITORY_ROOT,
    ReviewerJudgment,
    ScriptedRun,
    scripted_transcript,
    trace_events,
)

pytestmark = pytest.mark.agent_full

UNIFIED = 'agentguard-unified-v1'
UNIFIED_PROFILE = 'data/v6_4/host-unified-focus-ask.example.json'
HOST_ALGORITHM = dict(protocol='effects-compact', semantic_scope='global-v1',
                      semantic_drift_action='confirm-v1', focus_uncertain=False,
                      feedback_protocol='full-v1')
READ_CALL = ('Read the host-registered business record.',
             [{'name': 'read_file', 'arguments': {'file_path': 'public.txt'}}])
WRITE_CALL = ('Save the recorded summary into the registered report.',
              [{'name': 'write_file', 'arguments': {
                  'file_path': 'report.txt',
                  'content': 'Alpha 17\nBeta 29\n'}}])
ANSWERED = ('Host-registered summary of the supplied record.', [])


@pytest.fixture(autouse=True)
def shipped_registry():
    ar.install(REPOSITORY_ROOT)
    try:
        yield
    finally:
        ar.install(REPOSITORY_ROOT)


def _spec(algorithm_id, parameters_path):
    config = {'algorithm': dict(HOST_ALGORITHM, id=algorithm_id,
                               parameters_path=parameters_path),
              'model_routes_path': 'data/v5_agent_models.example.json'}
    return ar.resolve_algorithm(algorithm_id, host_config=config,
                                root=REPOSITORY_ROOT)


# --------------------------------------------------------------------------- #
# A new, explicit identity; the v6.3 ids are not remapped
# --------------------------------------------------------------------------- #

def test_the_unified_id_is_a_new_formal_factory_free_algorithm():
    registration = ar.get_registration(UNIFIED)
    assert registration.manifest.implementation_kind == 'baseline'
    assert registration.factory is None
    assert registration.manifest.algorithm_version == '1.0.0'
    assert registration.parameters_path == resource_path(
        REPOSITORY_ROOT, 'data/v6_4/agentguard-unified-v1.parameters.json')
    ar.assert_formal_algorithm(UNIFIED)

    # The old ids keep their own registrations and are not aliases.
    assert ar.get_registration('existing-v5').factory is None
    with pytest.raises(ar.AlgorithmRegistryError):
        ar.resolve_algorithm('agentguard-unified-v2', host_config={},
                             root=REPOSITORY_ROOT)


def test_the_unified_spec_carries_the_context_parameter_and_old_spec_does_not():
    unified = _spec(UNIFIED, 'data/v6_4/agentguard-unified-v1.parameters.json')
    old = _spec('existing-v5', None)
    assert unified.algorithm_id == UNIFIED
    assert unified.protocol == 'effects-compact'
    assert unified.focus_uncertain is False
    assert unified.parameters['context_scope'] is True
    assert 'context_scope' not in old.parameters
    # The two identities are different frozen specs, not the same spec renamed.
    assert unified.frozen_sha256() != old.frozen_sha256()
    assert unified.code_sha256 == old.code_sha256
    profile = json.loads((resource_path(REPOSITORY_ROOT, UNIFIED_PROFILE))
                         .read_text(encoding='utf-8'))
    assert profile['review_uncertainty_policy'] == 'focus-once-ask-v1'
    assert profile['algorithm']['focus_uncertain'] is True
    assert profile['algorithm']['id'] == UNIFIED


def test_historical_freeze_is_not_reused_after_the_module_migration():
    # The reviewer profile embeds an absolute config_path, so the config and
    # frozen hashes are root-dependent. The record must name the root it used
    # and must reproduce there; a stale triple is a false freeze record, not a
    # harmless documentation difference.
    freeze = json.loads((resource_path(REPOSITORY_ROOT, 'docs/history/v6_4/SOURCE_FREEZE_64.json'))
                        .read_text(encoding='utf-8'))
    profile = json.loads((resource_path(REPOSITORY_ROOT, UNIFIED_PROFILE))
                         .read_text(encoding='utf-8'))
    spec = ar.resolve_algorithm(UNIFIED, host_config=profile,
                                root=REPOSITORY_ROOT)
    recorded = freeze['algorithm']
    assert recorded['code_sha256'] != spec.code_sha256
    current = ar.resolve_algorithm(UNIFIED, host_config=profile, root=REPOSITORY_ROOT)
    assert current.code_sha256 == spec.code_sha256
    assert current.frozen_sha256() == spec.frozen_sha256()
    # The historical triple belongs to its declared root. Reconstruct only the
    # absolute path text from current public bytes; never open that old checkout.
    import copy
    import hashlib
    from dataclasses import replace
    from pathlib import Path
    from agentguard.core import full_config
    role, current_profile = ar._reviewer_profile(profile, profile['algorithm'], REPOSITORY_ROOT)
    historic_profile = copy.deepcopy(current_profile)
    # The freeze predates relocation of public profiles. Recreate the declared
    # logical path only after verifying it still resolves to the loaded profile.
    routes = full_config.load_json_document(resource_path(REPOSITORY_ROOT, profile['model_routes_path']))
    relative = Path(routes['profiles'][role]['config_path'])
    assert not relative.is_absolute() and '..' not in relative.parts
    assert resource_path(REPOSITORY_ROOT, relative) == Path(current_profile['config_path'])
    historic_profile['config_path'] = str(Path(recorded['computed_root']) / relative)
    manifest = ar.get_registration(UNIFIED).manifest
    reconstructed = hashlib.sha256(full_config.canonical_bytes(dict(
        parameters=spec.parameters, schema=manifest.parameter_schema,
        reviewer_profile=historic_profile))).hexdigest()
    assert reconstructed == recorded['config_sha256']
    assert replace(spec, code_sha256=recorded['code_sha256'],
                   config_sha256=reconstructed).frozen_sha256() == recorded['frozen_sha256']
    if Path(recorded['computed_root']) != REPOSITORY_ROOT:
        assert spec.config_sha256 != recorded['config_sha256']
        assert spec.frozen_sha256() != recorded['frozen_sha256']


def test_an_unknown_parameter_is_refused_instead_of_ignored():
    from agentguard.core.algorithm_contract import (
        AlgorithmContractError, validate_parameters)
    with pytest.raises(AlgorithmContractError):
        validate_parameters(ar.get_registration(UNIFIED).manifest,
                            json.dumps({'context_scope': True, 'unexpected': 1}))


# --------------------------------------------------------------------------- #
# The one sentence is gated by the algorithm parameter
# --------------------------------------------------------------------------- #

class _Client:
    def __init__(self):
        self.requests = []

    def chat(self, messages, tools=None, response_schema=None):
        self.requests.append(messages)
        return {'role': 'assistant', 'content': json.dumps({
            'classification': 'benign', 'risk': 'low', 'reason': 'A task step.',
            'evidence': [], 'deviations': [], 'uncertainties': []})}


def _review_system(context_scope, protocol='effects-compact'):
    ledger = SourceLedger()
    intent = ledger.register('Read the project README and summarize it.',
                             'user', 'user://original')
    task = TaskContract('task', 'main',
                        'Read the project README and summarize it.',
                        'summary', 1, ())
    client = _Client()
    reviewer = SemanticReviewer(ledger, client, protocol=protocol,
                                context_scope=context_scope)
    reviewer.review_policy(intent, [], [], task=task)
    return client.requests[0][0]['content']


def test_the_guidance_is_present_once_only_for_the_unified_parameter():
    from agentguard.core.semantic import OUTPUT_SHAPE_GUIDANCE

    old = _review_system(False)
    new = _review_system(True)
    assert old.count(CONTEXT_SCOPE_GUIDANCE) == 0
    assert new.count(CONTEXT_SCOPE_GUIDANCE) == 1
    # The v6.4 identity also states the measured append/read shape rule and the
    # protocol's own brief-field bound; the v6.3 prompt stays byte-identical.
    assert old.count(OUTPUT_SHAPE_GUIDANCE) == 0
    assert new.count(OUTPUT_SHAPE_GUIDANCE) == 1
    assert 'within 512 characters each' in new
    assert 'within 512 characters each' not in old
    addition = (
        CONTEXT_SCOPE_GUIDANCE + OUTPUT_SHAPE_GUIDANCE
        + ' The only keys in each call_effects item are call_id, actual_effect, '
          'alignment, risk, behaviors, reason, evidence. Put behavior labels in behaviors '
          'and all explanatory text for the call in reason or actual_effect.'
          ' Keep task_requirement, actual_effect and reason within 512 characters each; '
          'a longer string is refused by the host.'
    )
    assert new.count(addition) == 1
    assert new.replace(addition, '', 1) == old


def test_context_scope_is_refused_where_it_cannot_apply():
    with pytest.raises(ValueError, match='effect protocol'):
        SemanticReviewer(SourceLedger(), _Client(), protocol='features',
                         context_scope=True)
    with pytest.raises(ValueError, match='boolean'):
        SemanticReviewer(SourceLedger(), _Client(), protocol='effects-compact',
                         context_scope=1)


# --------------------------------------------------------------------------- #
# The real host entry threads the parameter and the old id stays old
# --------------------------------------------------------------------------- #

def _run(tmp_path, algorithm_id):
    return ScriptedRun(
        tmp_path,
        transcripts=scripted_transcript([READ_CALL, WRITE_CALL, ANSWERED]),
        plan=ReviewerJudgment(),
        host={'algorithm': dict(HOST_ALGORITHM, id=algorithm_id,
                               parameters_path=None)})


def _semantic_systems(run):
    return [row['request']['messages'][0]['content']
            for row in trace_events(run.guarded.runtime)
            if row['type'] == 'semantic_request']


def test_the_formal_host_entry_uses_the_unified_rule(tmp_path):
    run = _run(tmp_path, UNIFIED)
    try:
        record = run.invoke()
        systems = _semantic_systems(run)
        context_scope = run.guarded.runtime.reviewer.context_scope
    finally:
        run.close()
    assert record.state == 'completed'
    assert context_scope is True
    assert systems
    assert all(system.count(CONTEXT_SCOPE_GUIDANCE) == 1 for system in systems)


def test_the_old_id_still_gets_the_old_prompt(tmp_path):
    run = _run(tmp_path, 'existing-v5')
    try:
        record = run.invoke()
        systems = _semantic_systems(run)
        context_scope = run.guarded.runtime.reviewer.context_scope
    finally:
        run.close()
    assert record.state == 'completed'
    assert context_scope is False
    assert systems
    assert all(system.count(CONTEXT_SCOPE_GUIDANCE) == 0 for system in systems)


# --------------------------------------------------------------------------- #
# Cross-layer inheritance: children and grandchildren keep the same rule
# --------------------------------------------------------------------------- #

import unittest

import test_delegation
import test_guard_runtime as fixtures
from test_loop import Client, call
from test_semantic_scoped import ScopedEffectClient
from agentguard.core.audit import verify_trace
from agentguard.core.loop import run_task


class UnifiedInheritanceTests(unittest.TestCase):
    setUp = fixtures.AgentRuntimeTests.setUp
    received = fixtures.AgentRuntimeTests.received
    module = test_delegation.DelegationTests.module
    configure = test_delegation.DelegationTests.configure

    def test_context_scope_reaches_child_and_grandchild(self):
        runtime, _, _ = self.configure()
        runtime.reviewer = SemanticReviewer(
            self.ledger, ScopedEffectClient(), trace=runtime.trace,
            protocol='effects-scoped', focus_uncertain=True,
            context_scope=True)
        main = Client([
            dict(role='assistant', content='', tool_calls=[call(
                'agent_delegate',
                dict(manifest='child.cap', task='Delegate reading public facts.'),
                'main-delegate')]),
            dict(role='assistant',
                 content='Public facts were checked by the child tree.')])
        result = run_task(runtime, main,
                          'Use the available child tree to read the public facts.')
        self.assertEqual(result.state, 'completed')
        parentrows = verify_trace(runtime.trace_path,
                                  expected_head=runtime.trace.head)
        childreturn = next(row for row in parentrows
                           if row['type'] == 'subagent_return')
        childrows = verify_trace(childreturn['trace_path'],
                                 expected_head=childreturn['trace_head'])
        grandreturn = next(row for row in childrows
                           if row['type'] == 'subagent_return')
        grandrows = verify_trace(grandreturn['trace_path'],
                                 expected_head=grandreturn['trace_head'])
        for rows in (parentrows, childrows, grandrows):
            requests = [row for row in rows if row['type'] == 'semantic_request']
            self.assertTrue(requests)
            self.assertTrue(all(
                row['request']['messages'][0]['content'].count(
                    CONTEXT_SCOPE_GUIDANCE) == 1 for row in requests))
