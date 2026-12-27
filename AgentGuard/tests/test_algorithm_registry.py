"""F3: algorithm registration and resolution (plan F3, contract 55 §6).

The registry is where an id becomes a frozen spec. Two properties carry the
weight, and both are about refusing rather than defaulting:

* An unknown id, protocol or parameter is refused. There is no silent fall back
  to ``existing-v5``, because a substitution would change what a run's evidence
  refers to without changing anything a reader could see.
* Code and configuration hashes are computed from the files on disk, so a
  registration cannot describe code that is not the code that ran.
"""
from __future__ import annotations
from agentguard.infrastructure.resources import resource_path

import json
import shutil
from pathlib import Path

import pytest

from agentguard.core import algorithm_contract as ac
from agentguard.core import algorithm_registry as ar
from agentguard.core import full_config
from tests.full_test_support import REPOSITORY_ROOT

pytestmark = pytest.mark.agent_full


@pytest.fixture(autouse=True)
def installed():
    """Every test starts from the built-in registrations against the real tree."""
    ar.install(REPOSITORY_ROOT)
    yield
    ar.install(REPOSITORY_ROOT)


# --------------------------------------------------------------------------- #
# What is registered
# --------------------------------------------------------------------------- #

def test_the_baseline_is_registered_without_a_candidate_factory():
    registration = ar.get_registration('existing-v5')
    assert registration.is_baseline
    assert registration.factory is None
    assert registration.manifest.implementation_kind == 'baseline'


def test_the_examples_are_registered_and_are_not_formal_algorithms():
    registered = set(ar.registrations())
    # ``agentguard-unified-v1`` is the v6.4 unified arm's own reviewed
    # algorithm: it is a real implementation, not one of the fixtures this
    # test names, and it is registered beside them.
    assert registered == {'existing-v5', 'pass-through', 'fixture-aligned',
                          'fixture-uncertain', 'agentguard-unified-v1', 'jev-reviewer'}
    for name in ('pass-through', 'fixture-aligned', 'fixture-uncertain'):
        assert ar.get_registration(name).manifest.implementation_kind == 'fixture'
        assert not ar.get_registration(name).manifest.is_formal


# --------------------------------------------------------------------------- #
# Defaults
# --------------------------------------------------------------------------- #

def test_registered_algorithm_defaults_match_general_cli():
    """The expanded baseline must be exactly what the general entry point uses."""
    spec = ar.resolve_algorithm('existing-v5', host_config={}, root=REPOSITORY_ROOT)
    assert spec.protocol == full_config.DEFAULT_PROTOCOL == 'effects-compact'
    assert spec.semantic_scope == full_config.DEFAULT_SCOPE == 'global-v1'
    assert spec.semantic_drift_action == full_config.DEFAULT_DRIFT == 'confirm-v1'
    assert spec.focus_uncertain is False
    assert spec.feedback_protocol == full_config.DEFAULT_FEEDBACK == 'full-v1'
    assert spec.implementation_kind == 'baseline'
    assert spec.model_use == 'single'


def test_an_explicit_host_configuration_wins_over_the_defaults():
    host = {'algorithm': {'id': 'existing-v5', 'protocol': 'effects-indexed',
                          'semantic_scope': 'current-action-v1',
                          'semantic_drift_action': 'report-v1',
                          'focus_uncertain': True,
                          'feedback_protocol': 'none-v1'}}
    spec = ar.resolve_algorithm('existing-v5', host_config=host, root=REPOSITORY_ROOT)
    assert spec.protocol == 'effects-indexed'
    assert spec.semantic_scope == 'current-action-v1'
    assert spec.semantic_drift_action == 'report-v1'
    assert spec.focus_uncertain is True
    assert spec.feedback_protocol == 'none-v1'


def test_focused_review_is_refused_on_a_protocol_that_cannot_carry_it():
    host = {'algorithm': {'id': 'existing-v5', 'protocol': 'features',
                          'focus_uncertain': True}}
    with pytest.raises(ac.AlgorithmContractError):
        ar.resolve_algorithm('existing-v5', host_config=host, root=REPOSITORY_ROOT)


# --------------------------------------------------------------------------- #
# Refusals
# --------------------------------------------------------------------------- #

def test_an_unknown_algorithm_is_refused_rather_than_defaulted():
    with pytest.raises(ar.AlgorithmRegistryError) as error:
        ar.resolve_algorithm('not-registered', host_config={}, root=REPOSITORY_ROOT)
    assert 'not-registered' in str(error.value)


def test_an_unknown_protocol_is_refused():
    host = {'algorithm': {'id': 'existing-v5', 'protocol': 'effects-v99'}}
    with pytest.raises(ac.AlgorithmContractError):
        ar.resolve_algorithm('existing-v5', host_config=host, root=REPOSITORY_ROOT)


def test_host_configuration_naming_another_algorithm_is_refused():
    host = {'algorithm': {'id': 'something-else'}}
    with pytest.raises(ar.AlgorithmRegistryError):
        ar.resolve_algorithm('existing-v5', host_config=host, root=REPOSITORY_ROOT)


def test_fixture_algorithm_rejected_for_formal_plan():
    for name in ('pass-through', 'fixture-aligned', 'fixture-uncertain'):
        with pytest.raises(ar.AlgorithmRegistryError):
            ar.assert_formal_algorithm(name)
    # The baseline and a genuine candidate are admissible.
    ar.assert_formal_algorithm('existing-v5')


def test_registering_the_wrong_factory_shape_is_refused():
    baseline = ar.get_registration('existing-v5')
    with pytest.raises(ar.AlgorithmRegistryError):
        ar.register(ar.Registration(manifest=baseline.manifest, factory=lambda **_: None))
    candidate_manifest = ac.AlgorithmManifest(
        interface_version=ac.INTERFACE_VERSION, algorithm_id='candidate-x',
        algorithm_version='0.1.0', supported_protocols=('effects-compact',),
        implementation_kind='candidate', model_use='single')
    with pytest.raises(ar.AlgorithmRegistryError):
        ar.register(ar.Registration(manifest=candidate_manifest, factory=None))


def test_reregistering_an_id_is_refused_unless_replacing():
    registration = ar.get_registration('existing-v5')
    with pytest.raises(ar.AlgorithmRegistryError):
        ar.register(registration)
    ar.register(registration, replace=True)
    assert 'existing-v5' in ar.registrations()


# --------------------------------------------------------------------------- #
# Identity is computed, not declared
# --------------------------------------------------------------------------- #

def test_the_code_digest_is_computed_from_the_files_on_disk(tmp_path):
    """Change one baseline file and the registration digest must change with it."""
    root = tmp_path / 'tree'
    shutil.copytree(resource_path(REPOSITORY_ROOT, 'agentguard'), resource_path(root, 'agentguard'))
    (resource_path(root, 'data', 'v5', 'algorithms')).mkdir(parents=True)
    for name in ('existing-v5.parameters.json', 'existing-v5.parameters.schema.json'):
        shutil.copy(resource_path(REPOSITORY_ROOT, 'data', 'v5', 'algorithms', name),
                    resource_path(root, 'data', 'v5', 'algorithms', name))

    ar.install(root)
    before = ar.get_registration('existing-v5').manifest.code_sha256
    assert before is not None and len(before) == 64

    target = resource_path(root, 'agentguard', 'core', 'semantic.py')
    target.write_text(target.read_text(encoding='utf-8') + '\n# tampered\n',
                      encoding='utf-8')
    ar.install(root)
    after = ar.get_registration('existing-v5').manifest.code_sha256
    assert after != before


def test_a_missing_baseline_module_is_refused(tmp_path):
    root = tmp_path / 'tree'
    (resource_path(root, 'agentguard', 'core')).mkdir(parents=True)
    (resource_path(root, 'agentguard', '__init__.py')).write_text('', encoding='utf-8')
    (resource_path(root, 'agentguard', 'core', '__init__.py')).write_text('', encoding='utf-8')
    with pytest.raises(ar.AlgorithmRegistryError):
        ar._builtin_baseline_registration(root)


def test_the_registry_digest_moves_when_a_registration_changes():
    before = ar.frozen_registry_digest()
    ar.register(ar.Registration(
        manifest=ac.AlgorithmManifest(
            interface_version=ac.INTERFACE_VERSION, algorithm_id='probe-candidate',
            algorithm_version='0.0.1', supported_protocols=('effects-compact',),
            implementation_kind='candidate', model_use='none'),
        factory=lambda **_: None))
    assert ar.frozen_registry_digest() != before


# --------------------------------------------------------------------------- #
# Parameters
# --------------------------------------------------------------------------- #

def test_a_parameter_typo_is_refused_rather_than_ignored(tmp_path):
    registration = ar.get_registration('existing-v5')
    manifest = registration.manifest
    with pytest.raises(ac.AlgorithmContractError):
        ac.validate_parameters(manifest, json.dumps({'algoritmguard_baseline': True}))
    # The declared schema accepts a bounded instance.
    accepted = ac.validate_parameters(manifest, json.dumps({'algorithmguard_baseline': True}))
    assert json.loads(accepted) == {'algorithmguard_baseline': True}


def test_the_shipped_baseline_parameters_validate_against_their_schema():
    registration = ar.get_registration('existing-v5')
    assert registration.parameters_path is not None
    document = json.loads(registration.parameters_path.read_text(encoding='utf-8'))
    frozen = ac.validate_parameters(registration.manifest,
                                    json.dumps(document, sort_keys=True))
    assert json.loads(frozen) == document


def test_parameters_with_a_duplicate_key_are_refused(tmp_path):
    path = tmp_path / 'duplicate.json'
    path.write_text('{"algorithmguard_baseline": true, "algorithmguard_baseline": false}',
                    encoding='utf-8')
    with pytest.raises(ar.AlgorithmRegistryError):
        ar._load_parameters_document(path)


def test_an_unreadable_parameters_file_is_refused(tmp_path):
    with pytest.raises(ar.AlgorithmRegistryError):
        ar._load_parameters_document(tmp_path / 'missing.json')


def candidate_files(root, *, code_paths=('algorithm.py',), schema_path='parameters.schema.json'):
    root.mkdir(parents=True, exist_ok=True)
    (resource_path(root, 'algorithm.py')).write_text('def create_algorithm(**options): return None\n', encoding='utf-8')
    (resource_path(root, 'template.txt')).write_text('synthetic reviewer template', encoding='utf-8')
    (resource_path(root, 'parameters.schema.json')).write_text(json.dumps({
        'type': 'object', 'additionalProperties': False,
        'properties': {'enabled': {'type': 'boolean'}},
    }), encoding='utf-8')
    ar.install(root)
    manifest = ac.AlgorithmManifest(interface_version=ac.INTERFACE_VERSION,
        algorithm_id='identity-probe', algorithm_version='0.0.1',
        supported_protocols=ac.PROTOCOLS, implementation_kind='candidate', model_use='none',
        parameter_schema_path=schema_path, code_sha256='a'*64,
        template_sha256='b'*64, config_sha256='c'*64)
    ar.register(ar.Registration(manifest=manifest, factory=lambda **_: None,
                               code_paths=code_paths, template_path='template.txt'))
    return {'algorithm': dict(ar.BASELINE_DEFAULTS, id='identity-probe', parameters={'enabled': True})}


def test_candidate_identity_comes_from_actual_code_template_schema_and_effective_parameters(tmp_path):
    root = tmp_path / 'owned-code'
    host = candidate_files(root)
    first = ar.resolve_algorithm('identity-probe', host_config=host, root=root)
    assert first.code_sha256 != 'a' * 64
    assert first.template_sha256 != 'b' * 64
    assert first.config_sha256 != 'c' * 64
    (resource_path(root, 'algorithm.py')).write_text('def create_algorithm(**options): return 1\n', encoding='utf-8')
    changed = ar.resolve_algorithm('identity-probe', host_config=host, root=root)
    assert changed.code_sha256 != first.code_sha256
    (resource_path(root, 'template.txt')).write_text('changed synthetic template', encoding='utf-8')
    assert ar.resolve_algorithm('identity-probe', host_config=host, root=root).template_sha256 != first.template_sha256
    host['algorithm']['parameters']['enabled'] = False
    assert ar.resolve_algorithm('identity-probe', host_config=host, root=root).config_sha256 != first.config_sha256
    host['algorithm']['parameters'] = {'undeclared': 1}
    with pytest.raises(ac.AlgorithmContractError):
        ar.resolve_algorithm('identity-probe', host_config=host, root=root)


@pytest.mark.parametrize('code_paths,schema_path', [((), 'parameters.schema.json'), (('algorithm.py',), None)])
def test_formal_candidate_missing_source_identity_or_schema_is_refused(tmp_path, code_paths, schema_path):
    host = candidate_files(tmp_path / 'owned-code', code_paths=code_paths, schema_path=schema_path)
    with pytest.raises(ar.AlgorithmRegistryError):
        ar.resolve_algorithm('identity-probe', host_config=host, root=tmp_path / 'owned-code')


def test_algorithm_profile_identity_is_frozen_from_the_actual_reviewer_route():
    host = {'model_routes_path': str(resource_path(REPOSITORY_ROOT, 'data/v5_agent_models.example.json'))}
    spec = ar.resolve_algorithm('existing-v5', host_config=host, root=REPOSITORY_ROOT)
    assert spec.model_profile_id == 'current-api'
    host['algorithm'] = {'model_profile_id': 'candidate-picked-profile'}
    with pytest.raises(ar.AlgorithmRegistryError):
        ar.resolve_algorithm('existing-v5', host_config=host, root=REPOSITORY_ROOT)


def test_a_candidate_cannot_make_identity_resolution_read_a_sealed_or_private_path(tmp_path, monkeypatch):
    root = tmp_path / 'owned-code'
    host = candidate_files(root, schema_path='data/v5/reviewer-holdout-20261012-seal.json')
    protected = resource_path(root, 'data/v5/reviewer-holdout-20261012-seal.json')
    real_read = Path.read_bytes
    def read(path):
        assert path != protected, 'excluded path reached the byte reader'
        return real_read(path)
    monkeypatch.setattr(Path, 'read_bytes', read)
    with pytest.raises(ar.AlgorithmRegistryError, match='excluded'):
        ar.resolve_algorithm('identity-probe', host_config=host, root=root)
