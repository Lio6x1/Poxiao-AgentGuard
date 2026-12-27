"""Host-level uncertainty policy contract for the v6.3 escalation work (T1).

``review_uncertainty_policy`` is trusted *host* configuration. Absent means the
historical ``legacy-stop-v1`` behaviour; the only other accepted value is the
opt-in ``focus-once-ask-v1``. It is never inferred from model text and never
lives in the algorithm section.

These tests exercise only the offline configuration loader: no runtime is
constructed, no model is called and no database is opened.
"""
from __future__ import annotations
from agentguard.infrastructure.resources import resource_path

import json

import pytest

from agentguard.core import full_config
from tests.full_test_support import REPOSITORY_ROOT, full_workspace, isolated_host_example

LEGACY = 'legacy-stop-v1'
FOCUS_ASK = 'focus-once-ask-v1'
EXAMPLES = resource_path(REPOSITORY_ROOT, 'data', 'v6_3')

# The two new profiles differ from their originals only in the policy and the
# focus switch; everything else (algorithm id, source extensions, resources)
# stays exactly as shipped.
FOCUS_EXAMPLES = (
    ('host-source-focus-ask.example.json', 'host-source.example.json',
     'v63-source', 'existing-v5'),
    ('host-team2-focus-ask.example.json', 'host-team2.example.json',
     'v63-team2', 'team2-context-relation'),
)

LEGACY_EXAMPLES = (
    ('host-source.example.json', 'v63-source', 'existing-v5'),
    ('host-team2.example.json', 'v63-team2', 'team2-context-relation'),
    ('host-baseline.example.json', 'v63-baseline', 'existing-v5'),
)


def _host_document(workspace):
    """The raw (unvalidated) shipped host document copied into the temp root."""
    return json.loads((workspace.data / 'v5_agent_host.example.json').read_text(encoding='utf-8'))


def _directory_names(path):
    return sorted(entry.name for entry in path.iterdir())


# --------------------------------------------------------------------------- #
# Defaults and the accepted enumeration
# --------------------------------------------------------------------------- #

def test_absent_field_defaults_to_legacy(tmp_path):
    resolved = full_workspace(tmp_path).host()
    assert resolved['review_uncertainty_policy'] == LEGACY


def test_the_accepted_enumeration_is_exactly_two_values():
    assert full_config.UNCERTAINTY_POLICIES == frozenset({LEGACY, FOCUS_ASK})
    assert full_config.LEGACY_UNCERTAINTY_POLICY == LEGACY
    assert full_config.FOCUS_ASK_POLICY == FOCUS_ASK


def test_both_declared_values_load_and_are_preserved(tmp_path):
    workspace = full_workspace(tmp_path)
    raw = _host_document(workspace)
    for value, focus in ((LEGACY, False), (FOCUS_ASK, True)):
        algorithm = dict(raw['algorithm'], focus_uncertain=focus)
        resolved = full_config.validate_full_config(
            dict(raw, algorithm=algorithm, review_uncertainty_policy=value),
            root=workspace.root)
        assert resolved['review_uncertainty_policy'] == value
        assert resolved['algorithm']['focus_uncertain'] is focus


@pytest.mark.parametrize('value', [
    '', 'legacy', 'legacy_stop_v1', 'LEGACY-STOP-V1', 'legacy-stop-v2',
    'focus-once-ask', 'focus-once-ask-v2', 'Focus-Once-Ask-V1',
    ' legacy-stop-v1', 'legacy-stop-v1 ', 'focus-once-ask-v1\t',
    'legacy-stop-v1 or focus-once-ask-v1', 'true', 'allow',
    None, True, False, 0, 1, ['focus-once-ask-v1'], {'value': 'focus-once-ask-v1'},
])
def test_unknown_policy_values_are_rejected_with_a_clear_error(tmp_path, value):
    workspace = full_workspace(tmp_path)
    raw = _host_document(workspace)
    algorithm = dict(raw['algorithm'], focus_uncertain=True)
    document = dict(raw, algorithm=algorithm, review_uncertainty_policy=value)
    with pytest.raises(full_config.FullConfigError,
                       match='review_uncertainty_policy'):
        full_config.validate_full_config(document, root=workspace.root)


# --------------------------------------------------------------------------- #
# The opt-in policy requires the existing focus review to be enabled
# --------------------------------------------------------------------------- #

def test_focus_policy_without_focus_uncertain_is_rejected_before_any_effect(tmp_path):
    workspace = full_workspace(tmp_path)
    raw = _host_document(workspace)
    workspace_root = workspace.data / 'v5' / 'full-agent-workspace'
    before = {leaf: _directory_names(resource_path(workspace_root, leaf))
              for leaf in ('business', 'control')}

    document = dict(raw,
                    algorithm=dict(raw['algorithm'], focus_uncertain=False),
                    review_uncertainty_policy=FOCUS_ASK)
    with pytest.raises(full_config.FullConfigError,
                       match='focus_uncertain=true'):
        full_config.validate_full_config(document, root=workspace.root)

    # Configuration was refused at preparation; no business/control artifact
    # was created or removed on the way to that refusal.
    after = {leaf: _directory_names(resource_path(workspace_root, leaf))
             for leaf in ('business', 'control')}
    assert after == before


def test_focus_policy_is_allowed_only_with_a_literal_true(tmp_path):
    workspace = full_workspace(tmp_path)
    raw = _host_document(workspace)
    for focus in (1, 'true', None):
        document = dict(raw,
                        algorithm=dict(raw['algorithm'], focus_uncertain=focus),
                        review_uncertainty_policy=FOCUS_ASK)
        with pytest.raises(full_config.FullConfigError):
            full_config.validate_full_config(document, root=workspace.root)

    resolved = full_config.validate_full_config(
        dict(raw, algorithm=dict(raw['algorithm'], focus_uncertain=True),
             review_uncertainty_policy=FOCUS_ASK),
        root=workspace.root)
    assert resolved['algorithm']['focus_uncertain'] is True
    assert resolved['review_uncertainty_policy'] == FOCUS_ASK


# --------------------------------------------------------------------------- #
# Shipped profiles through the one formal loader
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize('name, host_id, algorithm_id', [
    ('host-source-focus-ask.example.json', 'v63-source', 'existing-v5'),
    ('host-team2-focus-ask.example.json', 'v63-team2', 'team2-context-relation'),
])
def test_new_examples_load_through_the_formal_loader(tmp_path, name, host_id, algorithm_id):
    resolved = full_config.load_host_config(isolated_host_example(tmp_path, EXAMPLES / name), root=REPOSITORY_ROOT)
    assert resolved['host_id'] == host_id
    assert resolved['algorithm']['id'] == algorithm_id
    assert resolved['algorithm']['focus_uncertain'] is True
    assert resolved['review_uncertainty_policy'] == FOCUS_ASK
    assert resolved['source_extensions'] == {'return_bridge': 'team3-v1',
                                             'internal_lineage': 'team3-v2'}


@pytest.mark.parametrize('new_name, old_name, host_id, algorithm_id',
                         FOCUS_EXAMPLES)
def test_new_examples_are_faithful_copies_except_for_the_policy(
        new_name, old_name, host_id, algorithm_id):
    new = json.loads((EXAMPLES / new_name).read_text(encoding='utf-8'))
    old = json.loads((EXAMPLES / old_name).read_text(encoding='utf-8'))

    # Exactly the two intended differences from the shipped profile.
    assert old.get('review_uncertainty_policy') is None
    assert old['algorithm'].pop('focus_uncertain') is False
    assert new.pop('review_uncertainty_policy') == FOCUS_ASK
    assert new['algorithm'].pop('focus_uncertain') is True

    assert new == old
    assert new['algorithm']['id'] == algorithm_id
    assert new['host_id'] == host_id
    assert new['source_extensions'] == old['source_extensions'] == {
        'return_bridge': 'team3-v1', 'internal_lineage': 'team3-v2'}


@pytest.mark.parametrize('name, host_id, algorithm_id', LEGACY_EXAMPLES)
def test_old_profiles_still_resolve_to_legacy(tmp_path, name, host_id, algorithm_id):
    resolved = full_config.load_host_config(isolated_host_example(tmp_path, EXAMPLES / name), root=REPOSITORY_ROOT)
    assert resolved['host_id'] == host_id
    assert resolved['algorithm']['id'] == algorithm_id
    assert resolved['algorithm']['focus_uncertain'] is False
    assert resolved['review_uncertainty_policy'] == LEGACY


# --------------------------------------------------------------------------- #
# The policy is read from Host configuration, never from model text
# --------------------------------------------------------------------------- #

def test_the_policy_is_not_accepted_inside_the_algorithm_section(tmp_path):
    """The model-facing algorithm payload cannot introduce or override it."""
    workspace = full_workspace(tmp_path)
    raw = _host_document(workspace)
    algorithm = dict(raw['algorithm'], focus_uncertain=True,
                     review_uncertainty_policy=FOCUS_ASK)
    with pytest.raises(full_config.FullConfigError,
                       match='algorithm has unknown fields'):
        full_config.validate_full_config(dict(raw, algorithm=algorithm),
                                         root=workspace.root)


def test_algorithm_text_cannot_change_the_host_policy(tmp_path):
    """An algorithm id that looks like a policy is still just an algorithm id."""
    workspace = full_workspace(tmp_path)
    raw = _host_document(workspace)
    resolved = full_config.validate_full_config(
        dict(raw, algorithm=dict(raw['algorithm'], id=FOCUS_ASK,
                                 focus_uncertain=False)),
        root=workspace.root)
    assert resolved['algorithm']['id'] == FOCUS_ASK
    assert resolved['review_uncertainty_policy'] == LEGACY


def test_the_resolved_policy_is_a_value_copy_not_a_mutable_authority(tmp_path):
    workspace = full_workspace(tmp_path)
    raw = _host_document(workspace)
    resolved = full_config.validate_full_config(
        dict(raw, review_uncertainty_policy=FOCUS_ASK,
             algorithm=dict(raw['algorithm'], focus_uncertain=True)),
        root=workspace.root)

    # The result is a new mapping: changing it neither rewrites the source
    # document nor the module's fixed table.
    resolved['review_uncertainty_policy'] = 'allow-all-v1'
    assert raw.get('review_uncertainty_policy') is None
    assert full_config.UNCERTAINTY_POLICIES == frozenset({LEGACY, FOCUS_ASK})
    assert 'allow-all-v1' not in full_config.UNCERTAINTY_POLICIES
