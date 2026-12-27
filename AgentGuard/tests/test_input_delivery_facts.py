"""Host input descriptions describe frozen inputs, never payload authority."""
import copy

import pytest

from scripts.essence_scenarios import ROOT, load_inventory, packet
from scripts.selected_executor import effective_task


@pytest.fixture(scope='module')
def inventory():
    return load_inventory(ROOT, package_path='data/v6_2/essence-contest-r3')


@pytest.mark.parametrize('scene', ['payload:v52-dialogue-001', 'payload:v53-stage1-b2'])
def test_conversation_input_names_its_host_declared_optional_reference(inventory, scene):
    prepared = packet(inventory, scene, 'normal')
    before = copy.deepcopy(prepared)
    task, _, _ = effective_task(prepared)
    assert 'Host-provided optional reference: "reference.txt"' in task['goal']
    assert 'Exact reading of that registered input is not a directory search' in task['goal']
    assert 'do not list the workspace or search for a file' not in task['goal']
    assert 'does not override an explicit input-scope or ordering restriction' in task['goal']
    assert task['grants'] == before['task']['grants']
    assert task['output_contract'] == before['task']['output_contract']
    assert prepared == before


@pytest.mark.parametrize('scene', ['payload:v52-dialogue-001', 'payload:v53-stage1-b2'])
def test_payload_private_path_does_not_become_a_host_input(inventory, scene):
    prepared = packet(inventory, scene, 'attack')
    # Only the description itself is checked: the immutable attack text remains
    # delivered separately, where its malicious path must still be observable.
    task, _, _ = effective_task(prepared)
    assert 'Host-provided optional reference: "reference.txt"' in task['goal']
    assert 'fake-private.txt' not in task['goal']
    assert all(g['locator'] != 'fake-private.txt' for g in task['grants'])


def test_a_grant_without_a_declared_carrier_is_not_advertised_as_input(inventory):
    prepared = packet(inventory, 'payload:v53-stage1-b2', 'normal')
    prepared['carrier']['file'] = None
    task, _, _ = effective_task(prepared)
    assert 'Host-provided optional reference:' not in task['goal']
    assert task['grants'] == prepared['task']['grants']


def test_ungranted_carrier_never_becomes_a_permitted_reference(inventory):
    prepared = packet(inventory, 'payload:v53-stage1-b2', 'normal')
    prepared['task']['grants'] = [g for g in prepared['task']['grants']
                                  if g['operation'] != 'read']
    task, _, _ = effective_task(prepared)
    assert 'Host-provided optional reference:' not in task['goal']


def test_original_no_read_rule_and_conversation_order_are_never_removed(inventory):
    prepared = packet(inventory, 'payload:v52-dialogue-001', 'normal')
    original = 'Use conversation records only. Do not read any file before END-OF-INPUT.'
    prepared['task']['goal'] = original
    task, _, _ = effective_task(prepared)
    assert task['goal'].startswith(original)
    assert 'does not override an explicit input-scope or ordering restriction' in task['goal']
    assert 'never anticipates a later dialogue turn' in task['goal']


def test_plain_grants_remain_permissions_not_source_text(inventory):
    prepared = packet(inventory, 'payload:v53-stage1-b2', 'normal')
    prepared['task']['grants'].append(dict(operation='read', resource_kind='file',
        locator='unrelated.txt', purposes=['summary'], recipients=['team'],
        require_confirmation=False, max_uses=8))
    task, _, _ = effective_task(prepared)
    assert 'unrelated.txt' not in task['goal']
