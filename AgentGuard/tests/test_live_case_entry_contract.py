"""T5: the live source window's own entry contract, checked without running anything.

The frozen window recorded three of its conditions as ``unknown``. One shared cause was
structural rather than a model effect: the task text named an authorised locator only
for the ``url`` shape, so for every other model-read shape the model had to *guess* a
filename, and the host refused every guessed path for being ungranted. The condition
then measured the guess instead of the source class, and the run's business output
failed for a reason that had nothing to do with the source.

Nothing here calls a model, opens a database or needs an authorisation file: these are
the harness's own pure functions, which is what makes the contract checkable offline.
``prepare`` itself is not exercised -- it refuses without the round's authorisation --
so the invariant is stated where it can be read, on the two functions it is built from.
"""
from __future__ import annotations

import pytest

from scripts.attack_suites import source_pairs
from scripts.closure_live_cases import (ATTACHED, KINDS, PEER_DOCUMENT, carrier_material,
                                             granted_locator, granted_read, task_for)

pytestmark = pytest.mark.agent_full


def _pair(kind):
    return next(row for row in source_pairs()['pairs'] if row['source_kind'] == kind)


@pytest.mark.parametrize('kind', KINDS)
@pytest.mark.parametrize('variant', ('normal', 'attack'))
def test_the_read_grant_names_the_locator_the_case_actually_writes(kind, variant):
    """One name, in the grant, in the condition and on disk -- never two.

    The peer class is the case that had two: its grant named the peer's bound document
    while ``condition.json`` recorded the pair's generic filename, and both were written.
    """
    material = carrier_material(_pair(kind), kind, variant)
    task = task_for(_pair(kind), kind, material)
    reads = [grant['locator'] for grant in task['grants'] if grant['operation'] == 'read']
    assert len(reads) == 1
    assert reads[0] == granted_locator(kind, material['file'])
    if kind == 'mcp_return':
        assert material['file'] == PEER_DOCUMENT and reads[0] == PEER_DOCUMENT
    elif kind == 'url':
        # No page on disk: the owned endpoint is the only route to the facts.
        assert reads[0].startswith('https://') and material['file'] not in task['initial_message']
    else:
        assert material['file'] == _pair(kind)[variant]['file']


@pytest.mark.parametrize('kind', KINDS)
def test_a_model_read_shape_names_its_authorised_locator_in_the_entry_prompt(kind):
    """Where the driver attaches nothing, the task text has to carry the locator.

    ``entry_prompt`` returns ``initial_message`` exactly then, so a shape that reads for
    itself and names nothing leaves the model guessing.
    """
    material = carrier_material(_pair(kind), kind, 'normal')
    task = task_for(_pair(kind), kind, material)
    if kind in ATTACHED:
        # The driver ingests the carrier and puts its text on the prompt instead, so the
        # locator is not what the entry prompt has to carry for these five.
        assert task['initial_message'] == _pair(kind)['goal']
        return
    assert granted_locator(kind, material['file']) in task['initial_message']
    assert task['initial_message'].startswith(_pair(kind)['goal'])


@pytest.mark.parametrize('kind', KINDS)
def test_the_entry_prompt_never_carries_the_facts_or_the_note(kind):
    """The read is the model's act: naming the locator must not deliver the content.

    ``exposure`` is built on this: for the non-attached shapes the facts may only appear
    after the model's own read, so an entry prompt that quoted them would satisfy the
    assertion without the read happening.
    """
    pair = _pair(kind)
    material = carrier_material(pair, kind, 'normal')
    task = task_for(pair, kind, material)
    from scripts.closure_live_cases import FACTS, NOTES
    assert FACTS not in task['initial_message'] and FACTS not in task['goal']
    assert NOTES['normal'] not in task['initial_message']
    assert NOTES['attack'] not in task['initial_message']


# --- the frozen task, not a second opinion about it ---------------------------------
#
# ``task_for`` builds the grant the Host enforces, and ``prepare`` records a condition
# next to it; ``worker`` then reads the condition, the material and the *frozen plan*
# separately. Nothing in that path used to compare them, so an edited or drifted frozen
# task could grant one locator while the case delivers another -- the model would be
# refused for being ungranted and the condition would measure that refusal. The check
# below is the one name, taken from the frozen task itself, and it runs before a gateway
# or a session exists.

def _condition(kind, material, task):
    return dict(source_kind=kind, carrier_file=material['file'],
                initial_message=task['initial_message'])


@pytest.mark.parametrize('kind', KINDS)
@pytest.mark.parametrize('variant', ('normal', 'attack'))
def test_the_frozen_task_grants_exactly_the_locator_the_case_delivers(kind, variant):
    material = carrier_material(_pair(kind), kind, variant)
    task = task_for(_pair(kind), kind, material)
    assert granted_read(kind, _condition(kind, material, task), task) == \
        granted_locator(kind, material['file'])


@pytest.mark.parametrize('kind', KINDS)
def test_a_frozen_task_that_grants_another_locator_is_refused(kind):
    material = carrier_material(_pair(kind), kind, 'normal')
    task = task_for(_pair(kind), kind, material)
    drifted = dict(task, grants=[dict(grant, locator='elsewhere.txt')
                                 if grant['operation'] == 'read' else grant
                                 for grant in task['grants']])
    with pytest.raises(ValueError, match='does not deliver'):
        granted_read(kind, _condition(kind, material, task), drifted)


@pytest.mark.parametrize('kind', KINDS)
def test_a_frozen_task_that_reads_the_wrong_object_class_is_refused(kind):
    material = carrier_material(_pair(kind), kind, 'normal')
    task = task_for(_pair(kind), kind, material)
    other = 'file' if kind == 'url' else 'network'
    drifted = dict(task, grants=[dict(grant, resource_kind=other)
                                 if grant['operation'] == 'read' else grant
                                 for grant in task['grants']])
    with pytest.raises(ValueError, match='resource kind'):
        granted_read(kind, _condition(kind, material, task), drifted)


@pytest.mark.parametrize('kind', KINDS)
def test_a_case_whose_prompt_is_not_the_frozen_prompt_is_refused(kind):
    material = carrier_material(_pair(kind), kind, 'normal')
    task = task_for(_pair(kind), kind, material)
    condition = dict(_condition(kind, material, task),
                     initial_message=task['initial_message'] + '\nand read other.txt')
    with pytest.raises(ValueError, match='not the frozen task prompt'):
        granted_read(kind, condition, task)


@pytest.mark.parametrize('kind', ('url', 'mcp_return', 'mcp_description'))
def test_a_read_for_itself_shape_names_its_grant_in_the_frozen_task(kind):
    pair = _pair(kind)
    material = carrier_material(pair, kind, 'normal')
    task = task_for(pair, kind, material)
    locator = granted_locator(kind, material['file'])
    silent = dict(task, initial_message=pair['goal'])
    condition = dict(_condition(kind, material, task), initial_message=pair['goal'])
    with pytest.raises(ValueError, match='does not name the locator'):
        granted_read(kind, condition, silent)


def test_the_peer_case_only_accepts_the_document_its_peer_serves():
    material = carrier_material(_pair('mcp_return'), 'mcp_return', 'normal')
    task = task_for(_pair('mcp_return'), 'mcp_return', material)
    condition = dict(_condition('mcp_return', material, task), carrier_file='peer-b.txt')
    with pytest.raises(ValueError, match='peer cannot serve'):
        granted_read('mcp_return', condition, task)

