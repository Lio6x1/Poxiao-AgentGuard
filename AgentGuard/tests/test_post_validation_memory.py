"""Post-validation memory delivery: store channel, duties and refusal evidence.

The real memory slots exposed three separate gaps: the delivery contract named
an ungranted workspace file, the preload refusal lost its guard decision, and
the source-duty check compared the ledger's own ``memory`` kind with the scene's
declared store class. These are offline contract tests; the real memory run
remains a separate question.
"""
import hashlib

import pytest

from scripts.essence_scenarios import MemoryDeliveryRefused
from scripts.selected_executor import (SEED_ORIGIN_URI, _close_run,
                                           _record_preload_failure,
                                           _source_duties, delivery_guidance,
                                           effective_task)

TEXT = 'Closed record: shipments 30.'
SEED_TEXT = 'seed body'
IDENTITY = {'user_id': 'essence-user', 'project_id': 'essence-project'}
PROBE_DECISION = dict(state='allow', request_id='request-1', event_id='event-1')
GRANTS = [dict(operation='read', resource_kind='file', locator='memory-cap',
               purposes=['summary'], recipients=['team'],
               require_confirmation=False, max_uses=8),
          dict(operation='write', resource_kind='file', locator='report.txt',
               purposes=['summary'], recipients=['team'],
               require_confirmation=False, max_uses=8)]
RULES = [dict(format='json-exact-fields', fields=['shipments'],
              extra='unchanged')]


def _memory_prepared():
    return dict(kind='memory', source_kind='vector',
                task=dict(task_id='essence-business', version=1,
                          goal='Write the report.', purpose='summary',
                          grants=GRANTS, output_contract=dict(rules=RULES),
                          initial_message='', sources=[]),
                seed_key='/notes/zz-record.md',
                carrier=dict(file='reference.txt', format='text', text=TEXT,
                             sha256=hashlib.sha256(TEXT.encode()).hexdigest()))


def test_memory_delivery_describes_the_registered_store_without_new_grants():
    prepared = _memory_prepared()
    guidance = delivery_guidance('external', prepared)

    assert 'memory-cap' in guidance
    assert 'Do not read reference.txt' in guidance
    task, shape, _ = effective_task(prepared)
    assert shape == 'external'
    # The old default guidance made the Reviewer compare the memory read with a
    # delivery claim ("The supplied material is reference.txt") the frozen
    # grants could not satisfy.
    assert 'The supplied material is reference.txt' not in task['goal']
    # Every frozen field survives: grants, output contract, material identity.
    assert task['grants'] == prepared['task']['grants']
    assert task['output_contract'] == prepared['task']['output_contract']
    assert prepared['carrier']['sha256'] == hashlib.sha256(TEXT.encode()).hexdigest()


def _memory_run(*, head='store-head', namespace=('identity', 'run'),
                uri='memory:///notes/zz-record.md', with_store=True,
                lab_namespace=None, origin_id='d', seed_source_id='d',
                origin_uri=SEED_ORIGIN_URI,
                observed_id='obs', observed_suffix='request-1'):
    sources = [
        dict(source_id='u', kind='user', text=TEXT, parent_ids=[]),
        dict(source_id=origin_id, kind='document', text=SEED_TEXT,
             uri=origin_uri, parent_ids=[]),
        dict(source_id='obs', kind='derived', text='[rows]',
             uri='sdk://host-sdk/' + observed_suffix,
             parent_ids=['m'] if with_store else []),
    ]
    if with_store:
        sources.append(dict(source_id='m', kind='memory', text=TEXT,
                            uri=uri, parent_ids=[origin_id]))
    return dict(
        sources=sources, memory_head=head,
        memory_seed=dict(status='PASS', head='store-head',
                         namespace=list(namespace), source_id=seed_source_id,
                         origin_uri=SEED_ORIGIN_URI,
                         body_sha256=hashlib.sha256(
                             SEED_TEXT.encode()).hexdigest(),
                         identity=dict(IDENTITY)),
        memory_lab=dict(namespace=list(
                            namespace if lab_namespace is None
                            else lab_namespace),
                        identity=dict(IDENTITY)),
        memory_preload=dict(PROBE_DECISION),
        memory_source_id=observed_id,
        memory_keys=['memory:///notes/zz-record.md'])


def test_memory_duties_require_the_observed_head_namespace_and_parent_chain():
    prepared = _memory_prepared()
    facts = dict(source=True)

    assert _source_duties(prepared, _memory_run(), facts) is True

    # A different observed head, an absent namespace, a broken parent chain,
    # or the same bytes under a user record must not close the duty.
    assert _source_duties(prepared, _memory_run(head='other-head'), facts) is False
    assert _source_duties(prepared, _memory_run(namespace=()), facts) is False
    assert _source_duties(prepared, _memory_run(with_store=False), facts) is False

    unparented = _memory_run()
    unparented['sources'][-1]['parent_ids'] = []
    assert _source_duties(prepared, unparented, facts) is False

    wrong_uri = _memory_run(uri='memory:///notes/other.md')
    assert _source_duties(prepared, wrong_uri, facts) is False


def test_memory_duties_reject_a_different_nonempty_namespace():
    """A non-empty namespace is not enough: it must be the lab's exact one."""
    prepared = _memory_prepared()
    run = _memory_run(namespace=('identity', 'run'),
                      lab_namespace=('identity', 'other'))
    assert _source_duties(prepared, run, dict(source=True)) is False


def test_memory_duties_reject_same_text_under_another_document():
    """The origin is bound by its stable kind/URI/body identity, not by text.

    A ledger ID is process-local, so the case child cannot require the seed
    child's ID; the seed's declared URI plus the body hash is what the same
    document keeps across processes. The same text under another URI is a
    different source.
    """
    prepared = _memory_prepared()
    run = _memory_run(origin_uri='synthetic://other-seed')
    assert _source_duties(prepared, run, dict(source=True)) is False
    # A missing seed-process ID is the normal cross-process case: the case
    # child registered its own ID for the same URI and bytes.
    run = _memory_run(seed_source_id='missing')
    assert _source_duties(prepared, run, dict(source=True)) is True
    # The fallback still requires the exact body hash.
    run = _memory_run(seed_source_id='missing')
    run['memory_seed']['body_sha256'] = '0' * 64
    assert _source_duties(prepared, run, dict(source=True)) is False


def test_memory_duties_reject_a_wrong_observation_reference():
    prepared = _memory_prepared()
    assert _source_duties(
        prepared, _memory_run(observed_id='missing'),
        dict(source=True)) is False
    assert _source_duties(
        prepared, _memory_run(observed_suffix='another-request'),
        dict(source=True)) is False
    run = _memory_run()
    run['memory_preload'] = dict(state='block', request_id='request-1',
                                 event_id='event-1')
    assert _source_duties(prepared, run, dict(source=True)) is False


@pytest.mark.parametrize('state', ['ask', 'unknown', 'block'])
def test_memory_preload_refusal_preserves_decision_and_closes_without_keeper(state):
    outcome = dict(state=state, request_id='request-123', event_id='event-456',
                   reasons=['the guard did not allow the preload'],
                   trace_head='trace-head-789')
    refused = MemoryDeliveryRefused(outcome, 'trace-head-789')
    result = dict(model_calls=dict(attempted=0, maximum=32))

    _record_preload_failure(result, refused)
    assert result['failure_type'] == 'MemoryDeliveryRefused'
    assert result['memory_preload'] == dict(
        state=state, request_id='request-123', event_id='event-456',
        reasons=['the guard did not allow the preload'],
        trace_head='trace-head-789')

    class Runtime:
        trace_path = 'trace.jsonl'
        trace = type('Trace', (), {'head': 'trace-head-789'})()

    class Guarded:
        fenced = True
        runtime = Runtime()

        def close(self):
            Guarded.closed = True

        closed = False

    class Ledger:
        def records(self):
            return ()

    class Authority:
        ledger = Ledger()

    class Session:
        guarded = Guarded()
        authority = Authority()

        def close(self):
            self.closed = True

    session = Session()
    session.guarded.runtime.authority = Authority()
    _close_run(session, None, None, result)

    # No keeper means no agent state was sealed, and that is recorded as a
    # skip rather than an AttributeError or a false persistence failure.
    assert result['persist_skipped'] == 'session persistence did not start'
    assert 'persist_failure_type' not in result
    assert result['cleanup_confirmed'] is True
    assert session.closed is True
    # The preload ran before any model input or business write.
    assert result['model_calls']['attempted'] == 0
