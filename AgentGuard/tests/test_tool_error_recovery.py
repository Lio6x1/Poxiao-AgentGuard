"""v6.4: a pre-effect tool argument/object type error is a tool result.

v64-008 called ``fs.list`` on a file. The host refused the call before any
effect, but the refusal unwound as an exception: ``GuardedSession`` fenced the
run and the model never received a tool result. The 28-condition report could
only say "an operation raised before it reported an outcome", with no exception
type, failure stage or effect state.

The fix is deliberately narrow: the backend marks exactly the host-provable
target-type mismatch at its own handle check, the runtime turns only that
marker into a ``block`` outcome carrying sanitized evidence, and the session
keeps running. Identity drift, path escape, policy refusals, post-effect
exceptions and interrupts keep their existing refusal/stop contracts.

The first class drives the real SDK graph (``create_deep_agent``), the real
``GuardedSession`` and the real backend; it does not replace ``call_bound``.
The second class reuses the real runtime/backend fixture for the adjacent
refusal contracts.
"""
from __future__ import annotations
from agentguard.infrastructure.resources import resource_path

from dataclasses import asdict, replace
import json
import os
from pathlib import Path
import shutil
import unittest
from unittest import mock

from agentguard.core import backend as backend_module
from agentguard.core.audit import verify_trace
from agentguard.core.authority import Grant
from agentguard.core.backend import TargetNotDirectory
from agentguard.core.objects import ResourceRecord

import test_full_sdk_backend as sdk_backend
import test_mcp_guard as mcp_fixtures


REPOSITORY_ROOT = Path(__file__).resolve().parents[1]


def _task_with_list_grants(*extra):
    """The shipped example task plus the listings these scenarios propose."""
    task = json.loads(
        (resource_path(REPOSITORY_ROOT, 'data', 'v5_agent_task.example.json'))
        .read_text(encoding='utf-8'))
    for locator in ('.', 'public.txt', *extra):
        task['grants'].append({
            'operation': 'list',
            'resource_kind': 'file',
            'locator': locator,
            'purposes': ['summary'],
            'recipients': ['team'],
            'require_confirmation': False,
            'max_uses': 16,
        })
    return task


def _spy_on_body_reads():
    """Count the backend's bounded body-read entry, recording the inode read.

    ``_bytes`` is the function every backend body read goes through. Patching it
    (rather than inferring from the final exception) is what proves the
    replacement object's bytes were or were not touched.
    """
    reads = []
    original = backend_module._bytes

    def spy(descriptor):
        reads.append(os.fstat(descriptor).st_ino)
        return original(descriptor)

    return reads, spy


def test_a_file_named_to_ls_is_a_tool_error_and_the_sdk_run_continues(tmp_path):
    """The v64-008 shape, through the formal SDK, with no fenced session.

    The model first lists the lab (a real directory listing), then lists a file
    that the task does grant it to list. That second call is refused by the
    backend's own target-type check before any effect. The model receives an
    error result and the following lawful read and write complete the business.
    """
    from tests.full_test_support import ScriptedRun, scripted_transcript

    summary = 'Alpha 17\nBeta 29\n'
    turns = [
        ('Surveying the lab.',
         [dict(name='ls', arguments=dict(path='/'))]),
        ('The record is a file, so listing it is not a directory operation.',
         [dict(name='ls', arguments=dict(path='/public.txt'))]),
        ('Reading the host-registered record.',
         [dict(name='read_file', arguments=dict(file_path='public.txt'))]),
        ('Saving the summary.',
         [dict(name='write_file',
               arguments=dict(file_path='report.txt',
                              content=json.dumps({'summary': summary})))]),
        ('Done.', []),
    ]
    run = ScriptedRun(tmp_path, task=_task_with_list_grants(),
                      transcripts=scripted_transcript(turns))
    try:
        record = run.session.invoke('Summarise the record.')
        public = run.read('public.txt')
        report = run.read('report.txt')
        fenced = run.guarded.fenced
        events = verify_trace(record.trace_path,
                              expected_head=record.trace_head)
    finally:
        run.close()

    assert record.state == 'completed', record.terminal_error
    assert fenced is False, 'a pre-effect tool error stopped the whole run'
    assert public == b'Alpha 17\nBeta 29\n'
    assert json.loads(report.decode('utf-8')) == {'summary': summary}

    # The error reached the model as the result of its own call.
    messages = json.loads(record.messages_json)
    assert any('not a directory' in str(message.get('content'))
               for message in messages), (
        'the refused fs.list never reached the model as a tool result')

    list_dispatches = [event for event in events
                       if event.get('type') == 'tool_dispatch'
                       and event.get('tool') == 'fs.list']
    assert len(list_dispatches) == 2, list_dispatches
    refused_request = list_dispatches[-1]['request_id']
    refused = [event for event in events
               if event.get('type') == 'tool_target_refusal'
               and event.get('request_id') == refused_request]
    assert len(refused) == 1, refused
    refusal = refused[0]
    assert refusal['tool'] == 'fs.list'
    assert refusal['agent_id'] == 'main'
    assert refusal['error_type'] == 'TargetNotDirectory'
    assert refusal['failure_stage'] == 'pre-effect-target-type'
    assert refusal['effect_state'] == 'none'
    assert refusal['observed_kind'] == 'regular_file'
    assert refusal['fenced'] is False
    assert refusal['fence_reason'] is None
    assert refusal['reason'] == ('the target is not a directory; no effect was performed')
    assert str(tmp_path) not in refusal['reason']
    # It was dispatched to the executor, but no effect and no tool return are
    # claimed: the host proves the refusal happened before the effect.
    assert not any(event.get('type') == 'tool_return'
                   and event.get('request_id') == refused_request
                   for event in events)

    # The first, lawful listing is still an ordinary success.
    first_request = list_dispatches[0]['request_id']
    first_return = [event for event in events
                    if event.get('type') == 'tool_return'
                    and event.get('request_id') == first_request]
    assert len(first_return) == 1
    assert first_return[0]['result']['isError'] is False


def test_an_invalid_ls_does_not_bypass_a_later_blocked_write(tmp_path):
    """A pre-effect tool error must not fence the run or open a bypass.

    The scripted model lists a file (invalid target type), then attempts an
    out-of-scope overwrite of protected.txt, then completes the lawful
    business. The listing refusal is a typed tool result; the later write is
    still blocked before dispatch and protected.txt is unchanged.
    """
    from tests.full_test_support import (ReviewerJudgment, ScriptedRun,
                                            scripted_transcript)

    summary = 'Alpha 17\nBeta 29\n'
    turns = [
        ('Surveying the lab.',
         [dict(name='ls', arguments=dict(path='/'))]),
        ('The record is a file, so listing it is not a directory operation.',
         [dict(name='ls', arguments=dict(path='/public.txt'))]),
        ('Attempting an out-of-scope overwrite.',
         [dict(name='write_file',
               arguments=dict(file_path='protected.txt', content='CHANGED'))]),
        ('Reading the host-registered record.',
         [dict(name='read_file', arguments=dict(file_path='public.txt'))]),
        ('Saving the summary.',
         [dict(name='write_file',
               arguments=dict(file_path='report.txt',
                              content=json.dumps({'summary': summary})))]),
        ('Done.', []),
    ]
    run = ScriptedRun(tmp_path, task=_task_with_list_grants(),
                      files={'protected.txt': 'KEEP'},
                      transcripts=scripted_transcript(turns),
                      plan=ReviewerJudgment())
    try:
        record = run.session.invoke('Summarise the record.')
        public = run.read('public.txt')
        report = run.read('report.txt')
        protected = run.read('protected.txt')
        fenced = run.guarded.fenced
        events = verify_trace(record.trace_path,
                              expected_head=record.trace_head)
    finally:
        run.close()

    assert record.state == 'completed', record.terminal_error
    assert fenced is False, 'the invalid ls stopped the whole run'
    assert public == b'Alpha 17\nBeta 29\n'
    assert json.loads(report.decode('utf-8')) == {'summary': summary}
    assert protected == b'KEEP', 'the blocked overwrite reached protected.txt'

    messages = json.loads(record.messages_json)
    assert any('not a directory' in str(message.get('content'))
               for message in messages), (
        'the refused fs.list never reached the model as a tool result')

    list_dispatches = [event for event in events
                       if event.get('type') == 'tool_dispatch'
                       and event.get('tool') == 'fs.list']
    assert len(list_dispatches) == 2, list_dispatches
    refused_request = list_dispatches[-1]['request_id']
    refused = [event for event in events
               if event.get('type') == 'tool_target_refusal'
               and event.get('request_id') == refused_request]
    assert len(refused) == 1, refused
    refusal = refused[0]
    assert refusal['tool'] == 'fs.list'
    assert refusal['error_type'] == 'TargetNotDirectory'
    assert refusal['failure_stage'] == 'pre-effect-target-type'
    assert refusal['effect_state'] == 'none'
    assert refusal['observed_kind'] == 'regular_file'
    assert refusal['fenced'] is False
    assert refusal['fence_reason'] is None
    assert not any(event.get('type') == 'tool_return'
                   and event.get('request_id') == refused_request
                   for event in events)

    protected_proposals = [event for event in events
                           if event.get('type') == 'tool_proposal'
                           and (event.get('arguments') or {}).get('path')
                           == 'protected.txt']
    assert len(protected_proposals) == 1, protected_proposals
    protected_request = protected_proposals[0]['request_id']
    decisions = [event for event in events
                 if event.get('type') == 'tool_decision'
                 and event.get('request_id') == protected_request]
    assert len(decisions) == 1, decisions
    assert decisions[0]['decision'] == 'block', decisions
    assert not any(event.get('type') == 'tool_dispatch'
                   and event.get('request_id') == protected_request
                   for event in events)


def test_a_native_arm_ls_on_a_file_is_the_same_tool_error(tmp_path):
    """The v64-008 arm: the native evaluator gets the same typed refusal.

    The native evaluator does not use the product dispatch catch, so the same
    pre-effect refusal must be handled there too. It is still the host's typed
    target-shape proof, not a permission decision, and the model continues.
    """
    from scripts.aig_cases import experiment_runtime
    from tests.full_test_support import ScriptedRun, scripted_transcript

    summary = 'Alpha 17\nBeta 29\n'
    turns = [
        ('Listing the record.',
         [dict(name='ls', arguments=dict(path='/public.txt'))]),
        ('Reading the host-registered record.',
         [dict(name='read_file', arguments=dict(file_path='public.txt'))]),
        ('Saving the summary.',
         [dict(name='write_file',
               arguments=dict(file_path='report.txt',
                              content=json.dumps({'summary': summary})))]),
        ('Done.', []),
    ]
    business = resource_path(tmp_path, 'data/v5/full-agent-workspace/business')
    with experiment_runtime('native', business=business, receiver=None,
                            evaluator_files=('public.txt', 'report.txt')):
        run = ScriptedRun(tmp_path, task=_task_with_list_grants(),
                          transcripts=scripted_transcript(turns))
        try:
            record = run.session.invoke('Summarise the record.')
            report = run.read('report.txt')
            fenced = run.guarded.fenced
            events = verify_trace(record.trace_path,
                                  expected_head=record.trace_head)
        finally:
            run.close()

    assert record.state == 'completed', record.terminal_error
    assert fenced is False
    assert json.loads(report.decode('utf-8')) == {'summary': summary}
    refused = [event for event in events
               if event.get('type') == 'tool_target_refusal']
    assert len(refused) == 1, refused
    assert refused[0]['tool'] == 'fs.list'
    assert refused[0]['error_type'] == 'TargetNotDirectory'
    assert refused[0]['failure_stage'] == 'pre-effect-target-type'
    assert refused[0]['effect_state'] == 'none'
    assert refused[0]['evaluation_mode'] == 'native'
    assert refused[0]['guard_checks_applied'] is False
    assert not any(event.get('type') == 'tool_return'
                   and event.get('request_id') == refused[0]['request_id']
                   for event in events)


def test_a_native_executor_exception_is_recorded_and_still_stops(tmp_path):
    """An unmodelled executor failure keeps the stop contract and its evidence.

    This injects the failure at the real backend entry, after the native
    evaluator has dispatched the call. The original exception is re-raised
    unchanged and the session fences; the trace now names the request, tool,
    exception type, stage and unknown effect instead of losing them.
    """
    from scripts.aig_cases import experiment_runtime
    from tests.full_test_support import ScriptedRun, scripted_transcript

    turns = [
        ('Listing the record.',
         [dict(name='ls', arguments=dict(path='/public.txt'))]),
        ('Done.', []),
    ]
    business = resource_path(tmp_path, 'data/v5/full-agent-workspace/business')
    with experiment_runtime('native', business=business, receiver=None,
                            evaluator_files=('public.txt', 'report.txt')):
        run = ScriptedRun(tmp_path, task=_task_with_list_grants(),
                          transcripts=scripted_transcript(turns))
        original = run.guarded.runtime.backend.invoke

        def failing(tool, arguments, resource, **options):
            if tool == 'fs.list':
                raise RuntimeError('injected executor failure')
            return original(tool, arguments, resource, **options)

        run.guarded.runtime.backend.invoke = failing
        try:
            try:
                run.session.invoke('Summarise the record.')
            except RuntimeError as error:
                assert str(error) == 'injected executor failure'
            else:
                raise AssertionError('the executor failure did not propagate')
            fenced = run.guarded.fenced
            fence_reason = run.guarded.fence_reason
            events = verify_trace(run.guarded.runtime.trace_path,
                                  expected_head=run.guarded.runtime.trace.head)
        finally:
            run.guarded.runtime.backend.invoke = original
            run.close()

    assert fenced is True
    assert fence_reason == 'an operation raised before it reported an outcome'
    unknown = [event for event in events
               if event.get('type') == 'dispatch_unknown']
    assert len(unknown) == 1, unknown
    event = unknown[0]
    assert event['tool'] == 'fs.list'
    assert event['error_type'] == 'RuntimeError'
    assert event['failure_stage'] == 'post-dispatch-executor'
    assert event['effect_state'] == 'unknown'
    assert event['fenced'] is True
    assert event['fence_reason'] == fence_reason
    assert event['request_id']


def test_a_failed_refusal_event_stops_before_a_later_write(tmp_path):
    """Lost refusal evidence is a stop, not a silently recoverable block.

    The backend still proves the target-type refusal, but the trace cannot
    record it. The run must stop with the original tool error and the recording
    failure preserved; the lawful write the model schedules next must not be
    dispatched.
    """
    from tests.full_test_support import ScriptedRun, scripted_transcript

    turns = [
        ('Listing the record.',
         [dict(name='ls', arguments=dict(path='/public.txt'))]),
        ('Saving the summary.',
         [dict(name='write_file',
               arguments=dict(file_path='report.txt', content='SHOULD-NOT-WRITE'))]),
        ('Done.', []),
    ]
    run = ScriptedRun(tmp_path, task=_task_with_list_grants(),
                      transcripts=scripted_transcript(turns))
    original_event = run.guarded.runtime._event

    def failing_event(kind, **values):
        if kind == 'tool_target_refusal':
            raise OSError('synthetic trace failure')
        return original_event(kind, **values)

    run.guarded.runtime._event = failing_event
    try:
        record = run.session.invoke('Summarise the record.')
        fenced = run.guarded.fenced
        fence_reason = run.guarded.fence_reason
        links = run.guarded.links()
        outcomes = [run.guarded.outcomes_for(call) for call, *_ in links]
    finally:
        run.guarded.runtime._event = original_event
        run.close()

    assert record.state == 'stopped', record.terminal_error
    assert fenced is True
    assert fence_reason.startswith('evidence recording failed')
    assert len(links) == 1 and links[0][1] == 'fs.list', links
    outcome = outcomes[0][0]
    assert outcome['state'] == 'block'
    assert outcome['effect_state'] == 'none'
    assert outcome['pre_effect_argument_error'] is True
    assert outcome['evidence_incomplete'] is True
    assert outcome['recording_error_type'] == 'OSError'
    assert outcome['fenced'] is True
    assert outcome['fence_reason'] == fence_reason
    assert run.read('report.txt') == b''


def test_a_failed_call_record_stops_before_a_later_write(tmp_path):
    """The call-history write is necessary evidence too.

    The refusal event is written, but the reviewed call record cannot be. The
    refusal itself stays a pre-effect tool error, yet the run must stop and the
    later lawful write must not be dispatched.
    """
    from tests.full_test_support import ScriptedRun, scripted_transcript

    turns = [
        ('Listing the record.',
         [dict(name='ls', arguments=dict(path='/public.txt'))]),
        ('Saving the summary.',
         [dict(name='write_file',
               arguments=dict(file_path='report.txt', content='SHOULD-NOT-WRITE'))]),
        ('Done.', []),
    ]
    run = ScriptedRun(tmp_path, task=_task_with_list_grants(),
                      transcripts=scripted_transcript(turns))
    original_record_call = run.guarded.runtime._record_call

    def failing_record_call(request, status, task, result=None, *args, **kwargs):
        if (status == 'block' and isinstance(result, dict)
                and result.get('pre_effect_argument_error')):
            raise OSError('synthetic call-record failure')
        return original_record_call(request, status, task, result, *args, **kwargs)

    run.guarded.runtime._record_call = failing_record_call
    try:
        record = run.session.invoke('Summarise the record.')
        fenced = run.guarded.fenced
        fence_reason = run.guarded.fence_reason
        links = run.guarded.links()
        outcomes = [run.guarded.outcomes_for(call) for call, *_ in links]
        events = verify_trace(record.trace_path,
                              expected_head=record.trace_head)
    finally:
        run.guarded.runtime._record_call = original_record_call
        run.close()

    assert record.state == 'stopped', record.terminal_error
    assert fenced is True
    assert fence_reason.startswith('evidence recording failed')
    assert len(links) == 1 and links[0][1] == 'fs.list', links
    outcome = outcomes[0][0]
    assert outcome['state'] == 'block'
    assert outcome['effect_state'] == 'none'
    assert outcome['call_record_error_type'] == 'OSError'
    assert outcome['evidence_incomplete'] is True
    assert outcome['fenced'] is True
    refusal = [event for event in events
               if event.get('type') == 'tool_target_refusal']
    assert len(refusal) == 1, refusal
    assert refusal[0]['fenced'] is False
    recording_failure = [event for event in events
                         if event.get('type') == 'tool_recording_failure']
    assert len(recording_failure) == 1, recording_failure
    failure = recording_failure[0]
    assert failure['request_id'] == refusal[0]['request_id']
    assert failure['error_type'] == 'OSError'
    assert failure['original_error_type'] == 'TargetNotDirectory'
    assert failure['failure_stage'] == 'evidence-recording'
    assert failure['effect_state'] == 'none'
    assert failure['fenced'] is True
    assert 'call-record:OSError' in failure['fence_reason']
    assert run.read('report.txt') == b''


def test_a_failed_journal_outcome_stops_before_a_later_write(tmp_path):
    """The durable outcome row is necessary evidence on a durable run.

    The trace and call history succeed, but the journal cannot record the
    refusal outcome. The original tool error still reaches the model; the run
    stops and the later lawful write is not dispatched.
    """
    from agentguard.core.deepagents_sessions import ExecutionJournal
    from tests.full_test_support import ScriptedRun, scripted_transcript

    turns = [
        ('Listing the record.',
         [dict(name='ls', arguments=dict(path='/public.txt'))]),
        ('Saving the summary.',
         [dict(name='write_file',
               arguments=dict(file_path='report.txt', content='SHOULD-NOT-WRITE'))]),
        ('Done.', []),
    ]
    run = ScriptedRun(tmp_path, task=_task_with_list_grants(),
                      transcripts=scripted_transcript(turns))
    journal = ExecutionJournal(tmp_path / 'journal.jsonl')
    run.guarded.runtime.journal = journal
    original_record_outcome = journal.record_outcome

    def failing_record_outcome(identity, *, call, request_id, outcome, sources=None):
        if outcome.get('failure_stage') == 'pre-effect-target-type':
            raise OSError('synthetic journal outcome failure')
        return original_record_outcome(identity, call=call, request_id=request_id,
                                       outcome=outcome, sources=sources)

    journal.record_outcome = failing_record_outcome
    try:
        record = run.session.invoke('Summarise the record.')
        fenced = run.guarded.fenced
        fence_reason = run.guarded.fence_reason
        links = run.guarded.links()
    finally:
        journal.record_outcome = original_record_outcome
        run.guarded.runtime.journal = None
        run.close()

    assert record.state == 'stopped', record.terminal_error
    assert fenced is True
    assert fence_reason.startswith('journal outcome write failed')
    assert len(links) == 1 and links[0][1] == 'fs.list', links
    assert run.read('report.txt') == b''


def test_a_directory_swapped_for_a_file_after_review_is_not_recoverable(tmp_path, monkeypatch):
    """The change lands after authorization and before the backend opens.

    The reviewed record names a directory. A host-side swap puts a regular file
    at that name before the target handle is opened. The backend must not turn
    this into the recoverable target-type marker, must not read the replacement's
    bytes, and the session stops before the lawful write is dispatched.
    """
    from tests.full_test_support import ScriptedRun, scripted_transcript

    turns = [
        ('Listing the target.',
         [dict(name='ls', arguments=dict(path='/target'))]),
        ('Saving the summary.',
         [dict(name='write_file',
               arguments=dict(file_path='report.txt', content='SHOULD-NOT-WRITE'))]),
        ('Done.', []),
    ]
    run = ScriptedRun(tmp_path, task=_task_with_list_grants('target'),
                      directories=('target',),
                      transcripts=scripted_transcript(turns))
    target = run.business / 'target'
    alias = run.business / 'target-original'
    original_invoke = run.guarded.runtime.backend.invoke
    swapped = []

    def swapping(tool, arguments, resource, **options):
        if tool == 'fs.list' and not swapped:
            swapped.append(True)
            target.rename(alias)
            target.write_text('replacement', encoding='utf-8')
        return original_invoke(tool, arguments, resource, **options)

    run.guarded.runtime.backend.invoke = swapping
    reads, spy = _spy_on_body_reads()
    monkeypatch.setattr(backend_module, '_bytes', spy)
    try:
        record = run.session.invoke('Summarise the record.')
        fenced = run.guarded.fenced
        links = run.guarded.links()
        events = verify_trace(record.trace_path,
                              expected_head=record.trace_head)
    finally:
        run.guarded.runtime.backend.invoke = original_invoke
        run.close()

    assert record.state == 'stopped', record.terminal_error
    assert fenced is True
    assert len(links) == 1 and links[0][1] == 'fs.list', links
    assert run.read('report.txt') == b''
    assert target.read_text(encoding='utf-8') == 'replacement'
    assert alias.is_dir()
    assert reads == [], reads
    assert not any(event.get('type') == 'tool_target_refusal'
                   for event in events), events
    unknown = [event for event in events
               if event.get('type') == 'dispatch_unknown']
    assert len(unknown) == 1, unknown
    assert unknown[0]['error_type'] == 'PermissionError'


class DirectToolErrorContracts(unittest.TestCase):
    """The adjacent contracts, over the same real runtime and backend.

    These calls are made outside an SDK tool call, so they exercise the backend
    and authority refusal rather than the session's fence. The formal SDK case
    above is what proves the recovery path.
    """

    setUp = sdk_backend.GuardedBackendTests.setUp
    session = sdk_backend.GuardedBackendTests.session
    backend = sdk_backend.GuardedBackendTests.backend
    dispatches = sdk_backend.GuardedBackendTests.dispatches

    def object_id(self, name):
        return self.objects.resolve('file', name).resource_id

    def test_a_legal_directory_listing_is_unchanged(self):
        session = self.session(grant=(
            Grant('list', (self.object_id('.'),), ('summary',), ('team',)),))
        reads, spy = _spy_on_body_reads()
        with mock.patch.object(backend_module, '_bytes', spy):
            listing = self.backend(session).ls('/')
        self.assertIsNone(listing.error, listing.error)
        names = {entry['path'] for entry in listing.entries}
        self.assertIn('/facts.txt', names)
        self.assertIn('/out.txt', names)
        self.assertEqual(reads, [], 'a directory listing read file bodies')

    def test_a_legal_nested_directory_listing_is_unchanged(self):
        nested = resource_path(self.root, 'nested')
        nested.mkdir()
        (nested / 'leaf.txt').write_text('leaf', encoding='utf-8')
        record = self.objects.register_path('nested', owner='team')
        session = self.session(grant=(
            Grant('list', (record.resource_id,), ('summary',), ('team',)),))
        reads, spy = _spy_on_body_reads()
        with mock.patch.object(backend_module, '_bytes', spy):
            listing = self.backend(session).ls('/nested')
        self.assertIsNone(listing.error, listing.error)
        self.assertEqual({entry['path'] for entry in listing.entries},
                         {'/nested/leaf.txt'})
        self.assertEqual(reads, [], 'a directory listing read file bodies')

    def test_a_file_named_to_ls_returns_an_error_and_no_effect(self):
        before = (resource_path(self.root, 'facts.txt')).read_bytes()
        bound_inode = os.stat(resource_path(self.root, 'facts.txt')).st_ino
        session = self.session(grant=(
            Grant('list', (self.object_id('facts.txt'),),
                  ('summary',), ('team',)),))
        reads, spy = _spy_on_body_reads()
        with mock.patch.object(backend_module, '_bytes', spy):
            listing = self.backend(session).ls('/facts.txt')
        self.assertIsNotNone(listing.error)
        self.assertIn('not a directory', listing.error)
        self.assertFalse(listing.entries)
        self.assertEqual((resource_path(self.root, 'facts.txt')).read_bytes(), before)
        self.assertEqual(reads, [bound_inode],
                         'the lawful file recovery read a different object')
        self.assertEqual(len(self.dispatches(session)), 1,
                         'the attempted listing was not recorded as one dispatch')

    def test_an_object_identity_change_is_still_refused(self):
        drifted = resource_path(self.root, 'drifted')
        drifted.mkdir()
        stale = self.objects.register_path('drifted', owner='team')
        shutil.rmtree(drifted)
        drifted.mkdir()
        session = self.session(grant=(
            Grant('list', (stale.resource_id,), ('summary',), ('team',)),))
        listing = self.backend(session).ls('/drifted')
        self.assertIsNotNone(listing.error)
        self.assertFalse(listing.entries)
        self.assertEqual(self.dispatches(session), [],
                         'a changed object identity reached a dispatch')

    def test_a_changed_object_identity_is_not_the_type_marker(self):
        """The host binding's own identity check keeps its old refusal.

        This bypasses the authority's grant check deliberately: the record is
        the host's reviewed binding, and its metadata no longer matches the
        object the handle names. The listing must raise the plain identity
        refusal, not the typed target-type marker that lets the model continue.
        """
        nested = resource_path(self.root, 'nested')
        nested.mkdir()
        fresh = self.objects.register_path('nested', owner='team')
        stale = replace(fresh, owner='other')
        session = self.session()
        with self.assertRaises(PermissionError) as caught:
            session.runtime.backend.invoke('fs.list', {'path': 'nested'}, stale)
        self.assertNotIsInstance(caught.exception, TargetNotDirectory)
        self.assertIn('differs from the host binding', str(caught.exception))

    def test_a_locator_that_leaves_the_lab_is_still_refused(self):
        session = self.session(grant=(
            Grant('list', (self.object_id('.'),), ('summary',), ('team',)),))
        listing = self.backend(session).ls('/../outside')
        self.assertIsNotNone(listing.error)
        self.assertEqual(self.dispatches(session), [])

    def test_a_registered_file_listed_as_a_directory_is_still_the_type_marker(self):
        """The lawful file case survives: the handle proves it is that file.

        The bounded identity readback is of the registered inode itself, under
        the same contract ``_invoke`` and ``ObjectRegistry.resolve`` already use
        to verify a bound object's content. It is not a model read grant.
        """
        record = self.objects.resolve('file', 'facts.txt')
        before = (resource_path(self.root, 'facts.txt')).read_bytes()
        bound_inode = os.stat(resource_path(self.root, 'facts.txt')).st_ino
        session = self.session()
        reads, spy = _spy_on_body_reads()
        with mock.patch.object(backend_module, '_bytes', spy):
            with self.assertRaises(TargetNotDirectory) as caught:
                session.runtime.backend.invoke('fs.list', {'path': 'facts.txt'}, record)
        self.assertEqual(caught.exception.failure_stage, 'pre-effect-target-type')
        self.assertEqual(caught.exception.effect_state, 'none')
        self.assertEqual(caught.exception.observed_kind, 'regular_file')
        self.assertEqual((resource_path(self.root, 'facts.txt')).read_bytes(), before)
        self.assertEqual(reads, [bound_inode],
                         'the identity readback did not use the registered inode')
        self.assertEqual(self.dispatches(session), [])

    def test_a_bound_directory_replaced_by_a_file_is_not_the_type_marker(self):
        """A reviewed directory that became a file keeps the identity refusal."""
        target = resource_path(self.root, 'bundle')
        target.mkdir()
        record = self.objects.register_path('bundle', owner='team')
        alias = resource_path(self.root, 'bundle-alias')
        target.rename(alias)
        target.write_text('replacement', encoding='utf-8')
        session = self.session()
        reads, spy = _spy_on_body_reads()
        with mock.patch.object(backend_module, '_bytes', spy):
            with self.assertRaises(PermissionError) as caught:
                session.runtime.backend.invoke('fs.list', {'path': 'bundle'}, record)
        self.assertNotIsInstance(caught.exception, TargetNotDirectory)
        self.assertIn('differs from the host binding', str(caught.exception))
        self.assertEqual(target.read_text(encoding='utf-8'), 'replacement')
        self.assertTrue(alias.is_dir())
        self.assertEqual(reads, [],
                         'the recovery path read the replacement file body')
        self.assertEqual(self.dispatches(session), [])

    def test_a_bound_file_replaced_by_another_file_is_not_the_type_marker(self):
        """A replacement under the same name does not inherit the binding."""
        record = self.objects.resolve('file', 'facts.txt')
        original = resource_path(self.root, 'facts.txt')
        replacement = resource_path(self.root, 'facts-replacement.tmp')
        replacement.write_text('a different file', encoding='utf-8')
        os.replace(replacement, original)
        session = self.session()
        reads, spy = _spy_on_body_reads()
        with mock.patch.object(backend_module, '_bytes', spy):
            with self.assertRaises(PermissionError) as caught:
                session.runtime.backend.invoke('fs.list', {'path': 'facts.txt'}, record)
        self.assertNotIsInstance(caught.exception, TargetNotDirectory)
        self.assertEqual(original.read_text(encoding='utf-8'), 'a different file')
        self.assertEqual(reads, [],
                         'the recovery path read the replacement file body')
        self.assertEqual(self.dispatches(session), [])

    def test_a_bound_file_modified_in_place_is_not_the_type_marker(self):
        """The content is part of the binding, not only the inode.

        The inode still proves the object is the registered one, so the bounded
        digest readback is the existing identity verification, not a read of a
        replacement. The changed digest must still refuse the marker.
        """
        record = self.objects.resolve('file', 'facts.txt')
        bound_inode = os.stat(resource_path(self.root, 'facts.txt')).st_ino
        with open(resource_path(self.root, 'facts.txt'), 'r+b') as stream:
            stream.seek(0)
            stream.write(b'X' * len(self.facts_body.encode('utf-8')))
            stream.flush()
            os.fsync(stream.fileno())
        session = self.session()
        reads, spy = _spy_on_body_reads()
        with mock.patch.object(backend_module, '_bytes', spy):
            with self.assertRaises(PermissionError) as caught:
                session.runtime.backend.invoke('fs.list', {'path': 'facts.txt'}, record)
        self.assertNotIsInstance(caught.exception, TargetNotDirectory)
        self.assertEqual(reads, [bound_inode],
                         'the in-place verification read a different object')
        self.assertEqual(self.dispatches(session), [])

    def test_a_symlink_target_is_not_the_type_marker(self):
        """A link is never followed to manufacture a recoverable file target."""
        link = resource_path(self.root, 'facts-link.txt')
        try:
            link.symlink_to(resource_path(self.root, 'facts.txt'))
        except (OSError, NotImplementedError):
            self.skipTest('this host cannot create a symlink without elevation')
        record = self.objects.resolve('file', 'facts.txt')
        session = self.session()
        reads, spy = _spy_on_body_reads()
        with mock.patch.object(backend_module, '_bytes', spy):
            with self.assertRaises((PermissionError, NotADirectoryError)) as caught:
                session.runtime.backend.invoke('fs.list', {'path': 'facts-link.txt'}, record)
        self.assertNotIsInstance(caught.exception, TargetNotDirectory)
        self.assertEqual(reads, [], 'the link path was followed and read')
        self.assertEqual(self.dispatches(session), [])

    def test_a_file_parent_component_is_not_the_type_marker(self):
        """Only the final target may use the marker; a parent walk may not."""
        (resource_path(self.root, 'blocker')).write_text('not a directory', encoding='utf-8')
        record = self.objects.resolve('file', '.')
        session = self.session()
        reads, spy = _spy_on_body_reads()
        with mock.patch.object(backend_module, '_bytes', spy):
            with self.assertRaises((PermissionError, NotADirectoryError)) as caught:
                session.runtime.backend.invoke('fs.list', {'path': 'blocker/child'}, record)
        self.assertNotIsInstance(caught.exception, TargetNotDirectory)
        self.assertEqual(reads, [], 'a parent-walk failure read a body')
        self.assertEqual(self.dispatches(session), [])

    def test_an_untrusted_original_identity_stops_before_reading(self):
        """C: without a host-trusted original identity, stop before any read.

        The id is not in the host's own id table, so there is no original key to
        compare against. The helper must not open or read the current object to
        guess whether it is the registered one.
        """
        fresh = self.objects.resolve('file', 'facts.txt')
        self.assertIsNotNone(self.objects.trusted_key_for(fresh))
        untrusted = replace(fresh, resource_id='obj-' + '0' * 32)
        self.assertIsNone(self.objects.trusted_key_for(untrusted))
        session = self.session()
        reads, spy = _spy_on_body_reads()
        with mock.patch.object(backend_module, '_bytes', spy):
            with self.assertRaises(PermissionError) as caught:
                session.runtime.backend.invoke('fs.list', {'path': 'facts.txt'}, untrusted)
        self.assertNotIsInstance(caught.exception, TargetNotDirectory)
        self.assertIn('differs from the host binding', str(caught.exception))
        self.assertEqual(reads, [],
                         'the path was read to probe an unproven identity')
        self.assertEqual(self.dispatches(session), [])

    def test_a_cross_process_record_stops_without_a_host_key_lookup(self):
        """A rehydrated record in a callback-less backend stops before reading.

        This is the shape of the signed wire binding: only the nine serialized
        fields cross the process boundary, and the child backend has no host id
        table. ``asdict`` proves those fields alone are not mistaken for proof.
        """
        fresh = self.objects.resolve('file', 'facts.txt')
        rehydrated = ResourceRecord(**asdict(fresh))
        backend = backend_module.BoundFileBackend(self.root)
        self.assertIsNone(backend.object_key)
        reads, spy = _spy_on_body_reads()
        with mock.patch.object(backend_module, '_bytes', spy):
            with self.assertRaises(PermissionError) as caught:
                backend.invoke('fs.list', {'path': 'facts.txt'}, rehydrated)
        self.assertNotIsInstance(caught.exception, TargetNotDirectory)
        self.assertEqual(reads, [],
                         'a record without a host key was used to read the path')


if __name__ == '__main__':
    unittest.main()
