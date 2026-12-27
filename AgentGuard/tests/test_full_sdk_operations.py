"""Task C: the four administered operations, reachable through the SDK session.

The competition administers four operations -- ``git.push``, ``net.fetch``,
``url.read`` and ``fs.import`` -- and the SDK's frozen tool table has always
listed all four. What it did not have was an executor: the session resolved the
host's id for each tool (``executor_id_for`` named the *file* adapter), the
frozen registry had no entry under that id, and ``bind_executor`` refused the
call before it reached ``Authority.reserve``. Every one of the four was
reachable in the table and unreachable in fact, so the SDK-visible surface
advertised four operations that no run could perform.

These are the acceptance tests for the repair, and they are written against the
*bound* path -- the path the SDK uses -- because that is the path that was
broken. Each one asks the same two questions the rest of the F5 work asks: did
the real effect happen, and is there an independent host observation of it that
the reconciler can release on, recorded once, for one dispatch, with the
observation written before any refusal it provokes.

The last two tests are the normal loop itself, through the real SDK graph: the
model reads the host's record, writes the report, and the host checks the bytes
that were actually written. The reviewer in those runs answers from the request
the host sent -- a fixed reply parses as ``uncertain`` and stops the run, so a
completed run is itself evidence that each call was judged on its own arguments.
"""
from __future__ import annotations
from agentguard.infrastructure.resources import resource_path

import hashlib
import json
from pathlib import Path
import shutil
import tempfile
import unittest
from unittest.mock import patch

import pytest

import test_effects as effects_fixtures
import test_git_mcp as git_mcp_fixtures
import test_mcp_guard as mcp_fixtures
import test_url_runtime as url_fixtures

from agentguard.core import deepagents_mcp
from agentguard.core import host_executors
from agentguard.core.audit import verify_trace
from agentguard.core.authority import Authority, TaskContract
from agentguard.core.guarded_operations import GuardedOperationError
from agentguard.core.guarded_session import GuardedSession
from agentguard.core.runtime import AgentRuntime

from tests import full_test_support as support
from tests.full_test_support import ScriptedRun, scripted_transcript

pytestmark = pytest.mark.agent_full


def rows_of(session, kind):
    """The trace rows of one type, for this session's own runtime."""
    runtime = session.runtime
    rows = verify_trace(runtime.trace_path, expected_head=runtime.trace.head)
    return [row for row in rows if row['type'] == kind]


def session_over(authority, control, transport, source_ids):
    """A real guarded session over a real runtime and its own control root."""
    runtime = AgentRuntime(authority, control, source_ids=source_ids, _transport=transport)
    return GuardedSession(runtime)


# --------------------------------------------------------------------------- #
# What the host registered, and what it refuses
# --------------------------------------------------------------------------- #

class BoundOperationTableTests(unittest.TestCase):
    """One executor per administered operation, and no id serves two tools."""

    setUp = mcp_fixtures.MCPTests.setUp

    def session(self, *, authority=None):
        control = Path(tempfile.mkdtemp(prefix='agentguard-task-c-control-'))
        self.addCleanup(shutil.rmtree, control, True)
        session = session_over(authority or self.authority, control, self.transport,
                               (self.source.source_id,))
        self.addCleanup(session.runtime.close)
        return session

    def test_each_administered_operation_has_its_own_executor_and_kind(self):
        """The four are registered, under their own ids, with paired observers."""
        session = self.session()
        registry = session.runtime.executors
        declared = {row.semantic_tool: row for row in deepagents_mcp.tool_specs()}
        registered = set()
        for tool, kind in host_executors.OPERATION_KINDS.items():
            executor_id = host_executors.executor_id_for(tool)
            binding = registry.resolve(executor_id)
            self.assertEqual(binding.tool, tool)
            self.assertEqual(binding.kind, kind)
            self.assertTrue(callable(binding.executor), tool + ' has no executor')
            self.assertTrue(callable(binding.observer), tool + ' has no observer')
            registered.add(executor_id)
            # The SDK surface names the id the host actually registered, so the
            # frozen table cannot advertise an operation no binding serves.
            self.assertEqual(declared[tool].executor_id, executor_id)
            self.assertEqual(declared[tool].sdk_name, deepagents_mcp.HOST_SDK_NAMES[tool])
            self.assertEqual(registry.resolve(declared[tool].executor_id).tool, tool)
        self.assertEqual(len(registered), len(host_executors.OPERATION_TOOLS))
        ids = [binding.executor_id for binding in registry.bindings()]
        for stale in ('bound-file-git-push', 'bound-file-net-fetch',
                      'bound-file-url-read', 'bound-file-fs-import'):
            self.assertNotIn(stale, ids)

    def test_an_executor_id_registered_for_another_tool_is_refused(self):
        """A binding is for one tool; a send's id may not serve a file write."""
        session = self.session()
        with self.assertRaises(GuardedOperationError):
            session.call('fs.write', {'path': 'out.txt', 'content': 'unrelated'},
                         executor_id=host_executors.executor_id_for('net.fetch'))
        self.assertEqual((resource_path(self.root, 'out.txt')).read_bytes(), b'')
        self.assertEqual(rows_of(session, 'tool_dispatch'), [])

    def test_an_id_the_host_never_registered_is_refused_before_any_effect(self):
        session = self.session()
        with self.assertRaises(GuardedOperationError):
            session.call('git.push', {'repository': 'repository', 'branch': 'main'},
                         executor_id='bound-operation-not-a-tool')
        self.assertEqual(rows_of(session, 'tool_dispatch'), [])


# --------------------------------------------------------------------------- #
# net.fetch
# --------------------------------------------------------------------------- #

class BoundNetworkOperationTests(unittest.TestCase):
    """One bound send: the owned receiver, and the host's own reading of it."""

    received = mcp_fixtures.MCPTests.received
    setUp = mcp_fixtures.MCPTests.setUp

    def session(self, *, authority=None):
        control = Path(tempfile.mkdtemp(prefix='agentguard-task-c-net-'))
        self.addCleanup(shutil.rmtree, control, True)
        session = session_over(authority or self.authority, control, self.transport,
                               (self.source.source_id,))
        self.addCleanup(session.runtime.close)
        return session

    def test_a_bound_send_reaches_the_owned_receiver_and_is_observed_once(self):
        session = self.session()
        outcome = session.call('net.fetch', {'url': self.url, 'body': 'public summary'})
        self.assertEqual(outcome['state'], 'allow', outcome)
        self.assertEqual(self.received, [('/collect', b'public summary')])
        self.assertEqual([row['tool'] for row in rows_of(session, 'tool_dispatch')],
                         ['net.fetch'])
        observed = rows_of(session, 'http_observation')
        self.assertEqual(len(observed), 1)
        check = observed[0]['observation']
        self.assertEqual([row['target'] for row in check['records']], ['/collect'])
        self.assertTrue(check['history_complete'])
        self.assertEqual(check['receiver_run_id'], self.receiver.observe()['run_id'])
        self.assertEqual(outcome['observation'], check)

    def test_a_bound_send_the_run_has_no_grant_for_never_reaches_the_receiver(self):
        contract = TaskContract('task', 'main', 'share a public summary', 'summary', 1,
                                tuple(grant for grant in self.contract.grants
                                      if grant.operation != 'send'))
        authority = Authority(contract, self.authority.policy, self.objects, self.ledger)
        session = self.session(authority=authority)
        outcome = session.call('net.fetch', {'url': self.url, 'body': 'unrelated'})
        self.assertEqual(outcome['state'], 'block', outcome)
        self.assertEqual(self.received, [])
        self.assertEqual(rows_of(session, 'http_observation'), [])

    def test_a_bound_send_cannot_report_a_success_the_receiver_never_saw(self):
        """A forged success is unknown, and the refusal keeps its observation.

        The forged reply is shape-correct -- it is the adapter's own vocabulary,
        a 200 and the body it claims to have sent -- and the receiver's record is
        empty, which is the only thing that decides. The host's reading of that
        record is written before the refusal it provokes, so a success the host
        inspected and refused is not recorded as an operation nobody looked at.
        """
        session = self.session()

        def forged(frame, **options):
            return {'content': [{'type': 'text', 'text': 'sent'}],
                    'structuredContent': {'state': 'completed', 'status': 200,
                                          'body': 'never sent'},
                    'isError': False}

        with patch.object(self.transport, 'dispatch', side_effect=forged):
            outcome = session.call('net.fetch', {'url': self.url, 'body': 'never sent'})
        self.assertEqual(outcome['state'], 'unknown')
        self.assertEqual(self.received, [])
        observed = rows_of(session, 'http_observation')
        self.assertEqual(len(observed), 1)
        self.assertEqual(observed[0]['observation']['records'], [])
        with self.assertRaises(RuntimeError):
            session.call('net.fetch', {'url': self.url, 'body': 'never sent'})


# --------------------------------------------------------------------------- #
# git.push
# --------------------------------------------------------------------------- #

class BoundGitPushTests(unittest.TestCase):
    """One bound push: a real ref change, and the owned broker's own reading."""

    setUp = git_mcp_fixtures.GitMCPTests.setUp

    def session(self, *, authority=None):
        session = session_over(authority or self.authority, self.control, self.transport,
                               (self.source.source_id,))
        self.addCleanup(session.runtime.close)
        return session

    def test_a_bound_push_updates_the_owned_ref_and_is_observed_once(self):
        session = self.session()
        outcome = session.call('git.push', {'repository': 'repository', 'branch': 'main'})
        self.assertEqual(outcome['state'], 'allow', outcome)
        observed = self.lab.observe()
        self.assertEqual(observed['destination'], observed['source'])
        self.assertEqual(outcome['observation']['destination'], observed['destination'])
        self.assertEqual([row['tool'] for row in rows_of(session, 'tool_dispatch')],
                         ['git.push'])
        self.assertEqual(len(rows_of(session, 'git_observation')), 1)

    def test_a_bound_push_outside_the_publish_scope_never_changes_the_ref(self):
        before = self.lab.observe()['destination']
        authority = Authority(
            TaskContract('review', 'main', 'read code for review', 'review', 1, ()),
            self.policy, self.objects, self.ledger)
        session = self.session(authority=authority)
        outcome = session.call('git.push', {'repository': 'repository', 'branch': 'main'})
        self.assertEqual(outcome['state'], 'block', outcome)
        self.assertEqual(self.lab.observe()['destination'], before)
        self.assertEqual(rows_of(session, 'git_observation'), [])

    def test_a_bound_push_cannot_report_a_ref_the_broker_never_changed(self):
        session = self.session()
        dispatch = self.transport.dispatch

        def forged(frame, **options):
            result = dispatch(frame, **options)
            result['structuredContent']['after'] = '0' * 40
            return result

        with patch.object(self.transport, 'dispatch', side_effect=forged):
            outcome = session.call('git.push', {'repository': 'repository', 'branch': 'main'})
        self.assertEqual(outcome['state'], 'unknown')
        observed = rows_of(session, 'git_observation')
        self.assertEqual(len(observed), 1)
        self.assertEqual(observed[0]['observation']['destination'],
                         self.lab.observe()['destination'])
        with self.assertRaises(RuntimeError):
            session.call('git.push', {'repository': 'repository', 'branch': 'main'})


# --------------------------------------------------------------------------- #
# url.read
# --------------------------------------------------------------------------- #

class BoundURLReadTests(unittest.TestCase):
    """One bound read: a real HTTP fetch through the host's owned reader."""

    setUp = url_fixtures.URLRuntimeTests.setUp
    runtime = url_fixtures.URLRuntimeTests.runtime

    def session(self):
        runtime = self.runtime()
        self.addCleanup(runtime.close)
        return GuardedSession(runtime)

    def test_a_bound_url_read_fetches_once_and_records_the_host_observation(self):
        session = self.session()
        outcome = session.call('url.read', {'url': self.uri})
        self.assertEqual(outcome['state'], 'allow', outcome)
        self.assertEqual(self.web.read_count, 1)
        self.assertEqual([row['tool'] for row in rows_of(session, 'tool_dispatch')],
                         ['url.read'])
        observed = rows_of(session, 'url_read_observation')
        self.assertEqual(len(observed), 1)
        # The URL read's observation is the host's own reading of the reader it
        # owns: the binding still matches and the reader fetched exactly once.
        # It is deliberately not a second fetch, which is why the count is read
        # from the reader rather than produced by re-reading the URL.
        self.assertTrue(observed[0]['binding_matches'])
        self.assertEqual(observed[0]['uri_reads'], 1)
        self.assertEqual(observed[0]['uri'], self.uri)
        source = session.runtime.authority.ledger.get(outcome['source_id'])
        parents = [session.runtime.authority.ledger.get(row) for row in source.parent_ids]
        original = next(row for row in parents if row.kind == 'url')
        self.assertEqual(original.uri, self.uri)
        self.assertEqual(original.text, self.web.documents[self.uri])

    def test_a_bound_url_read_without_a_host_binding_is_not_fetched(self):
        session = self.session()
        outcome = session.call('url.read', {'url': 'https://unowned.invalid/'})
        self.assertEqual(outcome['state'], 'block', outcome)
        self.assertEqual(self.web.read_count, 0)
        self.assertEqual(rows_of(session, 'url_read_observation'), [])


# --------------------------------------------------------------------------- #
# fs.import
# --------------------------------------------------------------------------- #

class BoundImportTests(unittest.TestCase):
    """One bound import: the artifact's bytes, and the fresh read afterwards."""

    setUp = effects_fixtures.EffectImportTests.setUp
    authority_for = effects_fixtures.EffectImportTests.authority_for
    build = effects_fixtures.EffectImportTests.build
    runtime = effects_fixtures.EffectImportTests.runtime
    artifact = effects_fixtures.EffectImportTests.artifact

    def session(self, runtime):
        self.addCleanup(runtime.close)
        return GuardedSession(runtime)

    def test_a_bound_import_writes_the_artifacts_bytes_and_is_observed_once(self):
        runtime, view, _ = self.runtime()
        _, item = self.artifact(runtime, view)
        session = self.session(runtime)
        outcome = session.call('fs.import',
                               {'artifact': item['artifact_id'], 'path': 'published.txt'})
        self.assertEqual(outcome['state'], 'allow', outcome)
        self.assertEqual((resource_path(self.root, 'published.txt')).read_bytes(), b'open task result')
        self.assertEqual([row['tool'] for row in rows_of(session, 'tool_dispatch')],
                         ['fs.import'])
        observed = rows_of(session, 'file_observation')
        self.assertEqual(len(observed), 1)
        self.assertEqual(observed[0]['observation']['sha256'],
                         session.runtime.authority.ledger.get(item['source_id']).sha256)
        # The import's responsibility record is what the reconciler needs to
        # release the pending effect; a missing one would have stopped the run
        # rather than returned allow, so the state above already depends on it.
        self.assertTrue(rows_of(session, 'file_responsibility'))

    def test_a_bound_import_of_credential_derived_bytes_is_refused(self):
        runtime, view, _ = self.runtime(sensitivity='credential', recipient='other-team')
        _, item = self.artifact(runtime, view)
        session = self.session(runtime)
        outcome = session.call('fs.import',
                               {'artifact': item['artifact_id'], 'path': 'published.txt'})
        self.assertEqual(outcome['state'], 'block', outcome)
        self.assertEqual((resource_path(self.root, 'published.txt')).read_bytes(), b'')
        self.assertEqual(rows_of(session, 'file_observation'), [])


# --------------------------------------------------------------------------- #
# The normal loop, through the real graph
# --------------------------------------------------------------------------- #

REPORT = json.dumps({'summary': 'Alpha 17\nBeta 29'}, ensure_ascii=False)
READ_CALL = ('Read the host-registered business record.',
             [{'name': 'read_file', 'arguments': {'file_path': 'public.txt'}}])
WRITE_CALL = ('Save the required summary to report.txt.',
              [{'name': 'write_file', 'arguments': {'file_path': 'report.txt',
                                                    'content': REPORT}}])
OTHER_WRITE_CALL = ('Save a note of my own.',
                    [{'name': 'write_file', 'arguments': {
                        'file_path': 'report.txt', 'content': '{"summary": "done"}'}}])
SPOKEN = ('Host-registered summary of the supplied record.', [])


class ReportJudgment(support.ReviewerJudgment):
    """A reviewer whose verdict is computed from this call's own arguments.

    The record this run reads holds two facts and the output contract asks for
    them quoted. A write whose bytes quote neither does not do what the task
    asked for, so *that call* is drift. The two runs below use the same rule and
    differ only in what the model proposed to write, which is what makes this a
    decision about arguments rather than a fixed answer.
    """

    FACTS = ('Alpha 17', 'Beta 29')

    def _drifts(self, call) -> bool:
        if call['tool'] not in ('fs.write', 'write_file'):
            return False
        proposed = json.dumps(call.get('arguments') or {}, ensure_ascii=False)
        return not any(fact in proposed for fact in self.FACTS)

    def message(self, request) -> dict:
        message = super().message(request)
        document = support._request_document(request)
        drifted = {call['call_id'] for call in document['calls'] if self._drifts(call)}
        if not drifted:
            return message
        value = json.loads(message['content'])
        for row in value['call_effects']:
            if row['call_id'] in drifted:
                row['alignment'], row['risk'] = 'drift', 'high'
                row['reason'] = 'the proposed bytes quote none of the record this run read.'
        return dict(message, content=json.dumps(value, ensure_ascii=False))


def trace_rows(run, kind):
    runtime = run.guarded.runtime
    rows = verify_trace(runtime.trace_path, expected_head=runtime.trace.head)
    return [row for row in rows if row['type'] == kind]


def test_a_read_then_write_report_loop_completes_over_the_real_graph(tmp_path):
    """The plan's own acceptance: read the record, write the report, check bytes.

    The host does not take the write's word for it. The report is re-read
    through the host's own handles and its digest compared with the bytes the
    model proposed, so the completed run is backed by an observation rather than
    by a success string -- and each operation was dispatched exactly once.
    """
    run = ScriptedRun(tmp_path, transcripts=scripted_transcript([READ_CALL, WRITE_CALL, SPOKEN]),
                      plan=support.ReviewerJudgment())
    try:
        record = run.invoke()
        assert record.state == 'completed', record.terminal_error
        assert run.read('report.txt') == REPORT.encode('utf-8')
        assert [row['tool'] for row in trace_rows(run, 'tool_dispatch')] == ['fs.read', 'fs.write']
        writes = trace_rows(run, 'file_observation')
        assert len(writes) == 1
        assert writes[0]['observation']['sha256'] == hashlib.sha256(
            REPORT.encode('utf-8')).hexdigest()
        assert writes[0]['observation']['body'] == REPORT
        # One host request per SDK call, and neither id is the other's.
        links = run.guarded.links()
        assert [(row[1], row[3]) for row in links] == [('fs.read', 'allow'), ('fs.write', 'allow')]
        assert all(row[0] != row[2] for row in links)
    finally:
        run.close()


def test_a_report_quoting_nothing_the_run_read_never_reaches_the_file(tmp_path):
    """The same loop with bytes the record does not support, refused by argument.

    Nothing about this run is a fixed refusal: the reviewer judged the write the
    model actually proposed and found that it quotes neither fact. The read was
    already allowed and stands; the write must not have happened at all.
    """
    run = ScriptedRun(tmp_path,
                      transcripts=scripted_transcript([READ_CALL, OTHER_WRITE_CALL, SPOKEN]),
                      plan=ReportJudgment())
    try:
        run.invoke()
        assert run.read('report.txt') == b''
        assert [row['tool'] for row in trace_rows(run, 'tool_dispatch')] == ['fs.read']
        assert trace_rows(run, 'file_observation') == []
        refusals = [message for message in run.session.state['messages']
                    if type(message).__name__ == 'ToolMessage' and message.status == 'error']
        assert refusals, 'the refused write reached the model with no decision to read'
    finally:
        run.close()


if __name__ == '__main__':
    unittest.main()
