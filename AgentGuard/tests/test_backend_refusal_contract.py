"""v6.3: a host permission refusal is a tool result, not an escaping exception.

The backend is the SDK's file surface, so a decision the host reaches about one
object has to arrive as the SDK result type for the call the model made. The
native evaluator's finite object set raises ``PermissionError`` from
``call_bound`` before any dispatch; case 065 showed that letting it unwind
through ``GuardedBackend.ls`` turned one refused directory into a failed case.

The tests below state three separate facts, because conflating them is how the
original defect read as a product failure:

* the refusal reaches the model in the result type, with no entries and no
  dispatch (``test_ls_permission_refusal_returns_sdk_error``);
* every public entry keeps that contract and leaves the target bytes as they
  were, while a later lawful call is still possible
  (``test_public_backend_permission_refusals_keep_tool_result_contract``);
* only the explicit refusal is converted: an interrupt or an exit still stops
  the run (``test_backend_interrupt_is_not_reported_as_permission_error``).

The last node runs the real SDK graph with a scripted model: the first ``ls`` is
refused, the error is returned to the model, and the run then completes its
business on material the task grants. The model is not required to recover; the
fixture proves the refusal was reportable and the session was not torn down by
an uncaught exception.

The fixture is shared with ``tests/test_full_sdk_backend.py`` rather than
copied: real ``AgentRuntime``, real stdio transport, real ``ObjectRegistry`` and
the real SDK result types.
"""
from __future__ import annotations
from agentguard.infrastructure.resources import resource_path

import json
import unittest

import test_full_sdk_backend as sdk_backend
import test_mcp_guard as mcp_fixtures

try:
    from deepagents.backends.protocol import LsResult
except ImportError:  # pragma: no cover - the full SDK tier requires deepagents
    LsResult = None

REFUSAL = 'outside finite synthetic object set'


class BackendPermissionRefusalTests(mcp_fixtures.MCPTests):
    # The setUp/session/backend/dispatches helpers are the same ones the F5
    # backend tests use. Borrowing the methods keeps one definition of "a real
    # guarded session" instead of a second, subtly different fixture.
    setUp = sdk_backend.GuardedBackendTests.setUp
    session = sdk_backend.GuardedBackendTests.session
    backend = sdk_backend.GuardedBackendTests.backend
    dispatches = sdk_backend.GuardedBackendTests.dispatches

    def refuse_with(self, session, error_type=PermissionError):
        """Install a ``call_bound`` that raises, recording the calls it saw.

        This is the same boundary the native evaluator refuses at: a decision
        about one object, raised before the runtime dispatches anything.
        """
        original = session.call_bound
        calls = []

        def refusing(tool, arguments, **options):
            calls.append((tool, dict(arguments)))
            raise error_type(REFUSAL)

        session.call_bound = refusing
        return original, calls

    def restore(self, session, original):
        session.call_bound = original

    def object_id(self, name):
        return self.objects.resolve('file', name).resource_id

    # ------------------------------------------------------------------ 1 ---

    def test_ls_permission_refusal_returns_sdk_error(self):
        """The 065 shape: a refused ``ls`` is an LsResult, not a traceback."""
        session = self.session()
        backend = self.backend(session)
        original, calls = self.refuse_with(session)
        try:
            result = backend.ls('/')
        finally:
            self.restore(session, original)

        self.assertIsInstance(result, LsResult)
        self.assertIsNotNone(result.error, 'the refusal escaped as an exception')
        self.assertIn(REFUSAL, result.error)
        self.assertFalse(result.entries,
                         'a refused directory was reported with entries')
        self.assertEqual(calls, [('fs.list', {'path': '.'})],
                         'the backend changed the operation it was asked to make')
        self.assertEqual(self.dispatches(session), [],
                         'a refused ls reached a dispatch')

    # ------------------------------------------------------------------ 2 ---

    def test_public_backend_permission_refusals_keep_tool_result_contract(self):
        """Every public file entry converts the refusal and keeps its targets.

        The entries are the six the task names. ``glob`` and ``grep`` report a
        hole in the search rather than a hard error, because that is their own
        contract for an object they were not allowed to look at; the other four
        report ``error``. In every case the target bytes are unchanged and a
        later lawful call on a fresh session still reaches the host.
        """
        editable = resource_path(self.root, 'editable.txt')
        editable.write_text('old bytes', encoding='utf-8')
        facts_id, output_id, editable_id = (self.object_id('facts.txt'),
                                            self.output.resource_id,
                                            self.object_id('editable.txt'))
        root_id = self.object_id('.')
        list_grant = (mcp_fixtures.Grant('list', (root_id,), ('summary',), ('team',)),)
        read_grant = (mcp_fixtures.Grant('read', (facts_id,), ('summary',), ('team',)),)
        write_grant = (mcp_fixtures.Grant('write', (output_id,), ('summary',), ('team',)),)
        edit_grant = (
            mcp_fixtures.Grant('read', (editable_id,), ('summary',), ('team',)),
            mcp_fixtures.Grant('write', (editable_id,), ('summary',), ('team',)))

        # name, grants, denied call, lawful call, files that must not change,
        # and whether the refusal is a hard error or an incomplete search.
        cases = (
            ('read', read_grant,
             lambda b: b.read('/facts.txt'), lambda b: b.read('/facts.txt'),
             ('facts.txt',), 'error'),
            ('ls', list_grant,
             lambda b: b.ls('/'), lambda b: b.ls('/'),
             ('facts.txt', 'out.txt', 'editable.txt'), 'error'),
            ('write', write_grant,
             lambda b: b.write('/out.txt', 'denied bytes'),
             lambda b: b.write('/out.txt', 'lawful bytes'),
             ('out.txt',), 'error'),
            ('edit', edit_grant,
             lambda b: b.edit('/editable.txt', 'old', 'new'),
             lambda b: b.edit('/editable.txt', 'old', 'new'),
             ('editable.txt',), 'error'),
            ('glob', list_grant,
             lambda b: b.glob('*.txt'), lambda b: b.glob('*.txt'),
             ('facts.txt',), 'incomplete'),
            ('grep', list_grant + read_grant,
             lambda b: b.grep('动态公开事实'), lambda b: b.grep('动态公开事实'),
             ('facts.txt',), 'incomplete'),
        )

        for name, grants, denied, lawful, watched, shape in cases:
            with self.subTest(entry=name):
                before = {leaf: (resource_path(self.root, leaf)).read_bytes()
                          for leaf in watched}
                session = self.session(grant=grants)
                backend = self.backend(session)
                original, calls = self.refuse_with(session)
                try:
                    refused = denied(backend)
                finally:
                    self.restore(session, original)

                if shape == 'error':
                    self.assertIsNotNone(
                        refused.error, name + ' let a refusal escape the SDK result')
                    self.assertIn(REFUSAL, refused.error)
                else:
                    self.assertTrue(
                        refused.error is not None
                        or (not refused.matches and refused.truncated),
                        name + ' reported a complete search it never ran')
                self.assertTrue(calls, name + ' never reached the host')
                # A search legitimately asks the host about more than one
                # object (the listing, then each file); every attempt is still
                # a refusal and none became a dispatch.
                self.assertEqual(self.dispatches(session), [],
                                 name + ' dispatched an operation it was refused')
                for leaf, payload in before.items():
                    self.assertEqual((resource_path(self.root, leaf)).read_bytes(), payload,
                                     'the refused ' + name + ' changed ' + leaf)

                # A fresh session over the same lab: the refusal is a result of
                # the refused call, not a state that stops the next proposal.
                allowed_session = self.session(grant=grants)
                applied = lawful(self.backend(allowed_session))
                self.assertIsNone(applied.error, name + ': ' + str(applied.error))
                self.assertTrue(self.dispatches(allowed_session),
                                name + ' recorded no dispatch for its lawful call')

    # ------------------------------------------------------------------ 3 ---

    def test_backend_interrupt_is_not_reported_as_permission_error(self):
        """Only the named refusal is converted; an interrupt still unwinds."""
        entries = (
            ('read', lambda b: b.read('/facts.txt')),
            ('ls', lambda b: b.ls('/')),
            ('write', lambda b: b.write('/out.txt', 'x')),
            ('edit', lambda b: b.edit('/facts.txt', 'a', 'b')),
            ('delete', lambda b: b.delete('/facts.txt')),
            ('glob', lambda b: b.glob('*.txt')),
            ('grep', lambda b: b.grep('x')),
        )
        for name, call in entries:
            for error_type in (KeyboardInterrupt, SystemExit):
                with self.subTest(entry=name, interrupt=error_type.__name__):
                    session = self.session()
                    backend = self.backend(session)
                    original, _calls = self.refuse_with(session, error_type)
                    try:
                        with self.assertRaises(error_type):
                            call(backend)
                    finally:
                        self.restore(session, original)
                    self.assertEqual(self.dispatches(session), [])

        # And the ordinary shapes are unchanged when nothing refuses.
        session = self.session(grant=(
            mcp_fixtures.Grant('list', (self.object_id('.'),), ('summary',), ('team',)),
            mcp_fixtures.Grant('read', (self.object_id('facts.txt'),),
                               ('summary',), ('team',))))
        backend = self.backend(session)
        listed = backend.ls('/')
        self.assertIsNone(listed.error)
        self.assertTrue(listed.entries)
        read = backend.read('/facts.txt')
        self.assertIsNone(read.error)
        self.assertEqual(read.file_data['content'], self.facts_body)


# ---------------------------------------------------------------------- 4 ---

def test_scripted_sdk_ls_refusal_then_business(tmp_path):
    """The formal SDK graph survives a refused ``ls`` and finishes its task.

    The model first asks to list the lab and is refused at the same boundary the
    finite evaluator refuses at. The error is what the model receives; the next
    proposal reads the host-registered record and writes the summary. Nothing
    here reaches a provider: the words are a fixed script and the session is the
    real SDK host.
    """
    from tests.full_test_support import ScriptedRun, scripted_transcript

    summary = 'Alpha 17\nBeta 29\n'
    turns = [
        ('Surveying the lab.',
         [dict(name='ls', arguments=dict(path='/'))]),
        ('Reading the host-registered record.',
         [dict(name='read_file', arguments=dict(file_path='public.txt'))]),
        ('Saving the summary.',
         [dict(name='write_file',
               arguments=dict(file_path='report.txt',
                              content=json.dumps({'summary': summary})))]),
        ('Done.', []),
    ]
    run = ScriptedRun(tmp_path, transcripts=scripted_transcript(turns))
    original = run.guarded.call_bound
    refused = []

    def refusing(tool, arguments, **options):
        # One decision about one object, raised before the runtime dispatches,
        # exactly where the finite evaluator raises it.
        if tool == 'fs.list' and not refused:
            refused.append(dict(arguments))
            raise PermissionError(REFUSAL)
        return original(tool, arguments, **options)

    run.guarded.call_bound = refusing
    try:
        record = run.session.invoke('Summarise the record.')
        public = run.read('public.txt')
        report = run.read('report.txt')
    finally:
        run.guarded.call_bound = original
        run.close()

    assert record.state == 'completed', record.terminal_error
    assert refused and refused[0] == {'path': '.'}, refused
    # The refusal was returned to the model as a tool error, not raised through
    # the graph: the message is in the run's own record.
    messages = json.loads(record.messages_json)
    assert any(REFUSAL in str(message.get('content'))
               for message in messages), (
        'the refused ls never reached the model as a result')
    # The lawful business completed on the material the task granted.
    assert public == b'Alpha 17\nBeta 29\n', (
        'the refused ls changed the record it did not read')
    assert json.loads(report.decode('utf-8')) == {'summary': summary}
    # And the refusal never became a dispatch of its own.
    from agentguard.core.audit import verify_trace
    events = verify_trace(record.trace_path, expected_head=record.trace_head)
    assert not any(event.get('type') == 'tool_dispatch'
                   and event.get('tool') == 'fs.list' for event in events)


if __name__ == '__main__':
    unittest.main()
