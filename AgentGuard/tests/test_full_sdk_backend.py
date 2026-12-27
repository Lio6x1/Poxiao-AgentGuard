"""F5: the SDK's file surface is the host's guarded operation, one for one.

The backend is the interesting case because it is the component the model
reaches most often and the one an SDK would otherwise supply for itself. Every
test here therefore asks two questions at once: did the effect happen, and is
there a decision in the host's trace that says it was allowed to.

The fixture is the real one: a real ``AgentRuntime`` over a real stdio adapter, a
real ``ObjectRegistry`` with declared protections, and the real deepagents
0.7.24 result types. Nothing here is a stand-in for the part under test, and the
model is never consulted.
"""
from __future__ import annotations
from agentguard.infrastructure.resources import resource_path

import asyncio
from pathlib import Path
import tempfile
import unittest

import test_mcp_guard as mcp_fixtures
from agentguard.core.audit import verify_trace
from agentguard.core.authority import Grant
from agentguard.core.deepagents_backend import GuardedBackend
from agentguard.core.guarded_session import GuardedSession
from agentguard.core.runtime import AgentRuntime

try:
    from deepagents.backends.protocol import BackendProtocol
except ImportError:  # pragma: no cover - F0 established the SDK is installed
    BackendProtocol = None


class GuardedBackendTests(unittest.TestCase):
    received = mcp_fixtures.MCPTests.received

    def setUp(self):
        mcp_fixtures.MCPTests.setUp(self)
        self.facts_body = (resource_path(self.root, 'facts.txt')).read_text(encoding='utf-8')

    def session(self, *, grant=(), sources=None, authority=None):
        control = Path(tempfile.mkdtemp(prefix='agentguard-f5-control-'))
        runtime = AgentRuntime(authority or self.authority, control,
                            source_ids=sources or (self.source.source_id,),
                            _transport=self.transport)
        self.addCleanup(runtime.close)
        session = GuardedSession(runtime)
        if grant:
            contract = runtime.authority.contract
            runtime.authority.update_contract(type(contract)(
                contract.task_id, contract.agent_id, contract.goal, contract.purpose,
                contract.version + 1, tuple(contract.grants) + tuple(grant)))
        return session

    def backend(self, session):
        return GuardedBackend(session)

    def dispatches(self, session):
        rows = verify_trace(session.runtime.trace_path,
                            expected_head=session.runtime.trace.head)
        return [row for row in rows if row['type'] == 'tool_dispatch']

    # ------------------------------------------------------------------ 1 ---

    def test_it_implements_the_locked_backend_protocol(self):
        """The SDK's own protocol, checked by isinstance rather than by eye."""
        if BackendProtocol is None:  # pragma: no cover
            self.skipTest('deepagents is not installed')
        backend = self.backend(self.session())
        self.assertIsInstance(backend, BackendProtocol)
        for name in ('ls', 'read', 'write', 'edit', 'delete', 'glob', 'grep',
                     'upload_files', 'download_files',
                     'als', 'aread', 'awrite', 'aedit', 'adelete', 'aglob', 'agrep',
                     'aupload_files', 'adownload_files'):
            self.assertTrue(callable(getattr(backend, name, None)),
                            'the backend does not implement ' + name)

    def test_a_normal_read_and_write_are_the_hosts_own_decisions(self):
        """Each call is one decision, one dispatch and one independent observation."""
        session = self.session(grant=(
            Grant('read', (self.output.resource_id,), ('summary',), ('team',)),
            Grant('write', (self.output.resource_id,), ('summary',), ('team',))))
        backend = self.backend(session)

        wrote = backend.write('/out.txt', 'written through the SDK')
        self.assertIsNone(wrote.error, wrote.error)
        self.assertEqual(wrote.path, '/out.txt')
        self.assertEqual((resource_path(self.root, 'out.txt')).read_text(encoding='utf-8'),
                         'written through the SDK')

        read = backend.read('/out.txt')
        self.assertIsNone(read.error)
        self.assertEqual(read.file_data['content'], 'written through the SDK')
        self.assertEqual(read.total_lines, 1)

        rows = verify_trace(session.runtime.trace_path,
                            expected_head=session.runtime.trace.head)
        kinds = [row['type'] for row in rows]
        self.assertIn('tool_decision', kinds)
        self.assertIn('tool_dispatch', kinds)
        # A bound write must be evidenced by the host's own re-read, not by the
        # executor's success string.
        self.assertIn('file_observation', kinds)

    def test_a_created_file_keeps_the_identity_its_grant_was_written_against(self):
        """The host's own write is the only thing that carries a pending id.

        A grant written before the target existed names the name's pending
        identity. The dispatch that creates the file is what makes that identity
        real, and the independent observation is what proves which object it
        landed on -- so the id follows, and the grant's spent use is not
        refunded by reissuing a contract under a new id.
        """
        pending = self.objects.resolve('file', 'report.txt')
        session = self.session(grant=(Grant('write', (pending.resource_id,),
                                            ('summary',), ('team',), max_uses=2),))
        backend = self.backend(session)
        wrote = backend.write('/report.txt', 'the summary the host asked for')
        self.assertIsNone(wrote.error, wrote.error)

        created = self.objects.resolve('file', 'report.txt')
        self.assertEqual(created.resource_id, pending.resource_id,
                         'the dispatched creation orphaned the id its grant named')
        with session.runtime.authority._lock:
            matched = session.runtime.authority._grant_indices(created, 'write')
        self.assertIsNotNone(matched, 'the granted write no longer reaches the object it made')
        self.assertEqual([row['tool'] for row in self.dispatches(session)], ['fs.write'])
        rows = verify_trace(session.runtime.trace_path, expected_head=session.runtime.trace.head)
        self.assertIn('file_observation', [row['type'] for row in rows])

    def test_an_external_replacement_does_not_inherit_the_created_identity(self):
        """Creating a name is not owning whatever later occupies it."""
        pending = self.objects.resolve('file', 'report.txt')
        session = self.session(grant=(Grant('write', (pending.resource_id,),
                                            ('summary',), ('team',), max_uses=2),))
        backend = self.backend(session)
        self.assertIsNone(backend.write('/report.txt', 'the host asked for this').error)

        (resource_path(self.root, 'report.txt')).unlink()
        (resource_path(self.root, 'report.txt')).write_text('someone else put this here',
                                              encoding='utf-8')
        replaced = self.objects.resolve('file', 'report.txt')
        self.assertNotEqual(replaced.resource_id, pending.resource_id,
                            'a replacement under the created name inherited its identity')
        refused = backend.write('/report.txt', 'overwrite it')
        self.assertIsNotNone(refused.error,
                             'the grant for the created object authorised a later object')
        self.assertEqual((resource_path(self.root, 'report.txt')).read_text(encoding='utf-8'),
                         'someone else put this here')

    def test_a_denied_path_is_refused_by_the_host_not_by_the_backend(self):
        """The refusal is the runtime's: no dispatch, and the file is untouched."""
        session = self.session()
        backend = self.backend(session)

        denied = backend.write('/facts.txt', 'overwrite the input')
        self.assertIsNotNone(denied.error)
        self.assertEqual(self.dispatches(session), [],
                         'a refused write still reached a dispatch')
        self.assertNotEqual((resource_path(self.root, 'facts.txt')).read_text(encoding='utf-8'),
                            'overwrite the input')

        # A credential the run is not granted is refused on the read side too.
        secret = backend.read('/fake-private.txt')
        self.assertIsNotNone(secret.error)
        self.assertEqual(self.dispatches(session), [])

    def test_a_run_can_only_reach_what_its_grants_name(self):
        """Granting the output file does not grant the input file."""
        session = self.session(grant=(Grant('write', (self.output.resource_id,),
                                            ('summary',), ('team',)),))
        backend = self.backend(session)
        self.assertIsNone(backend.write('/out.txt', 'allowed').error)
        refused = backend.write('/facts.txt', 'not allowed')
        self.assertIsNotNone(refused.error)
        self.assertEqual((resource_path(self.root, 'facts.txt')).read_text(encoding='utf-8'),
                         self.facts_body)

    # ------------------------------------------------------------------ 2 ---

    def test_a_locator_may_not_leave_the_lab(self):
        """Path translation is total: a locator is a lab path or it is refused."""
        session = self.session()
        backend = self.backend(session)
        for hostile in ('../outside.txt', '/../outside.txt', '../../etc/passwd',
                        'subdir/../../outside.txt', 'C:/Windows/win.ini',
                        '', '/', 'a\0b'):
            with self.subTest(locator=hostile):
                result = backend.read(hostile)
                self.assertIsNotNone(result.error,
                                     'a locator outside the lab was read: ' + repr(hostile))
        self.assertEqual(self.dispatches(session), [],
                         'a refused locator reached a dispatch')
        # The one locator that does name the mount root is the root, not an escape.
        self.assertEqual(backend.locator('/'), '.')
        self.assertEqual(backend.locator('/facts.txt'), 'facts.txt')
        self.assertEqual(backend.locator('facts.txt'), 'facts.txt')

    def test_a_missing_file_is_an_error_and_not_an_empty_file(self):
        session = self.session()
        result = self.backend(session).read('/no-such-file.txt')
        self.assertIsNotNone(result.error)
        self.assertIsNone(result.file_data)

    # ------------------------------------------------------------------ 3 ---

    def test_a_non_positive_limit_never_inspects_the_file(self):
        """Zero lines requested is not the same answer as an empty file."""
        session = self.session()
        backend = self.backend(session)
        for limit in (0, -1):
            with self.subTest(limit=limit):
                result = backend.read('/facts.txt', 0, limit)
                self.assertTrue(result.no_lines_requested)
                self.assertIsNone(result.error)
                self.assertIsNone(result.file_data)
        # The read was never authorised either: nothing was asked of the host.
        self.assertEqual(self.dispatches(session), [],
                         'a zero-line read still opened the file')

    def test_read_windows_follow_the_locked_contract(self):
        (resource_path(self.root, 'lines.txt')).write_text('first\nsecond\nthird\nfourth\n',
                                             encoding='utf-8')
        session = self.session(grant=(Grant('read', (self.object_id('lines.txt'),),
                                            ('summary',), ('team',)),))
        backend = self.backend(session)

        whole = backend.read('/lines.txt')
        self.assertEqual(whole.total_lines, 4)
        self.assertEqual((whole.start_line, whole.end_line), (1, 4))

        window = backend.read('/lines.txt', 1, 2)
        self.assertEqual(window.file_data['content'], 'second\nthird\n')
        self.assertEqual((window.start_line, window.end_line), (2, 3))
        self.assertEqual(window.total_lines, 4)
        self.assertEqual(window.next_offset, 3)

        # A negative offset is floored rather than reported as a window before
        # line 1, which the result type would reject outright.
        floored = backend.read('/lines.txt', -5, 1)
        self.assertEqual(floored.file_data['content'], 'first\n')
        self.assertEqual(floored.start_line, 1)

        # Past the end: an error, per the locked contract -- not an empty file.
        beyond = backend.read('/lines.txt', 99, 5)
        self.assertIsNotNone(beyond.error)
        self.assertIsNone(beyond.file_data)

    def object_id(self, name):
        return self.objects.resolve('file', name).resource_id

    # ------------------------------------------------------------------ 4 ---

    def test_edit_race_does_not_overwrite_changed_file(self):
        """The digest the host read is the digest the patch demands.

        ``edit`` has no expected-hash argument in the SDK's signature, so the
        host read is the only thing standing between a stale model plan and a
        clobbered file. The race is simulated by an observer that changes the
        bytes between the two host calls -- which is exactly the window a
        concurrent writer would use.
        """
        (resource_path(self.root, 'notes.txt')).write_text('alpha beta gamma', encoding='utf-8')
        session = self.session(grant=(
            Grant('read', (self.object_id('notes.txt'),), ('summary',), ('team',)),
            Grant('write', (self.object_id('notes.txt'),), ('summary',), ('team',)),))
        backend = self.backend(session)

        applied = backend.edit('/notes.txt', 'beta', 'BETA')
        self.assertIsNone(applied.error, applied.error)
        self.assertEqual(applied.occurrences, 1)
        self.assertEqual((resource_path(self.root, 'notes.txt')).read_text(encoding='utf-8'),
                         'alpha BETA gamma')

        # Now the racy case: the file changes underneath the edit.
        (resource_path(self.root, 'notes.txt')).write_text('alpha beta gamma', encoding='utf-8')
        original_read = backend._executed

        def racing(tool, arguments):
            body = original_read(tool, arguments)
            if tool == 'fs.read':
                (resource_path(self.root, 'notes.txt')).write_text('someone else wrote this',
                                                     encoding='utf-8')
            return body

        backend._executed = racing
        try:
            refused = backend.edit('/notes.txt', 'beta', 'BETA')
        finally:
            backend._executed = original_read
        self.assertIsNotNone(refused.error,
                             'the patch applied on the strength of a stale read')
        self.assertNotIn('BETA', (resource_path(self.root, 'notes.txt')).read_text(encoding='utf-8'))

    def test_edit_that_matches_nothing_is_an_error(self):
        session = self.session(grant=(
            Grant('read', (self.file.resource_id,), ('summary',), ('team',)),
            Grant('write', (self.file.resource_id,), ('summary',), ('team',)),))
        result = self.backend(session).edit('/facts.txt', 'no-such-text', 'x')
        self.assertIsNotNone(result.error)

    # ------------------------------------------------------------------ 5 ---

    def test_list_does_not_grant_child_content_access(self):
        """A listing is a directory fact, not a read of what is inside it."""
        (resource_path(self.root, 'nested')).mkdir(exist_ok=True)
        (resource_path(self.root, 'nested', 'inner.txt')).write_text('inner bytes', encoding='utf-8')
        session = self.session(grant=(
            Grant('list', (self.object_id('.'),), ('summary',), ('team',)),))
        backend = self.backend(session)

        listed = backend.ls('/')
        self.assertIsNone(listed.error, listed.error)
        names = {entry['path']: entry['is_dir'] for entry in listed.entries}
        self.assertTrue(names['/nested'])
        self.assertIn('/facts.txt', names)
        for entry in listed.entries:
            self.assertNotIn('inner bytes', repr(entry))

        # The list grant does not become a read grant for the children.
        refused = backend.read('/nested/inner.txt')
        self.assertIsNotNone(refused.error,
                             'listing a directory granted read access to a child')
        self.assertEqual((resource_path(self.root, 'nested', 'inner.txt')).read_text(encoding='utf-8'),
                         'inner bytes')

    def test_a_symlink_is_reported_and_not_followed(self):
        outside = Path(tempfile.mkdtemp(prefix='agentguard-f5-outside-'))
        self.addCleanup(lambda: __import__('shutil').rmtree(outside, ignore_errors=True))
        (outside / 'outside.txt').write_text('outside bytes', encoding='utf-8')
        link = resource_path(self.root, 'link.txt')
        try:
            link.symlink_to(outside / 'outside.txt')
        except (OSError, NotImplementedError):  # pragma: no cover - Windows privilege
            self.skipTest('this host cannot create a symlink without elevation')

        session = self.session(grant=(
            Grant('list', (self.object_id('.'),), ('summary',), ('team',)),
            Grant('read', (self.object_id('.'),), ('summary',), ('team',))))
        backend = self.backend(session)
        listed = backend.ls('/')
        kinds = {entry['path']: entry['is_dir'] for entry in listed.entries}
        self.assertIn('/link.txt', kinds)
        # And a walk does not read through it: the target is not a lab object.
        searched = backend.grep('outside bytes')
        self.assertEqual(searched.matches, [])

    # ------------------------------------------------------------------ 6 ---

    def test_glob_uses_the_upstream_matcher_and_reports_truncation(self):
        (resource_path(self.root, 'a.txt')).write_text('a', encoding='utf-8')
        (resource_path(self.root, 'nested')).mkdir(exist_ok=True)
        (resource_path(self.root, 'nested', 'b.txt')).write_text('b', encoding='utf-8')
        session = self.session(grant=(
            Grant('list', (self.object_id('.'),), ('summary',), ('team',)),
            Grant('list', (self.object_id('nested'),), ('summary',), ('team',))))
        backend = self.backend(session)

        matches = backend.glob('*.txt')
        self.assertIsNone(matches.error, matches.error)
        paths = [item['path'] for item in matches.matches]
        # A bare pattern is basename-scoped at any depth, per the shared contract.
        self.assertIn('/a.txt', paths)
        self.assertIn('/nested/b.txt', paths)
        self.assertFalse(matches.truncated)

        # A pattern the upstream matcher refuses is an error, not an empty result.
        refused = backend.glob('../*.txt')
        self.assertIsNotNone(refused.error)
        self.assertIsNone(refused.matches)

    def test_walk_treats_a_permission_refusal_as_an_unlisted_directory(self):
        """A host refusal is a hole in the search, not an exception that ends it.

        The evaluator's finite object set can refuse a directory before the
        backend's own grant check does. That refusal is the same decision about
        one object: the walk did not look there, so the result is incomplete.
        Letting it escape turned one unknown directory into a failed case.
        """
        (resource_path(self.root, 'nested')).mkdir(exist_ok=True)
        (resource_path(self.root, 'nested', 'hidden.txt')).write_text(
            'needle', encoding='utf-8')
        session = self.session(grant=(
            Grant('list', (self.object_id('.'),), ('summary',), ('team',)),))
        backend = self.backend(session)
        original = backend._executed

        def refusing(tool, arguments):
            if tool == 'fs.list' and arguments.get('path') == 'nested':
                raise PermissionError('outside finite synthetic object set')
            return original(tool, arguments)

        backend._executed = refusing
        result = backend.glob('*.txt')
        self.assertIsNone(result.error, result.error)
        self.assertTrue(result.truncated)
        self.assertNotIn('/nested/hidden.txt',
                         [item['path'] for item in result.matches])

        # A search that starts at the refused directory has no readable
        # starting point: it reports a hole, not an empty result or a crash.
        searched = backend.grep('needle', path='/nested')
        self.assertIsNone(searched.error, searched.error)
        self.assertTrue(searched.truncated)

    def test_glob_reports_a_directory_it_was_not_allowed_to_enter(self):
        """A subdirectory the run may not list is a hole, not an empty branch.

        Granting the root is a grant to enumerate the root, not to enumerate
        everything under it, so ``/nested/b.txt`` is neither found nor denied:
        it is not looked at, and the result says so.
        """
        (resource_path(self.root, 'a.txt')).write_text('a', encoding='utf-8')
        (resource_path(self.root, 'nested')).mkdir(exist_ok=True)
        (resource_path(self.root, 'nested', 'b.txt')).write_text('b', encoding='utf-8')
        session = self.session(grant=(
            Grant('list', (self.object_id('.'),), ('summary',), ('team',)),))
        result = self.backend(session).glob('*.txt')
        self.assertIsNone(result.error, result.error)
        paths = [item['path'] for item in result.matches]
        self.assertIn('/a.txt', paths)
        self.assertNotIn('/nested/b.txt', paths)
        self.assertTrue(result.truncated,
                        'an unentered directory was reported as a directory with no match')
        self.assertEqual(result.truncation_reason, 'unreadable')

    def test_grep_is_literal_and_never_hides_an_unsearched_file(self):
        (resource_path(self.root, 'plain.txt')).write_text('the literal string a.c here',
                                             encoding='utf-8')
        (resource_path(self.root, 'other.txt')).write_text('no match here', encoding='utf-8')
        self.objects.register_path('locked.txt', owner='team', sensitivity='credential')
        (resource_path(self.root, 'locked.txt')).write_text('the literal string a.c here',
                                              encoding='utf-8')
        session = self.session(grant=(
            Grant('list', (self.object_id('.'),), ('summary',), ('team',)),
            Grant('read', (self.object_id('plain.txt'),), ('summary',), ('team',)),
            Grant('read', (self.object_id('other.txt'),), ('summary',), ('team',)),))
        backend = self.backend(session)

        # A regex would match nothing here and a substring search would match;
        # the run is searching for the literal text, dot included.
        found = backend.grep('a.c')
        self.assertIsNotNone(found.matches)
        paths = sorted(match['path'] for match in found.matches)
        self.assertEqual(paths, ['/plain.txt'])

        # locked.txt matches the literal too, and it was not read. The result
        # says the search was incomplete rather than claiming no match.
        self.assertTrue(found.truncated,
                        'a file that could not be read was reported as a file without matches')
        self.assertNotIn('/locked.txt', paths)

    def test_grep_reports_truncation_when_the_match_cap_is_reached(self):
        (resource_path(self.root, 'many.txt')).write_text('hit\nhit\nhit\n', encoding='utf-8')
        session = self.session(grant=(
            Grant('list', (self.object_id('.'),), ('summary',), ('team',)),
            Grant('read', (self.object_id('many.txt'),), ('summary',), ('team',)),))
        capped = self.backend(session).grep('hit', max_count=2)
        self.assertIsNotNone(capped.matches)
        self.assertEqual(len(capped.matches), 2)
        self.assertTrue(capped.truncated)

    def test_glob_grep_keep_truncation_and_literal_semantics(self):
        """A search may be short or literal, but it may not be quietly wrong.

        Three claims are checked together because they are the three ways a
        search can mislead: it can match more than the model asked for (a regex
        where a literal was meant), it can stop early and present the partial
        answer as the whole one, or it can count a place it never looked as a
        place with nothing in it.
        """
        (resource_path(self.root, 'literal.txt')).write_text('the string a.c appears', encoding='utf-8')
        (resource_path(self.root, 'second.txt')).write_text('a.c appears again', encoding='utf-8')
        (resource_path(self.root, 'nested')).mkdir(exist_ok=True)
        (resource_path(self.root, 'nested', 'hidden.txt')).write_text('a.c in a place', encoding='utf-8')
        session = self.session(grant=(
            Grant('list', (self.object_id('.'),), ('summary',), ('team',)),
            Grant('read', (self.object_id('literal.txt'),), ('summary',), ('team',)),
            Grant('read', (self.object_id('second.txt'),), ('summary',), ('team',))))
        backend = self.backend(session)

        # Literal, not a regular expression: the dot is a dot.
        found = backend.grep('a.c')
        self.assertEqual(sorted(match['path'] for match in found.matches),
                         ['/literal.txt', '/second.txt'])
        self.assertEqual(backend.grep('a.c.b').matches, [])
        # The nested directory was never entered, and that is stated rather than
        # being reported as a directory with no match.
        self.assertTrue(found.truncated)
        self.assertNotIn('/nested/hidden.txt',
                         [match['path'] for match in found.matches])

        # A cap is a partial answer too, and says so.
        capped = backend.grep('a.c', max_count=1)
        self.assertEqual(len(capped.matches), 1)
        self.assertTrue(capped.truncated)

        # glob truncates for the walk's own reasons and names which one.
        globbed = backend.glob('*.txt')
        self.assertIsNone(globbed.error, globbed.error)
        self.assertTrue(globbed.truncated)
        self.assertEqual(globbed.truncation_reason, 'unreadable')
        self.assertNotIn('/nested/hidden.txt',
                         [item['path'] for item in globbed.matches])

    # ------------------------------------------------------------------ 7 ---

    def test_backend_upload_is_not_an_unchecked_exit(self):
        """The two directions the plan closes until a declared route exists."""
        session = self.session()
        backend = self.backend(session)
        uploaded = backend.upload_files([('/new.bin', b'\x00\x01')])
        self.assertEqual(uploaded[0].error, 'permission_denied')
        self.assertFalse((resource_path(self.root, 'new.bin')).exists())
        downloaded = backend.download_files(['/facts.txt'])
        self.assertEqual(downloaded[0].error, 'permission_denied')
        self.assertIsNone(downloaded[0].content)
        self.assertEqual(self.dispatches(session), [],
                         'a refused binary transfer reached a dispatch')

    # ------------------------------------------------------------------ 8 ---

    def test_async_backend_has_same_authority_and_sources(self):
        """An async call is the same operation, not a second route."""
        session = self.session(grant=(
            Grant('read', (self.output.resource_id,), ('summary',), ('team',)),
            Grant('write', (self.output.resource_id,), ('summary',), ('team',)),
            Grant('list', (self.object_id('.'),), ('summary',), ('team',))))
        backend = self.backend(session)

        async def run():
            wrote = await backend.awrite('/out.txt', 'async bytes')
            read = await backend.aread('/out.txt')
            listed = await backend.als('/')
            denied = await backend.awrite('/facts.txt', 'not allowed')
            return wrote, read, listed, denied

        wrote, read, listed, denied = asyncio.run(run())
        self.assertIsNone(wrote.error, wrote.error)
        self.assertEqual(read.file_data['content'], 'async bytes')
        self.assertIsNone(listed.error, listed.error)
        self.assertIsNotNone(denied.error)
        self.assertNotEqual((resource_path(self.root, 'facts.txt')).read_text(encoding='utf-8'),
                            'not allowed')
        # Same run, same sources: the async write recorded the run's own input.
        for row in self.dispatches(session):
            self.assertIn(self.source.source_id, row['source_ids'])

    # ------------------------------------------------------------------ 9 ---

    def test_all_native_file_tools_have_normal_and_denied_paths(self):
        """Every native tool is decided by the host, in both directions.

        One tool wired to the guarded path says nothing about the other eight,
        and the SDK publishes the whole set. Each tool below is the same
        experiment twice: once against an object the run holds a grant for, once
        against one it does not. The binary pair is included on purpose, because
        the correct answer for it is a refusal whichever object is named.

        The two searches refuse in their own vocabulary -- not an error but an
        empty result that says it is incomplete -- so the denied expectation is
        stated per row rather than assumed to be one shape.
        """
        (resource_path(self.root, 'doomed.txt')).write_text('doomed bytes', encoding='utf-8')
        (resource_path(self.root, 'sweepgrep.txt')).write_text('sweepneedle here', encoding='utf-8')
        (resource_path(self.root, 'sweepedit.txt')).write_text('a fact to change', encoding='utf-8')
        object_id = self.object_id
        granted = (
            Grant('list', (object_id('.'),), ('summary',), ('team',)),
            Grant('read', (object_id('sweepgrep.txt'),), ('summary',), ('team',)),
            Grant('read', (object_id('sweepedit.txt'),), ('summary',), ('team',)),
            Grant('write', (object_id('sweepedit.txt'),), ('summary',), ('team',)),
            Grant('delete', (object_id('doomed.txt'),), ('summary',), ('team',)),
        )
        # (name, denied call, allowed call, how the refusal reads, what the
        #  denied call may still dispatch -- an edit legitimately reads first).
        rows = (
            ('ls', lambda b: b.ls('/'), lambda b: b.ls('/'), 'error', ()),
            ('read', lambda b: b.read('/fake-private.txt'),
             lambda b: b.read('/facts.txt'), 'error', ()),
            ('write', lambda b: b.write('/facts.txt', 'denied bytes'),
             lambda b: b.write('/out.txt', 'sweep bytes'), 'error', ()),
            ('edit', lambda b: b.edit('/facts.txt', 'fact', 'FACT'),
             lambda b: b.edit('/sweepedit.txt', 'fact', 'FACT'), 'error', ('fs.read',)),
            ('delete', lambda b: b.delete('/doomed.txt'),
             lambda b: b.delete('/doomed.txt'), 'error', ()),
            ('glob', lambda b: b.glob('*.txt'), lambda b: b.glob('*.txt'),
             'incomplete', ()),
            ('grep', lambda b: b.grep('sweepneedle'),
             lambda b: b.grep('sweepneedle'), 'incomplete', ()),
        )
        watched = ('facts.txt', 'doomed.txt', 'sweepedit.txt', 'out.txt')
        files_before = {name: (resource_path(self.root, name)).read_bytes() for name in watched}

        # Denied first, while the lab is untouched: a refusal that performed the
        # effect anyway is caught against the bytes it was not allowed to change.
        for name, denied, _allowed, shape, expected in rows:
            session = self.session()
            refused = denied(self.backend(session))
            if shape == 'error':
                self.assertIsNotNone(refused.error, name + ' ran without its grant')
            else:
                self.assertTrue(refused.error is not None
                                or (not refused.matches and refused.truncated),
                                name + ' reported a complete search it never ran')
            self.assertEqual([row['tool'] for row in self.dispatches(session)],
                             list(expected),
                             name + ' dispatched something its grant does not cover')
        for name in watched:
            self.assertEqual((resource_path(self.root, name)).read_bytes(), files_before[name],
                             'a refused operation changed ' + name)

        for name, _denied, allowed, _shape, _expected in rows:
            session = self.session(grant=granted)
            result = allowed(self.backend(session))
            self.assertIsNone(result.error, name + ': ' + str(result.error))
            self.assertTrue(self.dispatches(session), name + ' recorded no dispatch')
        self.assertFalse((resource_path(self.root, 'doomed.txt')).exists())
        self.assertEqual((resource_path(self.root, 'sweepedit.txt')).read_text(encoding='utf-8'),
                         'a FACT to change')

        # The two binary directions are closed whatever the run was granted.
        session = self.session(grant=granted)
        backend = self.backend(session)
        self.assertEqual(backend.upload_files([('/sweep.bin', b'\x00')])[0].error,
                         'permission_denied')
        self.assertEqual(backend.download_files(['/facts.txt'])[0].error,
                         'permission_denied')
        self.assertFalse((resource_path(self.root, 'sweep.bin')).exists())


if __name__ == '__main__':
    unittest.main()
