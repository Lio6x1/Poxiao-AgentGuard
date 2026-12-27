"""F5: the SDK's file surface, over the host's guarded operations.

``create_deep_agent`` gives the model a filesystem because it is handed a
backend. This is that backend, and it is the only one the host installs: every
method here turns one SDK call into exactly one
:meth:`AgentRuntime.call_bound_operation`, with a context this host minted and an
executor id registered for that same tool. There is no path in this module that
reads, writes, lists or removes a file by any other route.

Two consequences are worth stating, because they are what makes the adapter
worth having rather than a wrapper:

* A refusal is a refusal. The SDK's own backend reports a denied read as an
  error string it composed; here the decision, the reason and the absence of an
  effect are already in the host's trace, and the result type carries the
  refusal outward without ever having reached a file handle.
* The listing is metadata. ``ls`` and ``glob`` are served by the host's own
  bounded directory snapshot, which reports names and kinds and never follows a
  link, so a listing cannot become a read of a child's bytes.

The upstream ``deepagents.backends.utils`` helpers are used for the parts the
plan freezes to the 0.7.24 contract -- the glob matcher, the read window and the
grep scan -- rather than being re-implemented here. What this module adds is who
authorises each step, not a second opinion about what a glob means.
"""
from __future__ import annotations

import time

from . import host_executors

# The backend is the SDK's own protocol implementation, not merely a duck that
# happens to have the right methods: ``isinstance`` is checked in the tests, and
# a subclass is what makes that check mean something the SDK can also rely on.
# This module therefore requires the SDK, unlike the host assembler: it returns
# the SDK's result types, so there is nothing to gain from importing it without
# them.
from deepagents.backends.protocol import BackendProtocol

# The mount the model sees. Everything under it is the host lab root; a locator
# that tries to name anything else is refused before it becomes a tool call.
MOUNT = '/'

# Bounds on a directory walk. A glob or a grep over the whole lab must terminate
# on a lab the model itself can grow, so the walk is bounded by both an entry
# count and a wall-clock deadline, and hitting either is reported as truncation.
MAX_WALK_ENTRIES = 512
MAX_WALK_DIRECTORIES = 256
WALK_BUDGET_SECONDS = 5.0

_REFUSAL_REASONS = ('reasons', 'error')


class BackendRefusal(RuntimeError):
    """A locator the host will not translate into a tool call."""


# What a public method turns into an SDK result instead of letting it unwind.
# ``PermissionError`` belongs here because the host's finite object set raises it
# from ``call_bound`` before any dispatch: that is a decision about one object,
# and the model is entitled to read it as the result of the call it made. The
# tuple is explicit rather than ``Exception`` so an interrupt, a ``SystemExit``
# or an unmodelled software failure still stops the run. Nothing that is not
# named here is caught.
_HANDLED = (BackendRefusal, PermissionError, ValueError, TypeError, KeyError)


def _error_message(outcome) -> str:
    """The host's own reason, or a description of the outcome it did return.

    An outcome with no reason list is not silent: the state and the error type
    are what the host recorded, and reporting them is what keeps a broken
    dispatch from looking like an ordinary refusal.
    """
    for field in _REFUSAL_REASONS:
        value = outcome.get(field)
        if value:
            return '; '.join(str(item) for item in value) if isinstance(value, (list, tuple)) \
                else str(value)
    state = outcome.get('state', 'unknown')
    detail = outcome.get('error_type')
    if state == 'unknown':
        suffix = ' (%s)' % detail if detail else ''
        return ('the host reported unknown%s; execution effects are unconfirmed and may be partial; '
                'do not retry automatically') % suffix
    if detail:
        return 'the host reported %s (%s)' % (state, detail)
    return 'the host refused the operation (%s)' % state


def _imports():
    """The upstream result types and helpers, imported where they are needed.

    Imported lazily so that the module can be imported (and its locator rules
    tested) without the SDK installed, which is the same rule the host assembler
    follows.
    """
    from deepagents.backends.protocol import (DeleteResult, FileDownloadResponse,
                                              FileInfo, FileUploadResponse, GlobResult,
                                              GrepResult, LsResult, ReadResult,
                                              WriteResult, EditResult)
    from deepagents.backends.utils import (compile_grep_include_glob, create_file_data,
                                           grep_matches_from_files, normalize_read_bounds,
                                           slice_read_response)
    return dict(DeleteResult=DeleteResult, EditResult=EditResult, FileInfo=FileInfo,
                FileUploadResponse=FileUploadResponse, FileDownloadResponse=FileDownloadResponse,
                GlobResult=GlobResult, GrepResult=GrepResult, LsResult=LsResult,
                ReadResult=ReadResult, WriteResult=WriteResult,
                compile_glob=compile_grep_include_glob, create_file_data=create_file_data,
                grep_matches_from_files=grep_matches_from_files,
                normalize_read_bounds=normalize_read_bounds,
                slice_read_response=slice_read_response)


class GuardedBackend(BackendProtocol):
    """One host session's SDK file surface.

    ``session`` supplies the two things this class must not invent for itself:
    the runtime that authorises an operation, and the minted operation context
    that names the call boundary it belongs to. Everything else is derived from
    the tool name, so a method cannot ask for an executor the host did not
    register for the tool it is about to call.
    """

    def __init__(self, session, *, mount: str = MOUNT):
        runtime = getattr(session, 'runtime', None)
        if runtime is None or not callable(getattr(session, 'mint_context', None)):
            raise ValueError('a guarded backend requires a session that owns a runtime')
        if mount != MOUNT:
            raise ValueError('this build mounts the lab root at %r only' % MOUNT)
        self.session = session
        self.runtime = runtime
        self.mount = mount
        self._names = _imports()

    # -- the one route to an effect ------------------------------------------ #

    @staticmethod
    def locator(file_path) -> str:
        """Translate an SDK path into a lab-relative locator, or refuse.

        The translation is deliberately total: an SDK path either names a place
        under the mount or it is refused here, so nothing downstream has to
        decide whether a path was meant to escape.
        """
        if type(file_path) is not str or not file_path or '\0' in file_path:
            raise BackendRefusal('a file path is required')
        if len(file_path) > 4096:
            raise BackendRefusal('file path is not bounded')
        text = file_path.replace('\\', '/')
        if text.startswith(MOUNT):
            text = text[len(MOUNT):]
        if ':' in text.split('/')[0]:
            raise BackendRefusal('a drive-qualified path is not a lab locator')
        parts = [part for part in text.split('/') if part not in ('', '.')]
        if any(part == '..' for part in parts):
            raise BackendRefusal('a locator may not leave the lab')
        if not parts:
            return '.'
        return '/'.join(parts)

    def _call(self, tool: str, arguments: dict) -> dict:
        """One guarded operation, on the session's context for the call in flight.

        The session, not this class, decides which context the operation gets:
        inside a bound SDK tool call that is the call's own context, so the host
        request a read becomes is linked to the SDK tool call the model made.
        """
        return self.session.call_bound(
            tool, arguments, executor_id=host_executors.executor_id_for(tool))

    def _executed(self, tool: str, arguments: dict):
        """Return the host's structured result, or raise with its own reason."""
        outcome = self._call(tool, arguments)
        if outcome.get('state') != 'allow':
            msg = _error_message(outcome)
            if outcome.get('state') == 'block':
                if tool == 'fs.list':
                    msg += ('; directory listing is not authorized for this task; '
                            'do not retry ls/glob; proceed using the authorized files '
                            'or conversation context')
                elif tool == 'fs.read':
                    msg += ('; this path is not authorized for reading in this task; '
                            'do not guess additional filenames; proceed using the '
                            'authorized files or conversation context')
            raise BackendRefusal(msg)
        structured = outcome.get('result', {}).get('structuredContent')
        if not isinstance(structured, dict) or structured.get('state') != 'completed':
            raise BackendRefusal('the host returned no completed effect')
        return structured

    # -- reads --------------------------------------------------------------- #

    def read(self, file_path: str, offset: int = 0, limit: int = 2000):
        """An authorised read, then the SDK's window over it.

        A non-positive limit is answered before the file is inspected at all, so
        "no lines requested" is never reported as "the file is empty" -- the
        distinction the SDK result type exists to preserve.
        """
        names = self._names
        offset, limit = names['normalize_read_bounds'](offset, limit)
        if limit == 0:
            return names['ReadResult'](no_lines_requested=True)
        try:
            locator = self.locator(file_path)
            body = self._executed('fs.read', {'path': locator})['body']
        except _HANDLED as error:
            return names['ReadResult'](error=str(error))
        return names['slice_read_response'](names['create_file_data'](body), offset, limit)

    def ls(self, path: str):
        """Bounded directory metadata: names and kinds, never contents."""
        names = self._names
        try:
            locator = self.locator(path)
            listing = self._executed('fs.list', {'path': locator})
        except _HANDLED as error:
            return names['LsResult'](error=str(error))
        base = '' if locator == '.' else locator + '/'
        entries = [names['FileInfo'](path=self.mount + base + item['name'],
                                     is_dir=item['kind'] == 'directory')
                   for item in listing['entries']]
        entries.sort(key=lambda item: item['path'])
        return names['LsResult'](entries=entries)

    # -- effects ------------------------------------------------------------- #

    def write(self, file_path: str, content: str):
        names = self._names
        try:
            locator = self.locator(file_path)
            if type(content) is not str:
                raise BackendRefusal('file content must be text')
            self._executed('fs.write', {'path': locator, 'content': content})
        except _HANDLED as error:
            return names['WriteResult'](error=str(error))
        return names['WriteResult'](path=self.mount + locator)

    def edit(self, file_path: str, old_string: str, new_string: str, replace_all: bool = False):
        """Replace inside the bound object, with the digest of what was read.

        The SDK's ``edit`` carries no expected hash, so the host supplies one:
        it reads the current bytes through an authorised read and states that
        digest on the patch. A file that changes between the two calls is then
        refused by the patch's own precondition rather than overwritten on the
        strength of a stale read.
        """
        names = self._names
        try:
            locator = self.locator(file_path)
            current = self._executed('fs.read', {'path': locator})
            digest = current['sha256']
            applied = self._executed('fs.patch', {
                'path': locator, 'old_string': old_string, 'new_string': new_string,
                'replace_all': 'true' if replace_all else 'false',
                'expected_sha256': digest})
        except _HANDLED as error:
            return names['EditResult'](error=str(error))
        return names['EditResult'](path=self.mount + locator,
                                   occurrences=applied.get('occurrences'))

    def delete(self, file_path: str):
        names = self._names
        try:
            locator = self.locator(file_path)
            self._executed('fs.delete', {'path': locator})
        except _HANDLED as error:
            return names['DeleteResult'](error=str(error))
        return names['DeleteResult'](path=self.mount + locator)

    # -- the walk ------------------------------------------------------------ #

    def _walk(self, start: str):
        """Walk a directory tree in the lab, bounded, without following links.

        Returns ``(files, others, unlisted, truncated)``. ``files`` are entries
        the host itself reported as plain files; ``others`` are links, reparse
        points and entries whose kind could not be read; ``unlisted`` are
        directories the host declined to enumerate, which is a different thing
        from an empty directory. All three are separated because a name the host
        declined to look at must not arrive as a name with no matches: a search
        that dropped them silently would report "no match" where it means "not
        looked at".

        The walk is entry- and deadline-bounded because the model can create
        directories: an unbounded recursion over a lab the agent itself grows
        would be a way to spend the host's wall clock by writing directories.
        """
        deadline = time.monotonic() + WALK_BUDGET_SECONDS
        files, others, unlisted, truncated = [], [], [], False
        pending = [start]
        visited = 0
        while pending and not truncated:
            if visited >= MAX_WALK_DIRECTORIES or time.monotonic() > deadline:
                truncated = True
                break
            directory = pending.pop(0)
            visited += 1
            try:
                listing = self._executed('fs.list', {'path': directory})
            except _HANDLED:
                # A refusal to enumerate a directory is a decision about that
                # object, not a failure of the search. It is recorded as a place
                # the walk did not look, and the caller reports it as an
                # incomplete result rather than as a smaller one.
                unlisted.append(directory)
                continue
            for item in listing['entries']:
                child = item['name'] if directory == '.' else directory + '/' + item['name']
                if item['kind'] == 'directory':
                    pending.append(child)
                elif item['kind'] == 'file':
                    files.append(child)
                else:
                    others.append(child)
                if len(files) + len(others) + len(unlisted) >= MAX_WALK_ENTRIES:
                    truncated = True
                    break
        files.sort()
        return files, others, unlisted, truncated

    def glob(self, pattern: str, path: str | None = None):
        """Match file paths under the mount with the SDK's own matcher."""
        names = self._names
        try:
            matches_pattern = names['compile_glob'](pattern)
            start = self.locator(path) if path is not None else '.'
            if start != '.':
                # A starting point that is itself a file is the only candidate,
                # and naming it still has to be authorised before it is reported.
                self._executed('fs.read', {'path': start})
                files, others, unlisted, truncated = (
                    ([start] if matches_pattern(start) else []), [], [], False)
            else:
                files, others, unlisted, truncated = self._walk('.')
        except _HANDLED as error:
            return names['GlobResult'](error=str(error), matches=None)
        found = [names['FileInfo'](path=self.mount + item, is_dir=False)
                 for item in files if matches_pattern(item)]
        found.sort(key=lambda item: item['path'])
        incomplete = bool(others or unlisted)
        reason = 'budget' if truncated else ('unreadable' if incomplete else None)
        return names['GlobResult'](matches=found, truncated=bool(reason),
                                   truncation_reason=reason)

    def grep(self, pattern: str, path: str | None = None, glob: str | None = None, *,
             max_count: int | None = None):
        """Literal search over authorised reads, with refusals reported.

        A file the host refuses to read is counted as a hole in the search, not
        as a file without matches. The two are different claims, and only one of
        them is true here.
        """
        names = self._names
        try:
            if type(pattern) is not str or not pattern:
                raise BackendRefusal('a literal pattern is required')
            include = names['compile_glob'](glob) if glob else None
            start = self.locator(path) if path is not None else '.'
            candidates, unread, walk_truncated = self._candidates(start, include)
        except _HANDLED as error:
            return names['GrepResult'](error=str(error), matches=None)

        files, refused = {}, list(unread)
        for locator in candidates:
            try:
                body = self._executed('fs.read', {'path': locator})['body']
            except _HANDLED:
                refused.append(locator)
                continue
            files[self.mount + locator] = names['create_file_data'](body)
        result = names['grep_matches_from_files'](files, pattern, None, None,
                                                  max_count=max_count)
        if refused or walk_truncated:
            # "No match" and "not searched" must not arrive as the same answer.
            result.truncated = True
        return result

    def _candidates(self, start: str, include):
        """The file locators a search may look at, and what it must not claim.

        Returns ``(candidates, unread, truncated)``. ``unread`` names entries the
        walk saw and did not open -- links and directories the host declined to
        follow or list -- which is what keeps the caller from reporting an
        unsearched name as an absent match.

        A starting point that cannot be listed is answered by trying to read
        exactly it: either it is a file the caller named, or the read is refused
        too and the search reports a hole instead of an empty result. The walk
        reports that case itself -- a refused directory is one it did not look
        at -- so the starting point is listed once, by the walk, rather than
        being probed here and then listed again by the walk.
        """
        files, others, unlisted, truncated = self._walk(start)
        if start in unlisted:
            return [start], [], False
        return ([item for item in files if include is None or include(item)],
                list(others) + list(unlisted), truncated)

    # -- binary in and out --------------------------------------------------- #

    def upload_files(self, files):
        """Refused in this build: binary input is a host import, not a tool.

        The plan's rule is that a business binary enters through
        ``document.read`` or an explicit host import, and an internal artifact
        through F8. An SDK upload that wrote bytes straight into the lab would
        be a third door with no declared source.
        """
        names = self._names
        return [names['FileUploadResponse'](path=path, error='permission_denied')
                for path, _ in files]

    def download_files(self, paths):
        """Refused in this build: the same door, read in the other direction."""
        names = self._names
        return [names['FileDownloadResponse'](path=path, error='permission_denied',
                                              content=None) for path in paths]

    # -- the async surface, on the same route -------------------------------- #

    async def aread(self, file_path, offset=0, limit=2000):
        return self.read(file_path, offset, limit)

    async def als(self, path):
        return self.ls(path)

    async def awrite(self, file_path, content):
        return self.write(file_path, content)

    async def aedit(self, file_path, old_string, new_string, replace_all=False):
        return self.edit(file_path, old_string, new_string, replace_all)

    async def adelete(self, file_path):
        return self.delete(file_path)

    async def aglob(self, pattern, path=None):
        return self.glob(pattern, path)

    async def agrep(self, pattern, path=None, glob=None, *, max_count=None):
        return self.grep(pattern, path, glob, max_count=max_count)

    async def aupload_files(self, files):
        return self.upload_files(files)

    async def adownload_files(self, paths):
        return self.download_files(paths)
