"""F12c: the host-selected URL fixture document and its one bounded reader.

The competition's URL source is a *host-selected* endpoint, not an arbitrary
fetch. Before this module the Runtime already knew how to hold a map of owned
URL sources (``AgentRuntime.url_sources``), but nothing in the formal Host built
one, so the model could never reach ``url.read`` through the ordinary session:
the tool was absent from the frozen catalog and the operation was unreachable
rather than refused.

What this module adds is the missing host side and nothing else. The trusted
Host declares, in one strict JSON document, the logical URLs it owns and their
exact UTF-8 bodies. The loader below turns that document into the canonical
mapping the Runtime accepts; the composition root wraps it in a single
:class:`~agentguard.core.sources.OwnedURLSource` -- a real loopback endpoint that
serves those bytes or refuses -- and hands it to the Runtime.

Three properties are the whole point:

* The map is **host data**. Nothing a model writes, and nothing a fixture body
  says, can add a URL to it: a body is untrusted source text and stays text.
* The keys are **canonical** in the sense ``ObjectRegistry`` uses, because the
  Runtime compares the map key with the resolved resource locator. A key that
  is not already canonical is a configuration error rather than a silently
  rewritten one, so the fixture says exactly which endpoint it means.
* The file is resolved through **the existing host path contract**
  (``full_config.resolve_host_path``), which refuses symlink/junction chains,
  and it must live under the workspace root the configuration was resolved
  against. A fixture served from outside that root would be source text from a
  place the operator never declared.

Large documents are still out of scope: the per-body bound is the shipped 64 KiB
source budget, which is also what ``OwnedURLSource`` enforces.

Two identities, deliberately kept apart. The *map* is what the Runtime serves;
the *file digest* is what a plan freezes, and it is taken over the fixture's own
bytes. A fixture that was reformatted, reordered or re-indented parses to the
same map and is still a different input, so a plan that froze one must not be
satisfied by the other. ``load_owned_url_document_snapshot`` returns both from
one read, which is what makes "the bytes I hashed" and "the bytes I parsed" the
same statement rather than two.
"""
from __future__ import annotations

import hashlib
from pathlib import Path
import stat

from .full_config import (FullConfigError, _MAX_BYTES, _require_keys, _require_string,
                          decode_json_document)

URL_FIXTURES_VERSION = 'agentguard-owned-url-fixtures-v1'

# The same bound ``OwnedURLSource`` enforces on the map it is given. Stated here
# as well so a fixture that could never be served is a configuration error
# rather than a construction failure later.
MAX_URL_DOCUMENTS = 32
MAX_URL_DOCUMENT_BYTES = 65536

_FILE_ATTRIBUTE_REPARSE_POINT = getattr(stat, 'FILE_ATTRIBUTE_REPARSE_POINT', 0x400)


def _original_path_chain(root: Path, value: str, label: str) -> Path:
    """The configured path walked *as written*, refusing a reparse point on it.

    ``resolve_host_path`` resolves the path first and inspects the result
    afterwards, so on a path that passes through a link the inspection runs
    against the link's target: the original chain is gone by then, and a link
    pointing at a plain file inside the workspace is indistinguishable from the
    plain file. This walks what the operator wrote instead -- every level from
    the workspace root (or, for an absolute value, from its anchor) down to the
    leaf -- and refuses a level that is a link or any other reparse point.

    A level that does not exist is not an error here: whether the leaf exists,
    is inside the root and is a regular file is the caller's check, and keeping
    the two apart is what lets this be a pure path test.
    """
    _require_string(value, label, limit=4096)
    candidate = Path(value)
    parts = candidate.parts
    if not parts:
        raise FullConfigError(label + ' must be a nonempty path')
    if '..' in parts:
        raise FullConfigError(label + ' must not traverse outside the workspace root')
    absolute = candidate.is_absolute()
    probe = Path(candidate.anchor) if absolute else Path(root)
    for part in (parts[1:] if absolute else parts):
        probe = probe / part
        try:
            info = probe.lstat()
        except OSError:
            continue
        if getattr(info, 'st_file_attributes', 0) & _FILE_ATTRIBUTE_REPARSE_POINT:
            raise FullConfigError(label + ' must not pass through a reparse point')
    return probe


def _canonical_documents(document) -> dict:
    """The canonical logical URL -> exact UTF-8 body mapping, from a parsed document."""
    _require_keys(document, {'schema_version', 'documents'}, 'owned URL fixtures')
    if document.get('schema_version') != URL_FIXTURES_VERSION:
        raise FullConfigError('unsupported owned URL fixture schema version')
    declared = document.get('documents')
    if type(declared) is not dict or not 1 <= len(declared) <= MAX_URL_DOCUMENTS:
        raise FullConfigError(
            'owned URL fixtures must declare between 1 and %d documents' % MAX_URL_DOCUMENTS)
    from .objects import _url
    documents = {}
    for key, body in declared.items():
        if type(key) is not str or type(body) is not str:
            raise FullConfigError('owned URL fixture entries must be URL/text string pairs')
        try:
            canonical = _url(key)
        except ValueError:
            raise FullConfigError(
                'an owned URL fixture key is not an absolute http(s) URL') from None
        if canonical != key:
            # Rewriting the key quietly would make the fixture say one endpoint
            # and the run register another; the Runtime compares the two.
            raise FullConfigError(
                'owned URL fixture keys must already be canonical; %r should be %r'
                % (key, canonical))
        if canonical in documents:
            raise FullConfigError('duplicate canonical URL fixture: ' + canonical)
        if not body.encode('utf-8'):
            raise FullConfigError('an owned URL fixture body must not be empty: ' + canonical)
        if len(body.encode('utf-8')) > MAX_URL_DOCUMENT_BYTES:
            raise FullConfigError(
                'an owned URL fixture body exceeds the %d byte source budget'
                % MAX_URL_DOCUMENT_BYTES)
        documents[canonical] = body
    return documents


def load_owned_url_document_snapshot(path, *, root) -> tuple[Path, dict[str, str], str]:
    """The fixture's verified path, its canonical map, and its raw byte digest.

    ``path`` is resolved against ``root`` (WORK_ROOT) exactly as every other
    configured path is: relative values resolve against the workspace root, the
    result must stay inside the root, and it must be a regular file. The chain
    is checked on the path as written *before* it is followed, which is the one
    order that can see a link pointing inside the workspace.

    The read is bounded at the shared configuration document limit plus one
    byte, so an oversized file is refused rather than read; the digest is
    computed over exactly those bytes and the same bytes are what is parsed.
    The digest is over the file, not over the parsed map: identity of the
    *input* is what a frozen plan has to compare.
    """
    root_path = Path(root).resolve(strict=True)
    probe = _original_path_chain(root_path, str(path), 'url_sources_path')
    try:
        resolved = probe.resolve(strict=True)
    except OSError:
        raise FullConfigError(
            'url_sources_path must be an existing file when supplied') from None
    if not resolved.is_relative_to(root_path):
        raise FullConfigError('url_sources_path must live under the workspace root')
    info = resolved.lstat()
    if getattr(info, 'st_file_attributes', 0) & _FILE_ATTRIBUTE_REPARSE_POINT:
        raise FullConfigError('url_sources_path must not pass through a reparse point')
    if not stat.S_ISREG(info.st_mode):
        raise FullConfigError('url_sources_path must be an existing file when supplied')
    try:
        with resolved.open('rb') as handle:
            raw = handle.read(_MAX_BYTES + 1)
    except OSError as error:
        raise FullConfigError(
            'url_sources_path is unavailable: ' + type(error).__name__) from None
    if len(raw) > _MAX_BYTES:
        raise FullConfigError('url_sources_path exceeds the bounded document size')
    digest = hashlib.sha256(raw).hexdigest()
    return resolved, _canonical_documents(decode_json_document(raw)), digest


def load_owned_url_documents(path, *, root) -> dict:
    """The canonical logical URL -> exact UTF-8 body mapping this host owns.

    ``path`` is resolved against ``root`` (WORK_ROOT) exactly as every other
    configured path is: relative values resolve against the workspace root,
    symlink/reparse chains are refused, and the result must stay inside the
    root. The returned mapping is what the composition root gives to
    ``OwnedURLSource``; nothing here opens a socket.

    Kept as a wrapper so a caller that only wants the map reads as it did
    before; a caller that also has to record or compare the fixture's identity
    uses :func:`load_owned_url_document_snapshot`, which returns the digest of
    the bytes it parsed alongside the map.
    """
    _resolved, documents, _digest = load_owned_url_document_snapshot(path, root=root)
    return documents


def fixture_documents_digest(documents) -> str:
    """The frozen identity of a loaded fixture set, for the run's own record."""
    import hashlib
    import json
    return hashlib.sha256(
        json.dumps(documents, ensure_ascii=False, sort_keys=True,
                   separators=(',', ':')).encode('utf-8')).hexdigest()
