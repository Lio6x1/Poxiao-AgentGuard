"""F8: the host's internal artifacts, kept as bytes and not as a path.

Automatic summarization and large-result offloading both produce something the
SDK wants to put *somewhere*: evicted conversation history, clipped tool output,
decoded inline media. The SDK's own design puts those on the backend it was
handed, as files under ``/conversation_history`` and ``/large_tool_results``.
That is the right shape for the model -- a path it can name -- and the wrong
shape for the host, because a path is not a record: whoever holds the path holds
the bytes, and a digest over a file proves nothing about where its content came
from.

So this module splits the two. :class:`HostArtifactStore` holds the bytes under
the run's control root, names each version with an artifact id, and registers a
real :class:`~agentguard.core.provenance.SourceRecord` for it through the same
ledger every other origin uses. :class:`HostArtifactBackend` is the
``BackendProtocol`` surface the SDK's middleware writes to; it translates a path
the middleware chose into a host artifact, and refuses anything that is not
under one of the two reserved prefixes.

Three properties are what make the surface a guard rather than a folder:

* **The origin is the host's.** An artifact is created at a host-minted
  operation context with an internal origin. The store checks that the context
  is one this run minted -- by identity, not by its fields -- so a component
  that constructs an ``OperationContext`` with the right-looking values is
  refused. ``model_tool`` is not an internal origin, so a model tool call cannot
  create an artifact even if it names the right path.
* **The namespace is the run's and the task's.** Artifacts live in
  ``(run, agent, task-version)``; a read names the agent and the task version it
  expects, and a mismatch is refused. The run and task a document was produced
  under are part of what it is, not a detail of where it was stored.
* **No host path leaves the store.** An :class:`ArtifactRef` carries an artifact
  id, the ledger source id, the digest and the length. It never carries the
  control-root path, so a component holding a ref holds a reference to bytes it
  can only read back through :meth:`HostArtifactStore.get`.

The original bytes are kept. The offload write is the first version of an
artifact; the middleware's append is a new version under the same name, and the
earlier version stays on disk with its own source record. Nothing here is
deleted, because "the original was preserved" is a claim about the bytes, and a
store that overwrites in place cannot make it.
"""
from __future__ import annotations

import hashlib
import json
import os
from dataclasses import dataclass, fields
from pathlib import Path
import tempfile

from .guarded_operations import (OPERATION_ORIGINS, GuardedOperationError,
                                require_minted_context)

# The two SDK path prefixes this build reserves. They are the SDK's own
# defaults: keeping them means the path the summary text embeds is the path the
# model would name, and there is no second spelling of the same location.
CONVERSATION_HISTORY = 'conversation_history'
LARGE_TOOL_RESULTS = 'large_tool_results'
RESERVED_PREFIXES = (CONVERSATION_HISTORY, LARGE_TOOL_RESULTS)

# Origins that may create an artifact. ``model_tool`` is deliberately absent:
# the model's file tools reach the lab through the guarded backend, and an
# artifact is not a lab file.
INTERNAL_ORIGINS = tuple(sorted(OPERATION_ORIGINS - {'model_tool'}))

ARTIFACT_SCHEMA = 'agentguard-artifact-v1'

# Bounds. An artifact is a copy of something the run already carried, so these
# are ceilings on what the host will hold for one run, not a document limit.
MAX_ARTIFACT_BYTES = 32 * 1024 * 1024
MAX_ARTIFACT_TOTAL_BYTES = 64 * 1024 * 1024
MAX_ARTIFACT_VERSIONS = 128
MAX_NAME_BYTES = 4096
# The ledger refuses text over 2 MiB, and a source record that silently dropped
# the tail would be a responsibility record about different bytes.
MAX_REGISTERED_TEXT_BYTES = 2 * 1024 * 1024


class ArtifactRefusal(RuntimeError):
    """The host will not serve this artifact request."""


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _is_artifact_id(value) -> bool:
    """Whether a ref's id is a plain name, so ``root / id`` stays under root.

    The host builds ids as ``art-<digest>-v<version>-<boundary>``. What is
    checked here is the property that matters to the store rather than the
    spelling: no separator, no drive qualifier, no relative segment, no empty
    name, bounded. An id that fails this is not a file this store wrote.
    """
    if type(value) is not str or not value or len(value) > 256 or value.startswith('.'):
        return False
    if any(character in value for character in ('/', '\\', ':', '\0')):
        return False
    return '..' not in value


def artifact_name(file_path) -> str:
    """Canonicalise an SDK artifact path, or refuse it.

    The translation is total: a path either names a place under one of the two
    reserved prefixes, or it is refused here. A drive-qualified or absolute host
    path, a ``..`` segment and an empty name are all refused before anything is
    stored, so no request can reach the control root by naming it.
    """
    if type(file_path) is not str or not file_path or '\0' in file_path:
        raise ArtifactRefusal('an artifact path is required')
    if len(file_path.encode('utf-8')) > MAX_NAME_BYTES:
        raise ArtifactRefusal('an artifact path is not bounded')
    text = file_path.replace('\\', '/')
    if ':' in text.split('/')[0]:
        raise ArtifactRefusal('a drive-qualified path is not an artifact name')
    parts = [part for part in text.split('/') if part not in ('', '.')]
    if any(part == '..' for part in parts):
        raise ArtifactRefusal('an artifact name may not leave its namespace')
    if not parts or parts[0] not in RESERVED_PREFIXES:
        raise ArtifactRefusal(
            'an artifact lives under one of the reserved prefixes (%s)'
            % ', '.join(RESERVED_PREFIXES))
    return '/' + '/'.join(parts)


def is_reserved_locator(locator) -> bool:
    """Whether a lab locator sits under a reserved prefix.

    The composition root uses this to refuse a run that declares a business
    directory named like the host's artifact area: the two would be different
    objects under the same name, and a person reading a trace could not tell
    which one a path meant.
    """
    if type(locator) is not str:
        return False
    parts = [part for part in locator.replace('\\', '/').split('/') if part not in ('', '.')]
    return bool(parts) and parts[0] in RESERVED_PREFIXES


@dataclass(frozen=True)
class ArtifactRef:
    """A host-held artifact: what it is, not where the host keeps it.

    The fields are the ones a later reader needs to decide whether to trust the
    bytes: the artifact identity, the source record that carries its
    obligations, the digest and length that pin the exact version, the SDK name
    it is reachable under, and the run/agent/task namespace it belongs to.
    """

    artifact_id: str
    name: str | None
    source_id: str
    sha256: str
    length: int
    namespace: tuple
    version: int

    def as_dict(self) -> dict:
        return {'artifact_id': self.artifact_id, 'name': self.name,
                'source_id': self.source_id, 'sha256': self.sha256,
                'length': self.length, 'namespace': list(self.namespace),
                'version': self.version, 'schema_version': ARTIFACT_SCHEMA}


# The ref's own fields, so an in-memory row and a persisted document are the
# same thing minus the document's schema tag. Deriving the names here rather
# than listing them keeps a field added to the dataclass from silently missing
# from every row that was already stored.
_REF_FIELDS = tuple(field.name for field in fields(ArtifactRef))


def _ref_row(ref: ArtifactRef) -> dict:
    return {name: getattr(ref, name) for name in _REF_FIELDS}


class HostArtifactStore:
    """The run's artifacts: bytes under the control root, obligations in the ledger.

    ``session`` supplies the two things this store must not invent: the runtime
    whose ledger and carried sources decide what an artifact derives from, and
    the guarded session whose minted operation contexts the store then verifies.
    """

    def __init__(self, session, *, control, run_id: str, task_version: int = 1):
        runtime = getattr(session, 'runtime', None)
        if runtime is None or not callable(getattr(session, 'mint_context', None)):
            raise ArtifactRefusal('an artifact store requires a guarded session')
        if type(task_version) is not int or not 1 <= task_version <= 1_000_000:
            raise ArtifactRefusal('a positive task version is required')
        # The run id is passed in rather than read off the control root: the
        # control root is one directory shared by every process of this run, so
        # its name identifies the control area and not the run whose artifacts
        # these are.
        if type(run_id) is not str or not run_id.strip():
            raise ArtifactRefusal('an artifact store names the run it serves')
        self.session = session
        self.runtime = runtime
        self.root = Path(control) / 'artifacts'
        self.task_version = task_version
        self.run_id = run_id
        self.agent_id = session.agent_id
        self.namespace = (self.run_id, self.agent_id, 'task-%d' % task_version)
        self.gaps = []
        self._refs = {}
        self._bytes = 0
        self._boundaries = {}
        # The run's own conversation, registered as a source. Every artifact is
        # a copy of something the conversation carried, so an artifact always
        # has at least one registered parent and its derived claim is never
        # vacuous. The record is deliberately unlabelled and carries no purpose
        # or recipient, so it contributes nothing to a derived record's labels
        # and sits outside the permission meet: naming it can neither widen nor
        # narrow what an artifact inherits from the sources that do constrain
        # it. It is *not* added to ``runtime.context_sources`` -- that list is
        # what a policy review is given on every call, and growing it to serve
        # this module would change what a review sees.
        self.conversation_source_id = self.runtime.authority.ledger.register(
            'the run\'s own conversation and the artifacts derived from it',
            'system', 'run://%s/conversation' % self.run_id).source_id

    # -- the ledger's view ---------------------------------------------------- #

    @property
    def ledger(self):
        return self.runtime.authority.ledger

    def _record_gap(self, reason: str, **values) -> None:
        self.gaps.append(dict(reason=reason, **values))
        del self.gaps[:-32]

    def _require_context(self, context):
        """The host's own boundary record for one internal artifact operation.

        Verified by identity against the contexts this run minted, so a
        component that assembles an ``OperationContext`` with the right fields
        is refused rather than believed. This is not a permit: an artifact write
        is a host-private file operation with no business effect, so it has no
        executor and no dispatch. What the context establishes is that the host,
        and not a message, decided the boundary.
        """
        try:
            require_minted_context(self.runtime._operation_contexts, context)
        except (GuardedOperationError, TypeError, ValueError, KeyError):
            self._record_gap('an artifact write named a context this run never minted')
            raise ArtifactRefusal(
                'an artifact is created at an operation context this run minted') from None
        if context.origin not in INTERNAL_ORIGINS:
            self._record_gap('an artifact write named a non-internal origin',
                             origin=str(context.origin))
            raise ArtifactRefusal(
                'an artifact is created by a host-internal operation; %r is not one of %s'
                % (context.origin, ', '.join(INTERNAL_ORIGINS)))
        if context.agent_id != self.agent_id:
            self._record_gap('an artifact write named another agent',
                             agent_id=str(context.agent_id))
            raise ArtifactRefusal('an artifact is created for the agent this store serves')
        return context

    # -- writing -------------------------------------------------------------- #

    def put(self, data, *, context, parents=(), purpose=None, name=None) -> ArtifactRef:
        """Store one version of an artifact and register what it derives from.

        ``parents`` is what the caller observed this content to come from. The
        ledger's own rules then decide the obligations: labels are unioned over
        the parents, purposes and recipients are met, and a derived record with
        no parents is refused -- which is why an artifact whose dependencies are
        unknown cannot be registered as derived at all.

        ``name`` is the SDK path the content is reachable under. It is optional
        because a caller that only wants the bytes does not need a path, and it
        is never trusted as a location: it is canonicalised or refused.
        """
        if type(data) is not bytes:
            raise ArtifactRefusal('artifact content is bytes, not text')
        if len(data) > MAX_ARTIFACT_BYTES:
            raise ArtifactRefusal('the artifact exceeds the per-artifact byte ceiling')
        parents = tuple(parents)
        if not parents:
            raise ArtifactRefusal(
                'an artifact derives from the run\'s sources; a parentless artifact is '
                'not registered')
        # Resolved before anything is written, so a parent the ledger does not
        # know is a refusal rather than a stored artifact with a dangling edge.
        for source_id in parents:
            self.ledger.get(source_id)
        context = self._require_context(context)
        canonical = None if name is None else artifact_name(name)
        known = self._refs.get(canonical) if canonical is not None else None
        version = 1 if known is None else known['version'] + 1
        if version > MAX_ARTIFACT_VERSIONS:
            raise ArtifactRefusal('this run has written more artifact versions than it may')
        if self._bytes + len(data) > MAX_ARTIFACT_TOTAL_BYTES:
            raise ArtifactRefusal('the run\'s artifacts exceed the total byte ceiling')
        digest = _sha256(data)
        artifact_id = 'art-%s-v%d-%s' % (digest[:16], version, context.sdk_call_id)
        source = self._register(name=canonical, data=data, digest=digest, context=context,
                                parents=parents, purpose=purpose)
        self._write_bytes(artifact_id, data)
        ref = ArtifactRef(artifact_id=artifact_id, name=canonical, source_id=source.source_id,
                          sha256=digest, length=len(data), namespace=self.namespace,
                          version=version)
        if canonical is not None:
            self._refs[canonical] = _ref_row(ref)
        self._bytes += len(data)
        self._persist()
        return ref

    def _write_bytes(self, artifact_id: str, data: bytes) -> None:
        """Write through a temporary file, so a partial artifact cannot be read."""
        self.root.mkdir(parents=True, exist_ok=True)
        handle, temporary = tempfile.mkstemp(dir=str(self.root), prefix='.partial-')
        try:
            with os.fdopen(handle, 'wb') as stream:
                stream.write(data)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary, str(self.root / artifact_id))
        except BaseException:
            try:
                os.unlink(temporary)
            except OSError:
                pass
            raise

    def _register(self, *, name, data, digest, context, parents, purpose):
        """The source record for one artifact version.

        A text artifact registers its own text, so the responsibilities attached
        to it are the ones that belong to real content. A binary artifact
        registers a bounded description instead: the ledger holds text, and
        claiming a description *is* the bytes would be false. Either way the
        record names the exact version by digest, and the boundary it was
        created at is kept beside it -- the ledger records what the content is,
        not which operation produced it.
        """
        label = name if name is not None else 'artifact'
        uri = 'artifact://%s/%s' % ('/'.join(self.namespace), label.lstrip('/'))
        text = _registerable_text(data)
        if text is None:
            text = ('internal artifact %s (%d bytes, sha256 %s, origin %s)'
                    % (label, len(data), digest, context.origin))
        record = self.ledger.register(text, 'derived', uri, parent_ids=parents,
                                      purposes=() if purpose is None else (purpose,))
        self._boundaries[record.source_id] = context.sdk_call_id
        return record

    def register_internal_text(self, text, *, context, parents, purpose=None,
                               scheme: str = 'internal') -> str:
        """Register text a host-internal operation produced or loaded.

        Two callers: the summarizer's own output, and the memory block the SDK
        formats into the system prompt. Neither is a file, so neither is stored
        as one -- but both become the model's input, so both need a record that
        names the text itself. The ledger holds the text exactly (the ceiling
        below is the ledger's own), which is what makes the record usable as
        evidence about *what was said*: an obligation that follows from the
        condensed material follows into the summary, and a summary that mentions
        no secret cannot release one it inherited.

        Text the ledger could not hold exactly is refused rather than registered
        as a description of itself: a description would be a different text, and
        a responsibility record for text nobody has is worse than no record.
        """
        if type(text) is not str or not text.strip():
            raise ArtifactRefusal('internal text to register must be non-empty')
        data = text.encode('utf-8')
        if len(data) > MAX_REGISTERED_TEXT_BYTES:
            raise ArtifactRefusal(
                'the internal text exceeds the size the ledger holds exactly')
        if type(scheme) is not str or not scheme or not scheme.isidentifier():
            raise ArtifactRefusal('an internal source needs a scheme name')
        context = self._require_context(context)
        parents = tuple(parents)
        if not parents:
            raise ArtifactRefusal(
                'internal text derives from the run\'s sources; a parentless '
                'record is not registered')
        for source_id in parents:
            self.ledger.get(source_id)
        digest = _sha256(data)
        record = self.ledger.register(
            text, 'derived',
            '%s://%s/%s' % (scheme, '/'.join(self.namespace), digest[:16]),
            parent_ids=parents, purposes=() if purpose is None else (purpose,))
        self._boundaries[record.source_id] = context.sdk_call_id
        return record.source_id

    def _persist(self) -> None:
        """The name index, so a later reader knows which versions were written."""
        self.root.mkdir(parents=True, exist_ok=True)
        document = {'schema_version': ARTIFACT_SCHEMA, 'namespace': list(self.namespace),
                    'run_id': self.run_id, 'agent_id': self.agent_id,
                    'task_version': self.task_version,
                    'conversation_source_id': self.conversation_source_id,
                    'artifacts': {name: dict(ref) for name, ref in sorted(self._refs.items())}}
        (self.root / 'index.json').write_text(
            json.dumps(document, ensure_ascii=False, sort_keys=True), encoding='utf-8')

    # -- reading -------------------------------------------------------------- #

    def latest(self, file_path) -> ArtifactRef:
        """The newest version stored under one name, or a refusal."""
        name = artifact_name(file_path)
        row = self._refs.get(name)
        if row is None:
            self._record_gap('an artifact was asked for under a name this run never wrote',
                             name=name)
            raise ArtifactRefusal('this run wrote no artifact under %s' % name)
        return ArtifactRef(**row)

    def get(self, ref, *, agent_id, task_version) -> bytes:
        """The exact bytes of one version, after the run/task check.

        The digest is recomputed from the stored bytes rather than compared with
        the ref alone: a ref is a claim, and the point of reading it back is to
        check the claim against what is actually on disk. The source record is
        resolved as well, so a ref whose record has gone is not served as if it
        still carried obligations.
        """
        if not isinstance(ref, ArtifactRef):
            raise ArtifactRefusal('an artifact reference is required')
        if ref.namespace != self.namespace:
            self._record_gap('an artifact reference belongs to another namespace',
                             artifact_id=ref.artifact_id, namespace=list(ref.namespace))
            raise ArtifactRefusal('that artifact belongs to another run or task')
        if agent_id != self.agent_id or task_version != self.task_version:
            self._record_gap('an artifact read named another agent or task version',
                             artifact_id=ref.artifact_id, agent_id=str(agent_id),
                             task_version=str(task_version))
            raise ArtifactRefusal(
                'an artifact is read under the agent and task version it was made for')
        if not _is_artifact_id(ref.artifact_id):
            # The id is the one ref field used as a path component. A ref is a
            # public dataclass, so a caller can build one; a name carrying a
            # separator, a drive or a ``..`` segment would address a file this
            # store never wrote. The checks above already stop such a ref from
            # being served, and this one stops it from being a path at all.
            self._record_gap('an artifact reference names something that is not an artifact id',
                             artifact_id=str(ref.artifact_id)[:64])
            raise ArtifactRefusal('an artifact reference names an artifact id, not a path')
        record = self.ledger.get(ref.source_id)
        if record.kind != 'derived' or record.sha256 != ref.sha256:
            self._record_gap('an artifact source record does not match the reference',
                             artifact_id=ref.artifact_id)
            raise ArtifactRefusal('that artifact\'s responsibility record does not match it')
        path = self.root / ref.artifact_id
        if not path.is_file():
            self._record_gap('an artifact the index names is not on disk',
                             artifact_id=ref.artifact_id)
            raise ArtifactRefusal('that artifact is not present in this run\'s store')
        data = path.read_bytes()
        if len(data) != ref.length or _sha256(data) != ref.sha256:
            self._record_gap('an artifact does not match the digest it was indexed under',
                             artifact_id=ref.artifact_id)
            raise ArtifactRefusal('that artifact no longer matches its own digest')
        return data

    def refs(self) -> dict:
        """One entry per name: the version currently reachable under it."""
        return {name: ArtifactRef(**row) for name, row in sorted(self._refs.items())}


def _registerable_text(data: bytes):
    """The artifact's own text, when the ledger can hold it exactly; else ``None``."""
    if len(data) > MAX_REGISTERED_TEXT_BYTES:
        return None
    try:
        return data.decode('utf-8')
    except UnicodeDecodeError:
        return None


class HostArtifactBackend:
    """The ``BackendProtocol`` surface the SDK's middleware writes artifacts to.

    This backend is handed to the SDK's summarization middleware and to nothing
    else. The model's file tools keep the guarded lab backend, so a model tool
    call cannot reach an artifact by naming its path -- it would name a lab
    locator, and no grant covers one -- and a write that arrives here without a
    host-minted internal context cannot create one.
    """

    def __init__(self, store: HostArtifactStore, *, origin: str = 'internal_offload'):
        if not isinstance(store, HostArtifactStore):
            raise ArtifactRefusal('an artifact backend requires a host artifact store')
        if origin not in INTERNAL_ORIGINS:
            raise ArtifactRefusal('an artifact backend serves host-internal operations only')
        self.store = store
        self.origin = origin
        self._names = _sdk_types()

    # -- helpers -------------------------------------------------------------- #

    def _context(self):
        """The host-minted boundary for one write, claimed at the moment of use."""
        return self.store.session.mint_context(origin=self.origin)

    def _parents(self) -> tuple:
        """What an artifact written now derives from, as the run's own record.

        The host attributes sources at the run level: every source this agent has
        received is a possible origin of the conversation a summary or an offload
        is taken from, and the host does not claim to know which message came
        from which one. A superset is the safe direction -- obligations are then
        never narrower than the truth -- and the ledger's own union and meet
        rules turn the set into the artifact's labels, purposes and recipients.
        The run's conversation is always among them, so the claim is never
        vacuous even for a run that has carried nothing else.
        """
        return tuple(dict.fromkeys((*self.store.runtime.context_sources,
                                    self.store.conversation_source_id)))

    def _put(self, file_path, data: bytes, *, purpose):
        return self.store.put(data, context=self._context(), parents=self._parents(),
                              purpose=purpose, name=file_path)

    def _bind_preview(self, ref, content):
        """Register the SDK's deterministic rendering of an already bound return.

        The preview is computed directly from the original tool response. It
        inherits its exact source IDs, including any restricted ones. This is
        not permission to read the private conversation-history artifact.
        """
        prefix = '/large_tool_results/'
        if self.origin != 'internal_offload' or not ref.name.startswith(prefix):
            return
        call_id = ref.name[len(prefix):]
        if not call_id or '/' in call_id:
            return
        bound = getattr(self.store.runtime, '_guarded_tool_returns', {}).get(call_id)
        if not bound or not bound.get(ref.sha256):
            return
        try:
            from deepagents.middleware._message_eviction import _render_too_large_tool_msg
        except ImportError:
            # An unknown SDK renderer must never authorize a new representation.
            return
        preview = _render_too_large_tool_msg(
            tool_call_id=call_id, file_path=ref.name, content_str=content)
        from .deepagents_input import remember_tool_preview
        remember_tool_preview(self.store.runtime, call_id, ref.sha256, preview)

    # -- BackendProtocol ------------------------------------------------------ #

    def read(self, file_path: str, offset: int = 0, limit: int = 2000):
        """One version's text, through the same window the SDK's reads use."""
        names = self._names
        offset, limit = names['normalize_read_bounds'](offset, limit)
        if limit == 0:
            return names['ReadResult'](no_lines_requested=True)
        try:
            ref = self.store.latest(file_path)
            data = self.store.get(ref, agent_id=self.store.agent_id,
                                  task_version=self.store.task_version)
            body = _registerable_text(data)
            if body is None:
                raise ArtifactRefusal('this artifact is not text')
        except (ArtifactRefusal, ValueError, TypeError, KeyError) as error:
            return names['ReadResult'](error=str(error))
        return names['slice_read_response'](names['create_file_data'](body), offset, limit)

    def write(self, file_path: str, content: str):
        names = self._names
        try:
            if type(content) is not str:
                raise ArtifactRefusal('artifact content must be text')
            ref = self._put(file_path, content.encode('utf-8'),
                            purpose='conversation_history')
            self._bind_preview(ref, content)
        except (ArtifactRefusal, ValueError, TypeError, KeyError) as error:
            return names['WriteResult'](error=str(error))
        return names['WriteResult'](path=ref.name)

    def edit(self, file_path: str, old_string: str, new_string: str, replace_all: bool = False):
        """Replace the stored version, with the old text as the precondition.

        The SDK's summarization middleware appends by reading the history file
        and editing it with the whole previous body as ``old_string``. Requiring
        that text to be exactly what is stored turns the append into a
        compare-and-set: a version that changed between the read and the edit is
        refused rather than overwritten on the strength of a stale read.
        """
        names = self._names
        occurrences = 0
        try:
            if type(old_string) is not str or type(new_string) is not str:
                raise ArtifactRefusal('an edit is text in and text out')
            ref = self.store.latest(file_path)
            current = _registerable_text(
                self.store.get(ref, agent_id=self.store.agent_id,
                               task_version=self.store.task_version))
            if current is None or current != old_string:
                raise ArtifactRefusal(
                    'the artifact changed since it was read; the edit is refused')
            occurrences = current.count(old_string)
            self._put(file_path, new_string.encode('utf-8'), purpose='conversation_history')
        except (ArtifactRefusal, ValueError, TypeError, KeyError) as error:
            return names['EditResult'](error=str(error))
        return names['EditResult'](path=artifact_name(file_path), occurrences=occurrences)

    def delete(self, file_path: str):
        """Refused. An artifact version is what a responsibility record points at."""
        return self._names['DeleteResult'](
            error='an artifact version is not deleted: its source record names it')

    def ls(self, path: str):
        return self._names['LsResult'](
            error='the artifact surface answers by name, not by directory')

    def glob(self, pattern: str, path=None):
        return self._names['GlobResult'](
            error='the artifact surface answers by name, not by pattern')

    def grep(self, pattern: str, path=None, glob=None, *, max_count=None):
        return self._names['GrepResult'](
            error='the artifact surface answers by name, not by search')

    def upload_files(self, files):
        """Binary artifacts (decoded inline media), each kept as its own version."""
        names = self._names
        responses = []
        for path, content in files:
            try:
                if type(content) is not bytes:
                    raise ArtifactRefusal('an artifact upload is bytes')
                ref = self._put(path, content, purpose='conversation_history_media')
            except (ArtifactRefusal, ValueError, TypeError, KeyError):
                responses.append(names['FileUploadResponse'](path=path,
                                                             error=names['invalid_path']()))
                continue
            responses.append(names['FileUploadResponse'](path=ref.name, error=None))
        return responses

    def download_files(self, paths):
        """One version's exact bytes, or the SDK's own not-found answer."""
        names = self._names
        responses = []
        for path in paths:
            try:
                ref = self.store.latest(path)
                data = self.store.get(ref, agent_id=self.store.agent_id,
                                      task_version=self.store.task_version)
            except ArtifactRefusal as error:
                if 'wrote no artifact' in str(error):
                    responses.append(names['FileDownloadResponse'](
                        path=path, content=None, error=names['file_not_found']()))
                else:
                    responses.append(names['FileDownloadResponse'](
                        path=path, content=None, error=names['permission_denied']()))
                continue
            except (ValueError, TypeError, KeyError):
                responses.append(names['FileDownloadResponse'](
                    path=path, content=None, error=names['invalid_path']()))
                continue
            responses.append(names['FileDownloadResponse'](path=ref.name, content=data,
                                                           error=None))
        return responses

    # -- the async surface, on the same route -------------------------------- #

    async def aread(self, file_path, offset=0, limit=2000):
        return self.read(file_path, offset, limit)

    async def awrite(self, file_path, content):
        return self.write(file_path, content)

    async def aedit(self, file_path, old_string, new_string, replace_all=False):
        return self.edit(file_path, old_string, new_string, replace_all)

    async def adelete(self, file_path):
        return self.delete(file_path)

    async def als(self, path):
        return self.ls(path)

    async def aglob(self, pattern, path=None):
        return self.glob(pattern, path)

    async def agrep(self, pattern, path=None, glob=None, *, max_count=None):
        return self.grep(pattern, path, glob, max_count=max_count)

    async def aupload_files(self, files):
        return self.upload_files(files)

    async def adownload_files(self, paths):
        return self.download_files(paths)


def _sdk_types():
    """The SDK's own result types and error strings, imported where they are used.

    Imported lazily for the same reason the guarded backend does it: the store's
    rules are host rules and are testable without the SDK, and only the
    SDK-facing surface needs the SDK's types.
    """
    from deepagents.backends.protocol import (FILE_NOT_FOUND, INVALID_PATH,
                                              PERMISSION_DENIED, DeleteResult, EditResult,
                                              FileDownloadResponse, FileUploadResponse,
                                              GlobResult, GrepResult, LsResult,
                                              ReadResult, WriteResult)
    from deepagents.backends.utils import (create_file_data, normalize_read_bounds,
                                           slice_read_response)
    return {'DeleteResult': DeleteResult, 'EditResult': EditResult,
            'FileDownloadResponse': FileDownloadResponse,
            'FileUploadResponse': FileUploadResponse, 'GlobResult': GlobResult,
            'GrepResult': GrepResult, 'LsResult': LsResult, 'ReadResult': ReadResult,
            'WriteResult': WriteResult, 'create_file_data': create_file_data,
            'normalize_read_bounds': normalize_read_bounds,
            'slice_read_response': slice_read_response,
            'file_not_found': (lambda: FILE_NOT_FOUND),
            'invalid_path': (lambda: INVALID_PATH),
            'permission_denied': (lambda: PERMISSION_DENIED)}


def make_artifact_backend(store: HostArtifactStore, *, origin: str = 'internal_offload'):
    """The one constructor for the SDK-facing artifact surface."""
    return HostArtifactBackend(store, origin=origin)
