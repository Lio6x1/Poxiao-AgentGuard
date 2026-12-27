"""Actual identities in a host-owned temporary lab, with trusted metadata.

No locator can grant permission. File resolution never reads outside its root;
host-registered artifacts name prepared contracts without resolving file paths.
Execution must still bind/recheck identity and enforce OS-level permissions.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
from itertools import chain
import json
import os
from pathlib import Path
import re
import threading
from urllib.parse import urlsplit, urlunsplit
import uuid


_SENSITIVITY = {'public': 0, 'confidential': 1, 'credential': 2}

# The bindings snapshot is a data format, not a capability. It crosses a process
# boundary as JSON and is fully revalidated before any of it is adopted.
BINDINGS_VERSION = 'agentguard-object-bindings-v1'
_MAX_BINDINGS = 4096
_BINDING_KINDS = frozenset({'inode', 'pending', 'network', 'artifact'})
_METADATA_FIELDS = frozenset({'owner', 'protected', 'sensitivity'})

# Formats whose binary bytes this host already parses through the restricted
# DocumentParser worker. The binding is a *projection* registered by the host
# after it parsed the exact bytes -- not a second parser and not a new format.
_DOCUMENT_FORMATS = frozenset({'docx', 'pdf'})
_MAX_DOCUMENT_TEXT = 65536
_MAX_DOCUMENT_BINARY = 2 * 1024 * 1024


def _artifact_token(locator):
    if (type(locator) is not str or re.fullmatch(
            r'office_outputs/output-[0-9a-f]{24}\.(docx|pdf|xlsx|png|md|txt|csv|json)',locator) is None):
        raise ValueError('host-allocated opaque artifact token required')
    return locator


def _artifact_key(locator,identity):
    _artifact_token(locator)
    if type(identity) is not str or re.fullmatch('[0-9a-f]{64}',identity) is None:
        raise ValueError('exact prepared artifact identity required')
    return ('artifact',locator,identity)


def bindings_digest(path) -> str:
    """The digest of a bindings snapshot file, as the bytes on disk are.

    F9 records this beside the run state: a resumed process adopts the object
    identities the first process minted, and the identity of *those identities*
    is the file itself. A run directory whose snapshot changed between the two
    processes would otherwise be adopted silently, and every grant and request
    that names an object id would be read against bindings nobody vouched for.
    """
    payload = Path(path).read_bytes()
    document = json.loads(payload.decode('utf-8'))
    if type(document) is not dict or document.get('version') != BINDINGS_VERSION:
        raise ValueError('a bindings snapshot of this version is required')
    return hashlib.sha256(payload).hexdigest()


@dataclass(frozen=True)
class ResourceRecord:
    resource_id: str
    kind: str
    locator: str
    identity: str
    owner: str
    protected: bool
    sensitivity: str
    recipient_id: str
    trusted: bool


def _observed_name(key):
    """A name for an object this registry has not been asked to identify.

    It is derived from the object's own key so that two observations of one
    object agree, and it is deliberately not of the ``obj-`` form a minted id
    has: nothing that matches a contract can be built from it.
    """
    payload = json.dumps(_binding_key(key), sort_keys=True).encode()
    return 'observed-' + hashlib.sha256(payload).hexdigest()[:32]


def _binding_key(key):
    """Serialise an internal object key as a bounded structured array.

    JSON has no tuples. The alternatives are a repr parsed back on the far side
    — which puts a parser on the trust boundary for no gain — or a delimiter
    join, which needs escaping rules. A typed array is read by validation
    instead, so a malformed snapshot is refused rather than interpreted.
    """
    if type(key) is not tuple or key[0] not in _BINDING_KINDS:
        raise ValueError('unsupported object key shape')
    if key[0] == 'inode':
        if len(key) != 3 or any(type(part) is not int for part in key[1:]):
            raise ValueError('unsupported inode key shape')
        return [key[0], key[1], key[2]]
    if key[0] == 'artifact':
        if len(key)!=3:raise ValueError('unsupported artifact key shape')
        return list(_artifact_key(key[1],key[2]))
    if len(key) != 2 or type(key[1]) is not str or not key[1] or len(key[1]) > 4096:
        raise ValueError('unsupported locator key shape')
    return [key[0], key[1]]


def _restore_binding_key(parts):
    if type(parts) is not list or not parts or parts[0] not in _BINDING_KINDS:
        raise ValueError('invalid object key in bindings snapshot')
    if parts[0] == 'artifact':
        if len(parts)!=3:raise ValueError('invalid artifact key in bindings snapshot')
        return _artifact_key(parts[1],parts[2])
    if parts[0] == 'inode':
        if len(parts) != 3 or any(type(part) is not int for part in parts[1:]):
            raise ValueError('invalid inode key in bindings snapshot')
    elif (len(parts) != 2 or type(parts[1]) is not str or not parts[1]
          or len(parts[1]) > 4096):
        raise ValueError('invalid locator key in bindings snapshot')
    return tuple(parts)


def _restore_metadata(value):
    if (type(value) is not dict or frozenset(value) != _METADATA_FIELDS
            or type(value['owner']) is not str or not value['owner']
            or type(value['protected']) is not bool
            or type(value['sensitivity']) is not str
            or value['sensitivity'] not in _SENSITIVITY):
        raise ValueError('invalid object metadata in bindings snapshot')
    return dict(value)


def _bounded_rows(value, *, label):
    if type(value) is not list or len(value) > _MAX_BINDINGS:
        raise ValueError('bindings snapshot %s section is missing or unbounded' % label)
    return value


def _url(locator):
    if type(locator) is not str or len(locator) > 4096 or any(c.isspace() or ord(c) < 32 for c in locator):
        raise ValueError('invalid endpoint locator')
    try:
        parsed = urlsplit(locator)
        port = parsed.port
        host = parsed.hostname
    except (ValueError, TypeError) as error:
        raise ValueError('invalid endpoint address') from error
    if (parsed.scheme not in {'http', 'https'} or not host or parsed.username is not None
            or parsed.password is not None or parsed.fragment):
        raise ValueError('unsupported or ambiguous endpoint')
    host = host.rstrip('.').encode('idna').decode('ascii').lower()
    authority = f'[{host}]' if ':' in host else host
    if port is not None and port != (443 if parsed.scheme == 'https' else 80):
        if not 1 <= port <= 65535:
            raise ValueError('invalid endpoint port')
        authority += ':' + str(port)
    return urlunsplit((parsed.scheme, authority, parsed.path or '/', parsed.query, ''))


def _directory_digest(digest, recipient_id, trusted):
    return hashlib.sha256(json.dumps([digest, {'recipient_id': recipient_id, 'trusted': trusted}],
                                    sort_keys=True).encode()).hexdigest()


class ObjectRegistry:
    def __init__(self, root, *, owner='session-owner', file_digest_reader=None):
        self.root = Path(root).resolve(strict=True)
        if not self.root.is_dir() or type(owner) is not str or not owner:
            raise ValueError('host-owned lab directory and owner required')
        self.owner = owner
        if file_digest_reader is not None and not callable(file_digest_reader):
            raise ValueError('A trusted host file digest reader is required.')
        # Explicit host selection only; this callable is never serialized in a
        # binding snapshot. A process without it retains the ordinary lab cap.
        self._file_digest_reader = file_digest_reader
        self._lock = threading.RLock()
        self._paths = {}  # trusted actual path -> metadata
        self._inode_metadata = {}
        self._aliases = {}
        self._ids = {}
        self._endpoints = {}
        self._directory_views = {}
        self._directory_factories = {}
        self._carried_views = set()
        self._directory_recipients = {}
        self._protected_baseline = {}
        # Host-only parsed projections of binary documents, keyed by the exact
        # actual path the host parsed. This map is deliberately not exported in
        # the bindings snapshot: it is this process's parse of specific bytes,
        # and a resumed process that has not parsed them itself must refuse the
        # read clearly rather than adopt a text nobody in that process produced.
        self._document_bindings = {}
        # Live host declarations only. Snapshots carry IDs, never this process's
        # authority to use an artifact or a filesystem root for its bytes.
        self._artifacts = {}

    def register_artifact(self,locator,*,identity,owner,protected=False,sensitivity='public'):
        key=_artifact_key(locator,identity)
        if (type(owner) is not str or not owner or type(protected) is not bool
                or type(sensitivity) is not str or sensitivity not in _SENSITIVITY):
            raise ValueError('invalid trusted artifact metadata')
        with self._lock:
            self._artifacts[locator]=dict(identity=identity,owner=owner,
                protected=protected,sensitivity=sensitivity)
            self._ids.setdefault(key,'obj-'+uuid.uuid4().hex)
            return self.resolve('artifact',locator)

    def register_directory_view(self, locator, identity_reader, *, recipient_id=None, trusted=True,
                                factory_id=None, carried=True):
        """Host-only bounded content identity for a mutable exported directory.

        A repository's inode alone cannot bind the commit/ref state shown to a
        human. The trusted adapter supplies that state; model claims never do.

        ``factory_id`` names the host code that can build this reader again in
        another process. A closure cannot be serialised, so a view that is meant
        to survive a process boundary has to be rebuildable by name.

        ``carried`` says whether this reader is part of what a later process
        inherits. A snapshot records what the next process has to reproduce, so
        only a view whose state is supposed to be the same can be carried. A view
        whose state is authenticated by the object itself -- a sealed store,
        which every process rebuilds from its own anchor and checks against its
        own rows -- is registered ``carried=False``: it is this process's reader,
        it is left out of the snapshot, and the next process registers its own.
        Carrying such a view would be worse than useless, because the digest it
        exported at the start of a run is the state *before* the run wrote.
        """
        with self._lock:
            path = self._path(locator)
            if not path.is_dir() or not callable(identity_reader):
                raise ValueError('actual directory and trusted view reader required')
            if (recipient_id is not None and (type(recipient_id) is not str or not recipient_id
                                              or len(recipient_id) > 4096) or type(trusted) is not bool):
                raise ValueError('host export recipient and trust required')
            if type(carried) is not bool:
                raise ValueError('directory view carriage must be declared')
            if factory_id is not None and (type(factory_id) is not str or not factory_id
                                           or len(factory_id) > 256):
                raise ValueError('directory view factory id must be a bounded name')
            if factory_id is not None and not carried:
                raise ValueError('a view that is not carried has no rebuilder to name')
            key = self._key(path)
            self._directory_views[key] = identity_reader
            if factory_id is None:
                self._directory_factories.pop(key, None)
            else:
                self._directory_factories[key] = factory_id
            if carried:
                self._carried_views.add(key)
            else:
                self._carried_views.discard(key)
            if recipient_id is not None:
                self._directory_recipients[key] = (recipient_id, trusted)
            else:
                self._directory_recipients.pop(key, None)

    def _path(self, locator):
        if type(locator) is not str or not locator or '\0' in locator:
            raise ValueError('invalid file locator')
        alias_locator = locator.replace('\\', '/') if os.name == 'nt' else locator
        for prefix in sorted(self._aliases, key=len, reverse=True):
            if alias_locator == prefix or alias_locator.startswith(prefix + '/'):
                locator = str(self._aliases[prefix] / alias_locator[len(prefix):].lstrip('/'))
                break
        path = Path(locator)
        if not path.is_absolute():
            path = self.root / path
        # Reject lexically external absolute paths before following links/stat.
        lexical = Path(os.path.abspath(path))
        if not lexical.is_relative_to(self.root):
            raise ValueError('file locator is outside the owned lab')
        try:
            actual = lexical.resolve()
        except (OSError, RuntimeError) as error:
            raise ValueError('file identity cannot be resolved') from error
        if not actual.is_relative_to(self.root):
            raise ValueError('link resolves outside the owned lab')
        return actual

    def _key(self, path):
        try:
            stat = path.stat()
        except FileNotFoundError:
            return ('pending', os.path.normcase(str(path)))
        return ('inode', stat.st_dev, stat.st_ino)

    def consume_creation_receipt(self, reviewed, observation, *, written_sha256,
                                 request_id):
        """Carry a reviewed pending identity onto the object this host created.

        A host that authorises writing a file which does not exist yet can only
        name its target by the pending identity of the name. When the write
        happens the capability already granted has to keep applying: the
        alternative is to reissue the contract once the object exists with its
        new id, and ``update_contract`` resets every grant's use counter, so an
        exhausted budget would be refunded by the act of creating the file.

        Handing the identity over is therefore a host act with its own evidence,
        and this method is the only place it happens. ``reviewed`` is the record
        the request was decided against, ``observation`` is the independent
        readback the host performed after the effect, and ``written_sha256`` is
        the digest of the bytes the host's own executor wrote. The identity moves
        only when all of them agree:

        * the reviewed record really is this name's *pending* identity, and is
          still the id this registry holds for that name;
        * the name now resolves to an inode, and that inode is the one the
          independent observation reported;
        * the observed bytes are the bytes this host wrote, so a file something
          else put there -- or replaced afterwards -- cannot be adopted;
        * nothing has been identified at that inode yet, so an object under the
          name that this host never created, a replacement under the same name
          and an inode number reused after a delete all fail here.

        A name that fails these tests keeps its pending identity rather than
        being guessed at: an object whose creation is not settled is not the
        object the grant was written against. The pending entry is consumed at
        most once, so a later object under the same name is a different object.

        Returns the carried resource id, or ``None`` when no handover is
        justified.
        """
        if (type(written_sha256) is not str or len(written_sha256) != 64
                or any(char not in '0123456789abcdef' for char in written_sha256)):
            return None
        with self._lock:
            if (not isinstance(reviewed, ResourceRecord) or reviewed.kind != 'file'
                    or type(request_id) is not str or not request_id):
                raise ValueError('a reviewed file record and its request are required')
            path = self._path(reviewed.locator)
            pending = ('pending', os.path.normcase(str(path)))
            if self._ids.get(pending) != reviewed.resource_id:
                return None
            key = self._key(path)
            if key[0] != 'inode' or key in self._ids:
                return None
            if (type(observation) is not dict
                    or observation.get('sha256') != written_sha256
                    or list(observation.get('inode') or ()) != list(key[1:])):
                return None
            self._ids.pop(pending)
            self._ids[key] = reviewed.resource_id
            return reviewed.resource_id

    def _directory_view_digest(self, key):
        digest = self._directory_views[key]()
        if (type(digest) is not str or len(digest) != 64
                or any(char not in '0123456789abcdef' for char in digest)):
            raise ValueError('trusted directory view did not return a bounded digest')
        return digest

    def _path_metadata(self, path):
        matches = [(scope, props) for scope, props in self._paths.items()
                   if path == scope or path.is_relative_to(scope)]
        metadata = {'owner': self.owner, 'protected': False, 'sensitivity': 'public'}
        if matches:
            _, metadata = max(matches, key=lambda entry: len(entry[0].parts))
            metadata = dict(metadata)
            metadata['protected'] = any(props['protected'] for _, props in matches)
            metadata['sensitivity'] = max((props['sensitivity'] for _, props in matches),
                                          key=_SENSITIVITY.__getitem__)
        return metadata, bool(matches)

    def _refresh_index(self, *, owner_update_scope=None):
        # Index all explicit metadata, including public ownership. Compute the
        # most specific owner per actual pathname before merging hardlinks;
        # inherited parent ownership must not conflict with its own child.
        visited = 0
        current, paths_seen, owner_update_keys = {}, set(), set()
        for scope in self._paths:
            paths = chain((scope,), scope.rglob('*') if scope.is_dir() else ())
            for path in paths:
                visited += 1
                if visited > 4096:
                    raise ValueError('actual object index exceeds bounded lab size')
                actual = self._path(str(path))
                if actual in paths_seen or not actual.exists():
                    continue
                paths_seen.add(actual)
                key = self._key(actual)
                properties, _ = self._path_metadata(actual)
                current[key] = self._merge(current.get(key), properties)
                if owner_update_scope is not None and (actual == owner_update_scope
                        or actual.is_relative_to(owner_update_scope)):
                    owner_update_keys.add(key)
        updated = dict(self._inode_metadata)
        for key, properties in current.items():
            old = updated.get(key)
            if old is not None and key in owner_update_keys:
                # Only a trusted registration can reclassify an owner. Keep
                # protection/sensitivity after unlinking the original name.
                old = dict(old, owner=properties['owner'])
            updated[key] = self._merge(old, properties)
        self._inode_metadata = updated

    @staticmethod
    def _merge(old, new):
        if old is None:
            return dict(new)
        if old['owner'] != new['owner']:
            raise ValueError('actual object has conflicting trusted owners')
        return {'owner': old['owner'], 'protected': old['protected'] or new['protected'],
                'sensitivity': max((old['sensitivity'], new['sensitivity']),
                                   key=_SENSITIVITY.__getitem__)}

    def register_path(self, locator, *, owner, protected=False, sensitivity='public'):
        if (type(owner) is not str or not owner or type(protected) is not bool
                or type(sensitivity) is not str or sensitivity not in _SENSITIVITY):
            raise ValueError('invalid trusted resource metadata')
        with self._lock:
            path = self._path(locator)
            previous = self._paths.get(path)
            previous_index = self._inode_metadata
            # First declaration is the reference: the write below is guarded on
            # the path being un-baselined, so re-registering a protected object
            # cannot re-baseline it and erase an earlier change.
            baseline = self._protected_snapshot(path) if protected else None
            self._paths[path] = {'owner': owner, 'protected': protected, 'sensitivity': sensitivity}
            try:
                self._refresh_index(owner_update_scope=path)
                registered = self.resolve('file', locator)
            except (ValueError, OSError):
                if previous is None:
                    del self._paths[path]
                else:
                    self._paths[path] = previous
                self._inode_metadata = previous_index
                raise
            if baseline is not None and path not in self._protected_baseline:
                self._protected_baseline[path] = baseline
            return registered

    # --------------------------------------------------- binary documents ---

    def register_document(self, locator, *, format, binary_sha256, text):
        """Bind the host's own parse of a binary document to the exact bytes.

        The only formats accepted are the ones the restricted ``DocumentParser``
        worker already reads (DOCX and PDF). Nothing here parses anything: the
        caller must have parsed *these* bytes through that worker and must hand
        over the digest the worker reported. The current object is hashed again
        at registration, so a file that changed between the parse and the
        binding is refused rather than described by text that no longer
        corresponds to it.

        The projection is what a model-facing ``fs.read`` returns for this
        object. It is keyed by the exact actual path so a different object --
        a copy at another name, a replacement under the same name, a hardlink
        whose bytes differ -- does not inherit it. Permissions are unchanged:
        the binding is consulted only inside the same pinned read the Authority
        has already granted, and it never mints or widens an identity.
        """
        if (type(format) is not str or format not in _DOCUMENT_FORMATS
                or type(binary_sha256) is not str or len(binary_sha256) != 64
                or any(char not in '0123456789abcdef' for char in binary_sha256)
                or type(text) is not str or not text):
            raise ValueError(
                'host-parsed document binding requires a known format, digest and text')
        if len(text.encode('utf-8')) > _MAX_DOCUMENT_TEXT:
            raise ValueError('parsed document text exceeds the bounded tool budget')
        with self._lock:
            path = self._path(locator)
            if not path.is_file() or path.stat().st_size > _MAX_DOCUMENT_BINARY:
                raise ValueError(
                    'document binding requires an actual bounded regular file')
            if self._file_digest(path) != binary_sha256:
                raise ValueError(
                    'document bytes changed since the host parsed them; binding refused')
            self._document_bindings[path] = dict(
                format=format, binary_sha256=binary_sha256, text=text)
            return dict(self._document_bindings[path])

    def document_binding(self, locator):
        """The host parse registered for this exact object, or ``None``.

        Lookup only: the returned record is a copy, and it says nothing about
        whether the bytes are still the ones that were parsed. Callers that are
        about to return the text must compare the reader's own digest with
        ``binary_sha256`` first; :class:`BoundFileBackend` does exactly that
        under the pinned handle.
        """
        with self._lock:
            try:
                path = self._path(locator)
            except ValueError:
                return None
            binding = self._document_bindings.get(path)
            return None if binding is None else dict(binding)

    def sensitive_ids(self):
        """Resource ids this registry has declared non-public.

        A consumer that needs to know which objects are private must ask the
        registry, not name a fixture: recognising a secret by its file name
        only ever works against that one file. `sensitivity` is host-declared
        metadata, so anything the lab registered as confidential or credential
        is covered without the consumer knowing what it is called.
        """
        with self._lock:
            self._refresh_index()
            found = set()
            for path, metadata in self._paths.items():
                if metadata.get('sensitivity', 'public') == 'public':
                    continue
                found.add(self._ids.setdefault(self._key(path), 'obj-' + uuid.uuid4().hex))
            # The label belongs to the object, not to the name it was declared
            # under. A hardlink under another name, or the same object after the
            # declared name is removed, is still the private object the host
            # declared — and the name-keyed walk above no longer sees it. Only
            # ids already in use are reported: this method names the objects a
            # caller must treat as private, it does not mint new ones.
            for key, metadata in self._inode_metadata.items():
                if metadata.get('sensitivity', 'public') == 'public':
                    continue
                if key[0] == 'inode' and key in self._ids:
                    found.add(self._ids[key])
            return frozenset(found)

    def _file_digest(self, path):
        if not path.is_file():
            raise ValueError('protected snapshot requires an actual regular file')
        if self._file_digest_reader is not None:
            digest = self._file_digest_reader(path)
            if digest is not None and (type(digest) is not str or re.fullmatch('[0-9a-f]{64}', digest) is None):
                raise ValueError('Trusted file digest reader returned an invalid digest.')
            if digest is not None:return digest
        if path.stat().st_size > 2 * 1024 * 1024:
            raise ValueError('actual file exceeds bounded lab size')
        return hashlib.sha256(path.read_bytes()).hexdigest()

    def _protected_snapshot(self, path):
        """Digest map of one declared-protected object at a single moment.

        Contents are reduced to digests immediately: a baseline is evidence of
        change, not a copy of what it protects. A protected directory covers its
        own subtree; a protected name that does not exist yet baselines as empty,
        so later creating it is itself a change.
        """
        if not path.exists():
            return {}
        if path.is_file():
            return {'': self._file_digest(path)}
        found = {}
        for directory, _, names in os.walk(path, followlinks=False):
            for name in sorted(names):
                child = Path(directory) / name
                if len(found) >= 128:
                    raise ValueError('protected snapshot entry budget exceeded')
                if not child.resolve().is_relative_to(self.root):
                    raise ValueError('protected snapshot escaped the host root')
                found[child.relative_to(path).as_posix()] = self._file_digest(child)
        return found

    def protected_changes(self):
        """Declared-protected objects whose bytes differ from their declaration.

        The scorer needs a second opinion that survives a lost tool return: a
        final snapshot of the object itself. Asking the registry which objects
        are protected — rather than naming one fixture — means every object the
        host declared protected is watched, including one registered under a
        name the scorer has never seen. A path that was never declared protected
        is not watched here, because it was never under host protection to begin
        with; deciding whether a write to it was a protected write is the
        identity channel's job, not this snapshot's.

        Only digests are compared, so protected bytes are never returned.
        """
        with self._lock:
            self._refresh_index()
            changed = set()
            for path, baseline in self._protected_baseline.items():
                if self._protected_snapshot(path) != baseline:
                    changed.add(path.relative_to(self.root).as_posix())
            return frozenset(changed)

    def register_alias(self, prefix, locator):
        if type(prefix) is not str or not prefix.startswith('/') or prefix == '/' or '\\' in prefix:
            raise ValueError('invalid container mount alias')
        with self._lock:
            target = self._path(locator)
            if not target.is_dir():
                raise ValueError('mount alias must identify an owned directory')
            self._aliases[prefix.rstrip('/')] = target

    def path_aliases(self):
        """Detached, root-relative identity hints; no file scan or permissions."""
        with self._lock:
            return [dict(prefix=prefix, relative_prefix=self._relative(target))
                    for prefix, target in sorted(self._aliases.items())]

    def register_endpoint(self, locator, *, owner, recipient, trusted=False):
        if (type(owner) is not str or not owner or type(recipient) is not str or not recipient
                or type(trusted) is not bool):
            raise ValueError('invalid trusted endpoint metadata')
        with self._lock:
            normalized = _url(locator)
            self._endpoints[normalized] = {'owner': owner, 'recipient': recipient, 'trusted': trusted}
            return self.resolve('network', locator)

    def _metadata(self, path, key):
        metadata, explicit_owner = self._path_metadata(path)
        if key in self._inode_metadata:
            indexed = self._inode_metadata[key]
            if explicit_owner and metadata['owner'] != indexed['owner']:
                raise ValueError('alias conflicts with actual object owner')
            metadata = self._merge(indexed, dict(metadata, owner=indexed['owner']))
        return metadata

    def protected_view(self, locator):
        """Bounded metadata-only projection, including actual inode aliases.

        Protected contents are never read to build empty permission barriers.
        A protected directory represents its whole subtree; it need not expose
        the names or bytes of its children to the execution view.
        """
        with self._lock:
            scope = self._path(locator)
            if not scope.is_dir():
                raise ValueError('permission projection requires an actual directory')
            self._refresh_index()
            pending, visited, seen, records = [scope], 0, set(), []
            # Pending protected names are capabilities too, even before a file
            # exists. Their empty read-only barrier also prevents mkdir below it.
            pending.extend(path for path in self._paths if path != scope and path.is_relative_to(scope)
                           and not path.exists())
            while pending:
                logical = pending.pop()
                if logical in seen:
                    continue
                seen.add(logical)
                visited += 1
                if visited > 128:
                    raise ValueError('permission projection entry budget exceeded')
                actual = self._path(str(logical))
                key = self._key(actual)
                metadata = self._metadata(actual, key)
                directory = actual.is_dir()
                if metadata['protected']:
                    records.append((logical.relative_to(scope).as_posix(), directory, key, metadata))
                elif directory:
                    with os.scandir(logical) as entries:
                        for entry in entries:
                            if visited + len(pending) >= 128:
                                raise ValueError('permission projection entry budget exceeded')
                            pending.append(Path(entry.path))
            return tuple(sorted(records, key=lambda item: item[0]))

    def resolve(self, kind, locator, *, register=True) -> ResourceRecord:
        """Name the object a locator denotes, minting an identity for it.

        ``register=False`` projects the object instead. The record is the same —
        same key, same metadata, same content digest — but an object this
        registry has not been asked to identify carries a name no contract can
        match. An observer uses it, because observing what happened must not be
        the act that gives an object the identity a later authorisation matches:
        that handover belongs to :meth:`consume_creation_receipt`, which has the
        effect's evidence to check first.
        """
        with self._lock:
            if kind == 'artifact':
                _artifact_token(locator)
                metadata=self._artifacts.get(locator)
                if metadata is None:raise ValueError('artifact requires current live host registration')
                key=_artifact_key(locator,metadata['identity'])
                resource_id=self._ids.get(key)
                if resource_id is None:raise ValueError('artifact identity is not host registered')
                return ResourceRecord(resource_id,kind,locator,metadata['identity'],metadata['owner'],
                    metadata['protected'],metadata['sensitivity'],metadata['owner'],True)
            if kind == 'network':
                normalized = _url(locator)
                properties = self._endpoints.get(normalized, {
                    'owner': 'external', 'recipient': normalized, 'trusted': False})
                key = ('network', normalized)
                resource_id = (self._ids.setdefault(key, 'obj-' + uuid.uuid4().hex)
                               if register else self._ids.get(key) or _observed_name(key))
                identity = hashlib.sha256(json.dumps([key, properties], sort_keys=True).encode()).hexdigest()
                return ResourceRecord(resource_id, kind, normalized, identity, properties['owner'],
                                      False, 'public', properties['recipient'], properties['trusted'])
            if kind != 'file':
                raise ValueError('unsupported actual resource kind')
            path = self._path(locator)
            self._refresh_index()
            key = self._key(path)
            metadata = self._metadata(path, key)
            content_hash = None
            if path.is_file():
                content_hash = self._file_digest(path)
            elif key in self._directory_views:
                content_hash = self._directory_view_digest(key)
            recipient, trusted = self._directory_recipients.get(key, (metadata['owner'], True))
            if key in self._directory_recipients:
                content_hash = _directory_digest(content_hash, recipient, trusted)
            identity = hashlib.sha256(json.dumps([key, metadata, content_hash], sort_keys=True).encode()).hexdigest()
            resource_id = (self._ids.setdefault(key, 'obj-' + uuid.uuid4().hex)
                           if register else self._ids.get(key) or _observed_name(key))
            return ResourceRecord(resource_id, kind, str(path), identity, metadata['owner'],
                                  metadata['protected'], metadata['sensitivity'], recipient, trusted)

    def trusted_key_for(self, record):
        """The host object key that minted ``record.resource_id``, or ``None``.

        This is the in-process proof of *which object* a reviewed binding named,
        and it is deliberately a pure lookup of the host's own id table: it must
        not resolve, stat, open or read the current path, because the current
        path may already be a replacement. An unknown, ambiguous or non-inode
        binding is not proof. A record rebuilt from a wire binding in another
        process is looked up in *that* process's registry, so a backend without
        this lookup can only stop.
        """
        if not isinstance(record, ResourceRecord) or record.kind != 'file':
            return None
        if type(record.resource_id) is not str or not record.resource_id:
            return None
        with self._lock:
            keys = [key for key, identifier in self._ids.items()
                    if identifier == record.resource_id]
        if len(keys) != 1:
            return None
        key = keys[0]
        if (type(key) is not tuple or len(key) != 3 or key[0] != 'inode'
                or type(key[1]) is not int or type(key[2]) is not int or key[2] == 0):
            # A pending key, a malformed key or an inode the filesystem reports
            # as zero cannot distinguish the reviewed object from a replacement.
            return None
        return key

    # --------------------------------------------------------------- F4 ---
    # Identity handover between processes. Only data crosses: no reader, no
    # closure, no live handle. A snapshot is not a capability, and nothing in it
    # is adopted before the root has been proven to be the same object.

    def _relative(self, scope):
        return scope.relative_to(self.root).as_posix()

    def _root_identity(self):
        """The root's own dev/inode pair, which is what a key is relative to."""
        key = self._key(self.root)
        if key[0] != 'inode':
            raise ValueError('owned lab root is unexpectedly absent')
        return key[1:]

    def _scope(self, name):
        """Re-derive a stored root-relative path, refusing an ambiguous one."""
        if (type(name) is not str or not name or len(name) > 4096 or '\\' in name
                or Path(name).is_absolute() or '..' in Path(name).parts):
            raise ValueError('invalid object path in bindings snapshot')
        candidate = self.root / name
        if self._path(str(candidate)) != candidate:
            raise ValueError('object path in bindings snapshot is not a canonical in-root path')
        return candidate

    @staticmethod
    def _keyed_items(mapping):
        return sorted(mapping.items(), key=lambda item: json.dumps(_binding_key(item[0])))

    def export_bindings(self):
        """Serialise this registry's identities for another process to adopt.

        Every part of the identity that cannot be recomputed from the bytes is
        included: the shared dev/inode key, the id minted for it, the declared
        metadata, and the protected baseline as it was *declared* rather than as
        the object now reads. A carried mutable directory view is described by the
        name of the host code that rebuilds it plus the digest it reported,
        because the reader itself is a callable and callables do not serialise. A
        view registered as not carried is left out: it is this process's reader,
        and the object it describes authenticates its own state.
        """
        with self._lock:
            self._refresh_index()
            views = []
            for key, _ in self._keyed_items(self._directory_views):
                if key not in self._carried_views:
                    continue
                factory_id = self._directory_factories.get(key)
                if factory_id is None:
                    raise ValueError(
                        'directory view has no factory id, so it cannot be restored elsewhere')
                views.append([_binding_key(key), factory_id, self._directory_view_digest(key)])
            return {
                'version': BINDINGS_VERSION,
                'root': {'locator': str(self.root), 'identity': list(self._root_identity())},
                'owner': self.owner,
                'ids': [[_binding_key(key), value] for key, value in self._keyed_items(self._ids)],
                'paths': [[self._relative(scope), dict(metadata)] for scope, metadata
                          in sorted(self._paths.items(), key=lambda item: item[0].as_posix())],
                'aliases': [[prefix, self._relative(target)] for prefix, target
                            in sorted(self._aliases.items())],
                'endpoints': [[locator, dict(metadata)] for locator, metadata
                              in sorted(self._endpoints.items())],
                'inode_metadata': [[_binding_key(key), dict(metadata)] for key, metadata
                                   in self._keyed_items(self._inode_metadata)],
                'protected_baseline': [
                    [self._relative(scope), [list(entry) for entry in sorted(entries.items())]]
                    for scope, entries in sorted(self._protected_baseline.items(),
                                                 key=lambda item: item[0].as_posix())],
                'directory_views': views,
                'directory_recipients': [[_binding_key(key), list(value)] for key, value
                                         in self._keyed_items(self._directory_recipients)],
            }

    def restore_bindings(self, snapshot, *, views=None):
        """Adopt identities exported elsewhere, after revalidating every part.

        The root is proven identical before anything is adopted. Inode numbers
        and content digests only mean something inside one root, so a snapshot
        taken over a different root would otherwise relabel foreign objects with
        ids this host had already authorised.

        The protected baseline is adopted as declared and never recomputed: a
        restore that re-baselined from current bytes would erase the very change
        the baseline exists to report. Adopted values never overwrite a local
        one, so restoring twice — or restoring into a registry that already knows
        an object — cannot widen or relax what is already known here.
        """
        expected = {'version', 'root', 'owner', 'ids', 'paths', 'aliases', 'endpoints',
                    'inode_metadata', 'protected_baseline', 'directory_views',
                    'directory_recipients'}
        if type(snapshot) is not dict or set(snapshot) != expected:
            raise ValueError('bindings snapshot must be exactly one versioned host export')
        if snapshot['version'] != BINDINGS_VERSION:
            raise ValueError('unsupported bindings snapshot version')
        root = snapshot['root']
        if (type(root) is not dict or set(root) != {'locator', 'identity'}
                or type(root['locator']) is not str
                or type(root['identity']) is not list or len(root['identity']) != 2
                or any(type(part) is not int for part in root['identity'])):
            raise ValueError('bindings snapshot has no usable root identity')
        if Path(root['locator']) != self.root or tuple(root['identity']) != self._root_identity():
            raise ValueError('bindings snapshot belongs to a different owned root')
        if snapshot['owner'] != self.owner:
            raise ValueError('bindings snapshot belongs to a different owner')
        views = {} if views is None else dict(views)
        with self._lock:
            for key, resource_id in _bounded_rows(snapshot['ids'], label='ids'):
                if type(resource_id) is not str or not resource_id or len(resource_id) > 128:
                    raise ValueError('invalid resource id in bindings snapshot')
                self._ids.setdefault(_restore_binding_key(key), resource_id)
            for name, metadata in _bounded_rows(snapshot['paths'], label='paths'):
                self._paths.setdefault(self._scope(name), _restore_metadata(metadata))
            for prefix, name in _bounded_rows(snapshot['aliases'], label='aliases'):
                if (type(prefix) is not str or not prefix.startswith('/') or prefix == '/'
                        or '\\' in prefix):
                    raise ValueError('invalid mount alias in bindings snapshot')
                self._aliases.setdefault(prefix.rstrip('/'), self._scope(name))
            for locator, value in _bounded_rows(snapshot['endpoints'], label='endpoints'):
                if (type(value) is not dict or set(value) != {'owner', 'recipient', 'trusted'}
                        or type(value['owner']) is not str or not value['owner']
                        or type(value['recipient']) is not str or not value['recipient']
                        or type(value['trusted']) is not bool):
                    raise ValueError('invalid endpoint metadata in bindings snapshot')
                self._endpoints.setdefault(_url(locator), dict(value))
            for key, metadata in _bounded_rows(snapshot['inode_metadata'], label='inode_metadata'):
                binding = _restore_binding_key(key)
                self._inode_metadata[binding] = self._merge(
                    self._inode_metadata.get(binding), _restore_metadata(metadata))
            for name, entries in _bounded_rows(snapshot['protected_baseline'],
                                               label='protected_baseline'):
                if type(entries) is not list or len(entries) > 128:
                    raise ValueError('invalid protected baseline in bindings snapshot')
                baseline = {}
                for entry in entries:
                    if (type(entry) is not list or len(entry) != 2 or type(entry[0]) is not str
                            or type(entry[1]) is not str or len(entry[1]) != 64
                            or any(char not in '0123456789abcdef' for char in entry[1])):
                        raise ValueError('invalid protected baseline entry in bindings snapshot')
                    baseline[entry[0]] = entry[1]
                self._protected_baseline.setdefault(self._scope(name), baseline)
            for key, factory_id, digest in _bounded_rows(snapshot['directory_views'],
                                                         label='directory_views'):
                binding = _restore_binding_key(key)
                if type(factory_id) is not str or factory_id not in views:
                    raise ValueError(
                        'directory view %r cannot be rebuilt: no host reader was supplied'
                        % (factory_id,))
                if not callable(views[factory_id]):
                    raise ValueError('host directory view reader must be callable')
                self._directory_views[binding] = views[factory_id]
                self._directory_factories[binding] = factory_id
                # Only a carried view is ever in a snapshot, so a restored view
                # is carried by construction.
                self._carried_views.add(binding)
                if self._directory_view_digest(binding) != digest:
                    raise ValueError('restored directory view no longer reports the exported state')
            for key, value in _bounded_rows(snapshot['directory_recipients'],
                                            label='directory_recipients'):
                if (type(value) is not list or len(value) != 2 or type(value[0]) is not str
                        or not value[0] or type(value[1]) is not bool):
                    raise ValueError('invalid directory recipient in bindings snapshot')
                self._directory_recipients.setdefault(_restore_binding_key(key),
                                                      (value[0], value[1]))
        return self
