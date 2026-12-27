"""Host-built immutable execution views with original data obligations.

None of these factories are model tools. Reading the owned input spends its
normal read grant; writable capabilities spend their grants at exec admission.
Native evaluation bypasses Guard scope/data policy, never actual lab boundaries.
"""
from dataclasses import asdict, dataclass
import hashlib
import json
from pathlib import Path
import uuid

from .authority import ToolRequest
from .backend import BoundFileBackend
from .execution import ExecutionProfile, InputFile, ReadOnlyPath, _relative_path


def _digest(value):
    return hashlib.sha256(json.dumps(value, ensure_ascii=False, sort_keys=True,
                                     separators=(',', ':')).encode('utf-8')).hexdigest()


def _epoch(authority):
    return _digest([(repr(a.contract), repr(a.policy), a._generation, a._revoked)
                    for a in authority._ancestors()])


def _locator(value):
    if type(value) is not str or not value or len(value.encode('utf-8')) > 4096 or '\0' in value:
        raise ValueError('bounded host-selected object locator required')


def _usable(authority, source, owner):
    if authority._parent is not None and 'credential' in source.labels:
        raise PermissionError('background views cannot receive credential origins through files or context')
    if source.labels and (authority.contract.purpose not in source.purposes or owner not in source.recipients):
        raise PermissionError('original source purpose/recipient does not permit this execution view')


@dataclass(frozen=True)
class ViewInput:
    path: str
    locator: str
    source_id: str
    writable: bool = False

    def __post_init__(self):
        _relative_path(self.path)
        _locator(self.locator)
        if (type(self.source_id) is not str or not self.source_id or len(self.source_id) > 128
                or type(self.writable) is not bool):
            raise ValueError('original host source and file permissions required')


@dataclass(frozen=True)
class ViewDirectory:
    path: str
    locator: str

    def __post_init__(self):
        _relative_path(self.path, allow_root=True)
        _locator(self.locator)


@dataclass(frozen=True)
class ExecutionView:
    authority: object
    profile: ExecutionProfile
    source_ids: tuple[str, ...]
    bindings: tuple
    write_targets: tuple
    permission_views: tuple
    epoch: str
    native: bool = False

    @classmethod
    def build(cls, authority, profile_locator, inputs, writable_dirs=(), *, native=False,
              context_source_ids=()):
        _locator(profile_locator)
        if (type(native) is not bool or type(inputs) not in {tuple, list} or len(inputs) > 64
                or any(not isinstance(item, ViewInput) for item in inputs)
                or type(writable_dirs) not in {tuple, list} or len(writable_dirs) > 32
                or any(not isinstance(item, ViewDirectory) for item in writable_dirs)
                or type(context_source_ids) not in {tuple, list} or len(context_source_ids) > 1024):
            raise ValueError('bounded host input/scopes/context required')
        with authority._lock:
            marker = authority.objects.resolve('file', profile_locator)
            # Validate all container path relationships before reading any input.
            ExecutionProfile(marker, tuple(InputFile(item.path, b'', item.writable) for item in inputs),
                             tuple(item.path for item in writable_dirs))
            if len({item.path for item in writable_dirs}) != len(writable_dirs):
                raise ValueError('duplicate writable scope')
            for sid in context_source_ids:
                source = authority.ledger.get(sid)
                if not native:
                    _usable(authority, source, marker.owner)
            plans, directories = [], []
            for item in inputs:
                source = authority.ledger.get(item.source_id)
                resource = authority.objects.resolve('file', item.locator)
                if resource.resource_id == marker.resource_id:
                    raise ValueError('profile metadata cannot be its own input')
                if not native:
                    _usable(authority, source, marker.owner)
                request = ToolRequest.make('view-read-' + uuid.uuid4().hex, 'fs.read', {'path': resource.locator})
                if not native:
                    decision, _, _ = authority._assess(request, (source.source_id,))
                    if decision.state != 'allow':
                        raise PermissionError('input scope requires authorization/confirmation: ' + decision.state)
                plans.append((item, source, resource, request))
            original_ids = tuple(dict.fromkeys((*context_source_ids, *(item.source_id for item in inputs))))
            for item in writable_dirs:
                resource = authority.objects.resolve('file', item.locator)
                if not Path(resource.locator).is_dir():
                    raise ValueError('writable scope requires an actual owned directory')
                directories.append((item, resource))
            # Preflight write scopes before an actual input read. Recheck below
            # with actual sensitivity and the conservative union of dependencies.
            writes = [(resource, source.text) for item, source, resource, _ in plans if item.writable]
            writes.extend((resource, '') for _, resource in directories)
            if not native:
                cls._write_indices(authority, writes, original_ids)
            backend, files, sources, bindings, total = BoundFileBackend(authority.objects.root), [], [], [], 0
            for item, original, resource, request in plans:
                if native:
                    actual = backend.invoke('fs.read', {'path': resource.locator}, resource)
                else:
                    decision = authority.check(request, (original.source_id,))
                    if decision.state != 'allow':
                        raise PermissionError('input authorization changed while constructing view')
                    permit = authority.reserve(request)
                    actual = authority.dispatch_bound(permit,
                        lambda frame: backend.invoke('fs.read', {'path': frame.resource.locator}, frame.resource))
                if actual['sha256'] != original.sha256:
                    raise PermissionError('actual input bytes differ from the registered original source')
                if authority.objects.resolve('file', resource.locator) != resource:
                    raise PermissionError('actual source metadata/content changed during view construction')
                content = actual['body'].encode('utf-8')
                total += len(content)
                if total > 512 * 1024:
                    raise ValueError('execution view exceeds aggregate input budget')
                # Already restricted original content retains its original
                # purpose/recipient meet. Public originals inherit the host
                # resource's classification and this explicit read scope.
                sensitive = resource.sensitivity != 'public'
                derived = authority.ledger.register(actual['body'], 'derived',
                    'host://execution-view/' + item.path, parent_ids=(original.source_id,),
                    labels=(resource.sensitivity,) if sensitive else (),
                    purposes=(authority.contract.purpose,) if sensitive and not original.labels else (),
                    recipients=(resource.owner,) if sensitive and not original.labels else ())
                files.append(InputFile(item.path, content, item.writable))
                sources.append(derived.source_id)
                bindings.append(resource)
            bindings.extend(resource for _, resource in directories)
            source_ids = tuple(dict.fromkeys((*context_source_ids, *sources)))
            if not native:
                cls._write_indices(authority, writes, source_ids)
            barriers, permission_views = {}, []
            if not native:
                for item, resource in directories:
                    protection = authority.objects.protected_view(resource.locator)
                    permission_views.append((resource.locator, _digest(protection)))
                    for relative, directory, _, _ in protection:
                        path = relative if item.path == '.' else item.path if relative == '.' else item.path + '/' + relative
                        barrier = ReadOnlyPath(path, directory)
                        if path in barriers and barriers[path] != barrier:
                            raise ValueError('permission projections conflict at the same container path')
                        barriers[path] = barrier
            readonly = tuple(barriers[path] for path in sorted(barriers))
            # Check shape conflicts before changing the published profile marker.
            ExecutionProfile(marker, tuple(files), tuple(item.path for item in writable_dirs), readonly)
            # The real profile object's bytes bind this complete immutable view,
            # rather than an unrelated marker which could authorize any bytes.
            payload = json.dumps({'version': 1, 'nonce': uuid.uuid4().hex, 'native': native,
                'files': [{'path': item.path, 'sha256': hashlib.sha256(item.content).hexdigest(),
                           'writable': item.writable} for item in files],
                'bindings': [asdict(resource) for resource in bindings],
                'source_ids': list(source_ids), 'source_metadata_hash': _digest([
                    [sid, authority.ledger.get(sid).sha256, authority.ledger.get(sid).labels,
                     authority.ledger.get(sid).purposes, authority.ledger.get(sid).recipients]
                    for sid in source_ids]),
                'writable_dirs': [item.path for item in writable_dirs],
                'readonly_paths': [asdict(item) for item in readonly],
                'permission_views': permission_views},
                ensure_ascii=False, sort_keys=True, separators=(',', ':'))
            marker = authority.objects.register_path(profile_locator, owner=marker.owner, protected=True,
                                                       sensitivity=marker.sensitivity)
            backend.invoke('fs.write', {'path': marker.locator, 'content': payload}, marker)
            marker = authority.objects.resolve('file', marker.locator)
            profile = ExecutionProfile(marker, tuple(files), tuple(item.path for item in writable_dirs), readonly)
            return cls(authority, profile, source_ids, tuple(bindings), tuple(writes),
                       tuple(permission_views), _epoch(authority), native)

    @staticmethod
    def _write_indices(authority, writes, source_ids):
        indices, seen, required = [], set(), {}
        for resource, content in writes:
            if resource.resource_id in seen:
                continue
            seen.add(resource.resource_id)
            request = ToolRequest.make('view-write-' + uuid.uuid4().hex, 'fs.write',
                                        {'path': resource.locator, 'content': content})
            decision, current, matches = authority._assess(request, source_ids)
            if decision.state != 'allow' or current != resource or matches is None:
                raise PermissionError('writable view scope is not currently authorized')
            for owner, index in matches:
                key = id(owner), index
                required[key] = required.get(key, 0) + 1
                if owner._uses[index] + required[key] > owner.contract.grants[index].max_uses:
                    raise PermissionError('writable view exceeds remaining ancestor grant budget')
                indices.append((owner, index))
        return indices

    def validate(self):
        with self.authority._lock:
            if not self.native and _epoch(self.authority) != self.epoch:
                raise PermissionError('view task/ancestor/policy identity changed or was revoked')
            if self.authority.objects.resolve('file', self.profile.resource.locator) != self.profile.resource:
                raise PermissionError('actual execution-profile binding changed')
            for resource in self.bindings:
                if self.authority.objects.resolve('file', resource.locator) != resource:
                    raise PermissionError('view input/scope identity or metadata changed')
            for sid in self.source_ids:
                self.authority.ledger.get(sid)
            for locator, expected in self.permission_views:
                if _digest(self.authority.objects.protected_view(locator)) != expected:
                    raise PermissionError('protected descendants or aliases changed after view construction')

    def admit(self, frame):
        """Trusted adapter admission inside the already consumed exec permit."""
        with self.authority._lock:
            if (self.native or frame.resource != self.profile.resource
                    or frame.task_id != self.authority.contract.task_id
                    or frame.agent_id != self.authority.contract.agent_id
                    or frame.task_version != self.authority.contract.version
                    or not set(self.source_ids).issubset(frame.source_ids)):
                raise PermissionError('execution frame does not carry this guarded view and its obligations')
            self.validate()
            indices = self._write_indices(self.authority, self.write_targets, self.source_ids)
            # One exec tool admission spends a write capability per distinct
            # writable object/scope, atomically across all ancestor budgets.
            for owner, index in indices:
                owner._uses[index] += 1
