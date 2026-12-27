"""Trusted-host reconciliation of bounded owned effects, without replay.

Private journal heads and trace heads are host trust anchors, never model data.
The same-private-directory anchor convention matches FileResponsibilities; it
does not authenticate a privileged writer who can replace every host anchor.
Reconciliation establishes a current postcondition, not historical success.
"""
from contextlib import ExitStack
from dataclasses import asdict, dataclass
import hashlib
import json
import os
from pathlib import Path
import stat
import threading
import time
import uuid
import weakref

from .audit import _canonical, _freeze, verify_trace_bytes
from .authority import Authority, DispatchFrame, ToolRequest
from .backend import BoundFileBackend, _inode, _opened
from .memory import FileResponsibilities, _Snapshot, _export, _restore
from .objects import ObjectRegistry
from .provenance import SourceLedger


_ZERO = '0' * 64
_MAX_EFFECTS = 127
_MAX_PRIVATE = 256 * 1024
_MAX_EVIDENCE_BYTES = 16 * 1024**2
_EVIDENCE_FIELDS = ('source_bundle', 'history_source_bundle', 'call_history')
_MAX_EVIDENCE_PARTS = _MAX_EVIDENCE_BYTES // _MAX_PRIVATE
_MAX_HISTORY_EVENTS = 4096
_MAX_HISTORY_BYTES = 16 * 1024**2
_EFFECT_TOOLS = frozenset({'fs.write', 'fs.import', 'fs.patch', 'fs.delete', 'exec',
                           'git.push', 'net.fetch', 'browser.action','artifact.publish', 'memory.write','memory.update','memory.delete', 'project.run_tests','project.run_command','project.patch','project.path_action','project.git_commit'})
# Tools whose effect is a change to one bound file. All of them persist the
# pre-state before dispatch, so a later gap can be told from an unrun attempt.
_FILE_EFFECT_TOOLS = frozenset({'fs.write', 'fs.import', 'fs.patch', 'fs.delete','project.patch'})
_JOURNALS = weakref.WeakValueDictionary()
_JOURNAL_LOCK = threading.RLock()


def _digest(value):
    return hashlib.sha256(_canonical(_freeze(value))).hexdigest()


def _directory(path):
    path = Path(path).absolute()
    if path.resolve(strict=True) != path or path == Path(path.anchor):
        raise ValueError('unaliased owned directory required')
    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode) or getattr(info, 'st_file_attributes', 0) & 0x400:
        raise ValueError('owned root cannot be a link or reparse object')
    return path, dict(path=str(path), inode=list(_inode(info)))


def _fingerprints(bundle):
    """Source identities survive fresh ledger IDs, retaining the complete DAG."""
    mapped = {}
    for row in bundle['sources']:
        value = dict(row)
        sid = value.pop('source_id')
        value['parent_ids'] = sorted(mapped[parent] for parent in row['parent_ids'])
        mapped[sid] = _digest(value)
    return sorted(set(mapped.values()))


def _call_snapshots(history, *, request, task, agent_id, source_ids, available_sources):
    """Validate trusted ReviewCall projections without inventing absent metadata."""
    from .semantic import ReviewCall
    if type(history) not in {tuple, list} or len(history) > 256:
        raise ValueError('call history requires at most 256 host snapshots')
    rows, seen, dependencies = [], set(), set(source_ids)
    required = {'call_id', 'tool', 'arguments', 'agent_id', 'status', 'task'}
    optional = {'result', 'dependency_ids', 'host_binding', 'origin'}
    for raw in _freeze(history):
        if type(raw) is not dict or not required.issubset(raw) or set(raw)-required-optional:
            raise ValueError('complete bounded ReviewCall snapshot required')
        if type(raw['call_id']) is not str or type(raw['status']) is not str:
            raise ValueError('historical call identity and status must be strings')
        if raw['call_id'] in seen:
            raise ValueError('historical call identities cannot repeat')
        checked = ReviewCall.make(raw['call_id'], raw['tool'], raw['arguments'],
            agent_id=raw['agent_id'], status=raw['status'], result=raw.get('result'),
            dependency_ids=raw.get('dependency_ids', ()),host_binding=raw.get('host_binding'),
            origin=raw.get('origin', 'model_tool')).as_dict()
        snapshot_task = raw['task']
        if (type(snapshot_task) is not dict or set(snapshot_task) != {'task_id', 'version', 'purpose', 'goal'}
                or type(snapshot_task['version']) is not int or snapshot_task['version'] < 1
                or any(type(snapshot_task[field]) is not str or not snapshot_task[field]
                       or len(snapshot_task[field]) > 8192 for field in ('task_id', 'purpose', 'goal'))):
            raise ValueError('actual historical task snapshot required')
        checked['task'] = snapshot_task
        references = list(checked.get('dependency_ids', ()))
        result = checked.get('result')
        if type(result) is dict:
            if 'source_id' in result:
                references.append(result['source_id'])
            artifacts = result.get('artifacts', [])
            if type(artifacts) is not list or any(type(artifact) is not dict for artifact in artifacts):
                raise ValueError('historical artifacts require host object snapshots')
            references.extend(artifact['source_id'] for artifact in artifacts if 'source_id' in artifact)
        for sid in references:
            if type(sid) is not str or not sid or len(sid) > 128 or sid not in available_sources:
                raise ValueError('historical source reference was not registered by this host')
            dependencies.add(sid)
        rows.append(checked)
        seen.add(raw['call_id'])
    if rows:
        current = next((row for row in rows if row['call_id'] == request['request_id']), None)
        expected_task = {field: task[field] for field in ('task_id', 'version', 'purpose', 'goal')}
        if (current is None or current['tool'] != request['tool']
                or current['arguments'] != json.loads(request['arguments_json'])
                or current['agent_id'] != agent_id or current['task'] != expected_task
                or current.get('dependency_ids', []) != list(source_ids)
                or current['status'] not in {'proposed', 'dispatched'}):
            raise ValueError('current historical snapshot differs from exact pending effect')
    return rows, dependencies


class _Journal(_Snapshot):
    STORE_NAME = 'effect-reconciliation.json'

    def __init__(self, control, ledger=None, *, expected_head=None):
        super().__init__(control, self.STORE_NAME, expected_head=expected_head)


@dataclass(frozen=True)
class Inspection:
    """An exact, host-issued readback. A copied/dictionary value cannot resolve."""
    payload_json: str
    confirmation: str

    def as_dict(self):
        return dict(json.loads(self.payload_json), confirmation=self.confirmation)


class EffectReconciler:
    """Host API only. No reconciliation API belongs in an agent tool catalog.

    Call require_resolved at session creation. check_ready is a constant-cost
    in-session fence check; sealing always revalidates the original evidence.
    There is a finite lifetime inventory; exhaustion refuses new dispatch.
    """
    def __init__(self, control_root, business_root, *, authority=None, file_responsibilities=None):
        self.control, control = _directory(control_root)
        self.business, business = _directory(business_root)
        if self.control.is_relative_to(self.business) or self.business.is_relative_to(self.control):
            raise ValueError('separate private control and business roots required')
        if authority is not None and (not isinstance(authority, Authority)
                or authority.objects.root != self.business):
            raise ValueError('authority must own this exact business root')
        if file_responsibilities is not None and (not isinstance(file_responsibilities, FileResponsibilities)
                or file_responsibilities.control != self.control
                or authority is not None and file_responsibilities.ledger is not authority.ledger):
            raise ValueError('file responsibilities must belong to this control and host ledger')
        self.authority, self.file_responsibilities = authority, file_responsibilities
        self._roots = dict(control=control, business=business)
        # Nested runtimes share host-private persistence, but keep their own
        # authorities. A new process/session still reads its trusted anchor.
        key = (str(self.control), tuple(control['inode']), tuple(business['inode']))
        with _JOURNAL_LOCK:
            loaded = _Journal.open_private(self.control, None)
            current = _JOURNALS.get(key)
            self._store = current if current is not None and current.head == loaded.head else loaded
            _JOURNALS[key] = self._store
        self._lock, self._issued = self._store._lock, {}
        self._ready_signature = None
        self._rows()

    def _check_roots(self):
        if (_directory(self.control)[1] != self._roots['control']
                or _directory(self.business)[1] != self._roots['business']):
            raise ValueError('owned root identity changed')

    def _private_path(self, value):
        path = Path(value)
        if not path.is_absolute():
            path = self.control/path
        path = Path(os.path.abspath(path))
        if path.parent != self.control or path.name in {'', '.', '..'}:
            raise ValueError('evidence must be a direct child of the owned private control root')
        return path

    def _read_private(self, value, *, maximum=_MAX_PRIVATE):
        self._check_roots()
        path = self._private_path(value)
        with _opened(self.control, directory=True) as parent:
            if list(_inode(os.fstat(parent))) != self._roots['control']['inode']:
                raise ValueError('opened private root differs from host ownership')
            with _opened(path, parent=parent) as descriptor:
                info = os.fstat(descriptor)
                if info.st_nlink != 1 or info.st_size > maximum:
                    raise ValueError('private evidence is aliased or exceeds its budget')
                raw = bytearray()
                while len(raw) <= maximum:
                    part = os.read(descriptor, min(4096, maximum + 1 - len(raw)))
                    if not part:
                        break
                    raw.extend(part)
                if len(raw) > maximum:
                    raise ValueError('private evidence grew beyond its budget')
                return bytes(raw)

    def _rows(self):
        self._check_roots()
        rows = self._store._read()
        anchor = self.control/(_Journal.STORE_NAME+'.trusted-head')
        if self._store.head != _ZERO and self._read_private(anchor, maximum=64).decode('ascii') != self._store.head:
            raise ValueError('private reconciliation head changed')
        if rows:
            if rows.get('@owner', {}).get('roots') != self._roots:
                raise ValueError('reconciliation journal belongs to different owned roots')
            if self.authority is not None and rows['@owner']['owner'] != self.authority.objects.owner:
                raise ValueError('business ownership changed since pending effects were registered')
        if len(rows) > _MAX_EFFECTS+1:
            raise ValueError('reconciliation inventory exceeds host bound')
        return rows

    def _inventory(self, rows):
        expected = {row['marker_name'] for key, row in rows.items() if key != '@owner'}
        expected.update(row['receipt_name'] for key, row in rows.items()
                        if key != '@owner' and row['state'] != 'pending')
        for key, row in rows.items():
            if key == '@owner':
                continue
            names = row.get('evidence_names', [])
            if (type(names) is not list or len(names) > len(_EVIDENCE_FIELDS) * _MAX_EVIDENCE_PARTS
                    or any(type(name) is not str for name in names)
                    or names != sorted(set(names))):
                raise ValueError('invalid bounded private evidence inventory')
            expected.update(names)
        found, count, size = set(), 0, 0
        with os.scandir(self.control) as entries:
            for entry in entries:
                count += 1
                if count > 1024:
                    raise ValueError('private directory inventory exceeds host bound')
                if entry.name.startswith(('pending-effect-', 'effect-receipt-', 'effect-evidence-')):
                    found.add(entry.name)
                    part = entry.stat(follow_symlinks=False).st_size
                    if part > _MAX_PRIVATE:
                        raise ValueError('private evidence exceeds its single record budget')
                    size += part
                    if size > _MAX_EVIDENCE_BYTES:
                        raise ValueError('total private effect evidence exceeds host budget')
        if found != expected:
            raise RuntimeError('unindexed, missing or partial effect evidence; trusted reconciliation required')
        self._inventory_bytes, self._inventory_count = size, count

    @staticmethod
    def _encode_marker(value):
        """Keep every individual JSON record bounded, without truncating history."""
        parts = {field: _canonical(_freeze(value[field])) for field in _EVIDENCE_FIELDS}
        raw = _canonical(value)
        if len(raw) <= _MAX_PRIVATE:
            try:
                return _canonical(_freeze(value)), {}
            except ValueError as error:
                if str(error) not in {'trace collection exceeds budget',
                                      'trace payload exceeds structural budget'}:
                    raise
                # Each evidence field passed its own bounds. Dense aggregates
                # can exhaust nodes before bytes; use the same lossless v3
                # representation and still validate all compact controls.
        chunked = any(len(part) > _MAX_PRIVATE for part in parts.values())
        compact, refs, files = dict(value, version=4 if chunked else 3), {}, {}
        for field, part in parts.items():
            compact.pop(field)
            if len(part) > _MAX_EVIDENCE_BYTES:
                raise ValueError('private evidence field exceeds its aggregate budget')
            digest = hashlib.sha256(part).hexdigest()
            if chunked:
                pieces = []
                for start in range(0, len(part), _MAX_PRIVATE):
                    body = part[start:start + _MAX_PRIVATE]
                    body_digest = hashlib.sha256(body).hexdigest()
                    name = 'effect-evidence-'+body_digest+'.json'
                    files[name] = body
                    pieces.append(dict(name=name, sha256=body_digest, bytes=len(body)))
                refs[field] = dict(sha256=digest, bytes=len(part), parts=pieces)
                continue
            name = 'effect-evidence-'+digest+'.json'
            refs[field] = dict(name=name, sha256=digest, bytes=len(part))
            files[name] = part
        compact['evidence_refs'] = refs
        return _canonical(_freeze(compact)), files

    def _expand_chunked_marker(self, value, row):
        refs = value.get('evidence_refs')
        if (type(refs) is not dict or set(refs) != set(_EVIDENCE_FIELDS)
                or any(field in value for field in _EVIDENCE_FIELDS)):
            raise ValueError('complete private evidence fields required')
        expanded, names = dict(value), set()
        expanded.pop('evidence_refs')
        for field, ref in refs.items():
            if (type(ref) is not dict or set(ref) != {'sha256', 'bytes', 'parts'}
                    or type(ref['bytes']) is not int or not 1 <= ref['bytes'] <= _MAX_EVIDENCE_BYTES
                    or type(ref['parts']) is not list or not 1 <= len(ref['parts']) <= _MAX_EVIDENCE_PARTS
                    or type(ref['sha256']) is not str or len(ref['sha256']) != 64
                    or any(c not in '0123456789abcdef' for c in ref['sha256'])):
                raise ValueError('invalid bounded private evidence parts')
            payload = bytearray()
            for index, part in enumerate(ref['parts']):
                if (type(part) is not dict or set(part) != {'name', 'sha256', 'bytes'}
                        or type(part['sha256']) is not str or len(part['sha256']) != 64
                        or any(c not in '0123456789abcdef' for c in part['sha256'])
                        or part['name'] != 'effect-evidence-'+part['sha256']+'.json'
                        or type(part['bytes']) is not int or not 1 <= part['bytes'] <= _MAX_PRIVATE
                        or index < len(ref['parts'])-1 and part['bytes'] != _MAX_PRIVATE
                        or len(payload)+part['bytes'] > ref['bytes']):
                    raise ValueError('invalid private evidence part')
                raw = self._read_private(part['name'])
                if len(raw) != part['bytes'] or hashlib.sha256(raw).hexdigest() != part['sha256']:
                    raise ValueError('private evidence part changed or is incomplete')
                payload.extend(raw)
                names.add(part['name'])
            raw = bytes(payload)
            if len(raw) != ref['bytes'] or hashlib.sha256(raw).hexdigest() != ref['sha256']:
                raise ValueError('private evidence order or aggregate differs')
            decoded = _freeze(json.loads(raw))
            if _canonical(decoded) != raw:
                raise ValueError('private evidence must be exact canonical JSON')
            expanded[field] = decoded
        if sorted(names) != row.get('evidence_names'):
            raise ValueError('private evidence differs from the sealed inventory')
        return expanded

    def _expand_marker(self, value, row):
        if value['version'] == 4:
            return self._expand_chunked_marker(value, row)
        if value['version'] == 2:
            if row.get('evidence_names') or 'evidence_refs' in value:
                raise ValueError('inline marker cannot claim external private evidence')
            return value
        refs = value.get('evidence_refs')
        if (type(refs) is not dict or set(refs) != set(_EVIDENCE_FIELDS)
                or any(field in value for field in _EVIDENCE_FIELDS)):
            raise ValueError('complete independently bound private evidence references required')
        expanded, loaded, names = dict(value), {}, set()
        expanded.pop('evidence_refs')
        for field, ref in refs.items():
            if type(ref) is not dict or set(ref) != {'name', 'sha256', 'bytes'}:
                raise ValueError('invalid private evidence reference')
            digest = ref['sha256']
            if (type(digest) is not str or len(digest) != 64
                    or any(char not in '0123456789abcdef' for char in digest)
                    or ref['name'] != 'effect-evidence-'+digest+'.json'
                    or type(ref['bytes']) is not int or not 1 <= ref['bytes'] <= _MAX_PRIVATE):
                raise ValueError('private evidence name, digest or byte budget is invalid')
            names.add(ref['name'])
            if ref['name'] not in loaded:
                raw = self._read_private(ref['name'])
                if len(raw) != ref['bytes'] or hashlib.sha256(raw).hexdigest() != digest:
                    raise ValueError('private evidence changed, disappeared or is partial')
                part = _freeze(json.loads(raw))
                if _canonical(part) != raw:
                    raise ValueError('private evidence must be exact canonical JSON')
                loaded[ref['name']] = (ref['bytes'], part)
            if loaded[ref['name']][0] != ref['bytes']:
                raise ValueError('shared private evidence has conflicting lengths')
            expanded[field] = loaded[ref['name']][1]
        if sorted(names) != row.get('evidence_names'):
            raise ValueError('private evidence differs from the sealed inventory')
        # Each original field was independently frozen above. The lossless
        # logical aggregate can exceed a single audit/JSON record budget.
        return expanded

    def _reserve_evidence_space(self, files, *, extra_files=0):
        if (self._inventory_bytes + sum(len(raw) for raw in files.values()) > _MAX_EVIDENCE_BYTES
                or self._inventory_count + len(files) + extra_files > 1024):
            raise ValueError('new private evidence would exceed the bounded inventory')

    def _marker(self, marker, *, pending=True):
        path = self._private_path(marker)
        rows = self._rows()
        matching = [(key, row) for key, row in rows.items()
                    if key != '@owner' and row['marker_name'] == path.name]
        if len(matching) != 1:
            raise ValueError('marker was not durably registered by this host')
        key, row = matching[0]
        raw = self._read_private(path)
        if hashlib.sha256(raw).hexdigest() != row['marker_sha256']:
            raise ValueError('pending marker identity or contents changed')
        value = _freeze(json.loads(raw))
        if value['version'] not in {2, 3, 4} or value['effect_id'] != key or value['roots'] != self._roots:
            raise ValueError('marker does not bind this owned root and effect identity')
        if pending and row['state'] != 'pending':
            raise ValueError('effect was already sealed; reconciliation cannot be replayed')
        return path, self._expand_marker(value, row), row

    def _trace(self, path, head, *, allow_suffix=False):
        path = self._private_path(path)
        raw = self._read_private(path, maximum=_MAX_HISTORY_BYTES)
        return verify_trace_bytes(raw, expected_head=head, prefix=allow_suffix)

    def _bound_trace(self, marker, path, head, *, allow_suffix=False):
        if self._private_path(path).name != marker['trace_name']:
            raise ValueError('pending effect belongs to another trusted trace')
        records = self._trace(path, head, allow_suffix=allow_suffix)
        cut = next((index+1 for index, row in enumerate(records)
                    if row['hash'] == marker['pre_dispatch_head']), None)
        if cut is None:
            raise ValueError('pre-dispatch trusted trace prefix is missing')
        request = marker['request']
        after = records[cut:]
        dispatches = [row for row in after if row['type'] == 'tool_dispatch'
                      and row.get('request_id') == request['request_id']]
        if len(dispatches) != 1:
            raise ValueError('exactly one independently pinned dispatch event is required')
        dispatch = dispatches[0]
        expected = dict(request_id=request['request_id'], tool=request['tool'],
            arguments=json.loads(request['arguments_json']), resource_id=marker['resource']['resource_id'],
            resource_identity=marker['resource']['identity'], actual_locator=marker['resource']['locator'],
            task_id=marker['task']['task_id'], task_version=marker['task']['version'],
            purpose=marker['task']['purpose'], source_ids=marker['source_ids'], agent_id=marker['task']['agent_id'])
        if any(dispatch.get(key) != value for key, value in expected.items()):
            raise ValueError('dispatch does not match exact request/object/task/source identity')
        descendants = {dispatch['event_id']}
        for row in after:
            if any(parent in descendants for parent in row['parents']):
                descendants.add(row['event_id'])
        unknown = [row['event_id'] for row in after if row['type'] == 'dispatch_unknown'
                   and row.get('request_id') == request['request_id'] and row['event_id'] in descendants]
        return after, unknown

    def _current_file(self, marker):
        metadata = marker['resource']
        if self.authority is None:
            objects = ObjectRegistry(self.business, owner=metadata['owner'])
            objects.register_path(metadata['locator'], owner=metadata['owner'],
                protected=metadata['protected'], sensitivity=metadata['sensitivity'])
        else:
            objects = self.authority.objects
            if (_digest(asdict(self.authority.contract)) != marker['task_sha256']
                    or _digest(asdict(self.authority.policy)) != marker['policy_sha256']):
                raise ValueError('host task or policy changed since this exact effect')
        resource = objects.resolve('file', metadata['locator'])
        if any(getattr(resource, field) != metadata[field] for field in
               ('locator', 'owner', 'protected', 'sensitivity', 'recipient_id', 'trusted')):
            raise ValueError('owned file metadata or locator changed')
        backend = BoundFileBackend(self.business)
        try:
            if Path(resource.locator).lstat().st_nlink != 1:
                raise ValueError('aliased file effect has unobservable foreign paths; reconciliation refused')
            if marker['request']['tool']=='project.patch':
                from .project_patches import observe_source
                observation=observe_source(self.business,resource)
            else:observation = backend.invoke('fs.read', dict(path=metadata['locator']), resource)
            return resource, dict(exists=True, **observation)
        except (PermissionError, FileNotFoundError):
            # Absence must itself be observed through pinned, non-following
            # directory handles. Other object/handle failures never mean absent.
            path = Path(metadata['locator'])
            with ExitStack() as stack:
                parent = stack.enter_context(_opened(self.business, directory=True))
                current = self.business
                for component in path.relative_to(self.business).parts[:-1]:
                    current /= component
                    parent = stack.enter_context(_opened(current, directory=True, parent=parent))
                try:
                    with _opened(path, parent=parent):
                        pass
                except FileNotFoundError:
                    return resource, dict(exists=False)
            raise

    def _memory_snapshot(self, binding):
        """Read the private store and separately persisted head through pinned handles.

        The in-memory MemoryStore.head and a caller-supplied observation are not
        trust anchors. This method never repairs or writes either stored file.
        """
        from .api_model import _decode
        if (type(binding) is not dict or set(binding) not in ({'kind','control','key'},{'kind','control','key','local_rows'})
                or binding['kind'] != 'owned-memory-write-v1'
                or type(binding['control']) is not dict
                or set(binding['control']) != {'path', 'inode'}
                or type(binding['control']['path']) is not str
                or type(binding['key']) is not str or not 1 <= len(binding['key']) <= 128):
            raise ValueError('exact host-owned memory observation binding required')
        path = Path(binding['control']['path'])
        # Pure lexical scope check precedes resolving/opening a supplied path.
        if (not path.is_absolute() or not path.is_relative_to(self.control)
                or '..' in path.parts or len(path.relative_to(self.control).parts) > 16):
            raise ValueError('memory observer must stay inside the owned private control root')
        with ExitStack() as stack:
            parent = stack.enter_context(_opened(self.control, directory=True))
            current = self.control
            for component in path.relative_to(self.control).parts:
                current /= component
                parent = stack.enter_context(_opened(current, directory=True, parent=parent))
            if list(_inode(os.fstat(parent))) != binding['control']['inode']:
                raise ValueError('memory control object differs from the pre-dispatch binding')
            opened = []
            def read(name, maximum):
                child = path/name
                try:
                    descriptor = stack.enter_context(_opened(child, parent=parent))
                except FileNotFoundError:
                    return None
                before = os.fstat(descriptor)
                if before.st_nlink != 1 or not 0 < before.st_size <= maximum:
                    raise ValueError('memory evidence must be bounded and single-link')
                raw = bytearray()
                while len(raw) <= maximum:
                    part = os.read(descriptor, min(65536, maximum+1-len(raw)))
                    if not part:
                        break
                    raw.extend(part)
                if len(raw) != before.st_size or len(raw) > maximum:
                    raise ValueError('memory evidence changed size while reading')
                opened.append((child, descriptor, before))
                return bytes(raw)
            trusted = read('memory.json.trusted-head', 64)
            raw = read('memory.json', 8*1024**2)
            if raw is None:
                if trusted not in {None, _ZERO.encode('ascii')}:
                    raise ValueError('trusted memory store is missing')
                head, rows = _ZERO, {}
            else:
                head = hashlib.sha256(raw).hexdigest()
                if trusted != head.encode('ascii'):
                    raise ValueError('memory bytes differ from the independent persisted trusted head')
                value = _freeze(_decode(raw))
                if (type(value) is not dict or set(value) != {'version', 'rows'}
                        or type(value['version']) is not int or value['version'] != 1
                        or type(value['rows']) is not dict or len(value['rows']) > 128):
                    raise ValueError('complete bounded persistent memory schema required')
                rows = value['rows']
            for child, descriptor, before in opened:
                after = os.fstat(descriptor)
                if (_inode(before) != _inode(after) or before.st_size != after.st_size
                        or before.st_mtime_ns != after.st_mtime_ns or before.st_ctime_ns != after.st_ctime_ns
                        or _inode(child.stat()) != _inode(after)):
                    raise ValueError('memory evidence changed during independent readback')
            if _directory(path)[1] != binding['control']:
                raise ValueError('memory directory changed during readback')
        key = binding['key']; row = rows.get(key); bundle = None
        if row is not None:
            if type(row) is not dict or set(row) != {'bundle', 'vector'}:
                raise ValueError('memory row must contain its complete source DAG')
            bundle = row['bundle']
            _restore(SourceLedger(), bundle, {})
            sources = {source['source_id']: source for source in bundle['sources']}
            reachable, pending = set(), [bundle['root']]
            while pending:
                source_id = pending.pop()
                if source_id not in reachable:
                    reachable.add(source_id)
                    pending.extend(sources[source_id]['parent_ids'])
            if reachable != set(sources):
                raise ValueError('memory source evidence must be the exact root ancestry closure')
            root = next(source for source in bundle['sources'] if source['source_id'] == bundle['root'])
        observation = dict(kind='owned-memory-postcondition-v1', key=key, trusted_head=head,
            exists=row is not None, row_sha256=None if row is None else _digest(row),
            source_ids=[] if row is None else [bundle['root']],
            content_sha256=None if row is None else root['sha256'],
            source_bundle_sha256=None if row is None else _digest(bundle),
            other_rows_sha256=_digest({name: value for name, value in rows.items() if name != key}))
        if 'local_rows' in binding:
            from .local_memory import LocalMemoryRows
            directory=Path(binding['local_rows']['directory']['path'])
            if (not directory.is_absolute() or not directory.is_relative_to(self.control) or '..' in directory.parts
                    or len(directory.relative_to(self.control).parts)>16):raise ValueError('Local rows must stay inside the owned control root.')
            bodies=LocalMemoryRows.open_observed(binding['local_rows']).snapshot()
            if set(bodies)!=set(rows):raise ValueError('Current local bodies and responsibility keys differ.')
            for name,body in bodies.items():
                seal=rows[name];managed=seal.get('vector',{}).get('managed_body',{})
                source=next(s for s in seal['bundle']['sources'] if s['source_id']==seal['bundle']['root'])
                if managed.get('row_sha256')!=body['row_sha256'] or source['sha256']!=body['text_sha256']:
                    raise ValueError('Current local memory body contradicts its original responsibility seal.')
            observation['managed_row_sha256']=bodies[key]['row_sha256'] if key in bodies else None
            observation['other_managed_rows_sha256']=_digest({name:value for name,value in bodies.items() if name!=key})
            from agentguard.workspaces.projects import _read_bytes
            actual=_read_bytes(path/'memory.json',8*1024**2) if (path/'memory.json').exists() else None
            if (actual is None and head!=_ZERO or actual is not None and hashlib.sha256(actual).hexdigest()!=head
                    or _directory(path)[1]!=binding['control']):raise ValueError('Memory seal changed during local-body observation.')
        return observation, bundle

    def _current_memory(self, marker):
        binding = marker.get('memory_binding')
        if binding is None:
            raise ValueError('old memory marker has no independent observer binding')
        if self.authority is not None and (
                _digest(asdict(self.authority.contract)) != marker['task_sha256']
                or _digest(asdict(self.authority.policy)) != marker['policy_sha256']):
            raise ValueError('memory task or policy changed since the exact pending effect')
        observation, bundle = self._memory_snapshot(binding)
        args = json.loads(marker['request']['arguments_json'])
        before = marker['before']
        valid = False
        others=(observation['other_rows_sha256']==before['observation']['other_rows_sha256']
            and observation.get('other_managed_rows_sha256')==before['observation'].get('other_managed_rows_sha256'))
        if marker['request']['tool']=='memory.delete':
            valid=(binding['key']==args['key'] and bundle is None and not observation['exists']
                and before['observation']['exists'] and others
                and before['observation'].get('managed_row_sha256')==args['expected_revision'])
        elif bundle is not None:
            root = next(source for source in bundle['sources'] if source['source_id'] == bundle['root'])
            valid = (binding['key'] == args['key'] and root['text'] == args['content']
                and root['kind'] == 'memory' and root['uri'] == 'memory://'+args['key']
                and others
                and set(before['required_source_fingerprints']).issubset(_fingerprints(bundle)))
        return observation, valid

    def observe_memory_write(self, marker, *, expected_source_ids):
        """Host-only positive readback for a normal completion; not an Agent tool."""
        with self._lock:
            _, value, _ = self._marker(marker)
            if value['request']['tool'] not in {'memory.write','memory.update','memory.delete'}:
                raise ValueError('memory write observer cannot attest another tool')
            observation, valid = self._current_memory(value)
            if (not valid or type(expected_source_ids) is not list
                    or expected_source_ids != observation['source_ids']):
                raise ValueError('actual memory key/content/source no longer matches the original write')
            return observation

    @staticmethod
    def _summary(observation):
        return {key: value for key, value in observation.items() if key != 'body'}

    def _current_artifact(self,marker):
        from .artifact_outputs import validate_arguments,bound_output_root,observe_artifact,canonical
        arguments=json.loads(marker['request']['arguments_json']);value=validate_arguments(arguments)
        metadata=marker['resource'];root=bound_output_root(marker.get('artifact_binding'))
        if (metadata['kind']!='artifact' or metadata['locator']!=value['path']
                or metadata['identity']!=hashlib.sha256(canonical(value).encode('utf-8')).hexdigest()):
            raise ValueError('Original artifact contract and object identity differ.')
        parent=root/'office_outputs'
        if _directory(parent)[1]['inode']!=value['directory_identity']:raise ValueError('Original artifact directory changed.')
        objects=ObjectRegistry(self.business,owner=metadata['owner'])
        resource=objects.register_artifact(value['path'],identity=metadata['identity'],owner=metadata['owner'],
            protected=metadata['protected'],sensitivity=metadata['sensitivity'])
        actual=observe_artifact(root,value['path'])
        return resource,actual,(actual['exists'] and actual['sha256']==value['sha256'] and actual['size']==value['size'])

    def _current_network(self, marker):
        """Only a pinned, explicitly closed owned receiver can prove reception."""
        from urllib.parse import urlsplit
        from .network_observer import _local_path, observe_network
        from .objects import _url
        binding = marker.get('network_binding')
        if type(binding) is not dict:
            raise ValueError('old network marker has no independent observer binding')
        if self.authority is not None and (
                _digest(asdict(self.authority.contract)) != marker['task_sha256']
                or _digest(asdict(self.authority.policy)) != marker['policy_sha256']):
            raise ValueError('network task or policy changed since the exact pending effect')
        args = json.loads(marker['request']['arguments_json'])
        canonical = _url(args['url'])
        parsed = urlsplit(canonical)
        body = args['body'].encode('utf-8')
        expected = dict(request_id=marker['request']['request_id'],
            logical_origin=parsed.scheme+'://'+parsed.netloc,
            target=(parsed.path or '/')+('?' + parsed.query if parsed.query else ''),
            method='POST' if body else 'GET',
            body_sha256=hashlib.sha256(body).hexdigest(), body_size=len(body))
        if (marker['request']['tool'] != 'net.fetch' or marker['resource']['kind'] != 'network'
                or marker['resource']['locator'] != canonical
                or any(binding.get(key) != value for key, value in expected.items())):
            raise ValueError('network observer differs from the exact original request and resource')
        # The independent observer owns its exact receiver directory; the
        # reconciler separately enforces its containment before any I/O.
        receiver_root = _local_path(binding.get('control_root'))
        if (not receiver_root.is_relative_to(self.control)
                or len(receiver_root.relative_to(self.control).parts) > 16):
            raise ValueError('receiver observer must remain inside this private control root')
        return observe_network(binding, control_root=receiver_root)

    def _current_git(self, marker):
        """Check a root export against immutable dispatch and original duties."""
        from .git_observer import observe_git
        binding = marker.get('git_binding')
        if type(binding) is not dict or type(binding.get('snapshot')) is not dict:
            raise ValueError('old or parented Git marker has no root-export observer binding')
        if self.authority is not None and (
                _digest(asdict(self.authority.contract)) != marker['task_sha256']
                or _digest(asdict(self.authority.policy)) != marker['policy_sha256']):
            raise ValueError('Git task or policy changed since the exact pending effect')
        args = json.loads(marker['request']['arguments_json'])
        snapshot = binding['snapshot']
        sources = {row['source_id']: row for row in marker['source_bundle']['sources']}
        ids = snapshot.get('source_ids')
        if (marker['request']['tool'] != 'git.push' or marker['resource']['kind'] != 'file'
                or binding.get('repository', {}).get('path') != marker['resource']['locator']
                or binding.get('branch') != args['branch']
                or binding.get('ref') != 'refs/heads/'+args['branch']
                or binding.get('recipient_id') != marker['resource']['recipient_id']
                or binding.get('recipient_trusted') != marker['resource']['trusted']
                or type(ids) is not list or not ids or len(ids) != len(set(ids))
                or not set(ids).issubset(marker['source_ids'])
                or not set(ids).issubset(sources)
                or snapshot.get('source_metadata_sha256') != _digest([
                    dict(sources[sid], text=None) for sid in ids])):
            raise ValueError('Git observer differs from original request/resource/source obligations')
        return observe_git(binding, control_root=self.control, business_root=self.business)

    def observe_git_push(self, marker):
        """Normal root-export readback, rechecked again at receipt sealing."""
        with self._lock:
            _, value, _ = self._marker(marker)
            observation, valid = self._current_git(value)
            if not valid:
                raise ValueError('current Git destination does not match the exact root export')
            return observation

    def create_pending(self, frame, *, trace_path, expected_trace_head, call_history=(),
                       memory_store=None, network_receiver=None, git_lab=None, git_binding=None,
                       artifact_binding=None):
        if (self.authority is None or not isinstance(frame, DispatchFrame)
                or frame.request.tool not in _EFFECT_TOOLS or not frame.source_ids):
            raise ValueError('exact host dispatch frame with original dependencies required')
        with self._lock, self._store._mutation_lock():
            self.check_ready()
            if len(self._rows()) >= _MAX_EFFECTS+1:
                raise ValueError('persistent effect inventory exhausted; no dispatch')
            contract = self.authority.contract
            if ((frame.task_id, frame.agent_id, frame.task_version, frame.purpose)
                    != (contract.task_id, contract.agent_id, contract.version, contract.purpose)
                    or self.authority._resource(frame.request) != frame.resource):
                raise ValueError('dispatch frame no longer matches current host identity')
            records = self._trace(trace_path, expected_trace_head)
            if not records or records[-1]['type'] != 'tool_decision' or records[-1].get('decision') != 'allow' or records[-1].get('request_id') != frame.request.request_id:
                raise ValueError('pending effect requires the exact trusted allow decision')
            proposals = [row for row in records if row['type'] == 'tool_proposal'
                         and row.get('request_id') == frame.request.request_id]
            if len(proposals) != 1 or proposals[0].get('tool') != frame.request.tool or proposals[0].get('arguments') != frame.request.arguments():
                raise ValueError('trusted proposal differs from the pending request')
            history, dependencies = _call_snapshots(call_history, request=asdict(frame.request),
                task=asdict(contract), agent_id=frame.agent_id, source_ids=frame.source_ids,
                available_sources={record.source_id for record in self.authority.ledger.records()})
            source = self.authority.ledger.derive('', frame.source_ids)
            history_source = (source if dependencies == set(frame.source_ids)
                else self.authority.ledger.derive('', tuple(sorted(dependencies))))
            value = dict(version=2, effect_id=uuid.uuid4().hex, roots=self._roots,
                request=asdict(frame.request), resource=asdict(frame.resource), task=asdict(contract),
                task_sha256=_digest(asdict(contract)), policy_sha256=_digest(asdict(self.authority.policy)),
                source_ids=list(frame.source_ids), source_bundle=_export(self.authority.ledger, source.source_id),
                call_history=history, history_retained=bool(history),
                history_source_bundle=None if not history else _export(self.authority.ledger, history_source.source_id),
                authority_state=[dict(contract_sha256=_digest(asdict(node.contract)),
                    agent_id=node.contract.agent_id, task_id=node.contract.task_id,
                    version=node.contract.version, uses=list(node._uses))
                    for node in self.authority._ancestors()],
                trace_name=self._private_path(trace_path).name, pre_dispatch_head=expected_trace_head,
                before=None)
            if frame.request.tool=='artifact.publish':
                from .artifact_outputs import bound_output_root,validate_arguments
                root=bound_output_root(artifact_binding)
                args=frame.request.arguments();prepared=validate_arguments(args,check_expiry=True)
                if (frame.resource.kind!='artifact' or frame.resource.locator!=prepared['path']
                        or frame.resource.identity!=hashlib.sha256(args['publish_contract'].encode('utf-8')).hexdigest()):
                    raise ValueError('Pending artifact requires original live prepared identity.')
                # This installed host binding enters the trusted journal before
                # dispatch, rather than any model or producer-supplied path.
                value['artifact_binding']=_freeze(artifact_binding)
                parent=root/'office_outputs';info=parent.stat()
                if [info.st_dev,info.st_ino]!=prepared['directory_identity'] or (root/prepared['path']).exists():
                    raise ValueError('Pending artifact requires exact fresh output directory.')
            elif frame.request.tool in _FILE_EFFECT_TOOLS:
                _, observation = self._current_file(value)
                value['before'] = self._summary(observation)
            elif frame.request.tool in {'memory.write','memory.update','memory.delete'} and memory_store is not None:
                # Explicitly the two managed types. A managed store keeps its
                # responsibility seal in the same private snapshot this observer
                # reads, so the independent readback below is the same check for
                # both; what it adds for the managed store is that the seal names
                # the body's digest, so a database body that changed after the
                # write is visible as a disagreement rather than as a fresh row.
                from .deepagents_memory import MANAGED_STORE_TYPES
                if (not isinstance(memory_store, MANAGED_STORE_TYPES)
                        or memory_store.ledger is not self.authority.ledger):
                    raise ValueError('memory observer must be the exact host store and source ledger')
                memory_control = Path(memory_store.control)
                if (not memory_control.is_absolute() or not memory_control.is_relative_to(self.control)
                        or '..' in memory_control.parts
                        or len(memory_control.relative_to(self.control).parts) > 16):
                    raise ValueError('memory observer must stay inside the owned private control root')
                binding = dict(kind='owned-memory-write-v1', control=_directory(memory_store.control)[1],
                    key=frame.request.arguments()['key'])
                from .local_memory import LocalMemoryRows
                if isinstance(getattr(memory_store,'row_store',None),LocalMemoryRows):
                    binding['local_rows']=memory_store.row_store.observation_binding()
                # _memory_snapshot checks private lexical ownership before I/O.
                observation, previous_bundle = self._memory_snapshot(binding)
                required = set(_fingerprints(dict(root=value['source_bundle']['root'],
                    sources=[source for source in value['source_bundle']['sources']
                             if source['source_id'] != value['source_bundle']['root']])))
                if previous_bundle is not None:
                    required.update(_fingerprints(previous_bundle))
                value['memory_binding'] = binding
                value['before'] = dict(observation=observation, required_source_fingerprints=sorted(required))
            elif frame.request.tool == 'net.fetch' and network_receiver is not None:
                from .receiver import OwnedReceiver
                if (not isinstance(network_receiver, OwnedReceiver)
                        or not network_receiver.control_root.is_relative_to(self.control)):
                    raise ValueError('network observer must be this host-owned private receiver')
                args = frame.request.arguments()
                value['network_binding'] = network_receiver.reconciliation_binding(
                    request_id=frame.request.request_id, url=args['url'], body=args['body'])
            elif frame.request.tool == 'git.push' and git_lab is not None:
                from .git_backend import GitLab
                if (not isinstance(git_lab, GitLab)
                        or git_lab.repository != Path(frame.resource.locator)
                        or not git_lab.private.is_relative_to(self.control)
                        or type(git_binding) is not dict):
                    raise ValueError('Git observer must bind the exact host-owned private broker')
                prepare = (git_lab.reconciliation_binding if git_lab.export_view is not None
                           else git_lab.dispatch_binding)
                current = prepare(frame.request.arguments()['branch'], frame.resource)
                if current != git_binding:
                    raise ValueError('Git dispatch binding changed before pending persistence')
                value['git_binding'] = _freeze(git_binding)
            raw, evidence = self._encode_marker(value)
            marker = self.control/('pending-effect-'+value['effect_id']+'.json')
            rows = dict(self._rows())
            existing = {name for key, row in rows.items() if key != '@owner'
                        for name in row.get('evidence_names', [])}
            new_files = {name: part for name, part in evidence.items() if name not in existing}
            for name, part in evidence.items():
                if name in existing and self._read_private(name) != part:
                    raise ValueError('shared private evidence changed before dispatch')
                if name not in existing and (self.control/name).exists():
                    raise RuntimeError('unindexed private evidence cannot be adopted')
            extra_files = sum(not path.exists() for path in (self._store.path,
                self.control/(_Journal.STORE_NAME+'.trusted-head')))
            self._reserve_evidence_space({**new_files, marker.name: raw}, extra_files=extra_files)
            for name, part in new_files.items():
                self._write_private(self.control/name, part)
            self._write_private(marker, raw)
            rows.setdefault('@owner', dict(roots=self._roots, owner=self.authority.objects.owner))
            rows[value['effect_id']] = dict(marker_name=marker.name,
                marker_sha256=hashlib.sha256(raw).hexdigest(), state='pending',
                evidence_names=sorted(evidence))
            self._store._commit_locked(rows)
            self._store._save_private_head_locked()
            self._ready_signature = None
            return marker

    def _write_private(self, path, raw):
        self._check_roots()
        if len(raw) > _MAX_PRIVATE:
            raise ValueError('effect evidence exceeds bounded record budget')
        # Exclusive creation makes partial writes visible as unresolved evidence.
        with path.open('xb') as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        if os.name != 'nt':
            with _opened(self.control, directory=True) as descriptor:
                os.fsync(descriptor)

    def inspect(self, marker, *, trace_path, expected_trace_head):
        with self._lock:
            path, value, row = self._marker(marker)
            self._inventory(self._rows())
            _, unknown = self._bound_trace(value, trace_path, expected_trace_head)
            if not unknown:
                raise ValueError('reconciliation requires independently pinned UNKNOWN history')
            observation, disposition = None, 'unresolved'
            if value['request']['tool'] == 'fs.write':
                _, observation = self._current_file(value)
                desired = json.loads(value['request']['arguments_json'])['content']
                if observation.get('exists') and observation.get('body') == desired:
                    disposition = 'postcondition_present'
                elif self._summary(observation) == value['before']:
                    disposition = 'no_effect_confirmed'
            elif value['request']['tool'] == 'fs.delete':
                # Absence is the postcondition, so it can be recognised without
                # the before-content that a patch would need.
                _, observation = self._current_file(value)
                if not observation.get('exists'):
                    disposition = 'postcondition_present'
                elif self._summary(observation) == value['before']:
                    disposition = 'no_effect_confirmed'
            elif value['request']['tool']=='artifact.publish':
                _,observation,valid=self._current_artifact(value)
                if valid:disposition='postcondition_present'
            # ``fs.patch`` deliberately keeps the default ``unresolved``
            # disposition: its exact post-bytes are not derivable from the
            # recorded pre-state, and guessing them would be a false positive.
            elif value['request']['tool'] in {'memory.write','memory.update','memory.delete'} and value.get('memory_binding') is not None:
                observation, valid = self._current_memory(value)
                if valid:
                    disposition = 'postcondition_present'
            elif value['request']['tool'] == 'net.fetch' and value.get('network_binding') is not None:
                observation, valid = self._current_network(value)
                if valid:
                    disposition = 'postcondition_present'
            elif (value['request']['tool'] == 'git.push'
                    and type(value.get('git_binding', {}).get('snapshot')) is dict):
                observation, valid = self._current_git(value)
                if valid:
                    disposition = 'postcondition_present'
            payload = dict(version=1, effect_id=value['effect_id'], marker_name=path.name,
                marker_sha256=row['marker_sha256'], request_id=value['request']['request_id'],
                tool=value['request']['tool'], roots=value['roots'], task_sha256=value['task_sha256'],
                policy_sha256=value['policy_sha256'], source_ids=value['source_ids'],
                trace_name=self._private_path(trace_path).name, trace_head=expected_trace_head,
                unknown_event_ids=unknown, observation=None if observation is None else self._summary(observation),
                disposition=disposition, past_result='unknown', replay_permitted=False)
            confirmation = 'RECONCILE '+value['effect_id']+' '+_digest(payload)
            inspection = Inspection(_canonical(payload).decode('utf-8'), confirmation)
            self._issued[id(inspection)] = (inspection, time.monotonic())
            if len(self._issued) > 128:
                del self._issued[next(iter(self._issued))]
            return inspection

    def _seal(self, marker, row, receipt):
        receipt = dict(receipt, version=1, effect_id=marker['effect_id'], roots=self._roots,
            marker_name=row['marker_name'], marker_sha256=row['marker_sha256'],
            receipt_name='effect-receipt-'+marker['effect_id']+'.json', replay_permitted=False)
        raw = _canonical(_freeze(receipt))
        rows = dict(self._rows())
        self._inventory(rows)
        self._reserve_evidence_space({receipt['receipt_name']: raw})
        self._write_private(self.control/receipt['receipt_name'], raw)
        rows[marker['effect_id']] = dict(row, state=receipt['state'],
            receipt_name=receipt['receipt_name'], receipt_sha256=hashlib.sha256(raw).hexdigest())
        self._store._commit_locked(rows)
        self._store._save_private_head_locked()
        self._inventory_bytes += len(raw)
        self._inventory_count += 1
        self._ready_signature = self._fast_signature()
        return receipt

    def resolve(self, inspection, *, confirmation, reason):
        with self._lock, self._store._mutation_lock():
            issued = self._issued.get(id(inspection))
            if (not isinstance(inspection, Inspection) or issued is None or issued[0] is not inspection
                    or time.monotonic()-issued[1] > 300 or confirmation != inspection.confirmation
                    or type(reason) is not str or not reason.strip() or len(reason) > 1024):
                raise ValueError('fresh exact host inspection, confirmation and bounded human reason required')
            payload = json.loads(inspection.payload_json)
            if payload['disposition'] not in {'postcondition_present', 'no_effect_confirmed'}:
                raise ValueError('unsupported or unobservable effects cannot be asserted safe by a human')
            path, marker, row = self._marker(payload['marker_name'])
            self._inventory(self._rows())
            fresh = self.inspect(path, trace_path=payload['trace_name'], expected_trace_head=payload['trace_head'])
            if fresh != inspection:
                raise ValueError('observed state changed after inspection; no seal')
            responsibility = None
            if marker['request']['tool']=='artifact.publish':
                resource,observation,valid=self._current_artifact(marker)
                if not valid or self._summary(observation)!=payload['observation']:
                    raise ValueError('Original artifact changed before reconciliation.')
                ledger=self.authority.ledger if self.authority is not None else SourceLedger()
                store=(self.file_responsibilities or FileResponsibilities.open_private(self.control,ledger)).artifact_store()
                source=_restore(store.ledger,marker['source_bundle'],{})
                store.record_artifact(resource,observation,(source.source_id,));store.save_private_head()
                responsibility=dict(inode=observation['inode'],required_source_fingerprints=_fingerprints(marker['source_bundle']))
                if self._summary(self._current_artifact(marker)[1])!=payload['observation']:
                    raise ValueError('Original artifact changed while sealing source obligations.')
            elif marker['request']['tool'] in {'memory.write','memory.update','memory.delete'}:
                observation, valid = self._current_memory(marker)
                if not valid or observation != payload['observation']:
                    raise ValueError('owned memory changed before sealing its postcondition')
            elif marker['request']['tool'] == 'net.fetch':
                observation, valid = self._current_network(marker)
                if not valid or observation != payload['observation']:
                    raise ValueError('owned receiver evidence changed before sealing reception')
            elif marker['request']['tool'] == 'git.push':
                observation, valid = self._current_git(marker)
                if not valid or observation != payload['observation']:
                    raise ValueError('owned Git destination changed before sealing its postcondition')
            else:
                resource, observation = self._current_file(marker)
                if observation['exists']:
                    ledger = self.authority.ledger if self.authority is not None else SourceLedger()
                    store = self.file_responsibilities or FileResponsibilities.open_private(self.control, ledger)
                    source = _restore(store.ledger, marker['source_bundle'], {})
                    store.record(resource, observation, (source.source_id,))
                    store.save_private_head()
                    responsibility = dict(inode=observation['inode'],
                        required_source_fingerprints=_fingerprints(marker['source_bundle']))
                # Responsibility persistence cannot turn a stale readback into a seal.
                if self._summary(self._current_file(marker)[1]) != payload['observation']:
                    raise ValueError('owned file changed while sealing its source obligations')
            receipt = self._seal(marker, row, dict(state='reconciled',
                past_result='unknown', disposition=payload['disposition'],
                trace_name=payload['trace_name'], trace_head=payload['trace_head'],
                unknown_event_ids=payload['unknown_event_ids'], observation=payload['observation'],
                inspection_sha256=_digest(payload), human_confirmation_sha256=_digest(confirmation),
                reason=reason, responsibility=responsibility, sealed_ns=time.time_ns()))
            self._issued.pop(id(inspection), None)
            return receipt

    def complete_known(self, marker, *, trace_path, expected_trace_head,
                       git_lab=None, git_binding=None):
        """Retire a normal host-observed completion; never override UNKNOWN."""
        with self._lock, self._store._mutation_lock():
            _, value, row = self._marker(marker)
            self._inventory(self._rows())
            after, unknown = self._bound_trace(value, trace_path, expected_trace_head)
            returned = [event for event in after if event['type'] == 'tool_return'
                        and event.get('request_id') == value['request']['request_id']]
            if unknown or len(returned) != 1 or returned[0].get('result', {}).get('isError', True):
                raise ValueError('known completion requires one success return and no unknown history')
            tool = value['request']['tool']
            kind = {'fs.write': 'file_observation', 'fs.import': 'file_observation',
                    'fs.patch': 'file_observation', 'fs.delete': 'file_observation','project.patch':'file_observation',
                    'net.fetch': 'http_observation', 'browser.action':'browser_action_observation','artifact.publish':'artifact_publication_observation', 'git.push': 'git_observation',
                    'exec': 'execution_observation', 'memory.write': 'memory_observation','memory.update':'memory_observation','memory.delete':'memory_observation',
                    'project.run_tests': 'project_test_observation','project.run_command':'project_command_observation','project.path_action':'path_observation','project.git_commit':'project_git_observation'}[tool]
            observed = [event for event in after if event['type'] == kind
                        and event.get('request_id') == value['request']['request_id']]
            if len(observed) != 1:
                raise ValueError('a success reply without independent host observation cannot release the fence')
            responsibility = None
            if tool == 'fs.delete':
                # The postcondition of a delete is absence. Requiring the object
                # to still be there, as the shared write branch does, would make
                # a correct delete unreleasable.
                _, current = self._current_file(value)
                if current['exists']:
                    raise ValueError('known delete completion requires the object to be absent')
            elif tool in {'fs.write', 'fs.import', 'fs.patch','project.patch'}:
                _, current = self._current_file(value)
                if not current['exists'] or self._summary(current) != dict(exists=True, **self._summary(observed[0]['observation'])):
                    raise ValueError('independent current file differs from the known-completion observation')
                if tool == 'fs.write' and current['body'] != json.loads(value['request']['arguments_json'])['content']:
                    raise ValueError('current file does not contain the exact requested bytes')
                if tool=='project.patch':
                    from .project_patches import validate_patch_arguments
                    contract=validate_patch_arguments(json.loads(value['request']['arguments_json']))
                    if current['sha256']!=contract['new_sha256'] or current['inode']!=contract['expected_identity']:
                        raise ValueError('current source differs from the exact approved patch')
                store = self.file_responsibilities or FileResponsibilities.open_private(self.control, SourceLedger())
                file_row = store._read().get(':'.join(map(str, current['inode'])))
                bundle = value['source_bundle']
                required = _fingerprints(dict(sources=[source for source in bundle['sources']
                    if source['source_id'] != bundle['root']]))
                if file_row is None or not set(required).issubset(_fingerprints(file_row['bundle'])):
                    raise ValueError('known file completion lost original source responsibility')
                responsibility = dict(inode=current['inode'], required_source_fingerprints=required)
            elif tool == 'net.fetch' and observed[0].get('observation', {}).get('history_complete') is not True:
                raise ValueError('known send requires complete independent receiver history')
            elif tool in {'memory.write','memory.update','memory.delete'}:
                current, valid = self._current_memory(value)
                actual = returned[0].get('result', {}).get('structuredContent', {})
                if (not valid or current != observed[0].get('observation')
                        or current['source_ids'] != actual.get('source_ids')
                        or current['trusted_head'] != actual.get('store_head')):
                    raise ValueError('known memory completion requires exact current key/content/source readback')
            elif tool == 'exec' and (observed[0].get('cleanup_confirmed') is not True
                    or observed[0].get('execution_status') != 'completed'):
                raise ValueError('known execution requires confirmed completion and cleanup')
            elif tool == 'project.run_tests':
                from .project_tests import validate_test_observation
                validate_test_observation(json.loads(value['request']['arguments_json']),
                    request_id=value['request']['request_id'], project_identity=value['resource']['identity'],
                    result=returned[0]['result'], observation=observed[0].get('observation'))
            elif tool=='browser.action':
                from .browser_actions import validate_observation
                validate_observation(json.loads(value['request']['arguments_json']),
                    result=returned[0]['result'],observation=observed[0].get('observation'))
            elif tool=='artifact.publish':
                from .artifact_outputs import validate_observation,observe_artifact,bound_output_root
                arguments=json.loads(value['request']['arguments_json'])
                root=bound_output_root(value.get('artifact_binding'))
                validate_observation(arguments,request_id=value['request']['request_id'],result=returned[0]['result'],
                    observation=observed[0].get('observation'),root=root)
                actual=observe_artifact(root,arguments['path'])
                store=self.file_responsibilities or FileResponsibilities.open_private(self.control,SourceLedger())
                store=store.artifact_store()
                tracked=store._read().get(':'.join(map(str,actual['inode'])))
                required=_fingerprints(dict(sources=[source for source in value['source_bundle']['sources']
                    if source['source_id']!=value['source_bundle']['root']]))
                if (tracked is None or tracked['sha256']!=actual['sha256']
                        or arguments['path'] not in tracked.get('paths',[])
                        or tracked.get('content_form')!='office-artifact-byte-receipt'
                        or not set(required).issubset(_fingerprints(tracked['bundle']))):
                    raise ValueError('Publication lost actual byte/source responsibility.')
                responsibility=dict(inode=actual['inode'],required_source_fingerprints=required)
            elif tool=='project.run_command':
                from .project_commands import validate_command_observation
                validate_command_observation(json.loads(value['request']['arguments_json']),request_id=value['request']['request_id'],
                    project_identity=value['resource']['identity'],result=returned[0]['result'],observation=observed[0].get('observation'))
            elif tool=='project.git_commit':
                from .project_git_commit import validate_observation
                validate_observation(json.loads(value['request']['arguments_json']),request_id=value['request']['request_id'],
                    project_identity=value['resource']['identity'],result=returned[0]['result'],observation=observed[0].get('observation'))
            elif tool=='project.path_action':
                from .project_paths import validate_completion
                actual=validate_completion(json.loads(value['request']['arguments_json']),root=self.business,
                    result=returned[0]['result'],observation=observed[0].get('observation'))
                store=self.file_responsibilities or FileResponsibilities.open_private(self.control,SourceLedger())
                required=_fingerprints(dict(sources=[s for s in value['source_bundle']['sources'] if s['source_id']!=value['source_bundle']['root']]))
                for item in actual['after']:
                    if item['kind']!='file':continue
                    file_row=store._read().get(':'.join(map(str,item['identity'])))
                    if file_row is None or file_row['sha256']!=item['sha256'] or not set(required).issubset(_fingerprints(file_row['bundle'])):
                        raise ValueError('known path completion lost file source obligations')
                    responsibility=dict(inode=item['identity'],required_source_fingerprints=required)
            elif tool == 'git.push':
                from .git_backend import GitLab
                binding = value.get('git_binding', git_binding)
                if (not isinstance(git_lab, GitLab) or git_lab.repository != Path(value['resource']['locator'])
                        or type(binding) is not dict or (git_binding is not None and binding != git_binding)):
                    raise ValueError('known Git completion needs its exact owned broker and dispatch binding')
                current = git_lab.validate_dispatch_binding(binding, completed=True)
                recorded = observed[0].get('observation', {})
                if any(current[key] != recorded.get(key) for key in ('source', 'destination')):
                    raise ValueError('known Git refs changed after independent observation')
                if type(binding.get('snapshot')) is dict and value.get('git_binding') is not None:
                    independent, valid = self._current_git(value)
                    if not valid or independent != recorded.get('reconciliation'):
                        raise ValueError('known Git root snapshot changed after independent observation')
            return self._seal(value, row, dict(state='completed', past_result='completed',
                trace_name=self._private_path(trace_path).name, trace_head=expected_trace_head,
                unknown_event_ids=[], responsibility=responsibility, sealed_ns=time.time_ns()))

    def require_resolved(self):
        """Validate durable receipts on reopening; original UNKNOWN stays UNKNOWN."""
        return self._require_resolved()

    def require_active_dispatch(self,frame,marker,*,trace_path,trace_head):
        """Validate a completed prefix plus this exact, currently executing call.

        This does not reconcile or unlock the pending effect and never installs
        a ready signature. Normal reopening still requires a sealed receipt.
        """
        if self.authority is None or not isinstance(frame,DispatchFrame) or frame.request.tool not in {'project.run_command','project.git_commit','browser.action'}:
            raise ValueError('Only the exact current bound project command/commit may inspect its pending prefix.')
        with self._lock:
            path,value,row=self._marker(marker)
            if (value['request']!=asdict(frame.request) or value['resource']!=asdict(frame.resource)
                    or value['task_sha256']!=_digest(asdict(self.authority.contract))
                    or value['source_ids']!=list(frame.source_ids)):
                raise ValueError('Active dispatch differs from original pending authority.')
            after,unknown=self._bound_trace(value,trace_path,trace_head)
            if unknown or not after or after[-1]['type']!='tool_dispatch' or after[-1].get('request_id')!=frame.request.request_id:
                raise ValueError('Current dispatch must be the exact unreturned trace boundary.')
            return self._require_resolved(active_marker=path.name)

    def _require_resolved(self,*,active_marker=None):
        with self._lock:
            rows = self._rows()
            self._inventory(rows)
            receipts = []
            for key, row in rows.items():
                if key == '@owner':
                    continue
                _, marker, _ = self._marker(row['marker_name'], pending=False)
                if row['state'] == 'pending':
                    if active_marker==row['marker_name']:continue
                    raise RuntimeError('owned lab has an unresolved possible effect; trusted host reconciliation required')
                raw = self._read_private(row['receipt_name'])
                if hashlib.sha256(raw).hexdigest() != row['receipt_sha256']:
                    raise ValueError('sealed reconciliation receipt changed or is partial')
                receipt = _freeze(json.loads(raw))
                if (receipt['effect_id'] != key or receipt['roots'] != self._roots
                        or receipt['marker_sha256'] != row['marker_sha256']
                        or receipt['state'] != row['state'] or receipt['replay_permitted'] is not False):
                    raise ValueError('receipt no longer binds the exact original effect')
                _, unknown = self._bound_trace(marker, receipt['trace_name'], receipt['trace_head'], allow_suffix=True)
                if receipt['unknown_event_ids'] != unknown or (receipt['state'] == 'reconciled' and receipt['past_result'] != 'unknown'):
                    raise ValueError('receipt erased or changed original UNKNOWN history')
                if receipt['state'] == 'reconciled' and marker['request']['tool'] == 'net.fetch':
                    observed, valid = self._current_network(marker)
                    if not valid or observed != receipt['observation']:
                        raise ValueError('sealed network reception evidence changed or disappeared')
                obligation = receipt['responsibility']
                if obligation is not None:
                    store = self.file_responsibilities or FileResponsibilities.open_private(self.control, SourceLedger())
                    if marker['request']['tool']=='artifact.publish':store=store.artifact_store()
                    actual_rows = store._read()
                    file_row = actual_rows.get(':'.join(map(str, obligation['inode'])))
                    if file_row is None or not set(obligation['required_source_fingerprints']).issubset(_fingerprints(file_row['bundle'])):
                        raise ValueError('reconciled file source responsibilities disappeared')
                receipts.append(receipt)
            if active_marker is None:self._ready_signature = self._fast_signature()
            return tuple(receipts)

    def resumed_history(self, *, max_events=_MAX_HISTORY_EVENTS, max_bytes=_MAX_HISTORY_BYTES):
        """Host/Reviewer-only authenticated UNKNOWN history, never clean Planner input.

        Only manually reconciled effects are returned. Each trace stops at the
        receipt's independently sealed head; no later suffix is authenticated or
        returned. Limits count all returned records/metadata and only lower the
        existing global ceilings. Missing old snapshots are an explicit gap.
        """
        if (type(max_events) is not int or not 1 <= max_events <= _MAX_HISTORY_EVENTS
                or type(max_bytes) is not int or not 1 <= max_bytes <= _MAX_HISTORY_BYTES):
            raise ValueError('resumed history budgets can only lower the existing ceilings')
        with self._lock:
            history, events, byte_cost = [], 0, 0
            for receipt in self.require_resolved():
                if receipt['state'] != 'reconciled':
                    continue
                _, marker, _ = self._marker(receipt['marker_name'], pending=False)
                records = self._trace(receipt['trace_name'], receipt['trace_head'], allow_suffix=True)
                bundle = marker.get('history_source_bundle')
                retained = marker.get('history_retained', False)
                calls = marker.get('call_history', [])
                if type(retained) is not bool or retained != bool(calls):
                    raise ValueError('historical call retention marker is inconsistent')
                if retained:
                    if type(bundle) is not dict:
                        raise ValueError('retained call history requires its complete source graph')
                    _restore(SourceLedger(), bundle, {})
                    calls, _ = _call_snapshots(calls, request=marker['request'], task=marker['task'],
                        agent_id=marker['task']['agent_id'], source_ids=marker['source_ids'],
                        available_sources={source['source_id'] for source in bundle['sources']})
                    unknown = next(row for row in reversed(records)
                        if row['event_id'] in receipt['unknown_event_ids'])
                    for call in calls:
                        if call['call_id'] == marker['request']['request_id']:
                            call['status'] = 'unknown'
                            call['result'] = dict(state='unknown', request_id=call['call_id'],
                                event_id=unknown['event_id'], error_type=unknown['error_type'])
                else:
                    if bundle is not None:
                        raise ValueError('unretained history cannot claim a complete source graph')
                    calls = []
                metadata = dict(receipt=receipt, trace_path=str(self._private_path(receipt['trace_name'])),
                    trace_head=receipt['trace_head'], call_history=tuple(calls), history_retained=retained,
                    history_source_bundle=bundle, authority_state=marker.get('authority_state'))
                events += len(records)
                byte_cost += len(_canonical(metadata)) + sum(len(_canonical(record))+1 for record in records)
                if events > max_events or byte_cost > max_bytes:
                    raise ValueError('authenticated resumed history exceeds the bounded host budget')
                history.append(dict(metadata, records=tuple(records)))
            self._rows()
            return tuple(history)

    def _fast_signature(self):
        self._check_roots()
        result = []
        for path in (self.control, self._store.path,
                     self.control/(_Journal.STORE_NAME+'.trusted-head')):
            try:
                info = path.lstat()
                if getattr(info, 'st_file_attributes', 0) & 0x400 or stat.S_ISLNK(info.st_mode):
                    raise ValueError('private fence object became a link')
                result.append((info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns))
            except FileNotFoundError:
                result.append(None)
        return tuple(result)

    def check_ready(self):
        """Fast path after startup validation; changed inventory gets full review."""
        with self._lock:
            if self._ready_signature is None or self._fast_signature() != self._ready_signature:
                self.require_resolved()
