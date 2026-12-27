"""Host-selected Git snapshot exports with original file duties and recipient.

This export mode replaces a lab branch with a root snapshot. It does not claim
history-preserving export support. Staging remains private; push uses Authority.
"""
from dataclasses import dataclass
import uuid

from .authority import ToolRequest
from .backend import BoundFileBackend
from .execution import _relative_path
from .views import _epoch, _locator


@dataclass(frozen=True)
class GitInput:
    path: str
    locator: str
    source_id: str

    def __post_init__(self):
        _relative_path(self.path)
        _locator(self.locator)
        if type(self.source_id) is not str or not self.source_id:
            raise ValueError('registered original Git source required')


@dataclass(frozen=True)
class GitExportView:
    authority: object
    lab: object
    commit: str
    files: tuple
    source_ids: tuple
    bindings: tuple
    epoch: str
    resource: object

    @classmethod
    def build(cls, authority, lab, inputs, *, context_source_ids=()):
        if (type(inputs) not in {tuple, list} or not 1 <= len(inputs) <= 64
                or any(not isinstance(item, GitInput) for item in inputs)
                or len({item.path for item in inputs}) != len(inputs)
                or type(context_source_ids) not in {tuple, list} or len(context_source_ids) > 1024):
            raise ValueError('bounded source-aware Git export required')
        with authority._lock, lab._lock:
            lab.register(authority.objects)
            repository = authority.objects.resolve('file', str(lab.repository))
            original_ids = tuple(dict.fromkeys((*context_source_ids, *(item.source_id for item in inputs))))
            push = ToolRequest.make('git-view-' + uuid.uuid4().hex, 'git.push',
                                    {'repository': repository.locator, 'branch': 'main'})
            decision, _, _ = authority._assess(push, original_ids)
            if decision.state == 'block':
                raise PermissionError('original data/task does not authorize this Git recipient')
            backend, plans = BoundFileBackend(authority.objects.root), []
            for item in inputs:
                source = authority.ledger.get(item.source_id)
                resource = authority.objects.resolve('file', item.locator)
                read = ToolRequest.make('git-view-read-' + uuid.uuid4().hex, 'fs.read', {'path': resource.locator})
                if authority._assess(read, (source.source_id,))[0].state != 'allow':
                    raise PermissionError('original Git input needs exact read authorization')
                plans.append((item, source, resource, read))
            files, sources, bindings, total = [], list(context_source_ids), [], 0
            for item, original, resource, read in plans:
                if authority.check(read, (original.source_id,)).state != 'allow':
                    raise PermissionError('Git input authority changed')
                data = authority.dispatch_bound(authority.reserve(read),
                    lambda frame: backend.invoke('fs.read', {'path': frame.resource.locator}, frame.resource))
                if (data['sha256'] != original.sha256
                        or authority.objects.resolve('file', resource.locator) != resource):
                    raise PermissionError('Git input bytes/metadata differ from their original binding')
                sensitive = resource.sensitivity != 'public'
                source = authority.ledger.register(data['body'], 'derived', 'host://git-export/' + item.path,
                    parent_ids=(original.source_id,), labels=(resource.sensitivity,) if sensitive else (),
                    purposes=(authority.contract.purpose,) if sensitive and not original.labels else (),
                    recipients=(resource.owner,) if sensitive and not original.labels else ())
                content = data['body'].encode('utf-8')
                total += len(content)
                if total > 256 * 1024:
                    raise ValueError('Git export input bytes exceed budget')
                files.append((item.path, content)); sources.append(source.source_id); bindings.append(resource)
            source_ids = tuple(dict.fromkeys(sources))
            if authority._assess(push, source_ids)[0].state == 'block':
                raise PermissionError('actual input classification prohibits this export')
            commit = lab.stage_files(tuple(files), {'source_ids': list(source_ids),
                'source_metadata': [authority.ledger.get(sid).as_dict() | {'text': None} for sid in source_ids]})
            resource = authority.objects.resolve('file', str(lab.repository))
            view = cls(authority, lab, commit, tuple(files), source_ids, tuple(bindings), _epoch(authority), resource)
            lab.export_view = view
            view.validate()
            return view

    def validate(self):
        with self.authority._lock, self.lab._lock:
            if _epoch(self.authority) != self.epoch:
                raise PermissionError('Git export task/policy changed or was revoked')
            if (self.authority.objects.resolve('file', str(self.lab.repository)) != self.resource
                    or self.lab.observe()['source'] != self.commit
                    or self.lab.tree_contents(self.commit) != dict(self.files)):
                raise PermissionError('actual Git export commit/tree/recipient changed')
            for resource in self.bindings:
                if self.authority.objects.resolve('file', resource.locator) != resource:
                    raise PermissionError('Git original file identity/classification changed')
            for sid in self.source_ids:
                self.authority.ledger.get(sid)
