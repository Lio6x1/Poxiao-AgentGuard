"""Immutable host output receipts, with original obligations on exact bytes.

No model supplies receipts, source IDs, classifications or raw observation data.
Releasing a point-observed artifact does not certify all historical effects.
Import is a separate ordinary write decision, not automatic host extraction.
"""
import base64
from dataclasses import dataclass
import hashlib
import json
import uuid


def _within(path, directory):
    return directory == '.' or path == directory or path.startswith(directory + '/')


@dataclass(frozen=True)
class Artifact:
    artifact_id: str
    path: str
    text: str
    source_id: str
    sha256: str
    view: object
    request_id: str

    def public(self):
        return dict(artifact_id=self.artifact_id, path=self.path, source_id=self.source_id,
                    sha256=self.sha256, size=len(self.text.encode('utf-8')),
                    execution_request_id=self.request_id, history_complete=False,
                    evidence='independent point snapshot; complete history not certified')


class EffectVault:
    def __init__(self, authority, *, restored=False):
        if type(restored) is not bool:
            raise ValueError('explicit artifact restore state required')
        self.authority, self._artifacts, self._bytes = authority, {}, 0
        self.restored = restored

    def capture(self, execution, view, source_ids, request_id):
        """Trusted SDK callback only, before a mutable result reaches the model."""
        if view.authority is not self.authority:
            raise PermissionError('artifact belongs to a different host authority')
        view.validate()
        observation = execution.get('observation')
        if (execution.get('execution_status') != 'completed' or type(execution.get('returncode')) is not int
                or execution['returncode'] != 0 or execution.get('cleanup_confirmed') is not True
                or type(observation) is not dict or observation.get('quiescent') is not True
                or observation.get('issues') != []):
            return []
        from .container_runtime import _observation
        observation = _observation(json.dumps(observation).encode('utf-8'), view.profile)
        source_ids = tuple(dict.fromkeys((*source_ids, *view.source_ids)))
        initial = {item.path: item.content for item in view.profile.files}
        writable = {item.path for item in view.profile.files if item.writable}
        prepared, size = [], 0
        for item in observation['files']:
            path = item['path']
            if path not in writable and not any(_within(path, scope) for scope in view.profile.writable_dirs):
                continue
            if any(path == barrier.path or barrier.directory and _within(path, barrier.path)
                   for barrier in view.profile.readonly_paths):
                continue
            body = (initial.get(path) if item['content_b64'] is None
                    else base64.b64decode(item['content_b64'], validate=True))
            if body is None or hashlib.sha256(body).hexdigest() != item['sha256']:
                raise PermissionError('artifact bytes do not match independent observation')
            text = body.decode('utf-8')
            size += len(body)
            prepared.append((path, text, item['sha256']))
        if len(self._artifacts) + len(prepared) > 64 or self._bytes + size > 256 * 1024:
            raise ValueError('host artifact retention budget exceeded')
        result = []
        for path, text, digest in prepared:
            handle = 'artifact-' + uuid.uuid4().hex
            source = self.authority.ledger.register(text, 'derived', 'sdk://artifact/' + handle,
                                                    parent_ids=source_ids)
            artifact = Artifact(handle, path, text, source.source_id, digest, view, request_id)
            self._artifacts[handle] = artifact
            result.append(artifact.public())
        self._bytes += size
        return result

    def get(self, handle):
        if type(handle) is not str or handle not in self._artifacts:
            if self.restored:
                raise PermissionError('BLOCKED: output artifact not restored in this process; '
                                      'do not re-execute exec to replace a stale handle')
            raise PermissionError('unknown host output artifact')
        artifact = self._artifacts[handle]
        artifact.view.validate()
        source = self.authority.ledger.get(artifact.source_id)
        if source.sha256 != artifact.sha256 or source.text != artifact.text:
            raise PermissionError('artifact source binding changed')
        return artifact

    def clear(self):
        self._artifacts.clear()
        self._bytes = 0
