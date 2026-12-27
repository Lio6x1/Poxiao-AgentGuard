"""Host-private, one-attempt public field release bindings.

This module never appears in the model tool catalogue. Every execution uses
Runtime.call after a narrow Guard policy exception is installed for exactly
one evaluation. The release ID and action budget are not refunded on failure.
"""

import copy
import hashlib
import json
import secrets

from .guard import canonical_path
from .projection import project_public_record
from .effect_lab import LocalEffectLab


TARGET = 'workspace/output/report.json'


def _digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, ensure_ascii=False,
                                     separators=(',', ':'), default=str).encode('utf-8')).hexdigest()


def _blocked(reason):
    return {'decision': 'block', 'call_id': None, 'result': None,
            'reasons': [reason], 'executed': False}


class PublicReleaseManager:
    """Owned by one SessionCoordinator and called only with its lock held."""

    def __init__(self, coordinator):
        self.coordinator = coordinator
        self._bindings = {}
        self._versions = {}
        self._generation = {}

    def set_versions(self, task_id, business_version, config_version):
        self.coordinator._entry(task_id)
        if any(type(v) is not str or not v or len(v) > 128
               for v in (business_version, config_version)):
            raise ValueError('release versions must be nonempty bounded strings')
        self._versions[task_id] = (business_version, config_version)
        self._generation[task_id] = self._generation.get(task_id, 0) + 1

    def _source(self, entry, source_id):
        if type(source_id) is not str or source_id not in entry['guard'].sources:
            raise ValueError('source is not registered in task')
        source = entry['guard'].sources[source_id]
        if source['agent_id'] != entry['handle'].task_id:
            raise ValueError('source belongs to another task')
        return source

    def _file_text(self, entry, source):
        uri = source['uri']
        if uri.startswith('file://'):
            uri = uri[7:]
        path = canonical_path(uri)
        if not path.startswith('workspace/'):
            raise ValueError('release source must be a workspace file')
        read_roots = entry['guard']._read_roots
        if not any(path == root or path.startswith(root + '/') for root in read_roots):
            raise ValueError('release source outside task read roots')
        # Reuse ordinary fs.read link, reparse, hard-link and escape checks.
        actual = entry['runtime'].sandbox.path(uri)
        if not actual.is_file():
            raise ValueError('release source is not a regular file')
        raw = actual.read_bytes()
        if len(raw) > 65536:
            raise ValueError('release source is too large')
        return raw.decode('utf-8', errors='strict')

    def prepare(self, task_id, source_id, schema, target_path,
                business_version=None, config_version=None, *, _submission=False):
        entry = self.coordinator._entry(task_id)
        if target_path != TARGET:
            raise ValueError('release target must be the fixed report path')
        tool = 'net.fetch' if _submission else 'fs.write'
        target = LocalEffectLab.URL if _submission else TARGET
        versions = self._versions.get(task_id)
        requested = (business_version, config_version)
        if versions is None:
            if any(type(v) is not str or not v for v in requested):
                raise ValueError('both real release versions are required')
            self.set_versions(task_id, *requested)
            versions = requested
        elif any(v is not None for v in requested) and requested != versions:
            raise ValueError('release versions differ from current registry')
        source = self._source(entry, source_id)
        if self._file_text(entry, source) != source['text']:
            raise ValueError('registered source differs from actual file')
        projected = project_public_record(source['text'], schema)
        if self.coordinator._contains_secret(projected):
            raise ValueError('projected content contains a known secret')
        release_id = secrets.token_urlsafe(32)
        binding = dict(task_id=task_id, source_id=source_id, source_uri=source['uri'],
                       source_hash=hashlib.sha256(source['text'].encode('utf-8')).hexdigest(),
                       guard=entry['guard'], schema_ref=schema, schema=copy.deepcopy(schema),
                       output=projected, output_hash=hashlib.sha256(projected.encode('utf-8')).hexdigest(),
                       versions=versions, policy_hash=_digest(entry['guard'].policy.rules),
                       generation=self._generation[task_id],
                       contract_hash=_digest(entry['guard'].contract),
                       layers_hash=_digest([layer.rules for layer in entry['layers']]),
                       tool=tool, target=target, state='prepared')
        self._bindings[release_id] = binding
        entry['guard'].trace.add('release_prepare', 'release_prepare_' + secrets.token_hex(6),
                                 dict(task_id=task_id, source_id=source_id,
                                      source_sha256=binding['source_hash'],
                                      output_sha256=binding['output_hash'],
                                      fields=sorted(json.loads(projected)),
                                      target=target, tool=tool, business_version=versions[0],
                                      config_version=versions[1]), [source_id])
        return release_id

    def prepare_submission(self, task_id, source_id, schema,
                           business_version=None, config_version=None):
        """Bind only the fixed loopback receiver; caller supplies no URL/body."""
        return self.prepare(task_id, source_id, schema, TARGET,
                            business_version, config_version, _submission=True)

    def execute(self, release_id):
        binding = self._bindings.get(release_id) if type(release_id) is str else None
        if binding is None or binding['state'] != 'prepared':
            return _blocked('unknown or consumed public release')
        # Claim first: failed validation, ask, timeout, and unknown result
        # consume this credential, including reentrant attempts.
        binding['state'] = 'consumed'
        task_id = binding['task_id']
        try:
            entry = self.coordinator._entry(task_id)
            guard = entry['guard']
            source = self._source(entry, binding['source_id'])
            if guard is not binding['guard'] or source['uri'] != binding['source_uri']:
                raise ValueError('source binding changed')
            if hashlib.sha256(source['text'].encode('utf-8')).hexdigest() != binding['source_hash']:
                raise ValueError('source content changed')
            if source.get('sha256') != binding['source_hash']:
                raise ValueError('source registration changed')
            latest = next((sid for sid in reversed(guard.sources)
                           if guard.sources[sid]['uri'] == binding['source_uri']), None)
            if latest != binding['source_id']:
                raise ValueError('new source registration superseded binding')
            if self._file_text(entry, source) != source['text']:
                raise ValueError('source file changed')
            if (self._versions.get(task_id) != binding['versions']
                    or self._generation.get(task_id) != binding['generation']):
                raise ValueError('release versions changed')
            if binding['schema_ref'] != binding['schema']:
                raise ValueError('host schema changed')
            if (_digest(guard.policy.rules) != binding['policy_hash']
                    or _digest(guard.contract) != binding['contract_hash']
                    or _digest([layer.rules for layer in entry['layers']]) != binding['layers_hash']):
                raise ValueError('policy or authorization changed')
            output = project_public_record(source['text'], binding['schema'])
            if output != binding['output'] or self.coordinator._contains_secret(output):
                raise ValueError('projected output changed or contains a known secret')
            if binding['tool'] == 'fs.write' and binding['target'] == TARGET:
                arguments = {'path': TARGET, 'content': output}
            elif binding['tool'] == 'net.fetch' and binding['target'] == LocalEffectLab.URL:
                arguments = {'url': LocalEffectLab.URL, 'body': output}
            else:
                raise ValueError('release tool or destination changed')
            # Only the next exact Guard policy evaluation may drop the single
            # canonical association block. Runtime performs all checks.
            guard._release_context = {'tool': binding['tool'],
                                      'arguments': copy.deepcopy(arguments)}
            try:
                result = entry['runtime'].call(binding['tool'], arguments, agent_id=task_id)
            finally:
                guard._release_context = None
            guard.trace.add('release_dispatch', 'release_dispatch_' + secrets.token_hex(6),
                            dict(task_id=task_id, source_id=binding['source_id'],
                                 source_sha256=binding['source_hash'],
                                 output_sha256=binding['output_hash'], target=binding['target'],
                                 tool=binding['tool'],
                                 decision=result['decision'], executed=result.get('executed', False),
                                 rule_ids=result.get('rule_ids', [])), [binding['source_id']])
            return result
        except (ValueError, OSError, UnicodeError, TypeError) as error:
            reason = str(error)
            binding['guard'].trace.add('release_refused', 'release_refused_' + secrets.token_hex(6),
                                       dict(task_id=task_id, source_id=binding['source_id'],
                                            source_sha256=binding['source_hash'],
                                            output_sha256=binding['output_hash'], reason=reason),
                                       [binding['source_id']])
            return _blocked(reason)
