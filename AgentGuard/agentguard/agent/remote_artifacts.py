"""One-use remote downloads bound to original live server job handles.

Publication and source JSON are authenticated-device evidence declarations,
not hardware attestation or new model-input authority. Source graphs are
validated in a disposable ledger and saved only with download evidence.

Declared bytes, including failed/unfinished transfers, are capped at 100 MiB
across this store. At most 128 records of 384 KiB and their 100 MiB of partial
files remain; no transfer is resumed or replayed after failure or restart.
"""
from __future__ import annotations

import base64
import binascii
import copy
from dataclasses import asdict
import hashlib
from io import BytesIO
import math
import os
import re
import threading
import time

from agentguard.core import artifact_outputs, backend
from agentguard.core.memory import _restore
from agentguard.core.project_reads import canonical
from agentguard.core.provenance import SourceLedger
from agentguard.workspaces.projects import check_path, pinned_directory, pinned_file
from .artifacts import ArtifactStore, safe_name
from .contracts import HostContext, TaskContext, label, sha
from .office_render import MIMES
from .serialization import digest, encoded
from .storage import PrivateStore


_CHUNK_BYTES = 256 * 1024
_SOURCE_BYTES = 256 * 1024
_MAX_BYTES = 10 * 1024 ** 2
_TOTAL_BYTES = 100 * 1024 ** 2
_RECORD_BYTES = 384 * 1024
_JOB_FIELDS = {'id', 'device_id', 'project_id', 'task_id', 'session_id', 'expires_at'}


def _finite(value):
    return type(value) in (int, float) and math.isfinite(value)


def _signature(info):
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns


class RemoteArtifactReceiver:
    def __init__(self, state_root, budget_broker, artifacts):
        if not callable(getattr(budget_broker, 'live_job', None)) or not isinstance(artifacts, ArtifactStore):
            raise ValueError('Original live job broker and private artifact store required.')
        self.storage = PrivateStore(state_root, max_bytes=_RECORD_BYTES)
        self.budget_broker = budget_broker
        self.artifacts = artifacts
        self._lock = threading.RLock()
        self._live = {}

    def _borrow(self, device, job_id, expected=None):
        live = self.budget_broker.live_job(device, job_id)
        if (type(live) is not dict or set(live) != {'host', 'context', 'stop', 'deadline', 'job'}
                or not isinstance(live['host'], HostContext) or not isinstance(live['context'], TaskContext)
                or not isinstance(live['stop'], threading.Event) or not _finite(live['deadline'])
                or type(live['job']) is not dict or set(live['job']) != _JOB_FIELDS
                or not _finite(live['job']['expires_at'])):
            raise PermissionError('Original live remote artifact context required.')
        ctx, host, job = live['context'], live['host'], live['job']
        if (live['stop'].is_set() or time.time() >= min(live['deadline'], job['expires_at'])
                or (host.owner_id, host.session_id) != (ctx.owner_id, ctx.session_id)
                or (job['id'], job['device_id'], job['task_id'], job['session_id'])
                != (job_id, device, ctx.task_id, ctx.session_id)):
            raise PermissionError('Original remote artifact job stopped, expired or changed.')
        for key in _JOB_FIELDS - {'expires_at'}:
            label(job[key])
        if expected is not None and (
                any(live[key] is not expected[key] for key in ('host', 'context', 'stop'))
                or live['deadline'] != expected['deadline'] or job != expected['job']):
            raise PermissionError('Original remote artifact live handles changed.')
        return dict(live, job=copy.deepcopy(job))

    @staticmethod
    def _descriptor(value, ctx):
        fields = {'schema', 'name', 'format', 'mime', 'size', 'sha256', 'source_bundle', 'producer', 'publication'}
        if (type(value) is not dict or set(value) != fields or value['schema'] != 'remote-artifact-v1'
                or type(value['format']) is not str or value['format'] not in artifact_outputs.FORMATS
                or value['mime'] != MIMES[value['format']]
                or type(value['size']) is not int or not 1 <= value['size'] <= _MAX_BYTES):
            raise ValueError('Exact bounded remote artifact descriptor required.')
        safe_name(value['name']);sha(value['sha256'])
        producer = value['producer']
        if (type(producer) is not dict or set(producer) != {'kind', 'receipt_sha256'}
                or type(producer['kind']) is not str
                or producer['kind'] not in {'guarded-project-read', 'guarded-command-output'}):
            raise ValueError('Guarded remote producer receipt required.')
        sha(producer['receipt_sha256'])
        publication = value['publication']
        if (type(publication) is not dict or set(publication) != {'contract', 'request_id', 'state', 'observation'}
                or publication['state'] != 'allow'):
            raise ValueError('Completed original remote publication evidence required.')
        label(publication['request_id'])
        try:
            contract = artifact_outputs.validate_arguments(publication['contract'])
        except (TypeError, KeyError) as error:
            raise ValueError('Invalid original remote publication contract.') from error
        spec = dict(kind='remote-download', name=value['name'], sha256=value['sha256'],
                    size=value['size'], producer=producer)
        if (contract['context'] != asdict(ctx)
                or any(contract[key] != value[key] for key in ('name', 'format', 'size', 'sha256'))
                or contract['generation_sha256'] != digest(producer)
                or contract['preview_sha256'] != digest([]) or contract['spec_sha256'] != digest(spec)):
            raise PermissionError('Remote publication differs from original task or exact output.')
        # This normalizes the existing device declaration for the shared shape
        # validator. It does not manufacture an independent server observation.
        result = dict(isError=False, structuredContent=dict(state='completed', body='',
                      prepared_id=contract['prepared_id'], sha256=value['sha256'], size=value['size']))
        artifact_outputs.validate_observation(publication['contract'], request_id=publication['request_id'],
                                               result=result, observation=publication['observation'])
        bundle = value['source_bundle']
        try:
            if len(encoded(bundle)) > _SOURCE_BYTES:
                raise ValueError('Remote source bundle exceeds its byte bound.')
            ledger = SourceLedger(max_bytes=_SOURCE_BYTES, max_records=1024)
            root = _restore(ledger, bundle, {})
            if root.kind != 'derived' or root.text != canonical(spec):
                raise ValueError('Remote source root differs from the exact download specification.')
            rows = {row['source_id']: row for row in bundle['sources']}
            reached, pending = set(), [bundle['root']]
            while pending:
                source_id = pending.pop()
                if source_id not in reached:
                    reached.add(source_id)
                    pending.extend(rows[source_id]['parent_ids'])
            if reached != set(rows) or type(bundle['root']) is not str or len(bundle['root']) > 512:
                raise ValueError('Remote source bundle must be the exact reachable export.')
            if ((root.labels or root.purposes or root.recipients)
                    and ('chat-files' not in root.purposes or 'user' not in root.recipients)):
                raise PermissionError('Remote source obligations forbid conversation download.')
            # Validate JSON bounds before making an isolated private copy.
            if len(encoded(value)) > _RECORD_BYTES - 8192:
                raise ValueError('Remote artifact evidence exceeds its record bound.')
        except (TypeError, KeyError, RecursionError) as error:
            raise ValueError('Invalid bounded remote source bundle.') from error
        return copy.deepcopy(value)

    def _records(self):
        names = self.storage.names('transfer-')
        if len(names) > 128:
            raise ValueError('Remote artifact transfer catalog exceeds its bound.')
        records = []
        for name in names:
            row = self.storage.read(name)
            if (type(row) is not dict or row.get('schema') != 'remote-artifact-receiver-v1'
                    or row.get('id', '') + '.json' != name or type(row.get('descriptor')) is not dict
                    or type(row['descriptor'].get('size')) is not int
                    or not 1 <= row['descriptor']['size'] <= _MAX_BYTES
                    or type(row.get('context')) is not dict or type(row.get('job')) is not dict
                    or type(row.get('device_id')) is not str or type(row.get('job_id')) is not str
                    or type(row['descriptor'].get('publication')) is not dict):
                raise ValueError('Invalid private remote artifact accounting record.')
            records.append(row)
        return records

    def _quota(self, live, descriptor, rows):
        ctx, job, size = live['context'], live['job'], descriptor['size']
        job_rows = [r for r in rows if (r['device_id'], r['job_id']) == (job['device_id'], job['id'])]
        task_rows = [r for r in rows if (r['context'].get('owner_id'), r['context'].get('session_id'),
                                        r['context'].get('task_id')) == (ctx.owner_id, ctx.session_id, ctx.task_id)]
        session_rows = [r for r in rows if (r['context'].get('owner_id'), r['context'].get('session_id'))
                        == (ctx.owner_id, ctx.session_id)]
        request = descriptor['publication']['request_id']
        if any(r['descriptor']['publication'].get('request_id') == request for r in task_rows):
            raise PermissionError('Remote publication was already offered; replay is forbidden.')
        if (len(rows) >= 128 or len(job_rows) >= 10
                or sum(r['descriptor']['size'] for r in job_rows) + size > 20 * 1024 ** 2
                or sum(r['descriptor']['size'] for r in task_rows) + size > 20 * 1024 ** 2
                or any(sum(r['descriptor']['size'] for r in group) + size > _TOTAL_BYTES
                       for group in (session_rows, rows))):
            raise ValueError('Remote artifact persistent transfer quota reached.')

    def _save(self, binding):
        self.storage.write(binding['row']['id'] + '.json', binding['row'])
        binding['saved'] = copy.deepcopy(binding['row'])

    def _failed(self, binding):
        row = binding['row']
        row['accepted'] = False
        row['state'] = 'unknown' if row['state'] in {'ingesting', 'accepted', 'unknown'} else 'failed'
        # A failed evidence write cannot authorize another attempt. The live
        # binding remains terminal even if its persisted fence is ambiguous.
        try:
            self._save(binding)
        except Exception:
            pass

    def _partial(self, transfer_id):
        return check_path(self.storage.directory / (transfer_id + '.partial'))

    @staticmethod
    def _info(path, row, *, expected_size):
        with pinned_file(path, private_state=True) as fd:
            info = os.fstat(fd)
            if ([info.st_dev, info.st_ino] != row['partial_identity'] or info.st_size != expected_size):
                raise ValueError('Original remote partial identity or actual length changed.')
            return info

    def _begin(self, device, job_id, payload):
        live = self._borrow(device, job_id)
        descriptor = self._descriptor(payload['descriptor'], live['context'])
        self._quota(live, descriptor, self._records())
        import secrets
        transfer_id = 'transfer-' + secrets.token_hex(12)
        if self.storage.path(transfer_id + '.json').exists() or self._partial(transfer_id).exists():
            raise FileExistsError('Remote transfer identity collision.')
        row = dict(schema='remote-artifact-receiver-v1', id=transfer_id, device_id=device, job_id=job_id,
                   context=asdict(live['context']), host=asdict(live['host']), job=copy.deepcopy(live['job']),
                   deadline=live['deadline'], descriptor=descriptor, offset=0, partial_identity=None,
                   state='receiving', accepted=False, artifact=None)
        binding = dict(live=live, row=row, saved=None)
        self._live[transfer_id] = binding
        try:
            # Persist the charge and replay fence before touching download bytes.
            self._save(binding)
            self._borrow(device, job_id, live)
            with pinned_file(self._partial(transfer_id), create=True, private_state=True) as fd:
                info = os.fstat(fd)
                if info.st_size != 0:
                    raise ValueError('Fresh empty remote partial required.')
                row['partial_identity'] = [info.st_dev, info.st_ino]
                os.fsync(fd)
            self._borrow(device, job_id, live)
            self._save(binding)
            return dict(transfer_id=transfer_id, offset=0, size=descriptor['size'])
        except BaseException:
            self._failed(binding)
            raise

    def _binding(self, device, job_id, transfer_id):
        if type(transfer_id) is not str or re.fullmatch('transfer-[0-9a-f]{24}', transfer_id) is None:
            raise ValueError('Exact remote transfer identity required.')
        binding = self._live.get(transfer_id)
        if binding is None:
            raise PermissionError('Remote transfer live handles cannot be restored from private JSON.')
        row = binding['row']
        if (row['device_id'], row['job_id']) != (device, job_id):
            raise PermissionError('Remote transfer belongs to another authenticated device or job.')
        if row['state'] != 'receiving' or row['accepted'] is not False:
            raise PermissionError('Remote transfer is terminal; replay or resume is forbidden.')
        if self.storage.read(transfer_id + '.json') != binding['saved']:
            row['state'] = 'failed'
            raise PermissionError('Original private remote artifact evidence changed.')
        return binding

    def _chunk(self, binding, payload):
        row = binding['row'];size = row['descriptor']['size']
        offset, data = payload['offset'], payload['data']
        if (type(offset) is not int or offset != row['offset'] or type(data) is not str
                or not 1 <= len(data) <= 4 * ((_CHUNK_BYTES + 2) // 3)):
            raise ValueError('Exact ordered bounded remote chunk required.')
        try:
            raw = base64.b64decode(data, validate=True)
        except (binascii.Error, ValueError, UnicodeError) as error:
            raise ValueError('Strict base64 remote chunk required.') from error
        if (not 1 <= len(raw) <= _CHUNK_BYTES or base64.b64encode(raw).decode('ascii') != data
                or offset + len(raw) > size):
            raise ValueError('Remote chunk exceeds exact declared file or chunk bounds.')
        path = self._partial(row['id'])
        before = self._info(path, row, expected_size=offset)
        # pinned_file's ordinary reopen is intentionally read-only. For the
        # append, use the same core no-follow handle backend under pinned
        # ancestors, and prove it is the just-checked original file first.
        with pinned_directory(path.parent, mutable=True, private_state=True) as parent:
            with backend._opened(path, write=True, parent=parent) as fd:
                current = os.fstat(fd)
                if current.st_nlink != 1 or _signature(current) != _signature(before):
                    raise PermissionError('Remote partial changed before chunk append.')
                os.lseek(fd, offset, os.SEEK_SET)
                pending = memoryview(raw)
                while pending:
                    written = os.write(fd, pending)
                    if written <= 0:
                        raise OSError('Remote chunk append made no progress.')
                    pending = pending[written:]
                os.fsync(fd)
                after = os.fstat(fd)
                if (after.st_nlink != 1 or [after.st_dev, after.st_ino] != row['partial_identity']
                        or after.st_size != offset + len(raw)):
                    raise ValueError('Remote chunk actual length differs from its new offset.')
        self._info(path, row, expected_size=offset + len(raw))
        row['offset'] = offset + len(raw)
        return dict(transfer_id=row['id'], offset=row['offset'], size=size)

    def _finish(self, binding):
        row, live = binding['row'], binding['live']
        descriptor = row['descriptor']
        if row['offset'] != descriptor['size']:
            raise ValueError('Remote file is incomplete.')
        path = self._partial(row['id'])
        with pinned_file(path, private_state=True) as fd:
            before = os.fstat(fd)
            if ([before.st_dev, before.st_ino] != row['partial_identity']
                    or before.st_size != descriptor['size']):
                raise ValueError('Remote original actual length or identity changed.')
            raw = bytearray()
            while len(raw) <= descriptor['size']:
                block = os.read(fd, min(65536, descriptor['size'] - len(raw) + 1))
                if not block:
                    break
                raw.extend(block)
            if (_signature(os.fstat(fd)) != _signature(before) or len(raw) != descriptor['size']
                    or hashlib.sha256(raw).hexdigest() != descriptor['sha256']):
                raise ValueError('Fresh remote original readback differs from its accepted descriptor.')
        self._borrow(row['device_id'], row['job_id'], live)
        row['state'] = 'ingesting'
        self._save(binding)
        self._borrow(row['device_id'], row['job_id'], live)
        ref = self.artifacts.ingest(live['context'], BytesIO(raw), name=descriptor['name'],
                                   mime=descriptor['mime'].split(';', 1)[0], expected_size=descriptor['size'],
                                   source_refs=('remote-download:' + descriptor['source_bundle']['root'],
                                                'remote-device:' + row['device_id'],
                                                'remote-publication:' + descriptor['publication']['request_id']),
                                   parent_ids=())
        row['artifact'] = asdict(ref)
        if (ref.size, ref.sha256) != (descriptor['size'], descriptor['sha256']):
            raise ValueError('Stored remote artifact differs from the verified original.')
        self._borrow(row['device_id'], row['job_id'], live)
        result = self.artifacts.metadata(live['context'], ref.id)
        self._borrow(row['device_id'], row['job_id'], live)
        row['state'] = 'accepted';row['accepted'] = True
        return dict(artifact=result)

    def handle(self, authenticated_device, job_id, payload):
        label(authenticated_device);label(job_id)
        fields = {'begin': {'op', 'descriptor'}, 'chunk': {'op', 'transfer_id', 'offset', 'data'},
                  'finish': {'op', 'transfer_id'}}
        if (type(payload) is not dict or type(payload.get('op')) is not str
                or payload['op'] not in fields or set(payload) != fields[payload['op']]):
            raise ValueError('Exact remote artifact wire message required.')
        with self._lock, self.storage.locked():
            if payload['op'] == 'begin':
                return self._begin(authenticated_device, job_id, payload)
            binding = self._binding(authenticated_device, job_id, payload['transfer_id'])
            try:
                self._borrow(authenticated_device, job_id, binding['live'])
                result = self._chunk(binding, payload) if payload['op'] == 'chunk' else self._finish(binding)
                self._borrow(authenticated_device, job_id, binding['live'])
                self._save(binding)
                return result
            except BaseException:
                self._failed(binding)
                raise
