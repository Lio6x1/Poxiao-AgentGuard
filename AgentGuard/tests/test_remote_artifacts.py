"""Bounded remote downloads preserve original job authority and binary bytes."""
import base64
import copy
from dataclasses import asdict, replace
import hashlib
import json
import os
import re
import threading
import time

import pytest

from agentguard.agent.artifacts import ArtifactStore
from agentguard.agent.contracts import HostContext, TaskContext
from agentguard.agent.serialization import digest
from agentguard.core.memory import _export
from agentguard.core.project_reads import canonical
from agentguard.core.provenance import SourceLedger


MIB = 1024 ** 2
CHUNK = 256 * 1024
PNG = b'\x89PNG\r\n\x1a\n\x00\xff\x80\x00arbitrary binary\x00'


class TrustedJobs:
    """Only this host fixture can install original task and stop handles."""

    def __init__(self):
        self.bindings = {}
        self.after_read = None

    def add(self, *, device='device-one', job='job-one', owner='alice',
            session='session-one', task='a'):
        ctx = TaskContext(owner, session, 'task-' + task * 24,
                          'task-' + task * 24, 'b' * 64)
        host = HostContext(owner, session, 'original-identity')
        deadline = time.time() + 600
        bound = dict(host=host, context=ctx, stop=threading.Event(), deadline=deadline,
                     job=dict(id=job, device_id=device, project_id='project-' + 'c' * 24,
                              task_id=ctx.task_id, session_id=session, expires_at=deadline))
        self.bindings[(device, job)] = bound
        return bound

    def live_job(self, device, job):
        bound = self.bindings.get((device, job))
        if (bound is None or bound['stop'].is_set()
                or time.time() >= min(bound['deadline'], bound['job']['expires_at'])):
            raise PermissionError('No original live job handle.')
        value = dict(bound, job=copy.deepcopy(bound['job']))
        if self.after_read is not None:
            self.after_read()
        return value


def descriptor(ctx, raw=PNG, *, token='1', declared_size=None, name='result.png', format='png'):
    from agentguard.agent.office_render import MIMES
    size = len(raw) if declared_size is None else declared_size
    checksum = hashlib.sha256(raw).hexdigest()
    producer = dict(kind='guarded-project-read', receipt_sha256='d' * 64)
    spec = dict(kind='remote-download', name=name, sha256=checksum, size=size, producer=producer)
    ledger = SourceLedger()
    source = ledger.register('Original source dependency.', 'document', 'fixture://source',
                             labels=['internal'], purposes=['chat-files'], recipients=['user'])
    root = ledger.derive(canonical(spec), [source.source_id])
    value = dict(version=1, context=asdict(ctx), prepared_id='prepared-' + token * 24,
                 path='office_outputs/output-' + token * 24 + '.' + format,
                 name=name, format=format, sha256=checksum, size=size,
                 spec_sha256=digest(spec), preview_sha256=digest([]),
                 generation_sha256=digest(producer), directory_identity=[1, 2],
                 expires_at=int(time.time()) + 600)
    observation = dict(exists=True, path=value['path'], size=size, sha256=checksum,
                       inode=[3, 4], request_id='publish-' + token,
                       prepared_id=value['prepared_id'])
    return dict(schema='remote-artifact-v1', name=name, format=format, mime=MIMES[format],
                size=size, sha256=checksum, source_bundle=_export(ledger, root.source_id),
                producer=producer,
                publication=dict(contract=dict(path=value['path'], publish_contract=canonical(value)),
                                 request_id=observation['request_id'], state='allow', observation=observation))


@pytest.fixture
def receiver(tmp_path):
    from agentguard.agent.remote_artifacts import RemoteArtifactReceiver
    broker = TrustedJobs()
    original = broker.add()
    artifacts = ArtifactStore(tmp_path / 'artifacts', profile='office-upload-v1')
    return RemoteArtifactReceiver(tmp_path / 'receiving', broker, artifacts), broker, original, artifacts


def begin(receiver, descriptor, *, device='device-one', job='job-one'):
    return receiver.handle(device, job, dict(op='begin', descriptor=descriptor))


def chunk(receiver, transfer, raw, *, offset=0, device='device-one', job='job-one'):
    return receiver.handle(device, job, dict(op='chunk', transfer_id=transfer, offset=offset,
                                             data=base64.b64encode(raw).decode('ascii')))


def finish(receiver, transfer, *, device='device-one', job='job-one'):
    return receiver.handle(device, job, dict(op='finish', transfer_id=transfer))


def evidence(tmp_path):
    return [json.loads(path.read_text(encoding='utf-8'))['payload']
            for path in (tmp_path / 'receiving').glob('transfer-*.json')]


def test_binary_transfer_only_creates_artifact_after_verified_finish_and_preserves_scope(receiver, tmp_path):
    download, _, live, artifacts = receiver
    desc = descriptor(live['context'])
    response = begin(download, desc)
    assert re.fullmatch('transfer-[0-9a-f]{24}', response['transfer_id'])
    assert response == dict(transfer_id=response['transfer_id'], offset=0, size=len(PNG))
    assert artifacts.list(live['context']) == []
    first = chunk(download, response['transfer_id'], PNG[:11])
    assert first == dict(transfer_id=response['transfer_id'], offset=11, size=len(PNG))
    assert artifacts.list(live['context']) == []
    second = chunk(download, response['transfer_id'], PNG[11:], offset=11)
    assert second['offset'] == len(PNG)
    result = finish(download, response['transfer_id'])
    assert set(result) == {'artifact'}
    meta = result['artifact']
    assert (meta['owner_id'], meta['session_id'], meta['task_id']) == ('alice', 'session-one', 'task-' + 'a' * 24)
    assert meta['mime'] == 'image/png' and meta['size'] == len(PNG)
    assert meta['sha256'] == hashlib.sha256(PNG).hexdigest()
    assert set(meta['source_refs']) == {'remote-download:' + desc['source_bundle']['root'],
                                       'remote-device:device-one', 'remote-publication:publish-1'}
    assert list(meta['parent_ids']) == []
    with artifacts.open_read(live['context'], meta['id']) as stream:
        assert stream.read() == PNG
    for other in (replace(live['context'], owner_id='mallory'),
                  replace(live['context'], session_id='session-other')):
        with pytest.raises(PermissionError):
            with artifacts.open_read(other, meta['id']):
                pass
    rows = evidence(tmp_path)
    assert len(rows) == 1 and rows[0]['descriptor'] == desc and rows[0]['accepted'] is True
    with pytest.raises((PermissionError, ValueError)):
        finish(download, response['transfer_id'])
    with pytest.raises((PermissionError, ValueError)):
        begin(download, desc)
    assert len(artifacts.list(live['context'])) == 1


def test_text_descriptor_keeps_exact_mime_but_artifact_uses_base_media_type(receiver, tmp_path):
    download, _, live, artifacts = receiver
    raw = b'bounded original text\n'
    desc = descriptor(live['context'], raw, name='result.txt', format='txt')
    transfer = begin(download, desc)['transfer_id']
    chunk(download, transfer, raw)
    meta = finish(download, transfer)['artifact']
    assert meta['mime'] == 'text/plain'
    assert evidence(tmp_path)[0]['descriptor']['mime'] == 'text/plain; charset=utf-8'
    with artifacts.open_read(live['context'], meta['id']) as stream:
        assert stream.read() == raw


@pytest.mark.parametrize('payload', [
    {'op': 'begin'}, {'op': 'begin', 'descriptor': {}, 'owner_id': 'mallory'},
    {'op': 'chunk', 'transfer_id': 'transfer-' + '1' * 24, 'offset': 0, 'data': '', 'context': {}},
    {'op': 'finish', 'transfer_id': 'transfer-' + '1' * 24, 'job_id': 'job-other'},
    {'op': 'resume', 'transfer_id': 'transfer-' + '1' * 24},
])
def test_wire_messages_cannot_select_authority_or_add_fields(receiver, payload):
    download, _, live, artifacts = receiver
    with pytest.raises((ValueError, PermissionError)):
        download.handle('device-one', 'job-one', payload)
    assert artifacts.list(live['context']) == []


@pytest.mark.parametrize('change', ['owner', 'session', 'task', 'scope', 'producer', 'generation',
                                  'previews', 'spec', 'observation', 'request', 'publication',
                                  'format', 'mime', 'extra', 'source-root', 'source-hash',
                                  'source-cycle', 'source-obligations', 'source-unreachable',
                                  'purpose-conflict', 'recipient-conflict'])
def test_descriptor_requires_exact_publication_and_consistent_source_graph(receiver, change):
    download, _, live, artifacts = receiver
    desc = descriptor(live['context'])
    publication = desc['publication']
    value = json.loads(publication['contract']['publish_contract'])
    if change in {'owner', 'session', 'task', 'scope'}:
        field, replacement = {'owner': ('owner_id', 'mallory'), 'session': ('session_id', 'other-session'),
                              'task': ('task_id', 'task-' + 'e' * 24), 'scope': ('scope_digest', 'e' * 64)}[change]
        value['context'][field] = replacement
    elif change == 'producer':
        desc['producer']['kind'] = 'unobserved-model-output'
    elif change in {'generation', 'previews', 'spec'}:
        value[{'generation': 'generation_sha256', 'previews': 'preview_sha256', 'spec': 'spec_sha256'}[change]] = 'e' * 64
    elif change == 'observation':
        publication['observation']['sha256'] = 'e' * 64
    elif change == 'request':
        publication['observation']['request_id'] = 'different-request'
    elif change == 'publication':
        publication['state'] = 'ask'
    elif change == 'format':
        desc['format'] = 'pdf'
    elif change == 'mime':
        desc['mime'] = 'application/pdf'
    elif change == 'extra':
        desc['owner_id'] = 'mallory'
    elif change == 'source-root':
        desc['source_bundle']['root'] = desc['source_bundle']['sources'][0]['source_id']
    elif change == 'source-hash':
        desc['source_bundle']['sources'][0]['sha256'] = 'e' * 64
    elif change == 'source-cycle':
        root = desc['source_bundle']['sources'][-1]
        root['parent_ids'] = [root['source_id']]
    elif change == 'source-obligations':
        desc['source_bundle']['sources'][-1]['labels'] = []
    elif change in {'purpose-conflict', 'recipient-conflict'}:
        for row in desc['source_bundle']['sources']:
            row['purposes' if change == 'purpose-conflict' else 'recipients'] = ['different-use']
    else:
        extra = copy.deepcopy(desc['source_bundle']['sources'][0])
        extra['source_id'] = 'src-unreachable'
        desc['source_bundle']['sources'].insert(0, extra)
    publication['contract']['publish_contract'] = canonical(value)
    with pytest.raises((ValueError, PermissionError)):
        begin(download, desc)
    assert artifacts.list(live['context']) == []


def test_same_publication_cannot_begin_again_with_changed_original_descriptor(receiver):
    download, _, live, artifacts = receiver
    begin(download, descriptor(live['context']))
    with pytest.raises((ValueError, PermissionError)):
        begin(download, descriptor(live['context'], b'new declared original'))
    assert artifacts.list(live['context']) == []


@pytest.mark.parametrize('device,job', [('device-other', 'job-one'), ('device-one', 'job-other')])
def test_transfer_cannot_cross_authenticated_device_or_job_even_with_live_foreign_owner(receiver, device, job):
    download, broker, live, artifacts = receiver
    broker.add(device=device, job=job, owner='mallory', session='foreign-session', task='e')
    transfer = begin(download, descriptor(live['context']))['transfer_id']
    with pytest.raises((PermissionError, ValueError)):
        chunk(download, transfer, PNG, device=device, job=job)
    with pytest.raises((PermissionError, ValueError)):
        finish(download, transfer, device=device, job=job)
    assert artifacts.list(live['context']) == []


@pytest.mark.parametrize('offset', [1, -1, True, '0'])
def test_chunk_offsets_are_strict_and_failed_transfer_cannot_resume(receiver, offset):
    download, _, live, artifacts = receiver
    desc = descriptor(live['context'])
    transfer = begin(download, desc)['transfer_id']
    with pytest.raises((PermissionError, ValueError)):
        chunk(download, transfer, PNG, offset=offset)
    with pytest.raises((PermissionError, ValueError)):
        chunk(download, transfer, PNG)
    with pytest.raises((PermissionError, ValueError)):
        begin(download, desc)
    assert artifacts.list(live['context']) == []


def test_repeated_chunk_is_rejected_and_retains_partial_evidence(receiver, tmp_path):
    download, _, live, artifacts = receiver
    transfer = begin(download, descriptor(live['context']))['transfer_id']
    chunk(download, transfer, PNG[:10])
    with pytest.raises((PermissionError, ValueError)):
        chunk(download, transfer, PNG[:10])
    assert any(path.stat().st_size == 10 for path in (tmp_path / 'receiving').rglob('*.partial'))
    with pytest.raises((PermissionError, ValueError)):
        chunk(download, transfer, PNG[10:], offset=10)
    assert artifacts.list(live['context']) == []


@pytest.mark.parametrize('link', ['symlink', 'hardlink'])
def test_partial_file_links_cannot_redirect_chunk_bytes(receiver, tmp_path, link):
    download, _, live, artifacts = receiver
    transfer = begin(download, descriptor(live['context']))['transfer_id']
    partials = list((tmp_path / 'receiving').rglob('*.partial'))
    assert len(partials) == 1
    protected = tmp_path / 'synthetic-protected.bin'
    protected.write_bytes(b'original protected bytes')
    partials[0].unlink()
    try:
        if link == 'symlink':
            partials[0].symlink_to(protected)
        else:
            os.link(protected, partials[0])
    except OSError:
        pytest.skip('Local filesystem does not permit synthetic link creation.')
    with pytest.raises((PermissionError, ValueError)):
        chunk(download, transfer, PNG)
    assert protected.read_bytes() == b'original protected bytes'
    assert artifacts.list(live['context']) == []


@pytest.mark.parametrize('encoded', ['%%%invalid', 'AA', 'AA==\n', '', 'AA==junk', 17])
def test_bad_base64_is_rejected_without_artifact_or_retry(receiver, encoded):
    download, _, live, artifacts = receiver
    transfer = begin(download, descriptor(live['context']))['transfer_id']
    with pytest.raises((ValueError, PermissionError)):
        download.handle('device-one', 'job-one', dict(op='chunk', transfer_id=transfer, offset=0, data=encoded))
    with pytest.raises((ValueError, PermissionError)):
        chunk(download, transfer, PNG)
    assert artifacts.list(live['context']) == []


@pytest.mark.parametrize('mode', ['short', 'long', 'hash', 'tamper'])
def test_finish_checks_fresh_disk_length_and_hash_before_any_ingest(receiver, tmp_path, mode):
    download, _, live, artifacts = receiver
    transfer = begin(download, descriptor(live['context']))['transfer_id']
    if mode == 'short':
        chunk(download, transfer, PNG[:-1])
    elif mode == 'long':
        with pytest.raises((ValueError, PermissionError)):
            chunk(download, transfer, PNG + b'x')
    else:
        chunk(download, transfer, PNG if mode == 'tamper' else b'x' * len(PNG))
        if mode == 'tamper':
            partials = list((tmp_path / 'receiving').rglob('*.partial'))
            assert len(partials) == 1
            partials[0].write_bytes(b'y' * len(PNG))
    with pytest.raises((ValueError, PermissionError)):
        finish(download, transfer)
    with pytest.raises((ValueError, PermissionError)):
        finish(download, transfer)
    assert artifacts.list(live['context']) == []


def test_chunk_limit_and_declared_ten_mib_limit_are_enforced(receiver):
    download, _, live, artifacts = receiver
    transfer = begin(download, descriptor(live['context'], declared_size=10 * MIB))['transfer_id']
    with pytest.raises((ValueError, PermissionError)):
        chunk(download, transfer, b'x' * (CHUNK + 1))
    for token, size in [('2', 0), ('3', 10 * MIB + 1), ('4', True)]:
        with pytest.raises((ValueError, PermissionError)):
            begin(download, descriptor(live['context'], token=token, declared_size=size))
    assert artifacts.list(live['context']) == []


def test_exact_ten_mib_file_transfers_in_bounded_chunks(receiver):
    download, _, live, artifacts = receiver
    raw = PNG + bytes(range(256)) * ((10 * MIB - len(PNG)) // 256)
    raw += b'\x00' * (10 * MIB - len(raw))
    transfer = begin(download, descriptor(live['context'], raw))['transfer_id']
    for offset in range(0, len(raw), CHUNK):
        assert chunk(download, transfer, raw[offset:offset + CHUNK], offset=offset)['offset'] == min(offset + CHUNK, len(raw))
    meta = finish(download, transfer)['artifact']
    assert meta['size'] == 10 * MIB
    with artifacts.open_read(live['context'], meta['id']) as stream:
        assert stream.read() == raw


@pytest.mark.parametrize('change', ['stop', 'deadline', 'job-expiry', 'context', 'stop-handle', 'job-project'])
def test_live_job_changes_between_chunks_cannot_create_artifact(receiver, change):
    download, _, live, artifacts = receiver
    transfer = begin(download, descriptor(live['context']))['transfer_id']
    chunk(download, transfer, PNG)
    original_ctx = live['context']
    if change == 'stop':
        live['stop'].set()
    elif change == 'deadline':
        live['deadline'] = time.time() - 1
    elif change == 'job-expiry':
        live['job']['expires_at'] = time.time() - 1
    elif change == 'context':
        live['context'] = replace(original_ctx, owner_id='mallory')
    elif change == 'stop-handle':
        live['stop'] = threading.Event()
    else:
        live['job']['project_id'] = 'project-' + 'e' * 24
    with pytest.raises((PermissionError, ValueError)):
        finish(download, transfer)
    assert artifacts.list(original_ctx) == []


@pytest.mark.parametrize('op', ['begin', 'chunk', 'finish'])
def test_each_operation_rechecks_original_stop_after_borrowing_live_handle(receiver, op):
    download, broker, live, artifacts = receiver
    desc = descriptor(live['context'])
    transfer = None if op == 'begin' else begin(download, desc)['transfer_id']
    if op == 'finish':
        chunk(download, transfer, PNG)
    broker.after_read = live['stop'].set
    with pytest.raises((PermissionError, ValueError)):
        if op == 'begin':
            begin(download, desc)
        elif op == 'chunk':
            chunk(download, transfer, PNG)
        else:
            finish(download, transfer)
    assert artifacts.list(live['context']) == []


def test_receiver_restart_cannot_restore_live_transfer_or_replay_descriptor(receiver, tmp_path):
    from agentguard.agent.remote_artifacts import RemoteArtifactReceiver
    download, broker, live, artifacts = receiver
    desc = descriptor(live['context'])
    transfer = begin(download, desc)['transfer_id']
    chunk(download, transfer, PNG)
    restarted = RemoteArtifactReceiver(tmp_path / 'receiving', broker, artifacts)
    with pytest.raises((PermissionError, ValueError)):
        finish(restarted, transfer)
    with pytest.raises((PermissionError, ValueError)):
        chunk(restarted, transfer, PNG)
    with pytest.raises((PermissionError, ValueError)):
        begin(restarted, desc)
    assert artifacts.list(live['context']) == []


def test_failed_and_unfinished_transfers_charge_persistent_job_count(receiver, tmp_path):
    from agentguard.agent.remote_artifacts import RemoteArtifactReceiver
    download, broker, live, artifacts = receiver
    for index in range(10):
        desc = descriptor(live['context'], token=format(index, 'x'))
        transfer = begin(download, desc)['transfer_id']
        if index % 2:
            with pytest.raises((ValueError, PermissionError)):
                chunk(download, transfer, PNG, offset=1)
    restarted = RemoteArtifactReceiver(tmp_path / 'receiving', broker, artifacts)
    with pytest.raises((ValueError, PermissionError)):
        begin(restarted, descriptor(live['context'], token='a'))
    assert artifacts.list(live['context']) == [] and len(evidence(tmp_path)) == 10


def test_unfinished_and_failed_bytes_charge_job_twenty_mib_limit(receiver):
    download, _, live, _ = receiver
    first = begin(download, descriptor(live['context'], token='1', declared_size=10 * MIB))['transfer_id']
    with pytest.raises((ValueError, PermissionError)):
        chunk(download, first, b'x', offset=1)
    begin(download, descriptor(live['context'], token='2', declared_size=10 * MIB))
    with pytest.raises((ValueError, PermissionError)):
        begin(download, descriptor(live['context'], token='3'))


def test_failed_and_pending_bytes_across_jobs_charge_same_task_twenty_mib_limit(receiver):
    download, broker, live, _ = receiver
    first = begin(download, descriptor(live['context'], token='1', declared_size=10 * MIB))['transfer_id']
    with pytest.raises((ValueError, PermissionError)):
        chunk(download, first, b'x', offset=1)
    second = broker.add(job='job-second')
    begin(download, descriptor(second['context'], token='2', declared_size=10 * MIB), job='job-second')
    third = broker.add(job='job-third')
    with pytest.raises((ValueError, PermissionError)):
        begin(download, descriptor(third['context'], token='3'), job='job-third')


@pytest.mark.parametrize('scope', ['session', 'store'])
def test_receiver_hard_byte_ceiling_includes_all_pending_jobs_and_owners(receiver, scope):
    download, broker, live, _ = receiver
    for index in range(10):
        bound = broker.add(job='job-' + str(index),
                           owner='alice' if scope != 'store' else 'owner-' + str(index),
                           session='session-one' if scope != 'store' else 'session-' + str(index),
                           task=format(index, 'x'))
        begin(download, descriptor(bound['context'], token=format(index, 'x'), declared_size=10 * MIB),
              job=bound['job']['id'])
    extra = broker.add(job='job-extra', owner=live['context'].owner_id,
                       session=live['context'].session_id, task='f')
    with pytest.raises((ValueError, PermissionError)):
        begin(download, descriptor(extra['context'], token='f'), job='job-extra')


def test_receiver_transfer_record_count_has_a_hard_ceiling(receiver):
    download, broker, _, _ = receiver
    for index in range(128):
        bound = broker.add(job='job-' + str(index), task='a')
        desc = descriptor(bound['context'], token='1')
        desc['publication']['request_id'] = 'publish-' + str(index)
        desc['publication']['observation']['request_id'] = 'publish-' + str(index)
        begin(download, desc, job=bound['job']['id'])
    extra = broker.add(job='job-extra')
    with pytest.raises((ValueError, PermissionError)):
        begin(download, descriptor(extra['context']), job='job-extra')


@pytest.mark.parametrize('mode', ['bytes', 'count'])
def test_source_bundle_is_bounded_before_accepting_transfer(receiver, mode):
    download, _, live, artifacts = receiver
    desc = descriptor(live['context'])
    if mode == 'bytes':
        desc['source_bundle']['sources'][0]['text'] = 'x' * (256 * 1024)
        desc['source_bundle']['sources'][0]['sha256'] = hashlib.sha256(b'x' * (256 * 1024)).hexdigest()
    else:
        desc['source_bundle']['sources'] = desc['source_bundle']['sources'] * 513
    with pytest.raises((ValueError, PermissionError)):
        begin(download, desc)
    assert artifacts.list(live['context']) == []


def test_ambiguous_ingest_ack_keeps_one_artifact_and_never_retries(receiver, monkeypatch):
    download, _, live, artifacts = receiver
    transfer = begin(download, descriptor(live['context']))['transfer_id']
    chunk(download, transfer, PNG)
    original = artifacts.ingest

    def lose_ack(*args, **kwargs):
        original(*args, **kwargs)
        raise OSError('Synthetic ACK loss after actual original publication.')

    monkeypatch.setattr(artifacts, 'ingest', lose_ack)
    with pytest.raises(OSError):
        finish(download, transfer)
    with pytest.raises((ValueError, PermissionError)):
        finish(download, transfer)
    rows = artifacts.list(live['context'])
    assert len(rows) == 1
    with artifacts.open_read(live['context'], rows[0]['id']) as stream:
        assert stream.read() == PNG
