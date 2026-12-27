"""F7: the embedding worker -- its protocol, its bounds, its real numbers.

Two tiers. The protocol tier drives the child half in-process with byte streams:
every refusal -- an unknown operation, a frame that is not JSON, a frame past the
bound, a model directory that is not the pinned resource -- is a *reply* checked
without starting a process or reading a weight. The component tier starts the
real worker over the pinned resource and checks the numbers attachment B0 fixed:
the kernel's own readback of the 2048MiB job, the peak the job really used, that
the weights are not in the process before the first vector and are there after,
and that the vectors and the chunk windows are the ones the in-process provider
produces for the same identity.

Both tiers are marked ``agent_full``, so the offline guard in conftest is active:
a non-loopback connection fails the test rather than passing quietly.
"""
from __future__ import annotations

import io
import json
from pathlib import Path
import sys

import pytest

from agentguard.core.embedding_provider import EmbeddingError
from agentguard.core.embedding_worker import (MAX_REQUEST_BYTES, EmbeddingWorker,
                                            child_main)

from tests import full_test_support as support

pytestmark = pytest.mark.agent_full

MODEL_DIR = support.embedding_model_directory()

LONG_TEXT = (
    '第一段：这条记录描述的是主机注册业务文件中的公开摘要，包含 Alpha 17 与 Beta 29。\n'
    + ('middle filler sentence that repeats nothing important. ' * 60)
    + '\nTAIL-MARKER-9f2c 结尾标记：这一句只能出现在原文的最后一段。'
)


def drive(*frames, arguments, stderr=None):
    """Run the child half over byte streams and return what it wrote.

    A frame is either bytes -- sent verbatim, which is how a malformed or
    oversized frame is tested -- or a request object, sent as one JSON line.
    """
    payload = b''.join(frame if type(frame) is bytes else
                       json.dumps(frame, ensure_ascii=False).encode('utf-8') + b'\n'
                       for frame in frames)
    stdout = io.BytesIO()
    status = child_main(list(arguments), stdin=io.BytesIO(payload), stdout=stdout,
                        stderr=io.StringIO() if stderr is None else stderr)
    replies = [json.loads(line) for line in stdout.getvalue().decode('utf-8').splitlines()]
    return status, replies


def start_worker(tmp_path, **overrides):
    """The real worker over the pinned resource, started and identity-checked."""
    support.require_component('embedding')
    fields = dict(python=sys.executable, workdir=Path(tmp_path) / 'worker')
    fields.update(overrides)
    worker = EmbeddingWorker(MODEL_DIR, **fields)
    worker.start()
    return worker


# --------------------------------------------------------------------------- #
# The protocol, in-process: no child process, no weights
# --------------------------------------------------------------------------- #

def test_worker_answers_only_known_operations_and_fields(tmp_path):
    status, replies = drive(
        {'id': 1, 'op': 'nonsense'},
        {'id': 2, 'op': 'stats', 'exec': 'rm -rf /'},
        {'id': 3, 'op': 'close'},
        arguments=('--model', str(tmp_path / 'absent')))

    assert status == 0, 'a refused request is not a reason to exit'
    assert [reply['id'] for reply in replies] == [1, 2, 3]
    assert [reply['kind'] for reply in replies[:2]] == ['refused', 'refused']
    assert 'unknown operation' in replies[0]['error']
    assert 'unknown request fields: exec' in replies[1]['error']
    assert 'result' not in replies[0] and 'result' not in replies[1]
    assert replies[2]['result'] == {'closed': True}
    # A refusal is never a partial answer: no rows, no vectors.
    assert not any(key in replies[0] for key in ('rows', 'vectors', 'vector'))


def test_worker_refuses_frames_it_cannot_use_and_keeps_reading(tmp_path):
    status, replies = drive(
        b'{not json\n',
        b'[]\n',
        {'id': 7, 'op': 'stats'},
        {'id': 8, 'op': 'close'},
        arguments=('--model', str(tmp_path / 'absent')))

    assert status == 0
    assert [reply['kind'] for reply in replies[:2]] == ['frame', 'refused']
    assert replies[0]['id'] is None and replies[1]['id'] is None
    assert 'not JSON' in replies[0]['error']
    assert 'an object with an operation' in replies[1]['error']
    # Neither refusal ended the loop: the next request is served normally.
    assert replies[2]['result']['provider_built'] is False
    assert replies[2]['result']['weights_loaded'] is False
    assert replies[3]['result'] == {'closed': True}


def test_worker_refuses_an_oversized_frame_instead_of_buffering_it(tmp_path):
    oversized = b'{"id":1,"op":"stats","pad":"' + b'x' * (MAX_REQUEST_BYTES + 16) + b'"}\n'
    status, replies = drive(
        oversized,
        {'id': 2, 'op': 'stats'},
        {'id': 3, 'op': 'close'},
        arguments=('--model', str(tmp_path / 'absent')))

    assert status == 0, 'the peer recovered a frame boundary, so the worker kept going'
    assert replies[0]['kind'] == 'frame' and replies[0]['id'] is None
    assert 'exceeded its bound' in replies[0]['error']
    # The refused frame was drained to its newline, so the next frame was read
    # as a whole request rather than as the tail of the refused one.
    assert replies[1]['result']['requests'] == 1
    assert replies[2]['result'] == {'closed': True}


def test_worker_refuses_a_model_that_is_not_the_pinned_resource(tmp_path):
    absent = tmp_path / 'absent'
    status, replies = drive(
        {'id': 1, 'op': 'chunk_map', 'text': 'Alpha 17'},
        {'id': 2, 'op': 'embed_documents', 'texts': ['Alpha 17']},
        {'id': 3, 'op': 'identity'},
        {'id': 4, 'op': 'close'},
        arguments=('--model', str(absent)))

    assert status == 0
    # A missing resource is refused, never replaced by a hash vector.
    for reply in replies[:3]:
        assert reply['kind'] == 'refused', reply
        assert 'manifest is missing' in reply['error'], reply
    assert not any(key in reply for reply in replies[:3]
                   for key in ('rows', 'vectors', 'vector', 'result'))
    assert replies[3]['result'] == {'closed': True}


def test_worker_argument_errors_exit_before_serving_anything(tmp_path):
    model = str(tmp_path / 'model')
    for arguments in ((), ('--model',), ('--nonsense', 'x'),
                      ('--model', model, '--max-batch', '0'),
                      ('--model', model, '--max-batch', '9'),
                      ('--model', model, '--max-batch', 'one'),
                      ('--max-batch', '1')):
        stderr = io.StringIO()
        status, replies = drive({'id': 1, 'op': 'stats'}, arguments=arguments,
                                stderr=stderr)
        assert status == 2, arguments
        assert replies == [], 'a worker that refused its argv served a request'
        assert 'embedding worker: argument error' in stderr.getvalue(), arguments


def test_worker_treats_closed_input_as_a_clean_stop(tmp_path):
    status, replies = drive(arguments=('--model', str(tmp_path)))
    assert status == 0 and replies == []


def test_host_verifies_the_embedded_resource_before_starting_a_process(tmp_path):
    """Half of "no hash fallback": an unverified resource never gets a worker."""
    unpinned = tmp_path / 'model'
    unpinned.mkdir()
    with pytest.raises(EmbeddingError, match='manifest is missing'):
        EmbeddingWorker(unpinned, python=sys.executable, workdir=tmp_path / 'worker')
    with pytest.raises(EmbeddingError, match='model directory'):
        EmbeddingWorker(tmp_path / 'nothing', python=sys.executable,
                        workdir=tmp_path / 'worker')


# --------------------------------------------------------------------------- #
# The real worker: B0's ceiling, the peak, the load, and the same vectors
# --------------------------------------------------------------------------- #

@pytest.mark.real_component
def test_worker_limits_are_the_kernel_readback_and_weights_load_once(tmp_path):
    """B0's ceiling, the real peak, and "load on demand" as a measurement."""
    worker = start_worker(tmp_path)
    try:
        limits = worker.limits()
        assert limits['memory_bytes'] == 2048 * 1024 ** 2, limits
        assert limits['pids'] == 4 and limits['kill_on_close'] is True, limits
        assert worker.pid is not None and worker.pid > 0

        # Starting verified the pinned files in the child and compared the
        # child's identity with this host's own finding: the resource is
        # checked, but the *weights* are not in memory yet.
        handshake = worker.stats()
        assert handshake['provider_built'] is True, handshake
        assert handshake['weights_loaded'] is False, handshake
        assert handshake['batch_calls'] == 0, handshake

        rows = worker.chunk_map(LONG_TEXT)
        assert rows and rows[-1]['byte_end'] == len(LONG_TEXT.encode('utf-8'))
        assert worker.stats()['weights_loaded'] is True

        worker.embed_documents(['Alpha 17 is the first record.',
                               'Beta 29 is the second record.'])
        worker.embed_query('which record has Alpha 17?')
        # One text per model call: B0's initial batch of one is visible as two
        # calls for two documents, not one call for a batch of two.
        assert worker.stats()['batch_calls'] == 3, worker.stats()

        peak = worker.limits()['peak_memory_bytes']
        print('worker limits=%r peak_bytes=%d pid=%d requests=%d stderr_bytes=%d'
              % (limits, peak, worker.pid, worker.stats()['requests'],
                 len(worker.stderr_text())))
        # The peak is the weights and the runtime really inside that process: a
        # floor an interpreter alone would not reach, under the job's own ceiling.
        assert 200 * 1024 ** 2 < peak < 2048 * 1024 ** 2, peak
        receipt = worker.close()
        print('worker receipt=%r' % (receipt,))
        assert receipt['cleanup_confirmed'] is True, receipt
        assert receipt['graceful'] is True, receipt
        assert receipt['returncode'] == 0, receipt
        assert receipt['peak_memory_bytes'] == peak, receipt
    finally:
        worker.close()
    with pytest.raises(EmbeddingError, match='closed'):
        worker.embed_query('after close')


@pytest.mark.real_component
def test_worker_reproduces_the_in_process_provider(tmp_path):
    """The same resource, the same identity, the same windows, the same vectors."""
    provider = support.embedding_provider()
    worker = start_worker(tmp_path)
    documents = ['Alpha 17 is the first record.', 'Beta 29 is the second record.',
                 '第三条记录：公开摘要，包含 Gamma 41。']
    try:
        assert worker.identity.key() == provider.identity.key()
        assert worker.identity.as_dict() == provider.identity.as_dict()
        for text in (LONG_TEXT, documents[0], documents[2]):
            assert worker.chunk_map(text) == provider.chunk_map(text), text[:24]
            assert worker.covers(worker.chunk_map(text), text)

        theirs = provider.embed_documents(documents)
        ours = worker.embed_documents(documents)
        biggest = max(abs(a - b) for left, right in zip(ours, theirs)
                      for a, b in zip(left, right))
        print('vector agreement: max_abs_diff=%.3e dims=%d' % (biggest, len(ours[0])))
        assert biggest < 1e-6, biggest
        query = 'which record has Alpha 17?'
        assert max(abs(a - b) for a, b in
                   zip(worker.embed_query(query), provider.embed_query(query))) < 1e-6
        assert worker.provenance['model_files_sha256'] == provider.identity.files_sha256
        print('worker provenance=%r' % (worker.provenance,))
    finally:
        worker.close()


@pytest.mark.real_component
def test_worker_is_refused_when_its_own_files_changed(tmp_path):
    """The command is pinned to files the host hashed, not merely to a path."""
    worker = EmbeddingWorker(MODEL_DIR, python=sys.executable,
                             workdir=Path(tmp_path) / 'worker')
    try:
        worker.provenance['worker_sha256'] = '0' * 64
        with pytest.raises(EmbeddingError, match='interpreter or worker changed'):
            worker.start()
        assert worker.pid is None, 'a swapped worker was started anyway'
    finally:
        worker.close()
