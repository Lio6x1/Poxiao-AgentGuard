"""Artifact downloads keep original bytes bounded and release chat progress."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import hashlib
import threading

import pytest

from judge_ui.chat import ChatManager


class RepeatedStream:
    def __init__(self, size):
        self.remaining = size
    def read(self, count=-1):
        assert 0 < count <= 65536
        length = min(count, self.remaining)
        self.remaining -= length
        return b'x' * length


def test_open_large_artifact_uses_bounded_reads_without_holding_chat_condition(tmp_path):
    manager = ChatManager(tmp_path / 'chats', provider=lambda *a: pytest.fail('Downloads cannot dispatch a model.'))
    entered, release = threading.Event(), threading.Event()
    try:
        sid = manager.create()['id']
        size = 10 * 1024**2 + 19
        item = manager._workspace(sid).upload_stream('large.txt', RepeatedStream(size), expected_size=size)
        artifact = manager.list_artifacts(sid)[0]
        store = manager._artifact_store()
        original = store.readers['upload']

        @contextmanager
        def observed(context, key):
            with original(context, key) as saved:
                class Reader:
                    def read(self, count=-1):
                        assert 0 < count <= 65536, 'Artifact reads must stay bounded.'
                        if not entered.is_set():
                            entered.set()
                            assert release.wait(15), 'Test must release its paused file read.'
                        return saved.read(count)
                    def seek(self, offset):
                        return saved.seek(offset)
                yield Reader()

        store.readers['upload'] = observed
        def download():
            digest, count = hashlib.sha256(), 0
            with manager.open_artifact(sid, artifact['id']) as (metadata, saved):
                while True:
                    raw = saved.read(65536)
                    if not raw:
                        break
                    digest.update(raw); count += len(raw)
            return metadata, count, digest.hexdigest()

        with ThreadPoolExecutor(max_workers=2) as pool:
            downloading = pool.submit(download)
            try:
                if not entered.wait(10):
                    downloading.result(timeout=1)
                    pytest.fail('Artifact verification did not start.')
                progress = pool.submit(manager.read, sid)
                assert progress.result(timeout=5)['state'] == 'idle'
            finally:
                release.set()
            metadata, count, digest = downloading.result(timeout=30)
        assert count == size and digest == item['sha256']
        assert metadata['id'] == artifact['id'] and metadata['size'] == size
    finally:
        release.set()
        manager.close()


def test_legacy_artifact_bytes_reject_large_original_before_opening_it(tmp_path):
    manager = ChatManager(tmp_path, provider=lambda *a: pytest.fail('Downloads cannot dispatch a model.'))
    try:
        sid = manager.create()['id']
        context, store = manager._intake_context(sid), manager._artifact_store()
        artifact = store.register_legacy(context, 'upload', 'inputs/large.txt', name='large.txt',
            mime='text/plain', size=store.max_read_bytes + 1, sha256='a' * 64)
        def forbidden_reader(*args):
            raise AssertionError('The bounded compatibility method must reject before opening an unlimited original.')
        store.readers['upload'] = forbidden_reader
        with pytest.raises(ValueError, match='bounded|流式|上限'):
            manager.download_artifact(sid, artifact.id)
    finally:
        manager.close()


def test_small_artifact_bytes_stay_compatible_without_unbounded_reads(tmp_path):
    manager = ChatManager(tmp_path, provider=lambda *a: pytest.fail('Downloads cannot dispatch a model.'))
    try:
        sid = manager.create()['id']
        manager.upload_file(sid, 'small.txt', b'original checked bytes')
        artifact = manager.list_artifacts(sid)[0]
        store, context = manager._artifact_store(), manager._intake_context(sid)
        original = store.readers['upload']
        @contextmanager
        def observed(context, key):
            with original(context, key) as saved:
                class Reader:
                    def read(self, count=-1):
                        assert 0 < count <= 65536, 'Compatibility cannot call stream.read() without a bound.'
                        return saved.read(count)
                    def seek(self, offset):
                        return saved.seek(offset)
                yield Reader()
        store.readers['upload'] = observed
        metadata, raw = manager.download_artifact(sid, artifact['id'])
        assert metadata == store.metadata(context, artifact['id'])
        assert raw == b'original checked bytes'
    finally:
        manager.close()


def test_stream_artifact_checks_session_and_original_integrity(tmp_path):
    manager = ChatManager(tmp_path, provider=lambda *a: pytest.fail('Downloads cannot dispatch a model.'))
    try:
        sid = manager.create()['id']
        manager.upload_file(sid, 'facts.txt', b'original')
        artifact = manager.list_artifacts(sid)[0]
        other = manager.create()['id']
        with pytest.raises(PermissionError):
            with manager.open_artifact(other, artifact['id']):
                pytest.fail('Another conversation cannot open this original.')
        manager._workspace(sid).path('inputs/facts.txt').write_bytes(b'modified')
        with pytest.raises(ValueError):
            with manager.open_artifact(sid, artifact['id']):
                pytest.fail('Changed bytes must fail verification before streaming.')
    finally:
        manager.close()
