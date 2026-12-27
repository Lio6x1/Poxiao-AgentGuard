"""F7: the pinned local embedding resource, its identity and its chunking.

The tests marked ``real_component`` load the model weights that F7 pinned
(revision ``e8f8c211226b894fcb81acc59f3b34ba3efd5f42``,
``sentence-transformers/paraphrase-multilingual-MiniLM-L12-v2``, 384 dimensions).
They run only with ``--agentguard-components`` and FAIL when the resource is
missing rather than skipping to green, because "the retriever works" is not a
claim this project may make while the weights are absent.

Every test here is marked ``agent_full``, so the offline guard in conftest is
active: a non-loopback connection fails the test. That is how "loading is local
and a missing resource is an error, not a download" is checked rather than
asserted.
"""
from __future__ import annotations
from agentguard.infrastructure.resources import resource_path

import json
import os
from pathlib import Path
import shutil

import pytest

from tests.full_test_support import REPOSITORY_ROOT

pytestmark = pytest.mark.agent_full

MODEL_DIR = Path(os.environ.get(
    'AGENTGUARD_EMBEDDING_MODEL_DIR',
    resource_path(REPOSITORY_ROOT, '.agentguard-models', 'paraphrase-multilingual-MiniLM-L12-v2')))

LONG_TEXT = (
    '第一段：这条记录描述的是主机注册业务文件中的公开摘要，包含 Alpha 17 与 Beta 29。\n'
    + ('middle filler sentence that repeats nothing important. ' * 60)
    + '\nTAIL-MARKER-9f2c 结尾标记：这一句只能出现在原文的最后一段。'
)


@pytest.fixture(scope='module')
def provider():
    from agentguard.core.embedding_provider import EmbeddingProvider
    return EmbeddingProvider(MODEL_DIR)


@pytest.mark.real_component
def test_embedding_chunk_map_covers_original_without_silent_truncation(provider):
    """Every byte of the original is inside some window, tail included."""
    rows = provider.chunk_map(LONG_TEXT)

    assert len(rows) > 1, 'a long text is indexed as more than one window'
    assert [row['index'] for row in rows] == list(range(len(rows)))
    # The windows are contiguous and never leave a gap: the original bytes are
    # reconstructed exactly, and the caller can check that itself.
    assert provider.covers(rows, LONG_TEXT)
    raw = LONG_TEXT.encode('utf-8')
    assert rows[0]['byte_start'] == 0
    assert rows[-1]['byte_end'] == len(raw), 'the tail of the document was dropped'
    for row in rows:
        assert row['char_start'] < row['char_end']
        assert row['byte_end'] - row['byte_start'] == len(
            LONG_TEXT[row['char_start']:row['char_end']].encode('utf-8'))
        assert row['sha256'] == __import__('hashlib').sha256(
            LONG_TEXT[row['char_start']:row['char_end']].encode('utf-8')).hexdigest()
        # Overlapping neighbour: the window carries the real text it came from.
        assert LONG_TEXT[row['char_start']:row['char_end']]

    tail = [row for row in rows if 'TAIL-MARKER-9f2c' in
            LONG_TEXT[row['char_start']:row['char_end']]]
    assert tail, 'the unique tail marker is inside the indexed text'
    # Windows are cut by the tokenizer, not by a byte budget: no window is longer
    # than the declared token budget.
    assert max(row['tokens'] for row in rows) <= provider.identity.chunk_tokens


@pytest.mark.real_component
def test_retrieval_uses_declared_dense_vectors(provider):
    """The vector is the model's dense output, of the declared width and identity."""
    documents = ['Alpha 17 is the first record.', 'Beta 29 is the second record.']
    vectors = provider.embed_documents(documents)
    query = provider.embed_query('which record has Alpha 17?')

    assert len(vectors) == 2 and len(query) == provider.identity.dimensions == 384
    for vector in vectors + [query]:
        assert all(type(value) is float for value in vector)
        norm = sum(value * value for value in vector) ** 0.5
        assert abs(norm - 1.0) < 1e-3, 'the stored vectors are normalised'
    # A dense vector is not the legacy 256-bucket feature hash: that one returned a
    # sparse mapping of integer keys to weights.
    assert not isinstance(vectors[0], dict)
    # The nearest document to the query is the one that mentions Alpha 17.
    def cosine(left, right):
        return sum(a * b for a, b in zip(left, right))
    assert cosine(query, vectors[0]) > cosine(query, vectors[1])
    # Bounded batching is visible: eight texts are not encoded in one call.
    provider.batch_calls = 0
    provider.embed_documents(['text %d' % index for index in range(9)])
    assert provider.batch_calls == 2


def test_embedding_identity_changes_with_revision_or_window():
    """A different identity is a different index: vectors may not be mixed."""
    from agentguard.core.embedding_provider import EmbeddingError, EmbeddingIdentity
    base = EmbeddingIdentity(resource_id='minilm-multilingual-v1', revision='a' * 40,
                             files_sha256='f' * 64)
    same = EmbeddingIdentity(resource_id='minilm-multilingual-v1', revision='a' * 40,
                             files_sha256='f' * 64)
    other_revision = EmbeddingIdentity(resource_id='minilm-multilingual-v1',
                                       revision='b' * 40, files_sha256='f' * 64)
    other_files = EmbeddingIdentity(resource_id='minilm-multilingual-v1',
                                    revision='a' * 40, files_sha256='e' * 64)
    other_window = EmbeddingIdentity(resource_id='minilm-multilingual-v1',
                                     revision='a' * 40, files_sha256='f' * 64,
                                     chunk_tokens=192, chunk_overlap=32)

    assert base == same and base.key() == same.key()
    for other in (other_revision, other_files, other_window):
        assert other.key() != base.key(), 'a new identity must be a new index version'
    with pytest.raises(EmbeddingError):
        EmbeddingIdentity(resource_id='minilm-multilingual-v1', revision='a' * 40,
                          files_sha256='f' * 64, dimensions=768)


def test_missing_embedding_resource_is_not_hash_fallback(tmp_path):
    """No weights means an error, never the legacy feature-hash vector."""
    from agentguard.core.embedding_provider import EmbeddingError, EmbeddingProvider

    empty = tmp_path / 'no-model'
    empty.mkdir()
    with pytest.raises(EmbeddingError):
        EmbeddingProvider(empty)

    # A manifest that promises weights which are not there is refused too, and the
    # refusal happens at construction: nothing reaches the model loader.
    document = dict(schema_version='agentguard-embedding-resource-v1', dimensions=384,
                    files=[dict(path='missing.safetensors', sha256='a' * 64)])
    (empty / 'model-manifest.json').write_text(json.dumps(document), encoding='utf-8')
    with pytest.raises(EmbeddingError):
        EmbeddingProvider(empty)


@pytest.mark.real_component
def test_tampered_embedding_file_is_refused(tmp_path):
    """A pinned file whose bytes changed is a different resource, not a cache hit."""
    from agentguard.core.embedding_provider import EmbeddingError, EmbeddingProvider

    copy = tmp_path / 'model'
    shutil.copytree(MODEL_DIR, copy)
    tampered = copy / 'config.json'
    tampered.write_bytes(tampered.read_bytes() + b'\n')
    with pytest.raises(EmbeddingError, match='does not match its hash'):
        EmbeddingProvider(copy)
