"""F7: the local embedding resource, its identity, and its chunking.

Retrieval needs vectors, and a vector is only meaningful next to the identity of
the thing that produced it. This module fixes that identity -- repository,
revision, dimensions, tokenizer window and overlap -- and refuses to produce a
vector when the pinned resource is not present. There is deliberately no
fallback: the legacy feature-hash "vector" is not a dense embedding, and a
retrieval result computed from one must never be reported as a dense-vector
result (attachment B0 forbids hash fallback in the full path).

The model is loaded with ``local_files_only`` and on the CPU. Nothing here
contacts a network: preparation pinned the revision and hashed every file, so a
runtime load is a read of local bytes, and a missing file is an error rather
than a download.

Chunking is the tokenizer's own windowing: 96 tokens with 16 tokens of overlap,
each window carrying the character and byte range it came from in the original
text. The ranges are what let a retrieved row say which part of which document
it is, and they are checked to cover the whole original -- a retrieval answer
that silently dropped the tail of a long document would be a wrong answer, not a
short one.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path

# The plan fixes these; they are part of the index identity, not tuning knobs.
DIMENSIONS = 384
CHUNK_TOKENS = 96
CHUNK_OVERLAP = 16
MAX_BATCH = 8
MAX_TEXTS = 256
MAX_TEXT_BYTES = 256 * 1024
MAX_CHUNKS = 4096
RESOURCE_MANIFEST = 'model-manifest.json'


class EmbeddingError(RuntimeError):
    """The embedding resource could not be used as declared."""


def _sha256_bytes(payload: bytes) -> str:
    return hashlib.sha256(payload).hexdigest()


def _canonical(value) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(',', ':'))


class EmbeddingIdentity:
    """What a vector from this provider means.

    ``index_version`` is derived, not configured: change the revision, the width
    or the windowing and the version changes with it, so vectors from two
    identities can never be mixed in one index without the mismatch being
    visible in the key they are stored under.
    """

    def __init__(self, *, resource_id: str, revision: str, files_sha256: str,
                 dimensions: int = DIMENSIONS, chunk_tokens: int = CHUNK_TOKENS,
                 chunk_overlap: int = CHUNK_OVERLAP):
        if dimensions != DIMENSIONS:
            raise EmbeddingError('this build indexes %d-dimensional vectors' % DIMENSIONS)
        if not 1 <= chunk_overlap < chunk_tokens <= 1024:
            raise EmbeddingError('the chunk window must overlap but remain bounded')
        for value, where in ((resource_id, 'resource_id'), (revision, 'revision'),
                             (files_sha256, 'files_sha256')):
            if type(value) is not str or not value or len(value) > 256:
                raise EmbeddingError('%s is required' % where)
        self.resource_id, self.revision = resource_id, revision
        self.files_sha256 = files_sha256
        self.dimensions, self.chunk_tokens, self.chunk_overlap = (
            dimensions, chunk_tokens, chunk_overlap)
        self.index_version = _sha256_bytes(_canonical(self.as_dict()).encode('utf-8'))[:32]

    def as_dict(self) -> dict:
        return {'resource_id': self.resource_id, 'revision': self.revision,
                'files_sha256': self.files_sha256, 'dimensions': self.dimensions,
                'chunk_tokens': self.chunk_tokens, 'chunk_overlap': self.chunk_overlap,
                'normalized': True}

    def key(self) -> str:
        return '%s@%s#%s' % (self.resource_id, self.revision[:12], self.index_version)

    def __eq__(self, other) -> bool:
        return isinstance(other, EmbeddingIdentity) and self.as_dict() == other.as_dict()

    def __hash__(self) -> int:
        return hash(self.key())

    def __repr__(self) -> str:
        return 'EmbeddingIdentity(%s, %d dims, %d/%d)' % (
            self.key(), self.dimensions, self.chunk_tokens, self.chunk_overlap)


def load_resource_manifest(directory) -> dict:
    """Read and verify the pinned resource manifest. Missing means missing."""
    directory = Path(directory)
    manifest_path = directory / RESOURCE_MANIFEST
    if not manifest_path.is_file():
        raise EmbeddingError('the embedding resource manifest is missing: %s'
                             % manifest_path)
    try:
        document = json.loads(manifest_path.read_text(encoding='utf-8'))
    except (OSError, ValueError) as error:
        raise EmbeddingError('the embedding resource manifest is unreadable: %s'
                             % type(error).__name__) from None
    if (type(document) is not dict or document.get('schema_version')
            != 'agentguard-embedding-resource-v1'
            or document.get('dimensions') != DIMENSIONS
            or type(document.get('files')) is not list or not document['files']):
        raise EmbeddingError('the embedding resource manifest is not the pinned schema')
    weights = [row for row in document['files']
               if str(row.get('path', '')).endswith(('.safetensors', '.bin'))]
    if not weights:
        raise EmbeddingError('the embedding resource holds no weight file')
    return document


def verify_resource(directory) -> dict:
    """Check every pinned file's size and hash, and return the manifest.

    A resource whose bytes changed is a different resource, so this refuses
    rather than loading whatever is there.
    """
    directory = Path(directory)
    document = load_resource_manifest(directory)
    total = 0
    for row in document['files']:
        relative = row.get('path')
        if (type(relative) is not str or not relative or relative.startswith('/')
                or '..' in Path(relative).parts):
            raise EmbeddingError('the manifest names an unusable file path')
        path = directory / relative
        if not path.is_file():
            raise EmbeddingError('a pinned embedding file is missing: %s' % relative)
        raw = path.read_bytes()
        if len(raw) != row.get('size') or _sha256_bytes(raw) != row.get('sha256'):
            raise EmbeddingError('a pinned embedding file does not match its hash: %s'
                                 % relative)
        total += len(raw)
    return dict(document, verified_bytes=total)


def covers(rows, text: str) -> bool:
    """Whether the windows reconstruct the original bytes without a gap.

    Overlapping windows are allowed to repeat bytes, but only bytes that agree
    with what was already there: a window that overlapped with a *different*
    body would be a corrupted map, not a covering one. This is a free function
    because two tiers check it -- the in-process provider and the host reading
    a worker's reply -- and the check they run has to be the same check.
    """
    if not rows:
        return False
    joined = bytearray()
    for row in rows:
        chunk = text[row['char_start']:row['char_end']].encode('utf-8')
        if row['byte_start'] > len(joined):
            return False
        if row['byte_start'] < len(joined):
            shared = len(joined) - row['byte_start']
            if chunk[:shared] != bytes(joined[row['byte_start']:]):
                return False
            chunk = chunk[shared:]
        joined.extend(chunk)
    return bytes(joined) == text.encode('utf-8')


def identity_from_manifest(document: dict) -> EmbeddingIdentity:
    files_sha256 = _sha256_bytes(_canonical(
        [{'path': row['path'], 'sha256': row['sha256']} for row in document['files']]
    ).encode('utf-8'))
    return EmbeddingIdentity(resource_id=str(document.get('resource_id')),
                             revision=str(document.get('revision')),
                             files_sha256=files_sha256,
                             dimensions=int(document.get('dimensions')))


class EmbeddingProvider:
    """Dense vectors from the pinned local model, and the chunks behind them.

    The model is loaded on first use and kept for the life of the provider: one
    copy per host worker, not one per agent (attachment B0's embedding_worker
    ceiling is a process-tree ceiling).
    """

    def __init__(self, directory, *, identity: EmbeddingIdentity | None = None,
                 max_batch: int = MAX_BATCH):
        self.directory = Path(directory)
        if type(max_batch) is not int or not 1 <= max_batch <= MAX_BATCH:
            raise EmbeddingError('the embedding batch must be bounded and positive')
        self.max_batch = max_batch
        document = verify_resource(self.directory)
        self.identity = identity or identity_from_manifest(document)
        if self.identity.revision != document.get('revision'):
            raise EmbeddingError('the declared embedding identity is not this resource')
        self._model = None
        self._tokenizer = None
        self.batch_calls = 0

    # -- loading ------------------------------------------------------------- #

    @property
    def loaded(self) -> bool:
        """Whether the weights are in this process's memory yet.

        Reported rather than inferred, because attachment B0's "load on demand"
        is a claim about *when* those bytes enter the process: only the provider
        knows whether the model has been read, and a caller that guessed from
        the file being on disk would be describing preparation, not a load.
        """
        return self._model is not None

    def _load(self):
        if self._model is not None:
            return self._model, self._tokenizer
        # Offline by construction: the runtime never fetches weights, so a
        # missing file is an error and not a download.
        os.environ.setdefault('HF_HUB_OFFLINE', '1')
        os.environ.setdefault('TRANSFORMERS_OFFLINE', '1')
        try:
            from sentence_transformers import SentenceTransformer
        except ImportError as error:  # pragma: no cover - dependency contract
            raise EmbeddingError('sentence-transformers is not installed: '
                                 + type(error).__name__) from None
        try:
            model = SentenceTransformer(str(self.directory), device='cpu',
                                        local_files_only=True)
        except Exception as error:
            raise EmbeddingError('the pinned embedding model did not load: %s: %s'
                                 % (type(error).__name__, str(error)[:200])) from None
        tokenizer = getattr(model, 'tokenizer', None)
        if tokenizer is None or not getattr(tokenizer, 'is_fast', False):
            raise EmbeddingError('the pinned model has no fast tokenizer, so chunk '
                                 'offsets could not be mapped to the original text')
        # sentence-transformers renamed this accessor; the width is part of the
        # index identity, so it is read from whichever name this build exposes
        # rather than pinning the check to one spelling.
        dimension = getattr(model, 'get_embedding_dimension', None) or getattr(
            model, 'get_sentence_embedding_dimension', None)
        if dimension is None:
            raise EmbeddingError('the pinned model does not report a vector width')
        width = int(dimension())
        if width != self.identity.dimensions:
            raise EmbeddingError('the loaded model emits %d dimensions, not %d'
                                 % (width, self.identity.dimensions))
        self._model, self._tokenizer = model, tokenizer
        return self._model, self._tokenizer

    # -- chunking ------------------------------------------------------------ #

    def chunk_map(self, text: str) -> list:
        """The windows this text is indexed as, with their original ranges."""
        if type(text) is not str or len(text.encode('utf-8')) > MAX_TEXT_BYTES:
            raise EmbeddingError('bounded UTF-8 text is required for chunking')
        _, tokenizer = self._load()
        encoded = tokenizer(text, return_offsets_mapping=True, add_special_tokens=False,
                            truncation=False)
        offsets = list(encoded.get('offset_mapping') or ())
        if not offsets:
            # A tokenizer may omit an all-whitespace body as well as empty
            # text. Keep its original bytes even when there are no tokens.
            return [self._row(0, 0, len(text), text, 0)]
        rows, start = [], 0
        step = self.identity.chunk_tokens - self.identity.chunk_overlap
        while start < len(offsets):
            window = offsets[start:start + self.identity.chunk_tokens]
            # Offsets describe tokens, not every original byte. Boundary
            # whitespace must stay in the responsibility map; token count,
            # window size, overlap and the strict coverage check are unchanged.
            first = 0 if start == 0 else int(window[0][0])
            last = len(text) if start + len(window) == len(offsets) else int(window[-1][1])
            rows.append(self._row(len(rows), first, last, text, len(window)))
            if len(window) < self.identity.chunk_tokens:
                break
            start += step
        if len(rows) > MAX_CHUNKS:
            raise EmbeddingError('the text needs more windows than the index allows')
        if not self.covers(rows, text):
            raise EmbeddingError('the chunk map does not cover the whole text')
        return rows

    def _row(self, index, char_start, char_end, text, tokens) -> dict:
        piece = text[char_start:char_end]
        raw = piece.encode('utf-8')
        return {'index': index, 'char_start': char_start, 'char_end': char_end,
                'byte_start': len(text[:char_start].encode('utf-8')),
                'byte_end': len(text[:char_end].encode('utf-8')),
                'tokens': tokens, 'sha256': _sha256_bytes(raw)}

    def covers(self, rows, text: str) -> bool:
        """Whether the windows reconstruct the original bytes without a gap."""
        return covers(rows, text)

    # -- vectors ------------------------------------------------------------- #

    def embed_documents(self, texts) -> list:
        """Dense vectors for a bounded list of texts. Never a hash fallback."""
        if type(texts) not in {list, tuple} or not texts or len(texts) > MAX_TEXTS:
            raise EmbeddingError('a bounded non-empty list of texts is required')
        for text in texts:
            if type(text) is not str or not text or len(text.encode('utf-8')) > MAX_TEXT_BYTES:
                raise EmbeddingError('every embedded text must be bounded UTF-8')
        return self._encode(list(texts))

    def embed_query(self, text: str) -> list:
        if type(text) is not str or not text or len(text.encode('utf-8')) > MAX_TEXT_BYTES:
            raise EmbeddingError('a bounded non-empty query is required')
        return self._encode([text])[0]

    def _encode(self, texts) -> list:
        model, _ = self._load()
        vectors = []
        for start in range(0, len(texts), self.max_batch):
            batch = texts[start:start + self.max_batch]
            self.batch_calls += 1
            encoded = model.encode(batch, batch_size=len(batch), convert_to_numpy=True,
                                   normalize_embeddings=True, show_progress_bar=False)
            for row in encoded:
                vector = [float(value) for value in row]
                if len(vector) != self.identity.dimensions:
                    raise EmbeddingError('the model emitted a vector of the wrong width')
                vectors.append(vector)
        return vectors
