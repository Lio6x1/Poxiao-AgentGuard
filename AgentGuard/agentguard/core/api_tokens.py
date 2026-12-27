"""Bounded, independently reproducible API input observer evidence.

An explicitly supplied offline reference tokenizer tokenizes each observable
outgoing JSON string value independently, with UTF-8 byte offsets. This is
valid only for that declared host text/tokenizer scope: it is not evidence of
DeepSeek's internal tokenizer, hidden templates, truncation or input tokens.
There is deliberately no character/byte tokenizer fallback and no downloader.
The existing strict server-token gate must not consume this observer evidence.
"""
from dataclasses import asdict, dataclass
import base64
import gzip
import hashlib
import json
import uuid
import zlib
from .api_capacity import limit as capacity_limit, chunk_limit

from .api_model import ApiExchange, _decode
from .provenance import SourceLedger, SourceRecord
from .tokens import TextView, _analysis, _anchored_sources, host_view


_REQUEST_BYTES = 96 * 1024
_EVIDENCE_BYTES = 8 * 1024 * 1024
_COMPRESSED_BYTES = 512 * 1024
_TOKEN_CEILING = 32768
_SCOPE = 'independent outgoing JSON string values; reference tokenizer; provider internals unknown'


def _json(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(',', ':'), allow_nan=False)


def _sha(raw):
    return hashlib.sha256(raw).hexdigest()


def _digest(value):
    return type(value) is str and len(value) == 64 and all(c in '0123456789abcdef' for c in value)


class TokenizerUnavailableError(ValueError):
    """No trusted offline tokenizer was supplied; observer evidence is absent."""


class InputTokenBudgetExceeded(ValueError):
    """The text does not fit in the token budget the caller declared.

    Separate from the other failures in this module because it is a verdict
    about capacity rather than a defect in the observer: the encoder is
    working, and the answer it gives is that this input is too large for the
    window. It is a ``ValueError`` so that callers which treat every encoding
    failure alike keep their current behaviour.
    """


@dataclass(frozen=True)
class TokenizerIdentity:
    name: str
    version: str
    artifact_sha256: str
    scope: str = 'reference'

    def __post_init__(self):
        if (type(self.name) is not str or not 1 <= len(self.name) <= 256
                or type(self.version) is not str or not 1 <= len(self.version) <= 128
                or not _digest(self.artifact_sha256) or self.scope != 'reference'):
            raise ValueError('bounded reference tokenizer name/version/artifact identity required')


@dataclass(frozen=True)
class OfflineTokenizer:
    """Trusted host adapter; callback must not download, normalize or add framing.

    encode_pieces(text) returns a bounded list/tuple of {'id': int, 'piece':
    UTF-8 str or byte-list}. Pieces may split a Unicode code point, but must
    concatenate to the exact text bytes. Identity names the actual installed
    tokenizer and vocabulary/config artifact, never the remote provider by guess.
    The callback is trusted executable host code, not serialized input.
    """
    identity: TokenizerIdentity
    encode_pieces: object

    def __post_init__(self):
        if not isinstance(self.identity, TokenizerIdentity) or not callable(self.encode_pieces):
            raise ValueError('declared offline tokenizer identity and callable encoder required')


def _leaves(payload):
    rows, nodes = [], 0
    def visit(item, path, depth):
        nonlocal nodes
        nodes += 1
        if nodes > 8192 or depth > 16:
            raise ValueError('API input structure budget exceeded')
        if type(item) is str:
            rows.append((path, item))
            if len(rows) > 1024:
                raise ValueError('API string-field budget exceeded')
        elif type(item) is dict:
            if len(item) > 1024 or any(type(key) is not str for key in item):
                raise ValueError('bounded API object required')
            for key in sorted(item):
                visit(item[key], (*path, key), depth + 1)
        elif type(item) is list:
            if len(item) > 1024:
                raise ValueError('API array budget exceeded')
            for index, value in enumerate(item):
                visit(value, (*path, index), depth + 1)
    visit(payload, (), 0)
    return rows


def _origins(view, start, end):
    origins = []
    for span in view.spans:
        if span.end <= start:
            continue
        if span.start >= end:
            break
        left, right = max(start, span.start), min(end, span.end)
        origin = dict(kind=span.kind, prompt_start=left, prompt_end=right)
        if span.source_id is not None:
            origin.update(source_id=span.source_id,
                start=span.source_start if span.transforms else span.source_start + left - span.start,
                end=span.source_end if span.transforms else span.source_start + right - span.start,
                transforms=list(span.transforms), coordinate_unit='utf8_byte',
                precision='transformed_range' if span.transforms else 'exact_bytes')
        origins.append(origin)
    return origins


def _validate_view(view, lookup, sources):
    raw, position = view.text.encode('utf-8'), 0
    for span in view.spans:
        if (span.start != position or type(span.source_start) is not int
                or type(span.source_end) is not int):
            raise ValueError('API input requires fully attributed integer byte coordinates')
        position = span.end
        if span.source_id is None:
            if (span.kind not in {'host', 'template', 'tokenizer_special'} or span.transforms
                    or span.source_start != 0 or span.source_end != 0):
                raise ValueError('explicit host byte origin required')
            continue
        source = lookup(span.source_id)
        original = source.text.encode('utf-8')
        if (type(span.source_start) is not int or type(span.source_end) is not int
                or not 0 <= span.source_start < span.source_end <= len(original)
                or span.kind != source.kind):
            raise ValueError('source byte range or origin kind invalid')
        transformed = original[span.source_start:span.source_end]
        for transform in span.transforms:
            transformed = (_analysis(transformed.decode('utf-8')).encode('utf-8')
                if transform == 'analysis_nfkc' else
                json.dumps(transformed.decode('utf-8'), ensure_ascii=transform == 'json_ascii')[1:-1].encode('utf-8'))
        if transformed != raw[span.start:span.end]:
            raise ValueError('source bytes differ from exact outgoing text')
        pending = [source]
        while pending:
            record = pending.pop()
            if not isinstance(record, SourceRecord):
                raise ValueError('host source record required')
            if record.source_id in sources:
                continue
            if len(sources) >= 1024:
                raise ValueError('API source closure budget exceeded')
            sources[record.source_id] = record.as_dict()
            pending.extend(lookup(parent) for parent in record.parent_ids)
    if position != len(raw):
        raise ValueError('API input contains unattributed bytes')


def _encode(text, tokenizer, remaining):
    raw = text.encode('utf-8')
    pieces = tokenizer.encode_pieces(text)
    if type(pieces) not in {list, tuple}:
        raise ValueError('unbounded encoder output')
    if len(pieces) > remaining:
        # A distinct class, not a plain ValueError, because this is the one
        # failure in this function that is a *capacity verdict* rather than a
        # defect: the text does not fit in the budget the caller declared. It
        # subclasses ValueError so every existing handler keeps its behaviour.
        raise InputTokenBudgetExceeded('reference token budget exceeded')
    tokens, rebuilt, position = [], [], 0
    for row in pieces:
        if (type(row) is not dict or set(row) != {'id', 'piece'}
                or type(row['id']) is not int or row['id'] < 0 or row['id'] > 2 ** 63 - 1):
            raise ValueError('reference token id/piece schema invalid')
        piece = row['piece']
        if type(piece) is str:
            piece = piece.encode('utf-8')
        elif (type(piece) is list and len(piece) <= capacity_limit('request_bytes',_REQUEST_BYTES)
                and all(type(byte) is int and 0 <= byte <= 255 for byte in piece)):
            piece = bytes(piece)
        else:
            raise ValueError('reference token piece must be exact bytes')
        if not piece or position + len(piece) > len(raw):
            raise ValueError('reference token has no bounded observable byte extent')
        tokens.append([row['id'], position, position + len(piece)])
        position += len(piece)
        rebuilt.append(piece)
    if b''.join(rebuilt) != raw:
        raise ValueError('reference tokens do not reconstruct exact outgoing text')
    return tokens


def _build(request_json, request_sha256, bindings, lookup, tokenizer, max_tokens):
    if tokenizer is None:
        raise TokenizerUnavailableError('offline reference tokenizer unavailable; host token evidence absent')
    if (not isinstance(tokenizer, OfflineTokenizer) or type(max_tokens) is not int
            or not 1 <= max_tokens <= capacity_limit('context_tokens',_TOKEN_CEILING)):
        raise ValueError('host offline tokenizer and bounded token budget required')
    if (type(request_json) is not str or len(request_json.encode('utf-8')) > capacity_limit('request_bytes',_REQUEST_BYTES)
            or not _digest(request_sha256) or _sha(request_json.encode('utf-8')) != request_sha256):
        raise ValueError('exact bounded outgoing request and independent SHA256 binding required')
    payload = _decode(request_json.encode('utf-8'))
    if type(payload) is not dict or type(bindings) is not dict or len(bindings) > 1024:
        raise ValueError('outgoing JSON object and bounded host field bindings required')
    for path, view in bindings.items():
        if (type(path) is not tuple or not 1 <= len(path) <= 16
                or any(type(key) not in {str, int} or type(key) is int and key < 0 for key in path)
                or not isinstance(view, TextView)):
            raise ValueError('exact string-field path and host TextView required')
    fields, sources, used, count = [], {}, set(), 0
    for path, text in _leaves(payload):
        view = bindings.get(path, host_view(text))
        if view.text != text:
            raise ValueError('host binding differs from exact outgoing string field')
        if path in bindings:
            used.add(path)
        _validate_view(view, lookup, sources)
        tokens = _encode(text, tokenizer, max_tokens - count)
        count += len(tokens)
        fields.append(dict(path=list(path), view=view.as_dict(), tokens=tokens))
    if used != set(bindings):
        raise ValueError('host binding does not select an outgoing string field')
    body = dict(version=1, evidence_scope=_SCOPE, coordinate_unit='utf8_byte',
        request_json=request_json, request_sha256=request_sha256,
        tokenizer=asdict(tokenizer.identity), fields=fields, sources=sources,
        host_input_token_evidence=True, server_input_token_evidence=False)
    encoded = _json(body)
    if len(encoded.encode('utf-8')) > capacity_limit('evidence_bytes',_EVIDENCE_BYTES):
        raise ValueError('API token evidence byte budget exceeded')
    return ApiInputTokenMap(encoded)


@dataclass(frozen=True)
class ApiInputTokenMap:
    """Compact token rows [id,start,end], shared spans and dependency closure."""
    body_json: str

    def as_dict(self):
        return json.loads(self.body_json)

    @property
    def token_count(self):
        return sum(len(field['tokens']) for field in self.as_dict()['fields'])

    def token_origins(self, path, index):
        if type(path) is not tuple or type(index) is not int or index < 0:
            raise ValueError('field tuple path and nonnegative token index required')
        for field in self.as_dict()['fields']:
            if field['path'] == list(path):
                if index >= len(field['tokens']):
                    raise ValueError('token index is outside the observed field')
                _, start, end = field['tokens'][index]
                return _origins(TextView.from_dict(field['view']), start, end)
        raise ValueError('field path was not observed')


def map_api_input(exchange, bindings, ledger, tokenizer, *, max_tokens=8192):
    """Bind an owned exchange's exact text fields to host source provenance.

    Unbound string values are explicitly host-origin. Callers must supply every
    source-valued field binding; text equality never guesses source identity.
    This observer mapping never upgrades server_input_token_evidence.
    """
    if not isinstance(exchange, ApiExchange) or not isinstance(ledger, SourceLedger):
        raise ValueError('owned API exchange and host SourceLedger required')
    return _build(exchange.request_json, exchange.request_sha256, bindings,
                  ledger.get, tokenizer, max_tokens)


def recompute_api_input_evidence(body, *, source_anchors, expected_request_sha256,
                                 expected_bindings, tokenizer):
    """Reencode text and rebuild origins using independently trusted anchors.

    expected_bindings and source_anchors must come from the trusted host/frozen
    audit, never from this receipt's own views or source list. Saved success
    flags, token IDs, offsets and ancestry are all checked against reconstruction.
    This does not authenticate the receipt transport or prove remote inference.
    """
    try:
        if (type(body) is not dict or not _digest(expected_request_sha256)
                or body.get('request_sha256') != expected_request_sha256
                or len(_json(body).encode('utf-8')) > capacity_limit('evidence_bytes',_EVIDENCE_BYTES)):
            raise ValueError('bounded evidence and independently pinned request required')
        sources = _anchored_sources(body['sources'], source_anchors)
        rebuilt = _build(body['request_json'], expected_request_sha256, expected_bindings,
                         sources.__getitem__, tokenizer, capacity_limit('context_tokens',_TOKEN_CEILING))
        if rebuilt.body_json != _json(body):
            raise ValueError('saved API mapping differs from independently reconstructed evidence')
        return rebuilt
    except (KeyError, IndexError, TypeError, UnicodeError, RecursionError) as error:
        raise ValueError('API token evidence is incomplete or structurally invalid') from error


def encode_api_input_evidence(mapped):
    """Bounded lossless receipt suitable for an existing audit event."""
    if not isinstance(mapped, ApiInputTokenMap):
        raise ValueError('typed API token mapping required')
    raw = mapped.body_json.encode('utf-8')
    if len(raw) > capacity_limit('evidence_bytes',_EVIDENCE_BYTES):
        raise ValueError('API token evidence raw budget exceeded')
    compressed = gzip.compress(raw, mtime=0)
    if len(compressed) > capacity_limit('compressed_bytes',_COMPRESSED_BYTES):
        raise ValueError('API token evidence compressed budget exceeded')
    return dict(encoding='gzip+base64', sha256=_sha(raw), size=len(raw),
                data=base64.b64encode(compressed).decode('ascii'))


def decode_api_input_evidence(envelope):
    """Decode with a hard inflation ceiling; decoding is not verification."""
    try:
        if (type(envelope) is not dict or set(envelope) != {'encoding', 'sha256', 'size', 'data'}
                or envelope['encoding'] != 'gzip+base64' or not _digest(envelope['sha256'])
                or type(envelope['size']) is not int or not 0 <= envelope['size'] <= capacity_limit('evidence_bytes',_EVIDENCE_BYTES)
                or type(envelope['data']) is not str or len(envelope['data']) > 4 * ((capacity_limit('compressed_bytes',_COMPRESSED_BYTES) + 2) // 3)):
            raise ValueError('bounded compressed API token evidence required')
        compressed = base64.b64decode(envelope['data'], validate=True)
        if len(compressed) > capacity_limit('compressed_bytes',_COMPRESSED_BYTES):
            raise ValueError('compressed API token evidence budget exceeded')
        decoder = zlib.decompressobj(16 + zlib.MAX_WBITS)
        raw = decoder.decompress(compressed, capacity_limit('evidence_bytes',_EVIDENCE_BYTES) + 1)
        if (len(raw) > capacity_limit('evidence_bytes',_EVIDENCE_BYTES) or not decoder.eof or decoder.unused_data
                or decoder.unconsumed_tail or len(raw) != envelope['size'] or _sha(raw) != envelope['sha256']):
            raise ValueError('API token evidence inflation, size or digest mismatch')
        body = _decode(raw)
        if type(body) is not dict or _json(body).encode('utf-8') != raw:
            raise ValueError('canonical API token evidence object required')
        return body
    except (TypeError, UnicodeError, zlib.error, RecursionError) as error:
        raise ValueError('invalid compressed API token evidence') from error


def save_api_input_evidence(append, mapped, *, parents):
    """Append chained small chunks without changing existing trace ceilings.

    append has the Runtime._event signature. Its returned manifest event ID
    anchors the evidence. Audit completeness and a separately trusted trace
    head remain the caller's responsibility; partial append failures propagate.
    """
    envelope, evidence_id = encode_api_input_evidence(mapped), 'api-map-' + uuid.uuid4().hex
    original, previous, count = tuple(parents), tuple(parents), 0
    for offset in range(0, len(envelope['data']), 32 * 1024):
        event_id = append('api_input_token_chunk', parents=previous, evidence_id=evidence_id,
            index=count, data=envelope['data'][offset:offset + 32 * 1024])
        previous, count = (event_id,), count + 1
    compressed = base64.b64decode(envelope['data'], validate=True)
    body = mapped.as_dict()
    return append('api_input_tokens', parents=previous, evidence_id=evidence_id,
        encoding=envelope['encoding'], chunks=count, initial_parents=list(original),
        size=envelope['size'], sha256=envelope['sha256'], compressed_size=len(compressed),
        compressed_sha256=_sha(compressed), request_sha256=body['request_sha256'],
        tokenizer=body['tokenizer'], token_count=mapped.token_count,
        host_input_token_evidence=True, server_input_token_evidence=False)


def load_api_input_evidence(events, manifest, *, max_bytes=None):
    """Decode a chunk chain after verify_trace(expected_head=trusted_head).

    This checks chain membership, sizes and digests, then returns the decoded
    body. Call recompute_api_input_evidence with independent anchors to verify
    token/source claims. Neither a supplied manifest nor decoding authenticates
    an attacker-replaced trace head.
    """
    if max_bytes is None:max_bytes=capacity_limit('evidence_bytes',_EVIDENCE_BYTES)
    try:
        if (type(events) not in {list, tuple} or len(events) > capacity_limit('trace_events',4096)
                or type(max_bytes) is not int or not 1 <= max_bytes <= capacity_limit('evidence_bytes',_EVIDENCE_BYTES)
                or type(manifest) is not dict or manifest.get('type') != 'api_input_tokens'
                or manifest.get('encoding') != 'gzip+base64'
                or type(manifest.get('evidence_id')) is not str
                or not 1 <= len(manifest['evidence_id']) <= 128
                or manifest.get('host_input_token_evidence') is not True
                or manifest.get('server_input_token_evidence') is not False):
            raise ValueError('bounded verified API trace and token manifest required')
        for key, ceiling in (('size', max_bytes), ('compressed_size', capacity_limit('compressed_bytes',_COMPRESSED_BYTES)),
                             ('chunks', chunk_limit())):
            if type(manifest.get(key)) is not int or not 1 <= manifest[key] <= ceiling:
                raise ValueError('API token manifest exceeds decoder budget')
        chunks = [event for event in events if type(event) is dict
                  and event.get('type') == 'api_input_token_chunk'
                  and event.get('evidence_id') == manifest['evidence_id']]
        if len(chunks) != manifest['chunks']:
            raise ValueError('API token chunk missing or duplicated')
        if any(type(row.get('index')) is not int for row in chunks):
            raise ValueError('API token chunk index invalid')
        chunks.sort(key=lambda row: row['index'])
        previous, data = manifest.get('initial_parents'), []
        if (type(previous) is not list or len(previous) > 32
                or any(type(parent) is not str for parent in previous)):
            raise ValueError('API evidence initial ancestry invalid')
        for index, row in enumerate(chunks):
            if (row['index'] != index or row.get('parents') != previous
                    or type(row.get('event_id')) is not str
                    or type(row.get('data')) is not str or not 1 <= len(row['data']) <= 32 * 1024):
                raise ValueError('API token chunk order, ancestry or size invalid')
            data.append(row['data'])
            previous = [row['event_id']]
        compressed = base64.b64decode(''.join(data), validate=True)
        if (manifest.get('parents') != previous or len(compressed) != manifest['compressed_size']
                or _sha(compressed) != manifest.get('compressed_sha256')):
            raise ValueError('API token compressed identity or final ancestry changed')
        body = decode_api_input_evidence(dict(encoding='gzip+base64', size=manifest['size'],
            sha256=manifest['sha256'], data=''.join(data)))
        if (body.get('request_sha256') != manifest.get('request_sha256')
                or body.get('tokenizer') != manifest.get('tokenizer')
                or type(manifest.get('token_count')) is not int
                or sum(len(field['tokens']) for field in body['fields']) != manifest['token_count']):
            raise ValueError('API token manifest differs from decoded body')
        return body
    except (KeyError, TypeError, UnicodeError, RecursionError) as error:
        raise ValueError('API token chunks are incomplete or structurally invalid') from error
