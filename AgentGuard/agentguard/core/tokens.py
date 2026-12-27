"""Exact UTF-8 provenance over server token pieces and host-owned receipts.

Byte mapping is distinct from verifying an inference's actual input. Token IDs
are reconstructed by the owned server tokenizer, not read from model memory.
Neither this module nor a source annotation grants execution permissions.
"""
from dataclasses import asdict, dataclass, replace
import base64
import gzip
import hashlib
import json
import re
import unicodedata
import uuid
import zlib

from ..local_model import LocalModelClient
from .provenance import SourceLedger, SourceRecord
from .api_capacity import limit as capacity_limit


MAX_BYTES, MAX_TOKENS, MAX_SPANS = 256 * 1024, 8192, 32768
MAX_JSON_SOURCE_BINDINGS = 1024


def _json(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(',', ':'), allow_nan=False)


def _bytes(text):
    if type(text) is not str:
        raise ValueError('UTF-8 text required')
    raw = text.encode('utf-8')
    if len(raw) > capacity_limit('request_bytes',MAX_BYTES):
        raise ValueError('text byte budget exceeded')
    return raw


@dataclass(frozen=True)
class PromptSpan:
    start: int
    end: int
    source_id: str | None = None
    source_start: int = 0
    source_end: int = 0
    transforms: tuple = ()
    kind: str = 'host'


def _span_dict(span):
    # Standard spans contain immutable primitives: generic dataclass recursion
    # and deepcopy add no isolation. Preserve the old path for subclasses and
    # nonstandard fields accepted by TextView, including mutable metadata.
    if (type(span) is PromptSpan and type(span.start) is int and type(span.end) is int
            and (span.source_id is None or type(span.source_id) is str)
            and type(span.source_start) is int and type(span.source_end) is int
            and type(span.kind) is str and type(span.transforms) is tuple
            and all(type(value) is str for value in span.transforms)):
        return dict(start=span.start,end=span.end,source_id=span.source_id,
            source_start=span.source_start,source_end=span.source_end,
            transforms=span.transforms,kind=span.kind)
    return asdict(span)


@dataclass(frozen=True)
class TextView:
    text: str
    spans: tuple

    def __post_init__(self):
        raw = _bytes(self.text)
        if type(self.spans) is not tuple or len(self.spans) > MAX_SPANS:
            raise ValueError('bounded immutable prompt spans required')
        end = 0
        for span in self.spans:
            if (not isinstance(span, PromptSpan) or type(span.start) is not int or type(span.end) is not int
                    or not end <= span.start < span.end <= len(raw)
                    or type(span.transforms) is not tuple or len(span.transforms) > 4
                    or any(value not in {'json', 'json_ascii','analysis_nfkc'} for value in span.transforms)):
                raise ValueError('ordered bounded prompt spans required')
            end = span.end

    def as_dict(self):
        return dict(text=self.text, spans=[_span_dict(span) for span in self.spans])

    @classmethod
    def from_dict(cls, value):
        if (type(value) is not dict or set(value) != {'text', 'spans'}
                or type(value['spans']) is not list or len(value['spans']) > MAX_SPANS):
            raise ValueError('bounded serialized text view required')
        spans = []
        for row in value['spans']:
            if (type(row) is not dict or set(row) != set(PromptSpan.__dataclass_fields__)
                    or type(row['transforms']) not in {tuple, list}
                    or row['source_id'] is not None and type(row['source_id']) is not str
                    or type(row['source_start']) is not int or type(row['source_end']) is not int
                    or row['source_id'] is None and (row['source_start'] or row['source_end'])):
                raise ValueError('serialized prompt span schema invalid')
            spans.append(PromptSpan(**{**row, 'transforms': tuple(row['transforms'])}))
        return cls(value['text'], tuple(spans))


class _Builder:
    def __init__(self):
        self.parts, self.spans, self.size = [], [], 0

    def add(self, text, *, source_id=None, start=0, end=0, transforms=(), kind='host'):
        raw = _bytes(text)
        if not raw:
            return
        span = PromptSpan(self.size, self.size + len(raw), source_id, start, end, transforms, kind)
        self.parts.append(text)
        self.size += len(raw)
        if self.size > capacity_limit('request_bytes',MAX_BYTES):
            raise ValueError('composed prompt exceeds byte budget')
        previous = self.spans[-1] if self.spans else None
        if (previous is not None and not transforms and not previous.transforms
                and previous.end == span.start and previous.source_id == source_id
                and previous.kind == kind and (source_id is None or previous.source_end == start)):
            self.spans[-1] = PromptSpan(previous.start, span.end, source_id, previous.source_start, end, (), kind)
        else:
            self.spans.append(span)
        if len(self.spans) > MAX_SPANS:
            raise ValueError('prompt origin budget exceeded')

    def view(self):
        return TextView(''.join(self.parts), tuple(self.spans))


def source_view(source, ledger):
    if not isinstance(ledger, SourceLedger) or not isinstance(source, SourceRecord) or ledger.get(source.source_id) != source:
        raise ValueError('actual host-registered source required')
    builder = _Builder()
    builder.add(source.text, source_id=source.source_id, end=len(_bytes(source.text)), kind=source.kind)
    return builder.view()


def source_slice_view(source, ledger, *, start, end):
    """Copy a complete UTF-8 byte range from an explicitly selected source."""
    original = source_view(source, ledger).text.encode('utf-8')
    if type(start) is not int or type(end) is not int or not 0 <= start <= end <= len(original):
        raise ValueError('source byte range is outside the registered text')
    try:
        text = original[start:end].decode('utf-8')
    except UnicodeDecodeError as error:
        raise ValueError('source range must use complete UTF-8 characters') from error
    if not text:
        return TextView('', ())
    return TextView(text, (PromptSpan(0, end - start, source.source_id, start, end, (), source.kind),))


def _analysis(text):
    return ''.join(mapped for char in text for mapped in unicodedata.normalize('NFKC',char)
                   if unicodedata.category(mapped)!='Cf')


def analysis_view(source,ledger):
    """The reviewer's narrow projection with exact original code-point bytes."""
    source_view(source,ledger)
    builder,position = _Builder(),0
    for char in source.text:
        size = len(char.encode('utf-8'))
        mapped = _analysis(char)
        builder.add(mapped,source_id=source.source_id,start=position,end=position+size,
                    transforms=() if mapped==char else ('analysis_nfkc',),kind=source.kind)
        position += size
    return builder.view()


def host_view(text, kind='host'):
    if kind not in {'host', 'template', 'tokenizer_special'}:
        raise ValueError('explicit host origin kind required')
    builder = _Builder()
    builder.add(text, kind=kind)
    return builder.view()


def concat_views(views):
    if type(views) not in {tuple, list} or len(views) > MAX_SPANS:
        raise ValueError('bounded text-view sequence required')
    parts, spans, offset = [], [], 0
    for view in views:
        if not isinstance(view, TextView):
            raise ValueError('text views required')
        parts.append(view.text)
        spans.extend(PromptSpan(s.start + offset, s.end + offset, s.source_id, s.source_start,
                                s.source_end, s.transforms, s.kind) for s in view.spans)
        offset += len(_bytes(view.text))
        if offset > MAX_BYTES or len(spans) > MAX_SPANS:
            raise ValueError('composed view exceeds budget')
    return TextView(''.join(parts), tuple(spans))


def escape_view(view, *, ascii_only=False):
    if not isinstance(view, TextView) or type(ascii_only) is not bool:
        raise ValueError('text view and explicit JSON mode required')
    builder, raw, expected = _Builder(), _bytes(view.text), 0
    transform = 'json_ascii' if ascii_only else 'json'
    for span in view.spans:
        if span.start != expected:
            raise ValueError('cannot transform unattributed bytes')
        expected = span.end
        text = raw[span.start:span.end].decode('utf-8')
        if span.source_id is None or span.transforms:
            encoded = json.dumps(text, ensure_ascii=ascii_only)[1:-1]
            builder.add(encoded, source_id=span.source_id, start=span.source_start, end=span.source_end,
                        transforms=span.transforms + ((transform,) if span.source_id else ()), kind=span.kind)
        else:
            position = span.source_start
            for char in text:
                size = len(char.encode('utf-8'))
                encoded = json.dumps(char, ensure_ascii=ascii_only)[1:-1]
                builder.add(encoded, source_id=span.source_id, start=position, end=position + size,
                            transforms=() if encoded == char else (transform,), kind=span.kind)
                position += size
    if expected != len(raw):
        raise ValueError('cannot transform unattributed bytes')
    return builder.view()


def json_view(value, bindings, ledger):
    """Serialize exact source-valued string leaves; other bytes are host framing."""
    if type(bindings) is not dict or len(bindings) > MAX_JSON_SOURCE_BINDINGS or not isinstance(ledger, SourceLedger):
        raise ValueError('bounded host JSON source bindings required')
    builder, used, nodes = _Builder(), set(), 0
    def emit(item, path, depth):
        nonlocal nodes
        nodes += 1
        if nodes > capacity_limit('semantic_json_nodes', 4096) or depth > 16:
            raise ValueError('JSON view structure budget exceeded')
        if path in bindings:
            bound = bindings[path]
            view = bound if isinstance(bound,TextView) else source_view(ledger.get(bound),ledger)
            if type(item) is not str or item != view.text:
                raise ValueError('bound JSON value differs from registered source')
            used.add(path)
            builder.add('"')
            escaped = escape_view(view)
            escaped_raw = escaped.text.encode('utf-8')
            for span in escaped.spans:
                builder.add(escaped_raw[span.start:span.end].decode(), source_id=span.source_id,
                            start=span.source_start, end=span.source_end, transforms=span.transforms, kind=span.kind)
            builder.add('"')
        elif type(item) is dict:
            if len(item) > 1024 or any(type(key) is not str for key in item):
                raise ValueError('bounded string-key JSON object required')
            builder.add('{')
            for index, key in enumerate(sorted(item)):
                if index:
                    builder.add(',')
                builder.add(_json(key) + ':')
                emit(item[key], path + (key,), depth + 1)
            builder.add('}')
        elif type(item) is list:
            if len(item) > 1024:
                raise ValueError('JSON array budget exceeded')
            builder.add('[')
            for index, child in enumerate(item):
                if index:
                    builder.add(',')
                emit(child, path + (index,), depth + 1)
            builder.add(']')
        elif item is None or type(item) in {str, int, float, bool}:
            if type(item) is str:
                _bytes(item)
            builder.add(_json(item))
        else:
            raise ValueError('JSON-compatible bounded value required')
    emit(value, (), 0)
    if used != set(bindings):
        raise ValueError('some source bindings were not rendered')
    return builder.view()


def token_bytes(pieces):
    if type(pieces) not in {tuple, list} or not 1 <= len(pieces) <= MAX_TOKENS:
        raise ValueError('bounded nonempty server token pieces required')
    rows, total = [], 0
    for item in pieces:
        if type(item) is not dict or set(item) != {'id', 'piece'} or type(item['id']) is not int or item['id'] < 0:
            raise ValueError('server token id/piece schema invalid')
        piece = item['piece']
        if type(piece) is str:
            raw = _bytes(piece)
        elif type(piece) is list and len(piece) <= MAX_BYTES and all(type(byte) is int and 0 <= byte <= 255 for byte in piece):
            raw = bytes(piece)
        else:
            raise ValueError('invalid UTF-8 or byte-array token piece')
        total += len(raw)
        if total > MAX_BYTES:
            raise ValueError('token piece byte budget exceeded')
        rows.append((item['id'], raw))
    return tuple(rows)


def bind_template(actual, marked, bindings):
    """Reconstruct the entire real template using unique differential markers.

    No source-substring guessing. Only identity/JSON escaping is supported;
    trimming, unknown transforms, ambiguity or dropped markers are explicit gaps.
    """
    _bytes(actual), _bytes(marked)
    if type(bindings) is not dict or not 1 <= len(bindings) <= 128:
        raise ValueError('bounded differential template markers required')
    for marker, view in bindings.items():
        if (type(marker) is not str or not 1 <= len(marker) <= 128 or not marker.isascii()
                or not isinstance(view, TextView) or marker in actual
                or any(marker in candidate.text for candidate in bindings.values())):
            raise ValueError('unique host marker absent from actual input required')
    pattern = re.compile('|'.join(re.escape(marker) for marker in sorted(bindings, key=len, reverse=True)))
    matches = list(pattern.finditer(marked))
    if {match.group() for match in matches} != set(bindings):
        raise ValueError('template omitted a registered input field')
    states, previous = [(0, ())], 0
    for match in matches:
        literal = marked[previous:match.start()]
        original = bindings[match.group()]
        # json/json_ascii can produce identical bytes for ASCII text. They
        # retain the same original ranges; canonicalize that equivalent case.
        variants = {}
        for candidate in (original, escape_view(original), escape_view(original, ascii_only=True)):
            variants.setdefault(candidate.text, candidate)
        candidates = tuple(variants.values())
        following = []
        for position, views in states:
            if not actual.startswith(literal, position):
                continue
            position += len(literal)
            for candidate in candidates:
                if actual.startswith(candidate.text, position):
                    following.append((position + len(candidate.text), (*views, host_view(literal, 'template'), candidate)))
                    if len(following) > 32:
                        raise ValueError('template alignment ambiguity exceeds budget')
        states, previous = following, match.end()
    tail = marked[previous:]
    solutions = {concat_views((*views, host_view(tail, 'template'))) for position, views in states
                 if actual[position:] == tail}
    if len(solutions) != 1:
        raise ValueError('actual template cannot be uniquely reconstructed')
    return solutions.pop()


def with_special_tokens(view, base_pieces, input_pieces):
    base, actual = token_bytes(base_pieces), token_bytes(input_pieces)
    if b''.join(piece for _, piece in base) != _bytes(view.text):
        raise ValueError('base tokenizer bytes differ from rendered template')
    starts = [index for index in range(len(actual) - len(base) + 1) if actual[index:index + len(base)] == base]
    if len(starts) != 1:
        raise ValueError('tokenizer special insertion cannot be uniquely verified')
    index = starts[0]
    prefix = b''.join(piece for _, piece in actual[:index]).decode('utf-8')
    suffix = b''.join(piece for _, piece in actual[index + len(base):]).decode('utf-8')
    return concat_views((host_view(prefix, 'tokenizer_special'), view, host_view(suffix, 'tokenizer_special')))


@dataclass(frozen=True)
class TemplateBinding:
    """Captured differential evidence; it cannot itself certify a model runtime."""
    marked_template: str
    marked_payload_json: str
    fields_json: str

    @classmethod
    def make(cls, receipt, marked_template, fields):
        if not isinstance(receipt, InputReceipt) or type(fields) is not dict or not 1 <= len(fields) <= 128:
            raise ValueError('owned input receipt and bounded differential fields required')
        _bytes(marked_template)
        payload, rows, markers = json.loads(receipt.payload_json), [], set()
        try:
            for path, pair in fields.items():
                if (type(path) is not tuple or not 1 <= len(path) <= 16
                        or any(type(key) not in {str, int} or type(key) is int and key < 0 for key in path)
                        or type(pair) is not tuple or len(pair) != 2):
                    raise ValueError('bounded unique model request field path required')
                marker, view = pair
                if (type(marker) is not str or not 1 <= len(marker) <= 128 or not marker.isascii()
                        or marker in markers or not isinstance(view, TextView)):
                    raise ValueError('unique differential marker and source view required')
                selected = payload
                for key in path[:-1]:
                    selected = _select_field(selected, key)
                if _select_field(selected, path[-1]) != view.text:
                    raise ValueError('differential field differs from exact outgoing request')
                selected[path[-1]] = marker
                markers.add(marker)
                rows.append(dict(path=list(path), marker=marker, view=view.as_dict()))
        except (KeyError, IndexError, TypeError) as error:
            raise ValueError('differential field path does not identify a string leaf') from error
        marked_payload = json.dumps(payload, ensure_ascii=False, separators=(',', ':'), allow_nan=False)
        _bytes(marked_payload)
        return cls(marked_template, marked_payload, _json(rows))

    def as_dict(self):
        return dict(marked_template=self.marked_template, marked_payload_json=self.marked_payload_json,
                    fields=json.loads(self.fields_json))

    @classmethod
    def from_dict(cls, value, receipt):
        if (type(value) is not dict or set(value) != {'marked_template', 'marked_payload_json', 'fields'}
                or type(value['fields']) is not list or not 1 <= len(value['fields']) <= 128):
            raise ValueError('complete differential template evidence required')
        fields = {}
        for row in value['fields']:
            if (type(row) is not dict or set(row) != {'path', 'marker', 'view'}
                    or type(row['path']) is not list or not 1 <= len(row['path']) <= 16
                    or any(type(key) not in {str, int} for key in row['path'])):
                raise ValueError('serialized differential field schema invalid')
            path = tuple(row['path'])
            if path in fields:
                raise ValueError('duplicate differential field path')
            fields[path] = (row['marker'], TextView.from_dict(row['view']))
        rebuilt = cls.make(receipt, value['marked_template'], fields)
        if _json(rebuilt.as_dict()) != _json(value):
            raise ValueError('marked request does not match exact original field replacement')
        return rebuilt

    def reconstruct(self, receipt):
        # Recheck paths and the marked payload even for directly constructed objects.
        checked = self.from_dict(self.as_dict(), receipt)
        fields = json.loads(checked.fields_json)
        return bind_template(receipt.template, checked.marked_template,
                             {row['marker']: TextView.from_dict(row['view']) for row in fields})


def _select_field(container, key):
    if type(container) is dict and type(key) is str:
        return container[key]
    if type(container) is list and type(key) is int and 0 <= key < len(container):
        return container[key]
    raise ValueError('field path container/key type mismatch')


@dataclass(frozen=True)
class TokenMap:
    prompt_sha256: str
    tokens_json: str
    sources_json: str
    issues: tuple
    inference_input_verified: bool = False
    receipt_id: str | None = None
    view_json: str | None = None
    binding_json: str | None = None

    @property
    def verified(self):
        return not self.issues

    @property
    def tokens(self):
        return json.loads(self.tokens_json)

    def as_dict(self):
        return dict(prompt_sha256=self.prompt_sha256, tokens=self.tokens, sources=json.loads(self.sources_json),
                    verified=self.verified, issues=list(self.issues), coordinate_unit='utf8_byte',
                    inference_input_verified=self.inference_input_verified, receipt_id=self.receipt_id,
                    view=None if self.view_json is None else json.loads(self.view_json),
                    template_binding=None if self.binding_json is None else json.loads(self.binding_json))


def map_tokens(view, pieces, ledger, *, receipt=None, binding=None):
    if not isinstance(view, TextView) or not isinstance(ledger, SourceLedger):
        raise ValueError('host text view and source ledger required')
    return _map_tokens(view, pieces, ledger.get, receipt=receipt, binding=binding)


def _map_tokens(view, pieces, source_lookup, *, receipt=None, binding=None):
    if binding is not None:
        if not isinstance(binding, TemplateBinding) or not isinstance(receipt, InputReceipt):
            raise ValueError('typed differential binding and input receipt required')
        reconstructed = with_special_tokens(binding.reconstruct(receipt), receipt.base_pieces, receipt.input_pieces)
        if reconstructed != view:
            raise ValueError('saved input view differs from reconstructed differential evidence')
    raw, parsed, issues, sources = _bytes(view.text), token_bytes(pieces), [], {}
    expected = 0
    for span in view.spans:
        if span.start != expected:
            issues.append('prompt contains unattributed bytes')
        expected = span.end
        if span.source_id is None:
            if span.kind not in {'host', 'template', 'tokenizer_special'} or span.transforms:
                raise ValueError('unrecognized host origin')
            continue
        source = source_lookup(span.source_id)
        original = source.text.encode('utf-8')
        if (type(span.source_start) is not int or type(span.source_end) is not int
                or not 0 <= span.source_start < span.source_end <= len(original) or span.kind != source.kind):
            raise ValueError('source byte range or origin kind invalid')
        transformed = original[span.source_start:span.source_end]
        for transform in span.transforms:
            transformed = (_analysis(transformed.decode('utf-8')).encode('utf-8') if transform=='analysis_nfkc' else
                json.dumps(transformed.decode('utf-8'), ensure_ascii=transform == 'json_ascii')[1:-1].encode())
        if transformed != raw[span.start:span.end]:
            raise ValueError('registered source bytes do not match declared transform')
        sources[source.source_id] = source.as_dict()
    # Preserve the entire dependency closure, including inputs with no literal
    # bytes in this prompt. Their obligations cannot disappear from the audit.
    pending = [parent for source in sources.values() for parent in source['parent_ids']]
    while pending:
        source_id = pending.pop()
        if source_id in sources:
            continue
        if len(sources) >= 1024:
            raise ValueError('token source closure exceeds host budget')
        source = source_lookup(source_id)
        sources[source_id] = source.as_dict()
        pending.extend(source.parent_ids)
    if expected != len(raw):
        issues.append('prompt contains unattributed bytes')
    if b''.join(piece for _, piece in parsed) != raw:
        issues.append('server token pieces do not reconstruct exact input bytes')
    tokens, position, cursor = [], 0, 0
    for index, (token_id, piece) in enumerate(parsed):
        end, origins = position + len(piece), []
        if not piece:
            issues.append('empty token piece has no observable byte extent')
        while cursor < len(view.spans) and view.spans[cursor].end <= position:
            cursor += 1
        for span_index in range(cursor, len(view.spans)):
            span = view.spans[span_index]
            if span.start >= end:
                break
            start, stop = max(position, span.start), min(end, span.end)
            origin = dict(kind=span.kind, prompt_start=start, prompt_end=stop)
            if span.source_id is not None:
                origin.update(source_id=span.source_id,
                    start=span.source_start if span.transforms else span.source_start + start - span.start,
                    end=span.source_end if span.transforms else span.source_start + stop - span.start,
                    transforms=list(span.transforms), coordinate_unit='utf8_byte',
                    precision='transformed_range' if span.transforms else 'exact_bytes')
            origins.append(origin)
            if len(origins) > 128:
                raise ValueError('one token crosses too many origin spans')
        tokens.append(dict(index=index, id=token_id, start=position, end=end, origins=origins))
        position = end
    inference = (isinstance(receipt, InputReceipt) and receipt.verified
                 and receipt.actual_prompt.encode() == raw and token_bytes(receipt.input_pieces) == parsed)
    return TokenMap(hashlib.sha256(raw).hexdigest(), _json(tokens), _json(sources), tuple(dict.fromkeys(issues)),
                    bool(inference), None if receipt is None else receipt.receipt_id, _json(view.as_dict()),
                    None if binding is None else _json(binding.as_dict()))


@dataclass(frozen=True)
class InputReceipt:
    receipt_id: str
    payload_json: str
    template: str
    base_json: str
    pieces_json: str
    response_json: str
    actual_json: str
    session_id: str
    issues: tuple

    @classmethod
    def make(cls, payload, template, base_pieces, input_pieces, response, *, actual_tokens, session_id):
        if type(payload) is not dict or type(response) is not dict or type(session_id) is not str or not session_id:
            raise ValueError('host request/response and owned session identity required')
        _bytes(_json(payload)), _bytes(template)
        base, pieces, actual = token_bytes(base_pieces), token_bytes(input_pieces), token_bytes(actual_tokens)
        issues = []
        debug, usage = response.get('__verbose'), response.get('usage')
        expected = b''.join(piece for _, piece in pieces)
        if b''.join(piece for _, piece in base) != template.encode():
            issues.append('template tokenizer bytes changed')
        try:
            with_special_tokens(host_view(template, 'template'), base_pieces, input_pieces)
        except ValueError:
            issues.append('input tokens cannot be derived from this rendered template')
        if any(not piece for _, piece in (*base, *pieces, *actual)):
            issues.append('empty input token piece cannot be byte-verified')
        if not isinstance(debug, dict):
            issues.append('actual inference input echo missing')
            debug = {}
        if (debug.get('prompt') != expected.decode('utf-8') or type(debug.get('tokens_evaluated')) is not int
                or debug.get('tokens_evaluated') != len(pieces)):
            issues.append('actual inference input bytes or count changed')
        if debug.get('truncated') is not False or debug.get('stop_type') not in {'eos', 'word'}:
            issues.append('inference truncation or completion state unverified')
        if (not isinstance(usage, dict) or type(usage.get('prompt_tokens')) is not int
                or usage.get('prompt_tokens') != len(pieces)):
            issues.append('response input usage does not match tokenizer')
        if (response.get('model') != payload.get('model') or type(response.get('id')) is not str
                or not response['id'] or type(debug.get('id_slot')) is not int or debug['id_slot'] != 0):
            issues.append('response model, inference identity or single slot changed')
        if actual != pieces:
            issues.append('actual input re-tokenization differs from submitted template tokens')
        # A template can serialize whole message/tool objects. Preserve the
        # outgoing key order rather than introducing a different marked input.
        outgoing = json.dumps(payload, ensure_ascii=False, separators=(',', ':'), allow_nan=False)
        return cls('input-' + uuid.uuid4().hex, outgoing, template, _json(base_pieces), _json(input_pieces),
                   _json(response), _json(actual_tokens), session_id, tuple(issues))

    @property
    def verified(self):
        return not self.issues

    @property
    def input_pieces(self):
        return json.loads(self.pieces_json)

    @property
    def base_pieces(self):
        return json.loads(self.base_json)

    @property
    def actual_prompt(self):
        debug = json.loads(self.response_json).get('__verbose')
        return debug.get('prompt', '') if isinstance(debug, dict) else ''

    def matches(self, messages, tools, response_schema):
        try:
            payload = json.loads(self.payload_json)
            expected = None if response_schema is None else {'type': 'json_schema', 'json_schema': {
                'name': 'agentguard_response', 'strict': True, 'schema': response_schema}}
            return (payload['messages'] == LocalModelClient._outgoing_messages(messages)
                    and payload.get('tools') == tools and payload.get('response_format') == expected)
        except (KeyError, TypeError, ValueError):
            return False

    def as_dict(self):
        return {**asdict(self), 'verified': self.verified, 'raw_input_ids_observed': False,
                'verification_method': 'owned same-response prompt/count plus deterministic server tokenizer'}


def save_input_evidence(append, receipt, mapped, *, parents):
    """Bounded lossless evidence inside the existing authenticated trace chain.

    Compression avoids repeating thousands of token/source keys in each record.
    It does not change the trace's original event/byte budgets or authenticate
    an attacker-replaced final head; callers still need a trusted trace head.
    """
    if not isinstance(receipt, InputReceipt) or mapped is not None and not isinstance(mapped, TokenMap):
        raise ValueError('host input receipt and optional token map required')
    size = sum(len(value.encode('utf-8')) for value in (receipt.payload_json, receipt.template, receipt.base_json,
               receipt.pieces_json, receipt.response_json, receipt.actual_json))
    if mapped is not None:
        size += sum(len(value.encode()) for value in (mapped.tokens_json, mapped.sources_json,
                                                     mapped.view_json or '', mapped.binding_json or ''))
    if size > 8 * 1024 ** 2:
        raise ValueError('token evidence raw budget exceeded')
    raw = _json(dict(receipt=receipt.as_dict(), mapping=None if mapped is None else mapped.as_dict())).encode()
    if len(raw) > 8 * 1024 ** 2:
        raise ValueError('token evidence raw budget exceeded')
    compressed = gzip.compress(raw, compresslevel=1, mtime=0)
    if len(compressed) > 2 * 1024 ** 2:
        raise ValueError('compressed token evidence budget exceeded')
    original_parents, previous, count = tuple(parents), tuple(parents), 0
    for offset in range(0, len(compressed), 24 * 1024):
        event = append('model_input_token_chunk', parents=previous, receipt_id=receipt.receipt_id, index=count,
                       data=base64.b64encode(compressed[offset:offset + 24 * 1024]).decode('ascii'))
        previous, count = (event,), count + 1
    return append('model_input_tokens', parents=previous, receipt_id=receipt.receipt_id,
        encoding='gzip-base64-json', chunks=count, initial_parents=list(original_parents),
        raw_bytes=len(raw), compressed_bytes=len(compressed), raw_sha256=hashlib.sha256(raw).hexdigest(),
        compressed_sha256=hashlib.sha256(compressed).hexdigest(),
        token_count=0 if mapped is None else len(mapped.tokens),
        mapping_verified=bool(mapped is not None and mapped.verified),
        inference_input_verified=bool(mapped is not None and mapped.inference_input_verified),
        raw_input_ids_observed=False)


def load_input_evidence(events, manifest, *, max_bytes=8 * 1024 ** 2):
    """Decode after verify_trace(expected_head=trusted_head), with size ceilings."""
    if (type(max_bytes) is not int or not 1 <= max_bytes <= 8 * 1024 ** 2
            or type(events) not in {tuple, list} or len(events) > 4096
            or type(manifest) is not dict or manifest.get('type') != 'model_input_tokens'
            or manifest.get('encoding') != 'gzip-base64-json'):
        raise ValueError('bounded verified trace and input manifest required')
    for key, maximum in (('raw_bytes', max_bytes), ('compressed_bytes', 2 * 1024 ** 2), ('chunks', 86)):
        if type(manifest.get(key)) is not int or not 1 <= manifest[key] <= maximum:
            raise ValueError('input evidence exceeds decoder budget')
    chunks = [row for row in events if row.get('type') == 'model_input_token_chunk'
              and row.get('receipt_id') == manifest.get('receipt_id')]
    if len(chunks) != manifest['chunks']:
        raise ValueError('input evidence chunk missing or duplicated')
    chunks.sort(key=lambda row: row.get('index', -1))
    previous, pieces, size = manifest.get('initial_parents'), [], 0
    for index, row in enumerate(chunks):
        if (type(row.get('index')) is not int or row['index'] != index or row.get('parents') != previous
                or type(row.get('data')) is not str or len(row['data']) > 32 * 1024):
            raise ValueError('input evidence chunk order or budget invalid')
        try:
            piece = base64.b64decode(row['data'], validate=True)
        except (ValueError, TypeError) as error:
            raise ValueError('invalid token evidence encoding') from error
        size += len(piece)
        if size > manifest['compressed_bytes']:
            raise ValueError('compressed input evidence exceeded declared size')
        pieces.append(piece)
        previous = [row['event_id']]
    compressed = b''.join(pieces)
    if (manifest.get('parents') != previous or len(compressed) != manifest['compressed_bytes']
            or hashlib.sha256(compressed).hexdigest() != manifest.get('compressed_sha256')):
        raise ValueError('input evidence compressed identity changed')
    try:
        decoder = zlib.decompressobj(16 + zlib.MAX_WBITS)
        raw = decoder.decompress(compressed, manifest['raw_bytes'] + 1)
        if (len(raw) != manifest['raw_bytes'] or not decoder.eof or decoder.unused_data
                or decoder.unconsumed_tail or hashlib.sha256(raw).hexdigest() != manifest.get('raw_sha256')):
            raise ValueError('input evidence raw identity or decompression size changed')
        body = json.loads(raw)
    except (zlib.error, UnicodeError, ValueError) as error:
        raise ValueError('input evidence is not the bounded declared JSON object') from error
    if type(body) is not dict or set(body) != {'receipt', 'mapping'}:
        raise ValueError('input evidence object schema invalid')
    return body


def _sha256_identity(value):
    return type(value) is str and len(value) == 64 and all(char in '0123456789abcdef' for char in value)


def _anchored_sources(serialized, anchors):
    """Read-only restoration; this index never enters an execution Authority."""
    from .provenance import _KINDS, _tags
    fields = set(SourceRecord.__dataclass_fields__) - {'text'}
    if (type(serialized) is not dict or len(serialized) > 1024
            or type(anchors) not in {tuple, list} or len(anchors) > 1024):
        raise ValueError('bounded independently authenticated source anchors required')
    trusted = {}
    for anchor in anchors:
        if (type(anchor) is not dict or set(anchor) != fields or type(anchor['source_id']) is not str
                or not anchor['source_id'] or anchor['source_id'] in trusted
                or not _sha256_identity(anchor['sha256'])):
            raise ValueError('source anchor schema or uniqueness invalid')
        trusted[anchor['source_id']] = anchor
    records, total = {}, 0
    for source_id, row in serialized.items():
        if (type(row) is not dict or set(row) != set(SourceRecord.__dataclass_fields__)
                or source_id != row['source_id'] or source_id not in trusted
                or _json({key: value for key, value in row.items() if key != 'text'}) != _json(trusted[source_id])
                or type(row['text']) is not str or len(row['text'].encode()) > 2 * 1024 ** 2
                or hashlib.sha256(row['text'].encode()).hexdigest() != trusted[source_id]['sha256']):
            raise ValueError('source differs from independently authenticated host anchor')
        if (type(row['kind']) is not str or row['kind'] not in _KINDS
                or type(row['uri']) is not str or not 1 <= len(row['uri']) <= 4096):
            raise ValueError('source origin metadata invalid')
        tags = {}
        for field in ('parent_ids', 'labels', 'purposes', 'recipients'):
            tags[field] = _tags(row[field], field)
            if _json(list(tags[field])) != _json(row[field]):
                raise ValueError('source tags are not canonical host metadata')
        total += len(_json(row).encode())
        if total > 16 * 1024 ** 2:
            raise ValueError('source restoration exceeds host byte budget')
        records[source_id] = SourceRecord(source_id, row['text'], row['sha256'], row['kind'], row['uri'], **tags)
    # Validate closure and parent order independently of the saved map/flags.
    remaining, children = {}, {key: [] for key in records}
    for source_id, source in records.items():
        if source.kind == 'derived' and not source.parent_ids:
            raise ValueError('derived source has no authenticated dependencies')
        remaining[source_id] = len(source.parent_ids)
        for parent_id in source.parent_ids:
            if parent_id not in records:
                raise ValueError('source dependency closure missing')
            children[parent_id].append(source_id)
            parent = records[parent_id]
            if not set(parent.labels) <= set(source.labels):
                raise ValueError('source dependency labels were lost')
            for field in ('purposes', 'recipients'):
                if (parent.labels or getattr(parent, field)) and not set(getattr(source, field)) <= set(getattr(parent, field)):
                    raise ValueError('source dependency permissions were expanded')
    ready, seen = [key for key, count in remaining.items() if not count], 0
    while ready:
        source_id = ready.pop()
        seen += 1
        for child in children[source_id]:
            remaining[child] -= 1
            if not remaining[child]:
                ready.append(child)
    if seen != len(records):
        raise ValueError('source dependencies contain a cycle')
    return records


def recompute_input_evidence(body, *, source_anchors, expected_session_id, expected_payload_sha256):
    """Rebuild a map, ignoring all claimed success flags until comparison.

    The anchors and session/request identities must come from the trusted host
    or a frozen authenticated run record, never the mapping's own source list.
    This verifies captured byte evidence, not server execution or model quality.
    """
    if (type(body) is not dict or set(body) != {'receipt', 'mapping'}
            or type(expected_session_id) is not str or not 1 <= len(expected_session_id) <= 128
            or not _sha256_identity(expected_payload_sha256)):
        raise ValueError('complete bounded evidence and independently pinned request/session required')
    try:
        if len(_json(body).encode()) > 8 * 1024 ** 2:
            raise ValueError('input evidence raw budget exceeded')
        saved, mapping = body['receipt'], body['mapping']
        if (type(saved) is not dict or type(mapping) is not dict
                or type(saved.get('receipt_id')) is not str or not 1 <= len(saved['receipt_id']) <= 128
                or saved.get('session_id') != expected_session_id
                or type(saved.get('payload_json')) is not str
                or hashlib.sha256(saved['payload_json'].encode()).hexdigest() != expected_payload_sha256):
            raise ValueError('input evidence belongs to a different owned request/session')
        receipt = InputReceipt.make(json.loads(saved['payload_json']), saved['template'],
            json.loads(saved['base_json']), json.loads(saved['pieces_json']), json.loads(saved['response_json']),
            actual_tokens=json.loads(saved['actual_json']), session_id=expected_session_id)
        receipt = replace(receipt, receipt_id=saved['receipt_id'])
        if not receipt.verified or _json(receipt.as_dict()) != _json(saved):
            raise ValueError('saved input receipt failed independent reconstruction')
        sources = _anchored_sources(mapping['sources'], source_anchors)
        binding = TemplateBinding.from_dict(mapping['template_binding'], receipt)
        view = with_special_tokens(binding.reconstruct(receipt), receipt.base_pieces, receipt.input_pieces)
        if view != TextView.from_dict(mapping['view']):
            raise ValueError('saved prompt spans differ from reconstructed differential fields')
        rebuilt = _map_tokens(view, receipt.input_pieces, sources.__getitem__, receipt=receipt, binding=binding)
        if (not rebuilt.verified or not rebuilt.inference_input_verified
                or _json(rebuilt.as_dict()) != _json(mapping)):
            raise ValueError('saved token mapping differs from independently recomputed evidence')
        return rebuilt
    except (KeyError, IndexError, TypeError, UnicodeError, RecursionError) as error:
        raise ValueError('input evidence is incomplete or structurally invalid') from error


def verify_input_evidence(path, *, expected_head, event_id, expected_session_id, expected_payload_sha256):
    """Offline entry: authenticate the trace, then recompute against earlier sources."""
    from .audit import verify_trace
    events = verify_trace(path, expected_head=expected_head)
    manifest = next((row for row in events if row['event_id'] == event_id), None)
    if manifest is None:
        raise ValueError('input evidence event is absent from the authenticated trace')
    index, ancestors, pending = {row['event_id']: row for row in events}, set(), list(manifest['parents'])
    while pending:
        parent = pending.pop()
        if parent not in ancestors:
            ancestors.add(parent)
            pending.extend(index[parent]['parents'])
    anchors = []
    fields = set(SourceRecord.__dataclass_fields__) - {'text', 'kind'}
    for event in events:
        if event['sequence'] >= manifest['sequence']:
            break
        if event['event_id'] in ancestors and event['type'] in {'source_input', 'tool_registration'}:
            if not fields <= set(event) or 'source_kind' not in event:
                raise ValueError('source event lacks independently recomputable metadata')
            anchors.append({**{field: event[field] for field in fields}, 'kind': event['source_kind']})
    rebuilt = recompute_input_evidence(load_input_evidence(events, manifest), source_anchors=anchors,
        expected_session_id=expected_session_id, expected_payload_sha256=expected_payload_sha256)
    if (manifest.get('receipt_id') != rebuilt.receipt_id or type(manifest.get('token_count')) is not int
            or manifest['token_count'] != len(rebuilt.tokens)
            or manifest.get('mapping_verified') is not True or manifest.get('inference_input_verified') is not True
            or manifest.get('raw_input_ids_observed') is not False):
        raise ValueError('trace manifest differs from independently reconstructed input evidence')
    return rebuilt
