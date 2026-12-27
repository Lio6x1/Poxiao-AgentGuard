"""Pre-HTTP host bindings, separate from the token receipt being checked.

A separately trusted trace head authenticates these witnesses. Successful
recomputation proves only the declared offline reference observer scope; it
does not prove provider tokens, inference, or formal framework acceptance.
"""
import base64
from dataclasses import fields
import gzip
import json
from types import SimpleNamespace
import uuid
from .api_capacity import limit as capacity_limit, chunk_limit

from agentguard.local_model import LocalModelClient, LocalModelError

from .api_model import ApiExchange, ApiModelClient, _decode
from .api_tokens import (_digest, _json, _leaves, _sha, _validate_view,
    decode_api_input_evidence, load_api_input_evidence, recompute_api_input_evidence)
from .audit import verify_trace
from .provenance import SourceLedger, SourceRecord, _KINDS, _tags
from .tokens import TextView


_RAW_BYTES = 8 * 1024 * 1024
_COMPRESSED_BYTES = 512 * 1024
_CHUNK_BYTES = 32 * 1024
_SCOPE = 'host pre-HTTP caller field bindings and source metadata; reference observer only'
_ANCHOR_FIELDS = set(SourceRecord.__dataclass_fields__) - {'text'}
_OBSERVER_EXCHANGES = {'model_api_exchange', 'semantic_api_exchange', 'sdk_model_api_exchange'}


def _request(value):
    if (type(value) is not dict or not {'messages'} <= set(value)
            or not set(value) <= {'messages', 'tools', 'response_schema'}):
        raise ValueError('standard caller messages/tools/response_schema required')
    request = dict(messages=value['messages'], tools=value.get('tools'),
                   response_schema=value.get('response_schema'))
    if (type(request['messages']) is not list or not request['messages']
            or request['tools'] is not None and type(request['tools']) is not list
            or request['response_schema'] is not None and type(request['response_schema']) is not dict
            or request['tools'] is not None and request['response_schema'] is not None
            or len(_json(request).encode('utf-8')) > capacity_limit('request_bytes',96*1024)):
        raise ValueError('bounded standard API caller request required')
    _leaves(request)
    return request


def _binding_rows(request, bindings):
    if type(bindings) is not dict or len(bindings) > 1024:
        raise ValueError('bounded independent host field bindings required')
    # Replay the actual host formatter: assistant tool arguments can be a
    # caller dictionary but occupy one JSON string in the HTTP payload.
    try:
        outgoing = dict(request, messages=LocalModelClient._outgoing_messages(request['messages']))
    except LocalModelError as error:
        raise ValueError('invalid exact outgoing message projection') from error
    leaves = dict(_leaves(outgoing))
    rows = []
    for path, view in bindings.items():
        if (type(path) is not tuple or not 1 <= len(path) <= 16
                or any(type(key) not in {str, int} or type(key) is int and key < 0 for key in path)
                or not isinstance(view, TextView) or path not in leaves or view.text != leaves[path]):
            raise ValueError('exact caller string-field path and TextView required')
        rows.append(dict(path=list(path), view=view.as_dict()))
    return sorted(rows, key=lambda row: _json(row['path']))


def _anchors(anchors, bindings):
    if type(anchors) is not list or len(anchors) > 1024:
        raise ValueError('bounded independent source metadata anchors required')
    records = {}
    for row in anchors:
        if (type(row) is not dict or set(row) != _ANCHOR_FIELDS
                or type(row['source_id']) is not str or not row['source_id']
                or row['source_id'] in records or not _digest(row['sha256'])
                or row['kind'] not in _KINDS or type(row['uri']) is not str
                or not 1 <= len(row['uri']) <= 4096):
            raise ValueError('independent source anchor schema or identity invalid')
        for name in ('parent_ids', 'labels', 'purposes', 'recipients'):
            if type(row[name]) is not list or list(_tags(row[name], name)) != row[name]:
                raise ValueError('canonical source metadata tags required')
        records[row['source_id']] = row
    wanted = set()
    for view in bindings.values():
        position = 0
        for span in view.spans:
            if (span.start != position or type(span.source_start) is not int
                    or type(span.source_end) is not int):
                raise ValueError('witness byte origins must cover the full field')
            position = span.end
            if span.source_id is None:
                if (span.kind not in {'host', 'template', 'tokenizer_special'} or span.transforms
                        or span.source_start or span.source_end):
                    raise ValueError('explicit host origin required')
            else:
                if (span.source_id not in records or span.kind != records[span.source_id]['kind']
                        or not 0 <= span.source_start < span.source_end):
                    raise ValueError('source origin has no independent metadata anchor')
                wanted.add(span.source_id)
        if position != len(view.text.encode('utf-8')):
            raise ValueError('witness contains unattributed bytes')
    pending = list(wanted)
    while pending:
        source_id = pending.pop()
        for parent in records[source_id]['parent_ids']:
            if parent not in records:
                raise ValueError('independent source dependency closure missing')
            if parent not in wanted:
                wanted.add(parent)
                pending.append(parent)
    if wanted != set(records):
        raise ValueError('witness source anchors differ from the bound dependency closure')
    remaining = {key: len(row['parent_ids']) for key, row in records.items()}
    children = {key: [] for key in records}
    for source_id, row in records.items():
        if row['kind'] == 'derived' and not row['parent_ids']:
            raise ValueError('derived source requires authenticated dependencies')
        for parent in row['parent_ids']:
            original = records[parent]
            if not set(original['labels']) <= set(row['labels']):
                raise ValueError('source dependency labels were lost')
            for name in ('purposes', 'recipients'):
                if (original['labels'] or original[name]) and not set(row[name]) <= set(original[name]):
                    raise ValueError('source dependency permissions were expanded')
            children[parent].append(source_id)
    ready, seen = [key for key, count in remaining.items() if not count], 0
    while ready:
        seen += 1
        for child in children[ready.pop()]:
            remaining[child] -= 1
            if not remaining[child]:
                ready.append(child)
    if seen != len(records):
        raise ValueError('witness source dependencies contain a cycle')


def _read_binding_rows(request, rows):
    if type(rows) is not list or len(rows) > 1024:
        raise ValueError('bounded serialized witness bindings required')
    bindings = {}
    for row in rows:
        if (type(row) is not dict or set(row) != {'path', 'view'} or type(row['path']) is not list
                or not 1 <= len(row['path']) <= 16
                or any(type(key) not in {str, int} for key in row['path'])):
            raise ValueError('serialized witness binding schema invalid')
        path = tuple(row['path'])
        if path in bindings:
            raise ValueError('witness field binding duplicated')
        bindings[path] = TextView.from_dict(row['view'])
    if _json(_binding_rows(request, bindings)) != _json(rows):
        raise ValueError('witness bindings are not canonical caller fields')
    return bindings


def _check_exact_bindings(bindings, exact, source_text, anchors):
    anchors = {row['source_id']: row for row in anchors}
    if not exact or not set(exact) <= set(bindings) or type(source_text) is not dict:
        raise ValueError('exact field origins require independent caller bindings')
    checked = {}
    for path, view in exact.items():
        if view.text != bindings[path].text:
            raise ValueError('exact field origins differ from immutable field bytes')
        raw, position, direct = view.text.encode('utf-8'), 0, False
        for span in view.spans:
            if span.start != position or span.transforms:
                raise ValueError('exact field origins must be contiguous byte copies')
            position = span.end
            if span.source_id is None:
                if span.kind not in {'host', 'template'} or span.source_start or span.source_end:
                    raise ValueError('exact binding literal lacks explicit host origin')
                continue
            source_id = span.source_id
            if source_id not in checked:
                anchor, original = anchors.get(source_id), source_text.get(source_id)
                if (anchor is None or anchor['kind'] == 'derived' or type(original) is not str
                        or _sha(original.encode('utf-8')) != anchor['sha256']):
                    raise ValueError('exact source text differs from its host anchor')
                checked[source_id] = original.encode('utf-8')
            original = checked[source_id]
            if (span.kind != anchors[source_id]['kind']
                    or not 0 <= span.source_start < span.source_end <= len(original)
                    or original[span.source_start:span.source_end] != raw[span.start:span.end]):
                raise ValueError('exact source text differs from the outgoing byte span')
            try:
                original[span.source_start:span.source_end].decode('utf-8')
            except UnicodeDecodeError as error:
                raise ValueError('exact source span splits a UTF-8 character') from error
            direct = True
        if position != len(raw) or not direct:
            raise ValueError('exact binding must include a verified original byte span')
    if set(checked) != set(source_text):
        raise ValueError('exact source text differs from selected original spans')


def _body_bindings(body, *, exact=False):
    if (type(body) is not dict or type(body.get('version')) is not int or body['version'] not in {1, 2}):
        raise ValueError('independent API input witness version invalid')
    fields = {'version', 'evidence_scope', 'request', 'caller_json', 'caller_sha256', 'bindings',
              'source_anchors', 'server_input_token_evidence'}
    if body['version'] == 2:
        fields.update(('exact_bindings', 'exact_sources'))
    if (set(body) != fields
            or body['evidence_scope'] != _SCOPE or body['server_input_token_evidence'] is not False
            or type(body['bindings']) is not list or len(body['bindings']) > 1024):
        raise ValueError('independent API input witness schema invalid')
    if type(body['caller_json']) is not str or len(body['caller_json'].encode('utf-8')) > capacity_limit('request_bytes',96*1024):
        raise ValueError('bounded ordered pre-HTTP caller JSON required')
    request = _request(_decode(body['caller_json'].encode('utf-8')))
    if (request != body['request']
            or json.dumps(request, ensure_ascii=False, separators=(',', ':'), allow_nan=False) != body['caller_json']
            or _sha(_json(request).encode('utf-8')) != body['caller_sha256']):
        raise ValueError('canonical caller identity changed')
    bindings = _read_binding_rows(request, body['bindings'])
    _anchors(body['source_anchors'], bindings)
    if body['version'] == 2:
        copies = _read_binding_rows(request, body['exact_bindings'])
        _check_exact_bindings(bindings, copies, body['exact_sources'], body['source_anchors'])
        if exact:
            bindings.update(copies)
    return bindings


def save_api_input_witness(append, *, request, bindings, ledger, parents, exact_bindings=None):
    """Save host observations before HTTP; append failures propagate without retry."""
    try:
        if not callable(append) or not isinstance(ledger, SourceLedger):
            raise ValueError('host appender and SourceLedger required')
        original = tuple(parents)
        if (len(original) > 32 or any(type(parent) is not str or not parent for parent in original)
                or len(set(original)) != len(original)):
            raise ValueError('bounded distinct host causal parents required')
        request = _request(request)
        rows = _binding_rows(request, bindings)
        sources = {}
        for view in bindings.values():
            _validate_view(view, ledger.get, sources)
        anchors = [{key: value for key, value in sources[source_id].items() if key != 'text'}
                   for source_id in sorted(sources)]
        body = dict(version=1, evidence_scope=_SCOPE, request=request,
            caller_json=json.dumps(request, ensure_ascii=False, separators=(',', ':'), allow_nan=False),
            caller_sha256=_sha(_json(request).encode('utf-8')), bindings=rows,
            source_anchors=anchors, server_input_token_evidence=False)
        _anchors(anchors, bindings)
        if exact_bindings:
            exact_sources = {span.source_id: ledger.get(span.source_id).text
                             for view in exact_bindings.values() for span in view.spans
                             if span.source_id is not None}
            _check_exact_bindings(bindings, exact_bindings, exact_sources, anchors)
            body.update(version=2, exact_bindings=_binding_rows(request, exact_bindings),
                        exact_sources=exact_sources)
        raw = _json(body).encode('utf-8')
        if len(raw) > capacity_limit('evidence_bytes',_RAW_BYTES):
            raise ValueError('API input witness raw byte budget exceeded')
        compressed = gzip.compress(raw, mtime=0)
        if len(compressed) > capacity_limit('compressed_bytes',_COMPRESSED_BYTES):
            raise ValueError('API input witness compressed byte budget exceeded')
        data = base64.b64encode(compressed).decode('ascii')
    except (KeyError, TypeError, UnicodeError, RecursionError) as error:
        raise ValueError('invalid bounded host API input witness') from error
    evidence_id, previous, count = 'api-witness-' + uuid.uuid4().hex, original, 0
    for offset in range(0, len(data), _CHUNK_BYTES):
        event_id = append('api_input_witness_chunk', parents=previous, evidence_id=evidence_id,
                         index=count, data=data[offset:offset + _CHUNK_BYTES])
        previous, count = (event_id,), count + 1
    return append('api_input_witness', parents=previous, evidence_id=evidence_id,
        encoding='gzip+base64', chunks=count, initial_parents=list(original), size=len(raw),
        sha256=_sha(raw), compressed_size=len(compressed), compressed_sha256=_sha(compressed),
        caller_sha256=body['caller_sha256'], binding_count=len(rows), source_count=len(anchors),
        server_input_token_evidence=False)


def load_api_input_witness(events, manifest):
    """Decode a witness from events already authenticated against a trusted head."""
    try:
        if (type(events) not in {list, tuple} or len(events) > capacity_limit('trace_events',4096)
                or type(manifest) is not dict or manifest.get('type') != 'api_input_witness'
                or manifest.get('encoding') != 'gzip+base64'
                or manifest.get('server_input_token_evidence') is not False
                or type(manifest.get('evidence_id')) is not str
                or not 1 <= len(manifest['evidence_id']) <= 128):
            raise ValueError('bounded authenticated witness manifest required')
        positions = {row['event_id']: index for index, row in enumerate(events)}
        if (len(positions) != len(events) or manifest.get('event_id') not in positions
                or events[positions[manifest['event_id']]] != manifest):
            raise ValueError('witness manifest is not a unique authenticated event')
        for key, ceiling in (('size', capacity_limit('evidence_bytes',_RAW_BYTES)), ('compressed_size', capacity_limit('compressed_bytes',_COMPRESSED_BYTES)), ('chunks', chunk_limit())):
            if type(manifest.get(key)) is not int or not 1 <= manifest[key] <= ceiling:
                raise ValueError('witness manifest exceeds decoder budget')
        chunks = [row for row in events if row.get('type') == 'api_input_witness_chunk'
                  and row.get('evidence_id') == manifest['evidence_id']]
        if len(chunks) != manifest['chunks'] or any(type(row.get('index')) is not int for row in chunks):
            raise ValueError('witness chunk missing, duplicated or malformed')
        chunks.sort(key=lambda row: row['index'])
        previous, data = manifest.get('initial_parents'), []
        if (type(previous) is not list or len(previous) > 32 or len(set(previous)) != len(previous)
                or any(type(parent) is not str or parent not in positions
                       or positions[parent] >= positions[chunks[0]['event_id']] for parent in previous)):
            raise ValueError('witness initial ancestry invalid')
        for index, row in enumerate(chunks):
            if (row['index'] != index or row.get('parents') != previous
                    or row.get('agent_id') != manifest.get('agent_id')
                    or positions[row['event_id']] >= positions[manifest['event_id']]
                    or type(row.get('data')) is not str or not 1 <= len(row['data']) <= _CHUNK_BYTES):
                raise ValueError('witness chunk order, agent, ancestry or size changed')
            data.append(row['data'])
            previous = [row['event_id']]
        compressed = base64.b64decode(''.join(data), validate=True)
        if (manifest.get('parents') != previous or len(compressed) != manifest['compressed_size']
                or _sha(compressed) != manifest.get('compressed_sha256')):
            raise ValueError('witness compressed identity or final ancestry changed')
        body = decode_api_input_evidence(dict(encoding='gzip+base64', size=manifest['size'],
            sha256=manifest['sha256'], data=''.join(data)))
        _body_bindings(body)
        if (manifest.get('caller_sha256') != body['caller_sha256']
                or type(manifest.get('binding_count')) is not int
                or manifest['binding_count'] != len(body['bindings'])
                or type(manifest.get('source_count')) is not int
                or manifest['source_count'] != len(body['source_anchors'])):
            raise ValueError('witness manifest differs from independent body')
        return body
    except (KeyError, TypeError, UnicodeError, RecursionError) as error:
        raise ValueError('witness chunks are incomplete or structurally invalid') from error


def _exchange(row):
    value = row.get('exchange')
    names = {field.name for field in fields(ApiExchange)}
    if type(value) is not dict or set(value) != names | {'evidence_scope', 'server_input_token_evidence'}:
        raise ValueError('complete raw owned API exchange required')
    exchange = ApiExchange(**{name: value[name] for name in names})
    if (exchange.as_dict() != value or value['server_input_token_evidence'] is not False
            or type(exchange.provider) is not str or type(exchange.endpoint) is not str
            or type(exchange.request_json) is not str or type(exchange.caller_json) is not str
            or len(exchange.request_json.encode('utf-8')) > capacity_limit('request_bytes',96*1024)
            or len(exchange.caller_json.encode('utf-8')) > capacity_limit('request_bytes',96*1024)
            or not _digest(exchange.request_sha256)
            or exchange.response_json is not None and type(exchange.response_json) is not str
            or exchange.failure_type is not None and (type(exchange.failure_type) is not str
                or not 1 <= len(exchange.failure_type) <= 128)
            or exchange.http_status is not None and (type(exchange.http_status) is not int
                or not 100 <= exchange.http_status <= 599)):
        raise ValueError('raw API exchange identity or evidence scope invalid')
    caller = _request(_decode(exchange.caller_json.encode('utf-8')))
    payload = _decode(exchange.request_json.encode('utf-8'))
    if (type(payload) is not dict
            or not exchange.matches(caller['messages'], caller['tools'], caller['response_schema'])):
        raise ValueError('raw API exchange caller, request or response hash changed')
    _leaves(payload)
    return exchange


def _ancestor(event_id, target, events):
    pending, seen = list(events[event_id]['parents']), set()
    while pending:
        current = pending.pop()
        if current == target:
            return True
        if current not in seen:
            seen.add(current)
            pending.extend(events[current]['parents'])
    return False


def _verify_wire_projection(exchange, caller):
    """Replay the real pure formatter without constructing a credential client.

    Caller-owned messages, tools and schema come only from the independent
    witness. Configuration values below describe the retained wire so the
    formatter can be replayed; this does not authenticate their authorization.
    JSON-object mode retains the caller schema as a host contract and carries
    no provider strict-schema claim.
    """
    payload = _decode(exchange.request_json.encode('utf-8'))
    model, maximum = payload.get('model'), payload.get('max_tokens')
    if (exchange.provider not in {'deepseek', 'openai_compatible'}
            or type(model) is not str or not model.strip() or len(model) > 256
            or type(maximum) is not int or maximum < 1):
        raise ValueError('supported bounded API wire configuration required')
    thinking, mode = False, 'json_object'
    if exchange.provider == 'deepseek':
        setting = payload.get('thinking')
        if (type(setting) is not dict or set(setting) != {'type'}
                or setting['type'] not in {'enabled', 'disabled'}):
            raise ValueError('exact DeepSeek thinking formatter projection required')
        thinking = setting['type'] == 'enabled'
    elif type(payload.get('response_format')) is dict and payload['response_format'].get('type') == 'json_schema':
        mode = 'json_schema'
    if maximum > (65536 if thinking else 8192):
        raise ValueError('supported bounded API output budget required')
    temperature = payload.get('temperature')
    if temperature is not None and (
            type(temperature) not in {int, float} or not 0 <= temperature <= 2):
        raise ValueError('supported bounded API temperature required')
    configuration = SimpleNamespace(provider=exchange.provider, model=model,
        max_tokens=maximum, thinking=thinking, structured_output=mode,
        temperature=temperature)
    try:
        expected = ApiModelClient._payload(SimpleNamespace(config=configuration),
            caller['messages'], caller['tools'], caller['response_schema'])
    except LocalModelError as error:
        raise ValueError('caller cannot produce a valid host API wire projection') from error
    if _json(payload) != _json(expected):
        raise ValueError('complete wire differs from the independent caller formatter projection')


def verify_sdk_input_byte_trace(trace_path, *, expected_head):
    """Recompute SDK final-field bytes and retained HTTP formatter projections.

    This has no tokenizer and proves no provider inference or original-character
    causality. Caller bindings must cover every final field; derived records are
    authenticated conservative dependencies, separate from permissions.
    """
    try:
        events = verify_trace(trace_path, expected_head=expected_head)
        by_id = {row['event_id']: row for row in events}
        inputs, witnesses, starts = {}, {}, {}
        for row in events:
            if row['type'] == 'sdk_model_input_start':
                call_id = row.get('call_id')
                if type(call_id) is not str or not call_id or call_id in starts:
                    raise ValueError('SDK input-start identity missing or reused')
                dependencies = row.get('dependency_ids')
                if (type(dependencies) is not list or not 1 <= len(dependencies) <= 1024
                        or any(type(value) is not str or not value or len(value) > 256 for value in dependencies)
                        or len(set(dependencies)) != len(dependencies)):
                    raise ValueError('bounded unique SDK input dependencies required')
                starts[call_id] = row
        for row in events:
            if row['type'] != 'sdk_model_input':
                continue
            call_id = row.get('call_id')
            witness_id = row.get('input_witness_event_id')
            if (type(call_id) is not str or call_id in inputs or call_id not in starts or witness_id not in by_id
                    or by_id[witness_id]['type'] != 'api_input_witness'
                    or row['agent_id'] != by_id[witness_id]['agent_id']
                    or not _ancestor(row['event_id'], witness_id, by_id)):
                raise ValueError('SDK caller witness identity or ancestry invalid')
            start = starts[call_id]
            if (any(row.get(key) != start.get(key) for key in ('agent_id', 'run_id', 'role'))
                    or not _ancestor(row['event_id'], start['event_id'], by_id)
                    or by_id[witness_id].get('initial_parents') != [start['event_id']]):
                raise ValueError('SDK caller detached from its pre-send start')
            body = load_api_input_witness(events, by_id[witness_id])
            bindings = _body_bindings(body)
            outgoing = dict(body['request'], messages=LocalModelClient._outgoing_messages(body['request']['messages']))
            leaves = dict(_leaves(outgoing))
            if set(bindings) != set(leaves) or row.get('final_field_count') != len(leaves):
                raise ValueError('SDK caller witness must cover every final field')
            anchors = {anchor['source_id']: anchor for anchor in body['source_anchors']}
            dependencies = sorted(start['dependency_ids'])
            if not set(dependencies) <= set(anchors):
                raise ValueError('SDK declared dependency lacks its witness anchor')
            for path, view in bindings.items():
                raw = view.text.encode('utf-8')
                if not raw:
                    if view.spans:
                        raise ValueError('empty SDK field has nonempty origins')
                    continue
                if len(view.spans) != 1:
                    raise ValueError('one exact final-field derived record required')
                span = view.spans[0]
                anchor = anchors[span.source_id]
                if (span.start != 0 or span.end != len(raw) or span.source_start != 0
                        or span.source_end != len(raw) or span.transforms or anchor['kind'] != 'derived'
                        or span.kind != 'derived' or anchor['sha256'] != _sha(raw)
                        or anchor['parent_ids'] != dependencies
                        or not anchor['uri'].startswith('host://model-input/' + call_id + '/')):
                    raise ValueError('SDK final field differs from its immutable byte anchor')
            inputs[call_id], witnesses[call_id] = row, body
        used, verified = set(), 0
        for row in events:
            if row['type'] != 'sdk_model_api_exchange':
                continue
            call_id = row.get('call_id')
            if call_id not in inputs or call_id in used:
                raise ValueError('SDK raw exchange caller missing or reused')
            caller = inputs[call_id]
            if (any(row.get(key) != caller.get(key) for key in ('agent_id', 'run_id', 'role', 'input_witness_event_id'))
                    or not _ancestor(row['event_id'], caller['event_id'], by_id)):
                raise ValueError('SDK raw exchange caller detached or swapped')
            exchange = _exchange(row)
            request = _decode(witnesses[call_id]['caller_json'].encode('utf-8'))
            if not exchange.matches(request['messages'], request['tools'], request['response_schema']):
                raise ValueError('SDK raw exchange differs from independent caller')
            _verify_wire_projection(exchange, request)  # Ignore the host's bool.
            used.add(call_id)
            verified += 1
        missing = len(inputs) - len(used)
        missing_fields = len(starts) - len(inputs)
        return dict(requests=verified, field_witnesses_verified=len(inputs),
            wire_projections_verified=verified, prepared_without_exchange=missing,
            missing_field_witnesses=missing_fields,
            host_byte_evidence_verified=bool(verified) and missing == missing_fields == 0,
            server_input_token_evidence=False, configuration_authorization_verified=False,
            evidence_scope='authenticated final caller field bytes and retained wire projection; '
                'conservative source dependencies, no causal/provider token or inference proof')
    except (KeyError, IndexError, TypeError, AttributeError, UnicodeError, RecursionError) as error:
        raise ValueError('independent SDK byte witness is structurally invalid') from error


def verify_api_input_observer_trace(trace_path, *, expected_head, tokenizer):
    """Independently recompute each map from its pre-HTTP witness and raw exchange.

    Missing observations and prepared-but-unsent witnesses return a false
    summary. Authenticated structural inconsistencies raise ValueError. Neither
    outcome rewrites request usage, model decisions, effects, or unknown states.
    """
    try:
        events = verify_trace(trace_path, expected_head=expected_head)
        by_id = {row['event_id']: row for row in events}
        witnesses, exchanges, maps = {}, {}, {}
        identities = {}
        if any(row['type'] == 'sdk_model_api_exchange' for row in events):
            verify_sdk_input_byte_trace(trace_path, expected_head=expected_head)
        for row in events:
            kind = row['type']
            if kind in {'api_input_witness', 'api_input_tokens'}:
                identity = row.get('evidence_id')
                if type(identity) is not str or identity in identities:
                    raise ValueError('observer evidence identity reused')
                identities[identity] = kind
            if kind == 'api_input_witness':
                witnesses[row['event_id']] = load_api_input_witness(events, row)
            elif kind in _OBSERVER_EXCHANGES:
                exchanges[row['event_id']] = _exchange(row)
            elif kind == 'api_input_tokens':
                body = load_api_input_evidence(events, row)
                parents = row.get('initial_parents')
                if (type(parents) is not list or not parents
                        or parents[0] not in by_id
                        or by_id[parents[0]]['type'] not in _OBSERVER_EXCHANGES
                        or parents[0] in maps or row['agent_id'] != by_id[parents[0]]['agent_id']):
                    raise ValueError('one map must begin directly at its same-agent raw exchange')
                for chunk in events:
                    if (chunk['type'] == 'api_input_token_chunk'
                            and chunk.get('evidence_id') == row['evidence_id']
                            and chunk['agent_id'] != row['agent_id']):
                        raise ValueError('token map chunk agent differs from its exchange')
                maps[parents[0]] = body
        for row in events:
            if row['type'] in {'api_input_witness_chunk', 'api_input_token_chunk'}:
                manifest_type = ('api_input_witness' if row['type'] == 'api_input_witness_chunk'
                                 else 'api_input_tokens')
                if identities.get(row.get('evidence_id')) != manifest_type:
                    raise ValueError('orphan observer evidence chunk')
        used, verified, missing = set(), 0, 0
        for event_id, exchange in exchanges.items():
            row = by_id[event_id]
            witness_id = row.get('input_witness_event_id')
            if witness_id is None:
                missing += 1
                continue
            if (type(witness_id) is not str or witness_id not in witnesses or witness_id in used
                    or by_id[witness_id]['agent_id'] != row['agent_id']
                    or not _ancestor(event_id, witness_id, by_id)):
                raise ValueError('raw exchange witness was swapped, reused or detached')
            used.add(witness_id)
            witness = witnesses[witness_id]
            # The ordered caller preserves dictionary tool-argument formatting;
            # load_api_input_witness already checks equality to standard request.
            request = _decode(witness['caller_json'].encode('utf-8'))
            if not exchange.matches(request['messages'], request['tools'], request['response_schema']):
                raise ValueError('raw exchange differs from independent pre-HTTP caller')
            _verify_wire_projection(exchange, request)
            if event_id in maps:
                recompute_api_input_evidence(maps[event_id], source_anchors=witness['source_anchors'],
                    expected_request_sha256=exchange.request_sha256,
                    expected_bindings=_body_bindings(witness, exact=True), tokenizer=tokenizer)
                verified += 1
        gaps = sum(row['type'] in {'api_input_token_gap', 'api_input_witness_gap'} for row in events)
        unmatched = len(witnesses) - len(used)
        complete = bool(exchanges) and verified == len(exchanges) and not (gaps or unmatched or missing)
        return dict(requests=len(exchanges), maps_verified=verified, witnesses=len(witnesses),
            gaps=gaps, unmatched_witnesses=unmatched, missing_witnesses=missing,
            missing_maps=len(exchanges) - len(maps), host_reference_evidence_verified=complete,
            server_input_token_evidence=False, configuration_authorization_verified=False,
            evidence_scope='pre-HTTP caller wire projection and offline reference tokens/sources; '
                'model/provider/endpoint/configuration authorization and provider internals unverified')
    except (KeyError, IndexError, TypeError, AttributeError, UnicodeError, RecursionError) as error:
        raise ValueError('independent API observer trace is structurally invalid') from error
