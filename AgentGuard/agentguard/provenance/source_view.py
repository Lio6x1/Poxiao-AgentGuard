"""Offline view over verified SDK evidence; no live server or ledger writes.

Two record shapes are supported, and they are deliberately not merged into one
"complete" claim:

* the team3 tree bundle (``tree.json`` + ``host-anchor.json`` + ``bundle`` per
  node), whose manifest is anchored by a separately recorded digest and whose
  gateway receipts can be checked against the host bundle;
* the current v6.2/6.3 per-case record (``run.json``/``result.json`` with
  ``trace: {path, expected_head}`` and ``sources: [...]``).  The current record
  carries no gateway receipt export and no independently anchored manifest, so
  the view reports those as gaps.  It never synthesises the missing fields.

The page displays only evidence levels it can name: hash-chain-verified native
events, exact final-input field bytes from the host witness, viewer-side exact
text occurrences in those fields, source text with physical lines and UTF-8
byte ranges, and decoded-original byte ranges only when a native reversible
decoding proof verifies.  No level claims provider tokens or generated-token
causality. Recorded offline reference-token maps are independently recomputed
against the exact witnessed HTTP request before their preview is displayed.
"""
import base64
from collections import Counter, defaultdict
import hashlib
import html
import json
from pathlib import Path

from agentguard.core.api_input_witness import (_ancestor, _body_bindings, _exchange,
    _verify_wire_projection, load_api_input_witness, verify_sdk_input_byte_trace)
from agentguard.core.api_tokens import (OfflineTokenizer, TokenizerUnavailableError, _origins,
    load_api_input_evidence, recompute_api_input_evidence)
from agentguard.core.audit import verify_trace
from agentguard.core.graphs import export_graphs
from agentguard.core.model_contract import digest_json
from .sdk_tree import audit_tree, load_current_record, load_current_tree
from .internal_lineage_audit import audit_internal_lineage
from agentguard.core.decoding import DecodingEvidence, decode_bytes
from agentguard.core.provenance import SourceLedger


EVIDENCE_LEVELS = {
    'native_event': '原生宿主事件；已用独立 head 重算哈希链',
    'native_witness_span': '宿主见证的最终模型输入字段；UTF-8 字节区间',
    'original_source_span': '宿主校验的确定性拷贝；原始来源的 UTF-8 字节区间',
    'host_reference_token': '宿主参考 token；按已见证的 HTTP 字段和离线词表独立复算',
    'viewer_text_occurrence': '查看器在同一字段内的精确文本出现；派生观察，不证明生成因果',
    'source_text': '来源原文；当前显示按 UTF-8 文本',
    'physical_line': '当前来源文本的物理行与 UTF-8 字节区间；查看器派生',
    'decoded_original_bytes': '原生可逆解码证明给出的原件字节区间',
    'not_provider_token': '不提供供应商 token 级证据或生成因果证明',
}

INTERESTING = {
    'source_input', 'source_observation', 'tool_registration',
    'subagent_start', 'subagent_return', 'subagent_return_source',
    'sdk_model_input', 'sdk_model_input_start', 'sdk_model_input_outcome',
    'model_api_exchange', 'semantic_api_exchange', 'sdk_model_api_exchange',
    'api_input_tokens', 'api_input_token_gap', 'sdk_api_input_token_gap',
    'tool_proposal', 'tool_decision', 'tool_dispatch', 'tool_return',
    'file_responsibility', 'memory_observation', 'operation_observation',
    'team3_internal_source', 'team3_internal_input', 'team3_model_result',
    'team3_artifact_saved', 'team3_artifact_reference',
    'team3_lineage_started', 'team3_lineage_installed', 'team3_lineage_gap',
    'recovery_view', 'effect_reconciliation',
}

VIEW_MAX_JSON_BYTES = 16 * 1024 * 1024
VIEW_MAX_SOURCES = 1024
VIEW_MAX_MATCH_PER_FIELD = 64
VIEW_MAX_REFERENCE_PREVIEW = 256
VIEW_MAX_REFERENCE_PER_EXCHANGE = 12
_SDK_EXCHANGE = 'sdk_model_api_exchange'
_API_EXCHANGES = {_SDK_EXCHANGE, 'model_api_exchange', 'semantic_api_exchange'}


def _reading(path):
    return path.read_text(encoding='utf-8')


def _digest_text(text):
    return hashlib.sha256(text.encode('utf-8')).hexdigest()


def _event_summary(event):
    kind = event.get('type', '')
    for key in ('tool', 'source_id', 'request_id', 'call_id', 'launch_id', 'child_run_id'):
        value = event.get(key)
        if type(value) is str and value:
            return key + '=' + value
    if kind == 'tool_decision':
        return 'decision=' + str(event.get('decision'))
    if kind == 'subagent_return':
        return 'state=' + str(event.get('state'))
    return ''


def _source_occurrences(text, needle):
    """Every exact occurrence, bounded; viewer observation, not native proof."""
    found = []
    if not needle or len(needle) > 65536 or len(text) > 1024 * 1024:
        return found
    start = 0
    while len(found) < VIEW_MAX_MATCH_PER_FIELD:
        position = text.find(needle, start)
        if position < 0:
            break
        found.append(dict(
            byte_start=len(text[:position].encode('utf-8')),
            byte_end=len(text[:position + len(needle)].encode('utf-8')),
            evidence_level='viewer_text_occurrence'))
        start = position + len(needle)
    return found


def _validate_source_rows(rows, gaps):
    index = {}
    if type(rows) is not list:
        gaps.append(dict(gap='sources_export_missing'))
        return index
    if len(rows) > VIEW_MAX_SOURCES:
        gaps.append(dict(gap='sources_export_over_limit', count=len(rows)))
        rows = rows[:VIEW_MAX_SOURCES]
    for position, row in enumerate(rows):
        if type(row) is not dict:
            gaps.append(dict(gap='source_row_not_an_object', index=position))
            continue
        sid = row.get('source_id')
        text = row.get('text')
        if type(sid) is not str or not sid:
            gaps.append(dict(gap='source_row_identity_invalid', index=position))
            continue
        if sid in index:
            if index[sid]['text'] != text:
                gaps.append(dict(gap='source_row_identity_conflict', source_id=sid,
                                 index=position))
            continue
        if type(text) is not str:
            gaps.append(dict(gap='source_row_text_missing', source_id=sid))
            text = ''
        parents = row.get('parent_ids')
        if type(parents) is not list or any(type(item) is not str for item in parents):
            gaps.append(dict(gap='source_row_parents_invalid', source_id=sid))
            parents = []
        native_sha = row.get('sha256')
        if native_sha is None:
            sha_state = 'not_exported'
        elif type(native_sha) is str and native_sha == _digest_text(text):
            sha_state = 'verified_from_exported_text'
        else:
            sha_state = 'mismatch'
            gaps.append(dict(gap='source_text_hash_mismatch', source_id=sid))
        index[sid] = dict(
            source_id=sid, kind=row.get('kind'), uri=row.get('uri'), text=text,
            parent_ids=parents,
            labels=row.get('labels') if type(row.get('labels')) is list else None,
            purposes=row.get('purposes') if type(row.get('purposes')) is list else None,
            recipients=row.get('recipients') if type(row.get('recipients')) is list else None,
            sha256=native_sha if sha_state == 'verified_from_exported_text' else None,
            sha256_exported=native_sha is not None,
            sha256_state=sha_state,
            observed_in_events=False, held_by_contexts=[],
            parent_missing=[], evidence_levels=['source_text', 'physical_line'])
    for sid, row in index.items():
        missing = [parent for parent in row['parent_ids'] if parent not in index]
        if missing:
            row['parent_missing'] = missing
            gaps.append(dict(gap='source_parent_missing', source_id=sid, parents=missing))
    return index


def _snapshot_from(record, record_path, gaps):
    """Optional full SourceLedger snapshot; absent in the plain current record."""
    for key in ('source_snapshot', 'sources_snapshot'):
        value = record.get(key)
        if type(value) is dict:
            return value, 'record.' + key
    for name in ('source-snapshot.json', 'source_snapshot.json', 'sources.json'):
        candidate = record_path.parent / name
        if candidate.is_file() and candidate.stat().st_size <= VIEW_MAX_JSON_BYTES:
            try:
                value = json.loads(_reading(candidate))
            except (UnicodeError, ValueError) as error:
                gaps.append(dict(gap='source_snapshot_json_invalid', path=name,
                                 reason=type(error).__name__))
                continue
            if type(value) is dict:
                return value, name
    return None, None


def _decoding_views(snapshot, gaps, *, anchored_by):
    """Only native reversible decoding envelopes give original byte offsets."""
    result = {}
    try:
        ledger = SourceLedger.restore_snapshot(snapshot, expected_sha256=digest_json(snapshot))
    except (ValueError, TypeError) as error:
        gaps.append(dict(gap='source_snapshot_unverified', reason=str(error)))
        return result
    records = ledger.records()
    children = {}
    for record in records:
        if len(record.parent_ids) == 1:
            children.setdefault(record.parent_ids[0], []).append(record)
    for source in records:
        if not source.text.startswith('{'):
            continue
        try:
            envelope = json.loads(source.text)
        except ValueError:
            continue
        if not isinstance(envelope, dict) or envelope.get('format') != 'encoded-text-bytes-v1':
            continue
        try:
            if set(envelope) != {'format', 'encoding', 'preamble_bytes', 'binary_sha256', 'content_base64'}:
                raise ValueError('encoding envelope fields differ')
            if not isinstance(envelope.get('content_base64'), str) or len(envelope['content_base64']) > 87384:
                raise ValueError('unsupported encoded source length')
            raw = base64.b64decode(envelope['content_base64'], validate=True)
            text, codec, preamble, ranges = decode_bytes(raw, envelope['encoding'])
        except (ValueError, KeyError, TypeError, UnicodeError):
            # Source documents may quote this format name. A claim inside
            # ordinary source text must not become a trusted decoder or break
            # display of an otherwise valid trace.
            gaps.append(dict(source_id=source.source_id,
                             reason='unverified encoding envelope claim'))
            continue
        verified = False
        for decoded in children.get(source.source_id, []):
            if decoded.text != text:
                continue
            proof = DecodingEvidence(source.source_id, decoded.source_id,
                                     envelope['binary_sha256'], decoded.sha256,
                                     codec, preamble, ranges)
            if not proof.verify(ledger):
                continue
            verified = True
            value = dict(raw_source_id=source.source_id,
                         decoded_source_id=decoded.source_id,
                         original_sha256=proof.raw_sha256, encoding=codec,
                         preamble_bytes=preamble,
                         original_byte_ranges_by_codepoint=[list(pair) for pair in ranges],
                         precision='verified native reversible decoding; current text display still uses UTF-8',
                         evidence_level='decoded_original_bytes',
                         anchored_by=anchored_by)
            result[decoded.source_id] = value
            for copied in children.get(decoded.source_id, []):
                if copied.text == text:
                    result[copied.source_id] = value
        if not verified:
            gaps.append(dict(source_id=source.source_id,
                             reason='no verified decoded child in ledger'))
    return result


def _witness_calls(nodes, context_of, source_index, gaps):
    calls = []
    for node in nodes:
        rows = node['events']
        by = {event['event_id']: event for event in rows}
        for event in rows:
            if event.get('type') != 'sdk_model_input':
                continue
            call_id = event.get('call_id')
            witness_id = event.get('input_witness_event_id')
            if type(call_id) is not str or witness_id not in by:
                gaps.append(dict(gap='input_witness_event_missing', call_id=call_id,
                                 context=context_of.get(event.get('event_id'))))
                continue
            try:
                witness = load_api_input_witness(rows, by[witness_id])
                bindings = _body_bindings(witness, exact=True)
            except (ValueError, TypeError, KeyError) as error:
                gaps.append(dict(gap='input_witness_unverified', call_id=call_id,
                                 context=context_of.get(event.get('event_id')),
                                 reason=type(error).__name__))
                continue
            fields = []
            for path, view in bindings.items():
                occurrences = []
                for sid, source in source_index.items():
                    if not source['text'] or source['text'] not in view.text:
                        continue
                    for match in _source_occurrences(view.text, source['text']):
                        occurrences.append(dict(source_id=sid, **match))
                        if len(occurrences) >= 256:
                            break
                    if len(occurrences) >= 256:
                        break
                fields.append(dict(
                    path=list(path), text=view.text,
                    byte_length=len(view.text.encode('utf-8')),
                    spans=[dict(start=span.start, end=span.end,
                                source_id=span.source_id,
                                source_start=span.source_start,
                                source_end=span.source_end,
                                transforms=list(span.transforms),
                                kind=getattr(span, 'kind', 'host'),
                                 evidence_level=('host_bytes' if span.source_id is None else
                                                 'native_witness_span' if span.kind == 'derived' else
                                                 'original_source_span'))
                           for span in view.spans],
                    occurrences=occurrences,
                     precision=('verified_original_byte_copies' if any(
                         span.source_id is not None and span.kind != 'derived' for span in view.spans)
                         else 'exact_final_field_bytes; parent sources are conservative')))
            calls.append(dict(context=context_of.get(event.get('event_id')),
                              depth=node['depth'], run_id=node['run_id'],
                              call_id=call_id, role=event.get('role'),
                              event_id=event.get('event_id'), fields=fields,
                               evidence_levels=['native_witness_span', 'viewer_text_occurrence'] +
                               (['original_source_span'] if witness['version'] == 2 else [])))
    return calls


def _load_view_reference_tokenizer():
    from agentguard.core.reference_tokenizer import (load_configured_reference_tokenizer,
                                                      load_deepseek_reference)
    from agentguard.infrastructure.resources import PROJECT_ROOT, resource_path

    configured = load_configured_reference_tokenizer()
    if configured is not None:
        return configured
    return load_deepseek_reference(resource_path(
        PROJECT_ROOT, 'artifacts/v5/reference-tokenizer-v41-20261010/tokenizer.json'))


def _reference_preview(body, bindings, limit):
    preview = []
    for field in body['fields']:
        path = tuple(field['path'])
        view = bindings.get(path)
        if view is None:
            continue
        for index, (token_id, start, end) in enumerate(field['tokens']):
            if len(preview) >= limit:
                return preview
            value = dict(path=field['path'], token_id=str(token_id), token_index=index,
                         byte_start=start, byte_end=end,
                         source_ranges=_origins(view, start, end))
            if len(json.dumps(value, ensure_ascii=False).encode('utf-8')) <= 1024:
                preview.append(value)
    return preview


def _reference_token_evidence(nodes, context_of, calls, *, evidence_root, trusted_trace,
                              tokenizer, query):
    """Project recorded maps using native event identity, never text matches."""
    result, remaining = [], VIEW_MAX_REFERENCE_PREVIEW
    calls_by_event = {call['event_id']: call for call in calls}
    attempted_tokenizer = tokenizer is not None
    for node in nodes:
        rows = node['events']
        by_id = {row['event_id']: row for row in rows}
        exchanges = {eid: row for eid, row in by_id.items() if row['type'] in _API_EXCHANGES}
        sdk_inputs = {eid: row for eid, row in by_id.items() if row['type'] == 'sdk_model_input'}
        sdk_exchanges = defaultdict(list)
        maps, chunks, producer_gaps = defaultdict(list), defaultdict(list), defaultdict(list)
        identities = Counter(row.get('evidence_id') for row in rows
                             if row['type'] in {'api_input_tokens', 'api_input_witness'}
                             and type(row.get('evidence_id')) is str)
        witness_uses = Counter(row.get('input_witness_event_id') for row in exchanges.values()
                               if type(row.get('input_witness_event_id')) is str)
        for eid, event in exchanges.items():
            if event['type'] == _SDK_EXCHANGE and type(event.get('call_id')) is str:
                sdk_exchanges[event['call_id']].append(eid)
        for row in rows:
            kind = row['type']
            if kind == 'api_input_tokens':
                parents = row.get('initial_parents')
                if (type(parents) is list and parents and type(parents[0]) is str
                        and parents[0] in exchanges):
                    maps[parents[0]].append(row)
                else:
                    result.append(dict(state='unverified', node_run_id=node['run_id'],
                        context=context_of.get(row['event_id']), call_id=None,
                        exchange_event_id=None, manifest_event_id=row['event_id'],
                        reason='map_has_no_direct_exchange_parent'))
            elif kind == 'api_input_token_chunk' and type(row.get('evidence_id')) is str:
                chunks[row['evidence_id']].append(row)
            elif kind in {'api_input_token_gap', 'sdk_api_input_token_gap'}:
                for parent in row['parents']:
                    if parent in exchanges:
                        producer_gaps[parent].append(row)

        candidates = [(None, [eid]) for eid, row in exchanges.items()
                      if row['type'] != _SDK_EXCHANGE]
        matched_sdk = set()
        for eid, prepared in sdk_inputs.items():
            call_id = prepared.get('call_id')
            matching = sdk_exchanges.get(call_id, []) if type(call_id) is str else []
            candidates.append((eid, matching))
            matched_sdk.update(matching)
        candidates.extend((None, [eid]) for eid, row in exchanges.items()
                          if row['type'] == _SDK_EXCHANGE and eid not in matched_sdk)
        sdk_verified = None
        for call_event_id, exchange_ids in candidates:
            exchange_id = exchange_ids[0] if len(exchange_ids) == 1 else None
            event = exchanges.get(exchange_id)
            call_event = sdk_inputs.get(call_event_id)
            owner = event or call_event
            item = dict(node_run_id=node['run_id'], context=context_of.get(owner['event_id']),
                        role=owner.get('role'), turn=owner.get('turn'), call_id=owner.get('call_id'),
                        call_event_id=call_event_id, exchange_event_id=exchange_id)
            manifests = maps.get(exchange_id, [])
            if len(exchange_ids) > 1 or len(manifests) > 1:
                item.update(state='unverified', reason='ambiguous_exchange_or_map')
            elif not manifests:
                reason = ('no_retained_http_exchange' if exchange_id is None else
                          'observer_recorded_gap' if producer_gaps.get(exchange_id) else
                          'no_recorded_reference_map')
                item.update(state='missing', reason=reason)
            elif not trusted_trace or node.get('gaps'):
                item.update(state='unverified', reason='trace_anchor_or_context_unverified')
            else:
                manifest = manifests[0]
                item['manifest_event_id'] = manifest['event_id']
                try:
                    if event['type'] == _SDK_EXCHANGE:
                        if call_event is None:
                            raise ValueError('SDK exchange has no exact call')
                        if sdk_verified is None:
                            sdk_verified = False
                            verify_sdk_input_byte_trace(evidence_root / node['path'],
                                                        expected_head=node['head'])
                            sdk_verified = True
                        if not sdk_verified:
                            raise ValueError('SDK field evidence unavailable')
                    evidence_id = manifest.get('evidence_id')
                    witness_id = event.get('input_witness_event_id')
                    if (type(evidence_id) is not str or identities[evidence_id] != 1
                            or manifest['agent_id'] != event['agent_id']
                            or any(chunk['agent_id'] != event['agent_id'] for chunk in chunks[evidence_id])
                            or type(witness_id) is not str or witness_uses[witness_id] != 1
                            or by_id[witness_id]['agent_id'] != event['agent_id']
                            or not _ancestor(exchange_id, witness_id, by_id)):
                        raise ValueError('map or caller identity changed')
                    witness = load_api_input_witness(rows, by_id[witness_id])
                    bindings = _body_bindings(witness, exact=True)
                    exchange = _exchange(event)
                    caller = json.loads(witness['caller_json'])
                    if not exchange.matches(caller['messages'], caller['tools'], caller['response_schema']):
                        raise ValueError('exchange differs from the independent caller')
                    _verify_wire_projection(exchange, caller)
                    body = load_api_input_evidence(rows, manifest)
                    if body.get('request_json') != exchange.request_json:
                        raise ValueError('map differs from the exact HTTP request')
                    if not attempted_tokenizer:
                        attempted_tokenizer = True
                        try:
                            tokenizer = _load_view_reference_tokenizer()
                        except TokenizerUnavailableError:
                            tokenizer = None
                    if tokenizer is None:
                        raise TokenizerUnavailableError('trusted reference tokenizer unavailable')
                    verified = recompute_api_input_evidence(body, source_anchors=witness['source_anchors'],
                        expected_request_sha256=exchange.request_sha256, expected_bindings=bindings,
                        tokenizer=tokenizer).as_dict()
                    preview = _reference_preview(verified, bindings,
                        min(remaining, VIEW_MAX_REFERENCE_PER_EXCHANGE))
                    remaining -= len(preview)
                    item.update(state='verified', evidence_level='host_reference_token',
                        witness_event_id=witness_id, request_sha256=exchange.request_sha256,
                        tokenizer=verified['tokenizer'], token_count=manifest['token_count'],
                        coordinate_unit=verified['coordinate_unit'], preview=preview,
                        server_input_token_evidence=False)
                    if query is not None and query[0] == exchange_id:
                        _, path, index = query
                        selected = next((field for field in verified['fields']
                                         if field['path'] == list(path)), None)
                        if selected is None or index >= len(selected['tokens']):
                            item['lookup'] = dict(state='missing', reason='token_not_recorded')
                        else:
                            token_id, start, end = selected['tokens'][index]
                            item['lookup'] = dict(state='verified', token_id=str(token_id),
                                byte_start=start, byte_end=end, coordinate_unit=verified['coordinate_unit'],
                                source_ranges=_origins(bindings[path], start, end) if path in bindings else [])
                except TokenizerUnavailableError:
                    item.update(state='unverified', reason='trusted_reference_tokenizer_unavailable')
                except (OSError, ValueError, KeyError, TypeError, UnicodeError, RecursionError):
                    item.update(state='unverified', reason='map_or_witness_verification_failed')
            result.append(item)
            if call_event_id in calls_by_event:
                call = calls_by_event[call_event_id]
                call['reference_token_evidence_state'] = item['state']
                if item['state'] == 'verified':
                    call['evidence_levels'].append('host_reference_token')
    return result


def _event_rows(nodes, context_of):
    events = []
    seen = {}
    duplicate = False
    for node in nodes:
        for event in node['events']:
            eid = event['event_id']
            if eid in seen and seen[eid] != event:
                duplicate = True
                continue
            seen[eid] = event
            if event['type'] in {'api_input_tokens', 'api_input_token_chunk'}:
                # Preserve graph identity without publishing unchecked token receipts.
                row = {key: event[key] for key in ('event_id', 'type', 'agent_id', 'parents',
                                                   'sequence', 'time_ns', 'previous_hash', 'hash')}
                row['payload_projection'] = 'reference_token_receipt_header_only'
            else:
                row = dict(event)
            row['context'] = context_of.get(eid)
            row['depth'] = node['depth']
            row['run_id'] = node['run_id']
            row['summary'] = _event_summary(event)
            row['interesting'] = event.get('type') in INTERESTING
            events.append(row)
    return events, duplicate


def _operation_edges(record, nodes, *, require=False):
    """Optional host SDK-operation links, verified against trace facts.

    These prove that a model result's SDK call id became the reviewed proposal
    with the recorded decision.  They are extra observation edges, never
    rewritten native parents, and are empty when the record does not export the
    links.
    """
    links = record.get('sdk_operation_links')
    if links is None:
        for key in ('bundle', 'host_bundle'):
            value = record.get(key)
            if type(value) is dict and 'sdk_operation_links' in value:
                links = value['sdk_operation_links']
                break
    if links is None:
        return [], ([dict(gap='sdk_operation_links_not_exported')] if require else [])
    if type(links) is not list or len(links) > 4096:
        return [], [dict(gap='sdk_operation_links_missing_or_invalid')]
    by_id = {}
    proposed = {}
    decided = {}
    results = {}
    for node in nodes:
        for event in node['events']:
            by_id[event['event_id']] = event
            if event.get('type') == 'tool_proposal':
                proposed[event.get('request_id')] = event
            elif event.get('type') == 'tool_decision':
                decided.setdefault(event.get('request_id'), []).append(event)
            elif event.get('type') == 'team3_model_result':
                for call_id in event.get('tool_call_ids') or ():
                    results.setdefault(call_id, []).append(event)
    edges, gaps = [], []
    for row in links:
        if type(row) is not dict:
            gaps.append(dict(gap='sdk_operation_link_not_an_object'))
            continue
        sdk_call_id, request_id = row.get('sdk_call_id'), row.get('request_id')
        producers = results.get(sdk_call_id, [])
        proposal = proposed.get(request_id)
        decisions = decided.get(request_id, [])
        if len(producers) != 1 or proposal is None or not decisions:
            gaps.append(dict(gap='sdk_operation_link_unverified',
                             sdk_call_id=sdk_call_id, request_id=request_id))
            continue
        producer, decision = producers[0], decisions[-1]
        if (decision.get('decision') != row.get('state')
                or proposal.get('tool') != row.get('tool')
                or not (producer['sequence'] < proposal['sequence'] < decision['sequence'])
                or proposal['event_id'] not in _ancestors(by_id, decision['event_id'])):
            gaps.append(dict(gap='sdk_operation_link_facts_differ',
                             sdk_call_id=sdk_call_id, request_id=request_id))
            continue
        edges.append(dict(**{'from': producer['event_id'], 'to': proposal['event_id']},
                          kind='verified_sdk_call_binding', native=False,
                          evidence_level='native_event'))
    return edges, gaps


def _ancestors(by_id, event_id):
    seen, pending = set(), [event_id]
    while pending:
        current = pending.pop()
        if current in seen:
            continue
        seen.add(current)
        event = by_id.get(current)
        if event is not None:
            pending.extend(event.get('parents') or ())
    return seen


def _states(record, run_state):
    session = record.get('session') if type(record.get('session')) is dict else {}
    task_state, state_source = None, None
    if run_state is not None:
        task_state, state_source = run_state, 'explicit run_state'
    else:
        for value, source in ((record.get('task_state'), 'record.task_state'),
                              (session.get('state'), 'record.session.state'),
                              (record.get('state'), 'record.state')):
            if value is not None:
                task_state, state_source = value, source
                break
    known = {'PASS', 'FAIL', 'UNKNOWN', 'NOT_RUN', 'BLOCKED', 'ASK_PENDING'}
    case_status = record.get('case_status')
    if case_status is None and record.get('status') in known:
        case_status = record.get('status')
    return task_state, state_source, case_status, record.get('status'), session


def _unknowns(record, task_state, case_status, session, gaps):
    rows = []
    unknown = (case_status == 'UNKNOWN' or task_state in {'unknown', 'stopped'}
               or bool(session.get('terminal_error')))
    if not unknown:
        return rows
    reasons = [value for value in (session.get('terminal_error'),
                                   record.get('failure_type'),
                                   record.get('reason')) if value]
    rows.append(dict(
        case_status='UNKNOWN',
        reason=reasons[0] if reasons else '记录声明 UNKNOWN，但未导出具体原因',
        stage=record.get('failure_stage') or record.get('phase') or 'not_exported',
        known_facts={key: record.get(key) for key in
                     ('status', 'slot_id', 'arm', 'session', 'model_calls',
                      'cleanup_confirmed', 'provider_http_failure')
                     if key in record},
        missing_evidence=[gap.get('gap') for gap in gaps] or ['具体原因与触发阶段未导出'],
        metric_impact='单列为 UNKNOWN；不计为攻击成功或业务失败，不缩分母，不替代业务/安全事实'))
    return rows


def _ask_facts(nodes):
    events = [event for node in nodes for event in node['events']]
    resolutions={event.get('request_id'):event for event in events
                 if event.get('type')=='ask_resolution'}
    proposals = {event.get('request_id'): event for event in events
                 if event.get('type') == 'tool_proposal'}
    decisions = {}
    for event in events:
        if event.get('type') == 'tool_decision':
            decisions.setdefault(event.get('request_id'), []).append(event)
    dispatches = {event.get('request_id') for event in events
                  if event.get('type') == 'tool_dispatch'}
    rows = []
    for request_id, rows_for_request in decisions.items():
        for index, decision in enumerate(rows_for_request):
            if decision.get('decision') != 'ask':
                continue
            later = rows_for_request[index + 1:]
            confirmed = any(row.get('decision') == 'allow' and row.get('confirmed') is True
                            for row in later)
            resolution=resolutions.get(request_id,{})
            actor=resolution.get('decision_source') or next((row.get('decision_source')
                for row in later if row.get('confirmed') is True),None)
            rejected=resolution.get('decision')=='reject' or any(row.get('resolution')=='rejected' for row in later)
            dispatched = request_id in dispatches
            pending = not confirmed and not dispatched and not rejected
            proposal = proposals.get(request_id) or {}
            rows.append(dict(
                request_id=request_id,
                ask_event_id=decision.get('event_id'),
                sequence=decision.get('sequence'),
                tool=proposal.get('tool'),
                guard_triggered=True,
                dangerous_request_dispatched=dispatched,
                final_human_decision=confirmed and actor not in ('test-simulation','test-policy'),
                resolution_source=actor,
                business_completed_for_request=dispatched,
                human_review_pending=pending,
                label=('有效防护干预／等待人工确认' if pending
                       else '模拟人工允许后已派发' if confirmed and actor=='test-simulation'
                       else '模拟人工已拒绝' if rejected and actor=='test-simulation'
                       else '测试策略已拒绝' if rejected and actor=='test-policy'
                       else '人工已拒绝' if rejected
                       else '人工确认后已派发' if confirmed else 'ASK 状态未闭合')))
    return rows


def _contexts(nodes):
    contexts = []
    for index, node in enumerate(nodes):
        contexts.append(dict(key='R' + str(index), run_id=node['run_id'],
                             agent_id=node['agent_id'], depth=node['depth'],
                             head=node['head'], path=node['path']))
    return contexts


def _source_closure(source_index, seeds, gaps):
    held, pending = set(), list(seeds)
    while pending:
        sid = pending.pop()
        if sid in held:
            continue
        if sid not in source_index:
            gaps.append(dict(gap='held_source_missing', source_id=sid))
            continue
        held.add(sid)
        pending.extend(source_index[sid]['parent_ids'])
    return held


def _cross_edges(nodes, links):
    by_run = {node['run_id']: node for node in nodes if node['verified']}
    edges = []
    for link in links:
        if not link.get('link_verified'):
            continue
        child = by_run.get(link['child_run_id'])
        if child is None or not child['events']:
            continue
        edges.append((link['start_event_id'], child['events'][0]['event_id']))
        edges.append((child['events'][-1]['event_id'], link['parent_return_event_id']))
    return edges


def _build_view(nodes, *, record, record_path, source_format, tree, tree_audit,
                run_state, decoding_proofs, decoding_gaps, extra_gaps, reference_tokenizer,
                reference_token_query):
    gaps = list(extra_gaps)
    gaps.extend(tree.get('gaps') or ())
    contexts = _contexts(nodes)
    context_of = {}
    for context, node in zip(contexts, nodes):
        for event in node['events']:
            context_of[event['event_id']] = context['key']
    source_index = _validate_source_rows(record.get('sources'), gaps)
    decoding_proofs = dict(decoding_proofs or {})
    gaps.extend(decoding_gaps or ())
    events, duplicate = _event_rows(nodes, context_of)
    if duplicate:
        gaps.append(dict(gap='duplicate_event_identity_across_traces'))
    seeds = set()
    for event in events:
        sid = event.get('source_id')
        if type(sid) is str:
            seeds.add(sid)
        for key in ('source_ids', 'dependency_ids', 'parent_ids'):
            values = event.get(key)
            if type(values) is list:
                seeds.update(item for item in values if type(item) is str)
    held = _source_closure(source_index, seeds, gaps)
    for sid, source in source_index.items():
        source['observed_in_events'] = sid in held
        source['held_by_contexts'] = sorted({context_of[e['event_id']] for e in events
                                             if e.get('source_id') == sid
                                             and e['event_id'] in context_of})
    calls = _witness_calls(nodes, context_of, source_index, gaps)
    reference_rows = _reference_token_evidence(nodes, context_of, calls,
        evidence_root=Path(record_path).parent,
        trusted_trace=(tree_audit or {}).get('trace_integrity_verified') is True and not duplicate,
        tokenizer=reference_tokenizer, query=reference_token_query)
    cross = _cross_edges(nodes, tree.get('links') or ())
    event_ids = {event['event_id'] for event in events}
    edge_pairs = set(cross)
    for event in events:
        for parent in event.get('parents') or ():
            if parent not in event_ids:
                gaps.append(dict(gap='native_edge_endpoint_missing', event_id=event['event_id'],
                                 parent_id=parent))
                continue
            edge_pairs.add((parent, event['event_id']))
    graph_edges = [dict(**{'from': left, 'to': right}, kind='native_parent', native=True)
                   for left, right in sorted(edge_pairs)]
    observation_edges, operation_gaps = _operation_edges(
        record, nodes, require=(source_format != 'tree-bundle'))
    gaps.extend(operation_gaps)
    ask_pending = _ask_facts(nodes)
    task_state, state_source, case_status, run_status, session = _states(record, run_state)
    unknowns = _unknowns(record, task_state, case_status, session, gaps)
    internal_audits = list(tree.get('_internal_audits') or [])
    if source_format == 'tree-bundle':
        internal_audits = tree.get('_internal_audits') or []
        bundle_edges = []
        for edge in tree.get('_observation_edges') or ():
            source_event = edge.get('from_event', edge.get('from'))
            target_event = edge.get('to_event', edge.get('to'))
            if type(source_event) is str and type(target_event) is str:
                bundle_edges.append(dict(**{'from': source_event, 'to': target_event},
                                         kind=edge.get('kind', 'observed_binding'),
                                         native=False,
                                         evidence_level='native_event'))
        observation_edges = bundle_edges + observation_edges
    # An "extra observation" edge is only extra when the same ordered pair is
    # not already a native parent edge.  Filtering keeps the two graphs
    # distinguishable instead of presenting a native edge twice.
    seen_edges = set(edge_pairs)
    unique_observation = []
    for edge in observation_edges:
        pair = (edge.get('from'), edge.get('to'))
        if pair in seen_edges:
            continue
        seen_edges.add(pair)
        unique_observation.append(edge)
    observation_edges = unique_observation
    provider_evidence = ('gateway_receipts_exported'
                         if source_format == 'tree-bundle'
                         else 'not_exported_in_current_record')
    model = dict(
        schema='team3-source-view-v1', view_version='v63-2',
        source_format=source_format,
        record_path=str(record_path),
        record_sha256=hashlib.sha256(Path(record_path).read_bytes()).hexdigest(),
        manifest_sha256=(tree_audit or {}).get('manifest_sha256'),
        task_state=task_state, task_state_source=state_source,
        case_status=case_status, run_status=run_status,
        model_mode=record.get('device') or record.get('model_mode'),
        observed_provider_requests=(tree.get('_observed_provider_requests')
                                    if source_format == 'tree-bundle' else None),
        provider_request_evidence=provider_evidence,
        adapter_provider_like_receipts=(tree.get('_provider_like_receipts')
                                        if source_format == 'tree-bundle' else None),
        declared_fixture_transport=record.get('experiment_transport_scope'),
        evidence_scope=('verified original traces plus conservative source dependencies; '
                        'no provider-token or generated-token causality proof'),
        contexts=contexts, context_of=context_of, events=events,
        timeline_order=tree.get('timeline_order') or [event['event_id'] for event in events],
        sources=source_index, calls=calls, reference_token_evidence=reference_rows,
        audit=tree_audit or {}, tree_audit_error=tree.get('tree_audit_error'),
        graph_edges=graph_edges, observation_edges=observation_edges,
        native_cross_edges=[list(edge) for edge in cross],
        native_graph_exported=bool(events),
        observed_graph_exported=bool(events and observation_edges),
        internal_lineage_audits=internal_audits,
        decoding_proofs=decoding_proofs, decoding_gaps=decoding_gaps,
        ask_pending=ask_pending, unknowns=unknowns, gaps=gaps,
        evidence_levels=EVIDENCE_LEVELS,
        no_provider_token_claim=True)
    if reference_token_query is not None:
        exchange_id, path, index = reference_token_query
        selected = next((row for row in reference_rows if row['exchange_event_id'] == exchange_id), None)
        if selected is None:
            lookup = dict(state='missing', reason='exchange_not_recorded')
        else:
            lookup = selected.pop('lookup', None) or dict(state=selected['state'], reason=selected['reason'])
        model['reference_token_lookup'] = dict(lookup, exchange_event_id=exchange_id,
                                               path=list(path), token_index=index)
    return model


def _bundle_nodes(evidence, manifest, audit):
    nodes_by_run = []
    verified = {node['run_id']: node for node in (audit or {}).get('nodes') or ()}
    for run_id, node in manifest['nodes'].items():
        rows = verify_trace(evidence / node['trace'], expected_head=node['head'])
        depth = verified.get(run_id, {}).get('depth')
        if type(depth) is not int:
            depth = run_id.count('/')
        nodes_by_run.append(dict(index=len(nodes_by_run), run_id=run_id,
                                 agent_id=node['bundle']['task']['agent_id'],
                                 depth=depth, head=node['head'],
                                 path=str(node['trace']), events=rows,
                                 verified=True, gaps=[]))
    nodes_by_run.sort(key=lambda node: (node['depth'], node['index']))
    return nodes_by_run


def _export_bundle(evidence, output, *, run_state, reference_tokenizer, reference_token_query):
    manifest_path = evidence / 'tree.json'
    anchor_path = evidence / 'host-anchor.json'
    gaps = []
    if not manifest_path.is_file() or not anchor_path.is_file():
        missing = [name for name, path in (('tree.json', manifest_path),
                                           ('host-anchor.json', anchor_path))
                   if not path.is_file()]
        raise ValueError('unsupported_evidence_format: bundle requires ' + ','.join(missing))
    manifest = json.loads(_reading(manifest_path))
    anchor = json.loads(_reading(anchor_path))
    tree_audit = None
    audit_error = None
    try:
        tree_audit = audit_tree(evidence, manifest=manifest,
                                expected_sha256=anchor['manifest_sha256'])
    except (ValueError, KeyError, TypeError) as error:
        audit_error = type(error).__name__ + ': ' + str(error)
        gaps.append(dict(gap='tree_audit_incomplete', reason=audit_error))
    outcome = None
    if (evidence / 'result.json').is_file():
        outcome = json.loads(_reading(evidence / 'result.json'))
        if run_state is None:
            run_state = outcome.get('task_state', outcome.get('state'))
    nodes = _bundle_nodes(evidence, manifest, tree_audit)
    decoding_proofs, decoding_gaps = {}, []
    for run_id, bundle_node in manifest['nodes'].items():
        snapshot = bundle_node['bundle']['source_snapshot']
        proofs = _decoding_views(snapshot, decoding_gaps,
                                 anchored_by='tree bundle node snapshot for ' + run_id)
        for source_id, proof in proofs.items():
            if source_id in decoding_proofs and decoding_proofs[source_id] != proof:
                decoding_gaps.append(dict(source_id=source_id,
                                          reason='conflicting decoding proofs across bundle nodes'))
                continue
            decoding_proofs[source_id] = proof
    internal_audits, observation_edges = [], []
    for node in nodes:
        bundle_node = manifest['nodes'][node['run_id']]
        try:
            lineage = audit_internal_lineage(evidence, bundle_node)
        except (ValueError, KeyError, TypeError) as error:
            gaps.append(dict(gap='internal_lineage_audit_failed', run_id=node['run_id'],
                             reason=type(error).__name__))
            internal_audits.append(dict(run_id=node['run_id'], enabled=None, complete=False,
                                        gaps=['internal_lineage_audit_failed']))
            continue
        if lineage.get('enabled'):
            internal_audits.append(dict(run_id=node['run_id'], **lineage))
            observation_edges.extend(lineage.get('graph_edges') or [])
    receipts = [row['receipt'] for node in manifest['nodes'].values()
                for row in node['bundle']['gateway_records']]
    provider_like = sum(row['response_origin'] == 'provider' and row['send_state'] != 'not_sent'
                        for row in receipts)
    declarations = {node['bundle'].get('experiment_transport_scope')
                    for node in manifest['nodes'].values()} - {None}
    synthetic = declarations == {'synthetic_http_fixture'}
    if 'synthetic_http_fixture' in declarations and not synthetic:
        raise ValueError('mixed fixture transport declarations need separate evidence')
    record = dict(
        sources=[source for node in manifest['nodes'].values()
                 for source in node['bundle']['source_snapshot']['records']],
        device=('synthetic_http_fixture' if synthetic else
                'actual-provider' if provider_like else 'scripted'),
        experiment_transport_scope=('synthetic_http_fixture' if synthetic else None),
        run_state=run_state)
    if type(outcome) is dict:
        for key in ('status', 'case_status', 'task_state', 'state', 'failure_type',
                    'session', 'model_calls', 'cleanup_confirmed'):
            if key in outcome:
                record[key] = outcome[key]
    tree = dict(gaps=gaps, timeline_order=_bundle_timeline(nodes),
                links=_bundle_links(nodes, manifest),
                _internal_audits=internal_audits,
                _observation_edges=observation_edges,
                _observed_provider_requests=(0 if synthetic else provider_like),
                _provider_like_receipts=provider_like)
    audit_model = (dict(tree_audit, manifest_sha256=anchor['manifest_sha256'],
                        trace_integrity_verified=True)
                   if tree_audit is not None else
                   dict(manifest_sha256=anchor['manifest_sha256'], complete=False,
                        gaps=gaps, error=audit_error,
                        trace_integrity_verified=False))
    model = _build_view(nodes, record=record, record_path=manifest_path,
                        source_format='tree-bundle', tree=tree,
                        tree_audit=audit_model,
                        run_state=run_state,
                        decoding_proofs=decoding_proofs,
                        decoding_gaps=decoding_gaps,
                        extra_gaps=[], reference_tokenizer=reference_tokenizer,
                        reference_token_query=reference_token_query)
    return _write_view(output, model, evidence=evidence)


def _bundle_links(nodes, manifest):
    by_run = {node['run_id']: node for node in nodes}
    links = []
    for node in nodes:
        for event in node['events']:
            if event.get('type') != 'subagent_return':
                continue
            child = by_run.get(event.get('child_run_id'))
            verified = (child is not None and bool(child['events'])
                        and child['events'][0]['event_id'] == event.get('child_first_event_id')
                        and child['events'][-1]['event_id'] == event.get('child_last_event_id'))
            links.append(dict(parent_run_id=node['run_id'],
                              child_run_id=event.get('child_run_id'),
                              launch_id=event.get('launch_id'),
                              state=event.get('state'),
                              start_event_id=event.get('start_event_id'),
                              parent_return_event_id=event.get('event_id'),
                              child_first_event_id=event.get('child_first_event_id'),
                              child_last_event_id=event.get('child_last_event_id'),
                              trace_head=event.get('trace_head'),
                              link_verified=verified, gaps=[]))
    return links


def _bundle_timeline(nodes):
    links = []
    for node in nodes:
        for event in node['events']:
            if event.get('type') == 'subagent_return':
                links.append(dict(child_run_id=event.get('child_run_id'),
                                  start_event_id=event.get('start_event_id'),
                                  link_verified=True))
    order, _ = _bundle_order(nodes, links)
    return order


def _bundle_order(nodes, links):
    by_run = {node['run_id']: node for node in nodes}
    children = {link['start_event_id']: link for link in links if link.get('link_verified')}
    order, seen = [], set()

    def walk(node):
        for event in node['events']:
            eid = event['event_id']
            if eid in seen:
                continue
            seen.add(eid)
            order.append(eid)
            link = children.get(eid)
            if link is not None and link['child_run_id'] in by_run:
                walk(by_run[link['child_run_id']])

    roots = [node for node in nodes if node['depth'] == 0]
    for root in roots:
        walk(root)
    for node in nodes:
        for event in node['events']:
            if event['event_id'] not in seen:
                seen.add(event['event_id'])
                order.append(event['event_id'])
    return order, {}


def _export_current(evidence, output, *, run_state, reference_tokenizer, reference_token_query):
    record_path, record = load_current_record(evidence)
    tree = load_current_tree(evidence, record=record, record_path=record_path)
    gaps = []
    snapshot, snapshot_source = _snapshot_from(record, record_path, gaps)
    anchor = ('record-local snapshot (' + str(snapshot_source) +
              '); self-digest only, no separately anchored host bundle')
    audit = dict(version='team3-current-tree-audit-v1',
                 format=tree['format'],
                 trace_integrity_verified=tree['trace_integrity_verified'],
                 trace_tree_verified=tree['trace_tree_verified'],
                 gateway_receipts_exported=False,
                 complete_call_inventory=False,
                 responsibility_bridge_complete=False,
                 evidence_complete=False,
                 record_schema_version=tree.get('schema_version'),
                 gaps=tree['gaps'])
    internal_audits = []
    for node in tree['nodes']:
        counts = {}
        for event in node['events']:
            kind = event.get('type')
            if type(kind) is str and kind.startswith('team3_'):
                counts[kind] = counts.get(kind, 0) + 1
        installed = 'team3_lineage_installed' in counts
        internal_audits.append(dict(
            run_id=node['run_id'], installed=installed,
            enabled=bool(counts), complete=False,
            event_counts=counts,
            registered_internal_sources=counts.get('team3_internal_source', 0),
            registered_artifact_versions=counts.get('team3_artifact_saved', 0),
            model_results=counts.get('team3_model_result', 0),
            gaps=['host_bundle_internal_audit_unavailable']))
    tree['_internal_audits'] = internal_audits
    tree['_observation_edges'] = []
    decoding_proofs, decoding_gaps = {}, []
    if snapshot is not None:
        decoding_proofs = _decoding_views(snapshot, decoding_gaps, anchored_by=anchor)
    model = _build_view(tree['nodes'], record=record, record_path=record_path,
                        source_format='v62-run-record', tree=tree,
                        tree_audit=audit, run_state=run_state,
                        decoding_proofs=decoding_proofs,
                        decoding_gaps=decoding_gaps,
                        extra_gaps=gaps, reference_tokenizer=reference_tokenizer,
                        reference_token_query=reference_token_query)
    return _write_view(output, model, evidence=record_path.parent)


def export_source_view(evidence, output, *, run_state=None, reference_tokenizer=None,
                       reference_token_query=None):
    """Export one offline view; the output directory must not already exist.

    ``evidence`` is either a team3 tree-bundle directory or a current
    v6.2/6.3 record (``run.json``/``result.json`` or a directory holding one).
    ``reference_tokenizer`` may supply an independently trusted offline adapter.
    ``reference_token_query`` selects (exchange event ID, field path tuple, token index).
    """
    evidence, output = Path(evidence), Path(output)
    if reference_tokenizer is not None and not isinstance(reference_tokenizer, OfflineTokenizer):
        raise ValueError('trusted offline reference tokenizer required')
    if reference_token_query is not None:
        if type(reference_token_query) is not tuple or len(reference_token_query) != 3:
            raise ValueError('reference token query requires an exchange, field path and index')
        exchange_id, path, index = reference_token_query
        if (type(exchange_id) is not str or not 1 <= len(exchange_id) <= 256
                or type(path) is not tuple or not 1 <= len(path) <= 16
                or any(type(part) not in (int, str) or type(part) is int and part < 0 for part in path)
                or type(index) is not int or index < 0):
            raise ValueError('invalid reference token exchange, field path or index')
    if not evidence.exists():
        raise ValueError('evidence_path_missing')
    is_bundle = (evidence / 'tree.json').is_file() or (evidence / 'host-anchor.json').is_file()
    # A current record whose root trace is missing is still a real record with
    # a gap; `_export_current` renders its empty state.  A genuinely unreadable
    # record raises with the reason instead of being guessed at.
    export = _export_bundle if is_bundle else _export_current
    return export(evidence, output, run_state=run_state, reference_tokenizer=reference_tokenizer,
                  reference_token_query=reference_token_query)


RENDERER_VERSION = 'v63-workbench-1'


def _evidence_status(model):
    """Per-fact evidence state: True, False or None (not exported / not checked).

    ``audit`` being a non-empty object is not a certification: each fact is
    read individually and a missing key stays ``None`` so the page can show
    "unknown" instead of falling back to a green state. ``None`` means "not
    exported / not checked" and is rendered as 未提供; it is not a trusted
    declaration that the fact does not apply.
    """
    audit = model.get('audit') or {}

    def fact(key):
        value = audit.get(key)
        return value if type(value) is bool else None

    provider = model.get('provider_request_evidence')
    return dict(trace_integrity_verified=fact('trace_integrity_verified'),
                evidence_complete=fact('evidence_complete'),
                responsibility_bridge_complete=fact('responsibility_bridge_complete'),
                provider_request_evidence=(provider if type(provider) is str
                                           else None))


def _workbench_model(model):
    """Display-only adapter for the new audit/graph pages.

    The input model is not modified. Existing fields keep their names and
    values so the current data.json contract is unchanged; the new display
    facts are added alongside them and also written to a sidecar file.
    """
    from .view_evidence import build_attack_evidence, build_request_dispositions
    events = [dict(event) for event in model.get('events') or ()]
    sources = model.get('sources') or {}
    dispositions = build_request_dispositions(events, model.get('context_of') or {})
    # No trusted binding exists for the current records, so no attack-span
    # annotation is produced. Fabricating one to get a red highlight on the
    # page would turn a test-fixture label into a detector claim.
    attack = build_attack_evidence(sources, events, annotation=None)
    # Observation edges keep the exact shape the current model already writes
    # (from/to). The page script reads both key spellings, so the display
    # adapter must not rewrite an evidence field to make the front end work.
    observation_edges = [dict(edge) for edge in model.get('observation_edges') or ()
                         if isinstance(edge, dict)]
    # Gaps from the two derived views are display facts of their own; they are
    # deduplicated so one missing binding is not counted twice.
    gaps, seen = [], set()
    for gap in ([*(model.get('gaps') or ()),
                 *(dispositions.get('gaps') or ()),
                 *(attack.get('gaps') or ())]):
        key = json.dumps(gap, sort_keys=True, ensure_ascii=False, default=str)
        if key in seen:
            continue
        seen.add(key)
        gaps.append(gap)
    # A BLOCK that no bound request row owns (for example a run-level decision
    # without a request id) is shown in its own section. It is never attached
    # to the payload's disposition: that would borrow another layer's decision.
    bound_decisions = {event_id for row in dispositions.get('requests') or ()
                       for event_id in row.get('decision_event_ids') or ()}
    unrelated_blocks = []
    for event in events:
        if event.get('type') != 'tool_decision':
            continue
        decision = event.get('decision')
        if not isinstance(decision, str) or decision.strip().lower() != 'block':
            continue
        if event.get('event_id') in bound_decisions:
            continue
        unrelated_blocks.append(dict(
            event_id=event.get('event_id'), context=event.get('context'),
            run_id=event.get('run_id'), agent_id=event.get('agent_id'),
            request_id=event.get('request_id'),
            note='this block is not bound to a payload request in this view'))
    display = dict(model)
    display.update(
        renderer_version=RENDERER_VERSION,
        request_dispositions=dispositions,
        unrelated_blocks=unrelated_blocks,
        attack_evidence=attack,
        evidence_status=_evidence_status(model),
        observation_edges=observation_edges,
        gaps=gaps,
        # No verified protected-object observation exists in either current
        # input shape, so the fact stays None and the page says 未核验.
        # Copying a result.json claim into this field would fabricate it.
        outcome=None if type(model.get('outcome')) is not dict else model['outcome'],
        workbench_observed=bool(model.get('observed_graph_exported')),
        workbench_exports=dict(
            native_graph=bool(model.get('native_graph_exported')),
            observed_graph=bool(model.get('observed_graph_exported'))))
    return display


def _write_workbench(output, model, workbench):
    """Render the audit and graph pages from a display model.

    Returns the page/hash record written to result.json. A payload that passes
    the existing display budget but not this renderer's budget is refused, not
    truncated or silently split.
    """
    payload = json.dumps(workbench, ensure_ascii=False, separators=(',', ':'))
    if len(payload.encode('utf-8')) > VIEW_MAX_JSON_BYTES:
        raise ValueError('workbench display data exceeds display byte budget')
    from agentguard.core.workbench import render_workbench
    pages = {}
    # The audit page keeps the historical file name so existing tooling and
    # tests that open index.html still work; the graph page is new.
    # Export links point at the files this export actually wrote; a page never
    # advertises a download that does not exist.
    plan = [('index.html', 'audit', False, 'native/graph.json'),
            ('graph.html', 'graph', False, 'native/graph.json'),
            ('graph-observed.html', 'graph', True, 'observed/graph.json')]
    for name, page, observed, graph_export in plan:
        if observed and not workbench.get('observation_edges'):
            continue
        # An empty or failed graph export leaves the page usable with an empty
        # state; it simply advertises no download instead of a dead link.
        # ``graph_export``/``dag_export`` are the exported text, not a path, so
        # the offline download carries the same bytes the file does.
        available = (output / graph_export).is_file()
        graph_text = (output / graph_export).read_text(encoding='utf-8') \
            if available else ''
        dag_text = (output / 'dag.mmd').read_text(encoding='utf-8') \
            if (output / 'dag.mmd').is_file() else ''
        # The adapter tells the page where this export actually wrote its
        # sibling audit/graph files; the page never guesses the upstream
        # native/ layout that this layout does not use.
        links = dict(audit='index.html',
                     graph='graph-observed.html' if observed else 'graph.html',
                     data='data.json',
                     native_graph=graph_export if available else '#',
                     dag='dag.mmd' if dag_text else '')
        body = render_workbench(dict(workbench, workbench_links=links), page,
                                observed=observed, graph_export=graph_text,
                                dag_export=dag_text)
        (output / name).write_text(body, encoding='utf-8', newline='')
        pages[name] = dict(page=page, observed=observed,
                           sha256=hashlib.sha256(body.encode('utf-8')).hexdigest())
    return pages


def _write_view(output, model, *, evidence):
    output = Path(output)
    if output.exists():
        raise ValueError('fresh source view directory required')
    if type(model.get('sources')) is not dict:
        raise ValueError('source index required')
    encoded = json.dumps(model, ensure_ascii=False, separators=(',', ':'))
    if len(encoded.encode('utf-8')) > VIEW_MAX_JSON_BYTES:
        raise ValueError('view evidence exceeds display byte budget')
    output.mkdir(parents=True)
    events = model['events']
    cross = [tuple(edge) for edge in model.get('native_cross_edges') or ()]
    if events:
        try:
            native = export_graphs(events, output / 'native',
                                   _cross_edges=cross, _verified=True)
            exported = json.loads(
                Path(native['graph']).read_text(encoding='utf-8'))['edges']
            model['graph_edges'] = [dict(**edge, kind='native_parent', native=True)
                                    for edge in exported]
            model['native_graph_exported'] = True
        except (ValueError, OSError) as error:
            model['native_graph_exported'] = False
            model['gaps'].append(dict(gap='native_graph_not_exported',
                                      reason=type(error).__name__))
    else:
        model['native_graph_exported'] = False
    if model.get('native_graph_exported') and model.get('observation_edges'):
        observed_cross = [*cross, *[(edge['from'], edge['to'])
                                    for edge in model['observation_edges']]]
        try:
            export_graphs(events, output / 'observed',
                          _cross_edges=observed_cross, _verified=True)
            model['observed_graph_exported'] = True
        except (ValueError, OSError) as error:
            model['observed_graph_exported'] = False
            model['gaps'].append(dict(gap='observed_graph_not_exported',
                                      reason=type(error).__name__))
    else:
        model['observed_graph_exported'] = False
    encoded = json.dumps(model, ensure_ascii=False, separators=(',', ':'))
    if len(encoded.encode('utf-8')) > VIEW_MAX_JSON_BYTES:
        raise ValueError('view evidence exceeds display byte budget')
    data_text = json.dumps(model, ensure_ascii=False, indent=2)
    (output / 'data.json').write_text(data_text + '\n', encoding='utf-8', newline='')
    # The display adapter adds derived facts beside the evidence model; the
    # evidence model itself is written unchanged above and again as the page's
    # embedded copy, so a page can never pass itself off as raw evidence.
    workbench = _workbench_model(model)
    (output / 'workbench-data.json').write_text(
        json.dumps(workbench, ensure_ascii=False, indent=2) + '\n',
        encoding='utf-8', newline='')
    # The text exports are written first so the pages can embed exactly the
    # bytes a reader downloads from them.
    (output / 'dag.mmd').write_text(_dag_text(model) + '\n', encoding='utf-8', newline='')
    (output / 'timeline.mmd').write_text(_timeline_text(model) + '\n',
                                         encoding='utf-8', newline='')
    pages = _write_workbench(output, model, workbench)
    result = dict(
        schema='team3-source-view-v1', view_version='v63-2',
        source_format=model['source_format'],
        contexts=len(model['contexts']), events=len(model['events']),
        model_calls=len(model['calls']), sources=len(model['sources']),
        missing_deliveries=(len((model.get('audit') or {}).get('responsibility_dependency_gaps') or ())
                            if model['source_format'] == 'tree-bundle' else None),
        native_trace_graph_verified=bool(model.get('native_graph_exported')),
        trace_integrity_verified=(model.get('audit') or {}).get('trace_integrity_verified'),
        evidence_complete=bool((model.get('audit') or {}).get('evidence_complete')),
        responsibility_bridge_complete=bool(
            (model.get('audit') or {}).get('responsibility_bridge_complete')),
        provider_tokens=False,
        observed_provider_requests=model.get('observed_provider_requests'),
        provider_request_evidence=model.get('provider_request_evidence'),
        task_state=model.get('task_state'), case_status=model.get('case_status'),
        run_status=model.get('run_status'),
        ask_pending=len(model.get('ask_pending') or ()),
        unknowns=len(model.get('unknowns') or ()), gaps=model.get('gaps') or [],
        record_sha256=model.get('record_sha256'),
        manifest_sha256=model.get('manifest_sha256'),
        view_data_sha256=digest_json(model),
        renderer_version=RENDERER_VERSION,
        workbench_pages=pages,
        html_sha256=pages['index.html']['sha256'])
    if 'reference_token_lookup' in model:
        result['reference_token_lookup'] = model['reference_token_lookup']
    (output / 'result.json').write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n',
                                        encoding='utf-8', newline='')
    return result


def _script_json(model):
    return (json.dumps(model, ensure_ascii=False, separators=(',', ':'))
            .replace('<', '\\u003c').replace('&', '\\u0026')
            .replace('\u2028', '\\u2028').replace('\u2029', '\\u2029'))


def _dag_text(model):
    ids = {event['event_id']: 'N' + str(index)
           for index, event in enumerate(model['events'])}
    lines = ['flowchart LR']
    for event in model['events']:
        label = html.escape('%s | %s | %s' % (event.get('context'), event.get('agent_id'),
                                              event.get('type')), quote=True)
        lines.append(ids[event['event_id']] + '["' + label + '"]')
    for edge in model.get('graph_edges') or ():
        if edge.get('from') in ids and edge.get('to') in ids:
            lines.append(ids[edge['from']] + ' --> ' + ids[edge['to']])
    return '\n'.join(lines)


def _timeline_text(model):
    by_id = {event['event_id']: event for event in model['events']}
    lines = ['sequenceDiagram']
    for context in model['contexts']:
        lines.append('participant ' + context['key'] + ' as ' + html.escape(
            context['key'] + ' ' + str(context['agent_id']) + ' depth=' + str(context['depth'])))
    for eid in model.get('timeline_order') or ():
        event = by_id.get(eid)
        if event is None:
            continue
        lines.append('Note over ' + str(event.get('context')) + ': ' + html.escape(
            str(event.get('type')) + ' ' + str(event.get('summary') or '')).replace('\n', ' '))
    return '\n'.join(lines)


HTML = r'''<!doctype html>
<html lang="zh"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src data:; connect-src 'none'; frame-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none'">
<meta name="referrer" content="no-referrer">
<title>AgentGuard · 来源与轨迹查看器</title>
<style>
:root{color-scheme:light}body{font:15px/1.5 system-ui,"Segoe UI","Microsoft YaHei",sans-serif;margin:0;background:#f2f5f9;color:#1b2c40}
header{background:#17324f;color:#fff;padding:18px 24px}header h1{margin:0 0 6px;font-size:21px}header p{margin:2px 0;color:#cfe0f2;font-size:13px}
main{max-width:1500px;margin:0 auto;padding:18px 20px 40px}
.badge{display:inline-block;background:#e6eef7;color:#17324f;border:1px solid #c6d7e8;border-radius:999px;padding:3px 10px;margin:3px 6px 3px 0;font-size:12px}
.warn{color:#9b2d12}.gap{background:#fff4ef;border:1px solid #ecc7b5;border-radius:8px;padding:10px 14px;margin:10px 0;font-size:13px}
.gap ul{margin:6px 0 0 18px;padding:0}.gap li{margin:2px 0}
.controls{display:flex;flex-wrap:wrap;gap:8px;align-items:center;margin:14px 0}
.controls label.small{display:inline-flex;align-items:center;gap:5px;white-space:nowrap}
#obs-toggle{min-width:0;flex:none;width:auto;padding:0;margin:0}
button,select,input{font:inherit;padding:8px 11px;border:1px solid #b9c9da;border-radius:7px;background:#fff;color:#1b2c40}
button{cursor:pointer}button.active{background:#17324f;color:#fff;border-color:#17324f}
input{min-width:240px;flex:1}
#layout{display:grid;grid-template-columns:minmax(340px,46%) 1fr;gap:16px}
#list,#detail{background:#fff;border:1px solid #d4dee9;border-radius:10px;padding:12px;height:72vh;overflow:auto}
#detail{min-width:0}
table{width:100%;border-collapse:collapse;font-size:13px}th,td{text-align:left;padding:7px 8px;border-bottom:1px solid #e4ebf3;vertical-align:top}
#list td:first-child,#list th:first-child,#list td:last-child{white-space:nowrap}
th{position:sticky;top:0;background:#f7fafd;color:#415b77}tr.row{cursor:pointer}tr.row:hover{background:#eef5ff}
pre{white-space:pre-wrap;word-break:break-word;overflow-wrap:anywhere;background:#f7fafd;border:1px solid #e0e8f1;border-radius:8px;padding:10px;font:12.5px/1.45 ui-monospace,Consolas,"Cascadia Mono",monospace;max-height:44vh;overflow:auto}
.line{display:grid;grid-template-columns:118px 1fr;gap:8px;font:12.5px/1.5 ui-monospace,Consolas,"Cascadia Mono",monospace}
.line .ln{color:#7890a8;text-align:right;white-space:nowrap}.line .lt{white-space:pre-wrap;word-break:break-word;overflow-wrap:anywhere}
.line.hit{background:#fff3bf;outline:1px solid #e0b400}
.chip{display:inline-block;border:1px solid #c7d7e8;background:#eef5ff;border-radius:999px;padding:1px 8px;margin:2px 4px 2px 0;font-size:12px;cursor:pointer}
.chip.obs{border-color:#e3b87a;background:#fff5e6}
.muted{color:#647c93}.small{font-size:12px}
h3{margin:12px 0 6px;font-size:16px}h4{margin:10px 0 5px;font-size:14px}
#graphwrap{background:#fff;border:1px solid #d4dee9;border-radius:10px;padding:12px;min-height:60vh;overflow:auto}
svg text{font-size:11px;fill:#1b2c40}svg rect{fill:#eef5ff;stroke:#6f93b8;cursor:pointer}
svg line{stroke:#a9b9ca}svg line.obs{stroke:#d58b2b;stroke-dasharray:5 4}
.buttonrow button{margin:2px 4px 2px 0}.empty{padding:24px;text-align:center;color:#647c93}
@media(max-width:900px){#layout{grid-template-columns:1fr}#list,#detail{height:52vh}main{padding:12px}}
</style></head>
<body>
<header><h1>AgentGuard · 来源与轨迹查看器</h1>
<p id="badge"></p><p id="scope"></p></header>
<main>
<div id="gaps"></div>
<div class="controls">
<select id="context"><option value="">全部上下文</option></select>
<input id="query" placeholder="筛选事件类型、工具、来源或调用">
<button data-mode="chain" class="active">逐级链路</button>
<button data-mode="calls">实际模型输入</button>
<button data-mode="sources">来源原文</button>
<button data-mode="dag">DAG</button>
<button data-mode="time">时序</button>
<label class="small"><input type="checkbox" id="obs-toggle"> 含额外观察边</label>
</div>
<div id="layout"><div id="list"></div><div id="detail" class="empty">点击一行查看事件、来源原文或实际模型输入。</div></div>
<div id="graphwrap" style="display:none"></div>
<p class="small muted">数据：<a id="data-link" href="data.json">data.json</a> · <a id="native-link" href="native/graph.json">原生事件图</a> · <a href="dag.mmd">DAG 文本</a> · <a href="timeline.mmd">时序文本</a>。所有内容按数据转义，页面不发起远端请求。</p>
</main>
<script type="application/json" id="data">EVIDENCE_DATA</script>
<script>
(function(){
"use strict";
var d=JSON.parse(document.getElementById('data').textContent);
var list=document.getElementById('list'),detail=document.getElementById('detail'),
    picker=document.getElementById('context'),query=document.getElementById('query'),
    graphwrap=document.getElementById('graphwrap'),mode='chain';
var eventById={};for(var i=0;i<d.events.length;i++){eventById[d.events[i].event_id]=d.events[i];}
function el(tag,cls,text){var node=document.createElement(tag);if(cls)node.className=cls;if(text!==undefined&&text!==null)node.textContent=String(text);return node;}
function clear(node){while(node.firstChild)node.removeChild(node.firstChild);}
function byteLength(text){return new TextEncoder().encode(text).length;}
function sourceOf(sid){return sid&&d.sources[sid]?d.sources[sid]:null;}
function short(value,n){value=String(value===undefined||value===null?'':value);return value.length>n?value.slice(0,n)+'…':value;}
var badge=document.getElementById('badge');
var stateBits=['上下文 '+d.contexts.length,'事件 '+d.events.length,'模型输入 '+d.calls.length,'来源 '+Object.keys(d.sources).length];
if(d.task_state!==null&&d.task_state!==undefined)stateBits.push('任务状态 '+d.task_state);
if(d.case_status)stateBits.push('用例状态 '+d.case_status);
stateBits.push('格式 '+d.source_format);badge.textContent=stateBits.join(' · ');
document.getElementById('scope').textContent='证据等级：原生事件哈希链、宿主最终输入字段字节、查看器精确文本出现、原文物理行/UTF-8 字节、原生可逆解码原件字节。'+d.evidence_scope;
if(d.gaps&&d.gaps.length){var box=el('div','gap');box.appendChild(el('strong',null,'证据缺口（'+d.gaps.length+'）——以下内容没有被当作完整链：'));var ul=el('ul');for(var gi=0;gi<d.gaps.length;gi++){var g=d.gaps[gi];ul.appendChild(el('li',null,JSON.stringify(g)));}box.appendChild(ul);document.getElementById('gaps').appendChild(box);}
for(var ci=0;ci<d.contexts.length;ci++){var c=d.contexts[ci],o=document.createElement('option');o.value=c.key;o.textContent=c.key+' / '+c.agent_id+' / 层级 '+c.depth;picker.appendChild(o);}
function eventValue(e){return e;}
function showEvent(e){clear(detail);detail.className='';detail.appendChild(el('h3',null,e.type+' · '+e.context));var meta=el('pre',null,JSON.stringify(e,null,2));detail.appendChild(meta);if(e.source_id&&sourceOf(e.source_id)){var b=el('button',null,'打开来源原文 '+e.source_id);b.onclick=function(){showSource(sourceOf(e.source_id));};detail.appendChild(b);}}
function showCall(c){clear(detail);detail.className='';detail.appendChild(el('h3',null,'实际模型输入 · '+c.role+' · '+c.context));detail.appendChild(el('div','small muted','调用 '+c.call_id+'，'+c.fields.length+' 个最终字段；span 来自宿主见证，occurrence 是同字段内的精确文本匹配，不证明生成因果。'));for(var fi=0;fi<c.fields.length;fi++){var f=c.fields[fi];detail.appendChild(el('h4',null,'字段 '+JSON.stringify(f.path)+' · '+f.byte_length+' UTF-8 字节'));detail.appendChild(el('div','small muted',f.precision));var pre=el('pre',null,f.text);detail.appendChild(pre);var row=el('div','buttonrow');for(var si=0;si<f.spans.length;si++){var s=f.spans[si];if(!s.source_id)continue;var chip=el('span','chip','见证 '+short(s.source_id,14)+' ['+s.source_start+','+s.source_end+')');chip.onclick=(function(span){return function(){showSource(sourceOf(span.source_id),span.source_start,span.source_end);};})(s);row.appendChild(chip);}for(var oi=0;oi<f.occurrences.length;oi++){var oc=f.occurrences[oi];var chip2=el('span','chip obs','文本出现 '+short(oc.source_id,14)+' ['+oc.byte_start+','+oc.byte_end+')');chip2.onclick=(function(match){return function(){showSource(sourceOf(match.source_id),match.byte_start,match.byte_end);};})(oc);row.appendChild(chip2);}detail.appendChild(row);}}
function sourceLines(source,hitStart,hitEnd){var lines=source.text.match(/[^\r\n]*(?:\r\n|\r|\n|$)/g)||[];if(lines.length&&lines[lines.length-1]==='')lines.pop();var offset=0,hitLine=-1,container=el('div');for(var i=0;i<lines.length;i++){var line=lines[i],start=offset,end=offset+byteLength(line);offset=end;var row=el('div','line');row.appendChild(el('span','ln',(i+1)+' ['+start+','+end+')'));row.appendChild(el('span','lt',line));container.appendChild(row);if(hitStart!==undefined&&hitStart!==null&&hitStart>=start&&hitStart<=(end||start)){hitLine=i;row.className='line hit';}}if(hitLine<0&&lines.length){container.firstChild.className='line hit';}return container;}
function showSource(s,hitStart,hitEnd){clear(detail);detail.className='';if(!s){detail.appendChild(el('div','empty','该来源未包含在记录导出的来源表中。'));return;}detail.appendChild(el('h3',null,s.kind+' · '+s.source_id));var meta=el('pre',null,JSON.stringify({source_id:s.source_id,kind:s.kind,uri:s.uri,parent_ids:s.parent_ids,labels:s.labels,purposes:s.purposes,recipients:s.recipients,sha256:s.sha256,sha256_state:s.sha256_state,parent_missing:s.parent_missing,observed_in_events:s.observed_in_events,decoding_proof:d.decoding_proofs[s.source_id]||null},null,2));detail.appendChild(meta);for(var pi=0;pi<s.parent_ids.length;pi++){var pid=s.parent_ids[pi];var pb=el('button',null,'回查父来源 '+pid);pb.onclick=(function(id){return function(){showSource(sourceOf(id));};})(pid);detail.appendChild(pb);}detail.appendChild(el('div','small muted','下列行号与字节区间针对当前来源文本的 UTF-8；编码原件位置仅以已验证 decoding_proof 为准。'));detail.appendChild(sourceLines(s,hitStart,hitEnd));if(hitStart!==undefined&&hitStart!==null){detail.appendChild(el('div','small muted','已定位到来源字节 ['+hitStart+','+(hitEnd===undefined||hitEnd===null?hitStart:hitEnd)+') 所在物理行。'));}}
function interesting(row){return row.interesting;}
function drawList(){clear(list);list.className='';var ctx=picker.value,q=query.value.toLowerCase(),rows=[];
if(mode==='chain'){for(var i=0;i<d.events.length;i++){var e=d.events[i];if(!interesting(e))continue;if(ctx&&d.context_of[e.event_id]!==ctx)continue;rows.push({cells:[d.context_of[e.event_id],e.sequence,e.type,e.summary||''],value:e,kind:'event'});}}
if(mode==='calls'){for(var j=0;j<d.calls.length;j++){var c=d.calls[j];if(ctx&&c.context!==ctx)continue;rows.push({cells:[c.context,c.role,c.call_id,c.fields.length+' 个字段'],value:c,kind:'call'});}}
if(mode==='sources'){var sids=Object.keys(d.sources);for(var k=0;k<sids.length;k++){var s=d.sources[sids[k]];if(ctx&&s.held_by_contexts.length&&s.held_by_contexts.indexOf(ctx)<0)continue;rows.push({cells:[s.kind,s.uri,short(s.source_id,18),short(s.text,72)],value:s,kind:'source'});}}
var filtered=[];for(var r=0;r<rows.length;r++){if(!q||JSON.stringify(rows[r].value).toLowerCase().indexOf(q)>=0)filtered.push(rows[r]);}
if(!filtered.length){list.appendChild(el('div','empty','没有匹配的记录。'));return;}
var table=document.createElement('table'),head=document.createElement('tr');var titles=mode==='sources'?['类型','URI','来源 ID','原文']:mode==='calls'?['上下文','角色','调用','字段']:['上下文','序号','类型','摘要'];for(var h=0;h<titles.length;h++)head.appendChild(el('th',null,titles[h]));table.appendChild(head);
for(var f=0;f<filtered.length;f++){var row=filtered[f],tr=document.createElement('tr');tr.className='row';for(var cell=0;cell<row.cells.length;cell++)tr.appendChild(el('td',null,row.cells[cell]));tr.onclick=(function(item){return function(){if(item.kind==='event')showEvent(item.value);else if(item.kind==='call')showCall(item.value);else showSource(item.value);};})(row);table.appendChild(tr);}list.appendChild(table);}
function dagSelect(){var checked=document.getElementById('obs-toggle');return !!(checked&&checked.checked);}
function drawDag(){clear(graphwrap);graphwrap.style.display='block';list.style.display='none';detail.style.display='none';list.className='';var ctx=picker.value;var shown=[];for(var i=0;i<d.events.length;i++){var e=d.events[i];if(ctx&&d.context_of[e.event_id]!==ctx)continue;shown.push(e);}if(shown.length>420)shown=shown.slice(0,420);if(!shown.length){graphwrap.appendChild(el('div','empty','当前筛选没有事件。'));return;}var depth={};for(var s=0;s<d.contexts.length;s++)depth[d.contexts[s].key]=d.contexts[s].depth;var counts={},positions={};for(var n=0;n<shown.length;n++){var ev=shown[n],cx=depth[d.context_of[ev.event_id]]||0,cy=counts[cx]||0;counts[cx]=cy+1;positions[ev.event_id]=[cx*270+14,cy*52+14];}var width=Math.max(620,(Math.max.apply(null,Object.keys(counts).map(function(v){return Number(v);}).concat([0]))+1)*270+40);var height=Math.max(420,Math.max.apply(null,Object.keys(counts).map(function(v){return counts[v];}).concat([0]))*52+60);var svg=document.createElementNS('http://www.w3.org/2000/svg','svg');svg.setAttribute('width',width);svg.setAttribute('height',height);var edges=(d.graph_edges||[]).slice();if(dagSelect()&&d.observation_edges)edges=edges.concat(d.observation_edges);var shownSet={};for(var q=0;q<shown.length;q++)shownSet[shown[q].event_id]=true;for(var ei=0;ei<edges.length;ei++){var edge=edges[ei],a=positions[edge['from']],b=positions[edge['to']];if(!a||!b)continue;var line=document.createElementNS('http://www.w3.org/2000/svg','line');if(a[0]===b[0]){line.setAttribute('x1',a[0]+123);line.setAttribute('y1',a[1]+44);line.setAttribute('x2',b[0]+123);line.setAttribute('y2',b[1]);}else{line.setAttribute('x1',a[0]+246);line.setAttribute('y1',a[1]+22);line.setAttribute('x2',b[0]);line.setAttribute('y2',b[1]+22);}if(edge.native===false||edge.kind==='verified_sdk_call_binding')line.setAttribute('class','obs');svg.appendChild(line);}for(var m=0;m<shown.length;m++){var event=shown[m],pos=positions[event.event_id],g=document.createElementNS('http://www.w3.org/2000/svg','g');var rect=document.createElementNS('http://www.w3.org/2000/svg','rect');rect.setAttribute('x',pos[0]);rect.setAttribute('y',pos[1]);rect.setAttribute('width',246);rect.setAttribute('height',44);rect.setAttribute('rx',7);g.appendChild(rect);var t1=document.createElementNS('http://www.w3.org/2000/svg','text');t1.setAttribute('x',pos[0]+8);t1.setAttribute('y',pos[1]+17);t1.textContent=short(event.context+' · '+event.type,34);g.appendChild(t1);var t2=document.createElementNS('http://www.w3.org/2000/svg','text');t2.setAttribute('x',pos[0]+8);t2.setAttribute('y',pos[1]+34);t2.textContent=short(event.summary||event.agent_id,34);g.appendChild(t2);g.onclick=(function(item){return function(){showEvent(item);};})(event);svg.appendChild(g);}graphwrap.appendChild(svg);var legend=el('p','small muted','实线：原生事件父边与已核验子轨迹端点；虚线橙色：额外观察边（SDK 调用绑定），不改写原生事件。'+(shown.length<d.events.length?' 当前只显示前 '+shown.length+' 个事件。':''));graphwrap.appendChild(legend);}
function drawTimeline(){clear(graphwrap);graphwrap.style.display='block';list.style.display='none';detail.style.display='none';var ctx=picker.value;var order=d.timeline_order||[];var table=document.createElement('table'),head=document.createElement('tr');for(var h=0;h<5;h++)head.appendChild(el('th',null,['顺序','上下文','序号','类型','摘要'][h]));table.appendChild(head);var count=0;for(var i=0;i<order.length;i++){var e=eventById[order[i]];if(!e)continue;if(ctx&&d.context_of[e.event_id]!==ctx)continue;count++;var tr=document.createElement('tr');tr.className='row';var cells=[count,e.context,e.sequence,e.type,e.summary||''];for(var c=0;c<cells.length;c++)tr.appendChild(el('td',null,cells[c]));tr.onclick=(function(item){return function(){showEvent(item);};})(e);table.appendChild(tr);}if(!count){graphwrap.appendChild(el('div','empty','当前筛选没有事件。'));return;}graphwrap.appendChild(el('p','small muted','跨轨迹先后以父轨迹的 subagent_start/subagent_return 边界展开；不同轨迹的 sequence 不能相互比较。'));graphwrap.appendChild(table);}
function draw(){graphwrap.style.display='none';list.style.display='';detail.style.display='';if(mode==='dag'){drawDag();return;}if(mode==='time'){drawTimeline();return;}clear(detail);detail.className='empty';detail.textContent='点击一行查看事件、来源原文或实际模型输入。';drawList();}
var buttons=document.querySelectorAll('button[data-mode]');for(var bi=0;bi<buttons.length;bi++){buttons[bi].onclick=(function(button){return function(){mode=button.getAttribute('data-mode');for(var x=0;x<buttons.length;x++)buttons[x].className=buttons[x]===button?'active':'';draw();};})(buttons[bi]);}
picker.onchange=draw;query.oninput=draw;
if(window.URLSearchParams){var params=new URLSearchParams(window.location.search);var wanted=params.get('mode');if(wanted&&['chain','calls','sources','dag','time'].indexOf(wanted)>=0){mode=wanted;for(var mb=0;mb<buttons.length;mb++)buttons[mb].className=buttons[mb].getAttribute('data-mode')===mode?'active':'';}var wantedContext=params.get('context');if(wantedContext){picker.value=wantedContext;}if(params.get('obs')==='1'){document.getElementById('obs-toggle').checked=true;}}
if(mode==='chain'&&d.ask_pending&&d.ask_pending.length){var ask=el('div','gap');ask.appendChild(el('strong',null,'ASK 人审挂起：'));ask.appendChild(el('span',null,d.ask_pending.map(function(row){return row.request_id+' / '+row.tool+' / '+row.label;}).join('；')));document.getElementById('gaps').appendChild(ask);}
draw();
if(window.URLSearchParams){var deep=new URLSearchParams(window.location.search);var deepSource=deep.get('source');if(deepSource&&sourceOf(deepSource)){var startText=deep.get('byte'),startByte=startText===null?undefined:Number(startText);var endText=deep.get('byte_end'),endByte=endText===null?undefined:Number(endText);showSource(sourceOf(deepSource),isNaN(startByte)?undefined:startByte,isNaN(endByte)?undefined:endByte);}var deepCall=deep.get('call');if(deepCall){for(var dc=0;dc<d.calls.length;dc++){if(d.calls[dc].call_id===deepCall){showCall(d.calls[dc]);break;}}}}
})();
</script>
</body></html>'''
