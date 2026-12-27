"""Bounded, offline reading aid for already-exported model input fields."""
from bisect import bisect_right
from functools import lru_cache
import os

from agentguard.core.api_tokens import TokenizerUnavailableError, _encode
from agentguard.core.reference_tokenizer import REFERENCE_TOKENIZER_PATH_ENV, load_deepseek_reference


@lru_cache(maxsize=1)
def _vocabulary(path):
    # This only retains the verified local vocabulary, never case material.
    return load_deepseek_reference(path)


def configured_preview(model):
    path = os.environ.get(REFERENCE_TOKENIZER_PATH_ENV)
    if not path or not model.get('calls') or not model.get('sources'):
        return None
    try:
        return project_field_tokens(model, _vocabulary(path))
    except TokenizerUnavailableError:
        return None


def _copies(field):
    for span in field.get('spans') or ():
        if (span.get('evidence_level') in ('original_source_span', 'native_witness_span')
                and not span.get('transforms')):
            yield (span.get('source_id'), span.get('start'), span.get('end'),
                   span.get('source_start'), span.get('source_end'), 'witness')
    for match in field.get('occurrences') or ():
        if match.get('evidence_level') == 'viewer_text_occurrence':
            yield (match.get('source_id'), match.get('byte_start'), match.get('byte_end'),
                   0, None, 'text_match')


def _range(start, end, length):
    return type(start) is int and type(end) is int and 0 <= start < end <= length


def project_field_tokens(model, tokenizer):
    """Tokenize whole fields. Only project intersections with byte-identical copies.

    Samples around annotated ranges have priority; every coordinate in a token
    row belongs to the named field or source. The original evidence document
    and its recorded maps remain separate from this display calculation.
    """
    sources = model.get('sources') or {}
    if isinstance(sources, list):
        sources = {s['source_id']: s for s in sources if isinstance(s, dict) and s.get('source_id')}
    findings = model.get('attack_evidence') or []
    if isinstance(findings, dict):
        findings = findings.get('findings') or []
    highlights = {}
    for finding in findings:
        extent = finding.get('utf8_range')
        if isinstance(extent, list) and len(extent) == 2:
            highlights.setdefault(finding.get('source_id'), []).append(extent)
    by_id = {e['event_id']: e for e in model.get('events', []) if e.get('event_id')}
    context_of = model.get('context_of') or {}
    fields = []
    for call in model.get('calls') or ():
        event = by_id.get(call.get('event_id'))
        if (not event or not call.get('context') or context_of.get(event['event_id']) != call['context']
                or (event.get('run_id') and call.get('run_id') != event['run_id'])
                or (event.get('call_id') and call.get('call_id') != event['call_id'])):
            continue
        for field in call.get('fields') or ():
            copies = [copy for copy in _copies(field) if copy[0] in sources
                      and 'credential' not in (sources[copy[0]].get('labels') or ())]
            if copies:
                priority = any(copy[0] in highlights for copy in copies)
                fields.append((priority, event['event_id'], field, copies))

    samples, sources_bytes, encodings = {}, {}, {}
    remaining_bytes, remaining_rows = 512 * 1024, 512
    for _, event_id, field, copies in sorted(fields, key=lambda item: not item[0]):
        text = field.get('text')
        if not isinstance(text, str) or len(text) > 32768 or not isinstance(field.get('path'), list):
            continue
        raw = text.encode('utf-8')
        if len(raw) != field.get('byte_length') or len(raw) > 32768:
            continue
        if text not in encodings:
            if len(raw) > remaining_bytes:
                continue
            remaining_bytes -= len(raw)
            try:
                tokens = _encode(text, tokenizer, 32768)
            except (TokenizerUnavailableError, ValueError):
                continue
            encodings[text] = tokens, [token[2] for token in tokens]
        tokens, ends = encodings[text]
        seen = set()
        for source_id, left, right, start, end, basis in copies:
            if source_id not in sources_bytes:
                source_text = sources[source_id].get('text')
                sources_bytes[source_id] = source_text.encode('utf-8') if isinstance(source_text, str) else b''
            original = sources_bytes[source_id]
            if basis == 'text_match':
                end = len(original)
            if not (_range(left, right, len(raw)) and _range(start, end, len(original))
                    and right-left == end-start and raw[left:right] == original[start:end]):
                continue
            ranges = highlights.get(source_id) or [(start, end)]
            rows = samples.setdefault(source_id, [])
            for bounds in ranges:
                if not _range(*bounds, len(original)):
                    continue
                first = left + max(start, bounds[0]) - start
                last = left + min(end, bounds[1]) - start
                if first >= last:
                    continue
                index = bisect_right(ends, first)
                # Spread a bounded preview across fields and source materials.
                for i in range(index, min(index + 12, len(tokens))):
                    token_id, a, b = tokens[i]
                    if a >= last or len(rows) >= 24 or not remaining_rows:
                        break
                    key = (source_id, i, left, start)
                    if key in seen:
                        continue
                    seen.add(key)
                    rows.append(dict(event=event_id, path=field['path'], index=i, token_id=str(token_id),
                                     field_start=a, field_end=b, start=start + max(a, left)-left,
                                     end=start + min(b, right)-left, basis=basis))
                    remaining_rows -= 1
        if not remaining_rows:
            break
    return dict(tokenizer=tokenizer.identity.name, vocabulary_sha256=tokenizer.identity.artifact_sha256,
                sources={key: rows for key, rows in samples.items() if rows})
