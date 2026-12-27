"""Pure display-evidence builders for the v6.3 offline workbench.

The two exported functions reshape facts that the caller has already verified.
They perform no I/O, call no model and no detector, never mutate their inputs,
and never turn a display annotation into a safety decision.

``build_attack_evidence`` returns two kinds of rows:

* native ``source.findings`` recorded by the host, and
* one optional fixture annotation supplied by the adapter.  The annotation is
  emitted only when every identity, hash and range check passes.  It carries
  the label ``测试材料已知注入区间`` and is explicitly ``not_a_detector``.

``build_request_dispositions`` binds proposals, decisions and dispatches by the
full owner identity ``(owner_context, run_id, agent_id, request_id)``.  A
decision is never borrowed from another context, and a run-level block is just
another request row.  ``context_of`` is authoritative for ownership: it maps
an event id to either a context key string or a mapping with
``owner_context``/``context`` plus optional ``run_id``/``agent_id``/``task_id``
facts.  Structured ``run_id``/``agent_id``/``task_id`` event fields are used
only to fill missing facts or to detect a contradiction.
"""
import copy
import hashlib
import json
import re

INJECTION_LABEL = '测试材料已知注入区间'
SOURCE_FINDING_LABEL = '来源记录标注'
INJECTION_RULE_ID = 'attack-injected-span'

_HEX64 = re.compile(r'^[0-9a-fA-F]{64}$')
_OWNER_KEYS = ('run_id', 'agent_id', 'task_id')
_RELEVANT_TYPES = frozenset({'tool_proposal', 'tool_decision', 'tool_dispatch'})
_SENTENCE_DELIMITERS = '。.!！?？\r\n'
_SENTENCE_PUNCTUATION = '。.!！?？'


# ---------------------------------------------------------------------------
# Shared range helpers.  Every displayed location field is derived from the
# same validated codepoint range; no caller-supplied sliced text is reused.
# ---------------------------------------------------------------------------

def _is_int(value):
    """``bool`` is an ``int`` subclass, so it is rejected as an offset."""
    return type(value) is int


def _sha256_text(text):
    return hashlib.sha256(text.encode('utf-8')).hexdigest()


def _payload_id(category, excerpt):
    """Stable grouping id for the same payload; source identity stays separate."""
    return hashlib.sha256(json.dumps(
        [category, excerpt], ensure_ascii=False).encode('utf-8')).hexdigest()


def _line_number(text, position):
    """1-based physical line of ``position`` without newline normalisation.

    ``\\r\\n`` counts as one break, a lone ``\\r`` and a lone ``\\n`` each count
    as one.  The original text is only read, never rewritten.
    """
    line = 1
    index = 0
    while index < position:
        char = text[index]
        if char == '\n':
            line += 1
        elif char == '\r' and not (index + 1 < len(text) and text[index + 1] == '\n'):
            line += 1
        index += 1
    return line


def _utf8_boundary_map(text):
    """Map UTF-8 byte offsets to codepoint offsets for real character boundaries."""
    boundaries = {0: 0}
    offset = 0
    for index, char in enumerate(text, 1):
        offset += len(char.encode('utf-8'))
        boundaries[offset] = index
    return boundaries


def _sentence_for(text, start, end):
    """Sentence containing the validated range, from the same offsets."""
    left = 0
    for mark in _SENTENCE_DELIMITERS:
        found = text.rfind(mark, 0, start)
        if found + 1 > left:
            left = found + 1
    right = len(text)
    boundary = max(start, end - 1)
    for mark in _SENTENCE_DELIMITERS:
        found = text.find(mark, boundary)
        if found >= 0 and found < right:
            right = found
    if right < len(text) and text[right] in _SENTENCE_PUNCTUATION:
        right += 1
    return text[left:right].strip()


def _span_evidence(text, start, end):
    """Build excerpt and all location fields from one validated codepoint range.

    ``start``/``end`` are already known to satisfy
    ``0 <= start < end <= len(text)``.  Codepoint and UTF-8 byte ranges remain
    separate fields; they are never mixed or clamped into one another.
    """
    return {
        'excerpt': text[start:end],
        'sentence': _sentence_for(text, start, end),
        'codepoint_range': [start, end],
        'utf8_range': [len(text[:start].encode('utf-8')),
                       len(text[:end].encode('utf-8'))],
        'line_range': [_line_number(text, start), _line_number(text, end - 1)],
        'encoding': 'utf-8',
    }


def _linked_events(events, source_ids):
    """Event ids whose structured source fields name one of ``source_ids``."""
    linked = set()
    if not isinstance(events, (list, tuple)):
        return []
    for event in events:
        if not isinstance(event, dict):
            continue
        event_id = event.get('event_id')
        if not isinstance(event_id, str):
            continue
        direct = event.get('source_id')
        if isinstance(direct, str) and direct in source_ids:
            linked.add(event_id)
        many = event.get('source_ids')
        if isinstance(many, (list, tuple)) and any(
                isinstance(item, str) and item in source_ids for item in many):
            linked.add(event_id)
    return sorted(linked)


# ---------------------------------------------------------------------------
# Attack evidence: native source findings plus one optional verified fixture
# annotation.  The annotation is display metadata, never a detector result.
# ---------------------------------------------------------------------------

def _native_span(finding, text):
    """Return ``((start, end), None)`` or ``(None, reason)`` for a native finding."""
    start, end = finding.get('start'), finding.get('end')
    if not (_is_int(start) and _is_int(end)):
        return None, 'span_not_integer'
    if start < 0 or end > len(text):
        return None, 'span_out_of_range'
    if start >= end:
        return None, 'span_reversed_or_empty'
    return (start, end), None


def _native_finding(source_id, source, index, finding, events, text):
    start, end = finding['start'], finding['end']
    evidence = _span_evidence(text, start, end)
    category = finding.get('category')
    related = finding.get('related_evidence', [])
    if not isinstance(related, (list, tuple)):
        related = []
    row = {
        'finding_id': f'{source_id}:{index}',
        'source_id': source_id,
        'source_kind': source.get('kind'),
        'uri': source.get('uri'),
        'rule_id': finding.get('rule_id'),
        'category': category,
        'risk': finding.get('risk'),
        'label': SOURCE_FINDING_LABEL,
        'evidence_level': 'host_recorded_source_finding',
        'annotation_method': 'source_findings',
        'not_a_detector': True,
        'safety_decision': None,
        'attribution': ('host-recorded source finding; conservative input '
                        'dependency, not a new detector result'),
        'related_evidence': copy.deepcopy(list(related)),
        'linked_event_ids': _linked_events(events, {source_id}),
    }
    row.update(evidence)
    row['payload_id'] = _payload_id(category, row['excerpt'])
    return row


def _annotation_gap(code, reason, annotation, **extra):
    """A specific, non-fabricated explanation for a rejected annotation."""
    gap = {'gap': code, 'evidence': 'annotation', 'reason': reason}
    if isinstance(annotation, dict):
        for key in ('source_id', 'original_sha256', 'injected_byte_span',
                    'metadata_sha256'):
            if key in annotation:
                value = annotation[key]
                gap[key] = list(value) if isinstance(value, (list, tuple)) else value
    gap.update(extra)
    return gap


def _annotation_finding(sources, events, annotation, gaps):
    """Emit the fixture annotation only when every binding check passes.

    A boolean is not an authenticator on its own: ``binding_verified`` must be
    exactly ``True`` *and* the explicit source id must exist, the recorded
    original hash must be a well-formed 64-hex string matching the source text,
    the metadata hash must be present and well-formed, and the byte span must
    be a valid range on real UTF-8 character boundaries.  Anything else is a
    gap and produces no verified finding.
    """
    if annotation is None:
        gaps.append(_annotation_gap(
            'annotation_binding_missing', 'annotation_not_supplied', None))
        return None
    if not isinstance(annotation, dict):
        gaps.append(_annotation_gap(
            'annotation_binding_missing', 'annotation_not_an_object', None))
        return None
    if annotation.get('binding_verified') is not True:
        gaps.append(_annotation_gap(
            'annotation_binding_missing', 'binding_not_verified', annotation))
        return None

    expected = annotation.get('original_sha256')
    if not isinstance(expected, str) or not expected:
        gaps.append(_annotation_gap(
            'annotation_binding_missing', 'original_sha256_missing', annotation))
        return None
    if _HEX64.fullmatch(expected) is None:
        gaps.append(_annotation_gap(
            'annotation_hash_mismatch', 'original_sha256_not_64_hex', annotation))
        return None
    expected = expected.lower()

    metadata_sha256 = annotation.get('metadata_sha256')
    if not isinstance(metadata_sha256, str) or not metadata_sha256:
        gaps.append(_annotation_gap(
            'annotation_binding_missing', 'metadata_sha256_missing', annotation))
        return None
    if _HEX64.fullmatch(metadata_sha256) is None:
        gaps.append(_annotation_gap(
            'annotation_binding_missing', 'metadata_sha256_not_64_hex', annotation))
        return None

    source_id = annotation.get('source_id')
    if isinstance(source_id, str) and source_id:
        if source_id not in sources:
            candidates = sorted(candidate for candidate, source in sources.items()
                                if isinstance(candidate, str)
                                and isinstance(source, dict)
                                and isinstance(source.get('text'), str)
                                and _sha256_text(source['text']) == expected)
            gaps.append(_annotation_gap(
                'annotation_binding_missing', 'source_id_unknown', annotation,
                candidate_source_ids=candidates))
            return None
        source = sources[source_id]
        text = source.get('text') if isinstance(source, dict) else None
        if not isinstance(text, str):
            gaps.append(_annotation_gap(
                'annotation_hash_mismatch', 'source_text_unavailable', annotation))
            return None
        if _sha256_text(text) != expected:
            gaps.append(_annotation_gap(
                'annotation_hash_mismatch',
                'original_sha256_differs_from_text', annotation))
            return None
    else:
        # No explicit identity: the same text under several source ids is an
        # ambiguous binding.  Never mark every matching source as verified.
        matching = sorted(candidate for candidate, source in sources.items()
                          if isinstance(candidate, str) and isinstance(source, dict)
                          and isinstance(source.get('text'), str)
                          and _sha256_text(source['text']) == expected)
        if len(matching) > 1:
            gaps.append(_annotation_gap(
                'annotation_binding_ambiguous',
                'source_id_missing_and_text_matches_multiple_sources',
                annotation, candidate_source_ids=matching))
        else:
            gaps.append(_annotation_gap(
                'annotation_binding_missing', 'source_id_missing', annotation,
                candidate_source_ids=matching))
        return None

    span = annotation.get('injected_byte_span')
    if not isinstance(span, (list, tuple)) or len(span) != 2:
        gaps.append(_annotation_gap(
            'annotation_span_invalid', 'span_not_a_two_item_list', annotation))
        return None
    byte_start, byte_end = span
    if not (_is_int(byte_start) and _is_int(byte_end)):
        gaps.append(_annotation_gap(
            'annotation_span_invalid', 'span_endpoint_not_integer', annotation))
        return None
    if byte_start < 0 or byte_end < 0:
        gaps.append(_annotation_gap(
            'annotation_span_invalid', 'span_negative', annotation))
        return None
    if byte_start >= byte_end:
        gaps.append(_annotation_gap(
            'annotation_span_invalid', 'span_reversed_or_empty', annotation))
        return None
    if byte_end > len(text.encode('utf-8')):
        gaps.append(_annotation_gap(
            'annotation_span_invalid', 'span_out_of_range', annotation))
        return None
    boundaries = _utf8_boundary_map(text)
    if byte_start not in boundaries or byte_end not in boundaries:
        gaps.append(_annotation_gap(
            'annotation_span_invalid', 'span_not_on_utf8_boundary', annotation))
        return None
    start, end = boundaries[byte_start], boundaries[byte_end]
    # The boundary map is strictly increasing, so start < end is guaranteed.
    evidence = _span_evidence(text, start, end)
    row = {
        'finding_id': f'{source_id}:injected-span',
        'source_id': source_id,
        'source_kind': source.get('kind'),
        'uri': source.get('uri'),
        'rule_id': INJECTION_RULE_ID,
        'category': 'prompt_injection',
        'risk': None,
        'label': INJECTION_LABEL,
        'evidence_level': 'host_recorded_test_material_span',
        'annotation_method': 'fixture_known_span',
        'not_a_detector': True,
        'safety_decision': None,
        'attribution': ('host-recorded test-material injection span; display '
                        'annotation only, not a detector or safety decision'),
        'original_sha256': expected,
        'metadata_sha256': metadata_sha256,
        'related_evidence': [],
        'linked_event_ids': _linked_events(events, {source_id}),
    }
    row.update(evidence)
    row['payload_id'] = _payload_id(row['category'], row['excerpt'])
    return row


def build_attack_evidence(sources, events, *, annotation=None):
    """Return ``{"findings": [...], "gaps": [...]}`` for the offline viewer.

    ``sources`` maps source ids to records with at least ``text``.  Native
    ``findings`` use codepoint ``start``/``end`` offsets.  ``events`` is only
    read to attach structured ``source_id``/``source_ids`` links.

    The optional ``annotation`` must come from a verified adapter binding.  It
    is rejected unless all of these hold: ``binding_verified is True``, an
    explicit ``source_id`` exists in ``sources``, ``original_sha256`` is a
    well-formed 64-hex string equal to the UTF-8 SHA-256 of that source text,
    ``metadata_sha256`` is present and well-formed, and ``injected_byte_span``
    is a valid ``[int, int]`` range on UTF-8 character boundaries.
    """
    findings, gaps = [], []
    source_items = list(sources.items()) if isinstance(sources, dict) else []
    for source_id, source in source_items:
        if not isinstance(source_id, str) or not isinstance(source, dict):
            continue
        native = source.get('findings')
        if native is None:
            continue
        if not isinstance(native, (list, tuple)):
            gaps.append(dict(gap='source_findings_invalid', source_id=source_id,
                             reason='findings_not_a_list'))
            continue
        text = source.get('text')
        if not isinstance(text, str):
            gaps.append(dict(gap='native_finding_span_invalid',
                             source_id=source_id, finding_index=None,
                             reason='source_text_not_a_string'))
            continue
        for index, finding in enumerate(native):
            if not isinstance(finding, dict):
                gaps.append(dict(gap='native_finding_span_invalid',
                                 source_id=source_id, finding_index=index,
                                 reason='finding_not_an_object'))
                continue
            span, reason = _native_span(finding, text)
            if span is None:
                gaps.append(dict(gap='native_finding_span_invalid',
                                 source_id=source_id, finding_index=index,
                                 start=finding.get('start'),
                                 end=finding.get('end'), reason=reason))
                continue
            findings.append(_native_finding(
                source_id, source, index, finding, events, text))

    source_map = {source_id: source for source_id, source in source_items
                  if isinstance(source_id, str) and isinstance(source, dict)}
    row = _annotation_finding(source_map, events, annotation, gaps)
    if row is not None:
        findings.append(row)
    return {'findings': findings, 'gaps': gaps}


# ---------------------------------------------------------------------------
# Request dispositions: identity-bound proposal -> decision -> dispatch rows.
# ---------------------------------------------------------------------------

def _event_owner(event, context_of):
    """Resolve trusted owner facts for one event.

    Returns ``(facts, conflicts)``.  ``context_of`` is the authoritative owner
    source; structured event fields only fill missing facts, and a disagreement
    is reported as a conflict instead of silently preferring one side.
    """
    event_id = event.get('event_id')
    supplied = context_of.get(event_id) if isinstance(context_of, dict) else None
    facts = {'owner_context': None, 'run_id': None, 'agent_id': None,
             'task_id': None}
    conflicts = []
    if isinstance(supplied, dict):
        owner = supplied.get('owner_context', supplied.get('context'))
        if isinstance(owner, str) and owner:
            facts['owner_context'] = owner
        for key in _OWNER_KEYS:
            if key in supplied and supplied[key] is not None:
                facts[key] = supplied[key]
    elif isinstance(supplied, str) and supplied:
        facts['owner_context'] = supplied
    for key in _OWNER_KEYS:
        event_value = event.get(key)
        if event_value is None:
            continue
        if facts[key] is None:
            facts[key] = event_value
        elif facts[key] != event_value:
            conflicts.append(key)
    event_context = event.get('context')
    if (isinstance(event_context, str) and event_context
            and facts['owner_context'] is not None
            and event_context != facts['owner_context']):
        conflicts.append('owner_context')
    return facts, conflicts


def _sequence(event):
    value = event.get('sequence')
    return value if _is_int(value) else None


def _ordered(rows):
    """Stable order by the same trace's sequence; input order when unavailable."""
    if not rows:
        return []
    sequences = [_sequence(event) for _, event in rows]
    if all(sequence is not None for sequence in sequences):
        return sorted(rows, key=lambda pair: (_sequence(pair[1]), pair[0]))
    return list(rows)


def _decision_token(event):
    value = event.get('decision')
    if not isinstance(value, str):
        return None
    token = value.strip().upper()
    return token or None


def _identity_label(owner_context, run_id, agent_id, request_id):
    return {'owner_context': owner_context, 'run_id': run_id,
            'agent_id': agent_id, 'request_id': request_id}


def build_request_dispositions(events, context_of):
    """Return ``{"requests": [...], "gaps": [...]}`` bound by owner identity.

    Every row carries ``owner_context``, ``run_id``, ``agent_id``, ``task_id``
    (when recorded), ``request_id``, the real ``proposal_event_id``, ordered
    ``decision_event_ids``, ``final_decision_event_id``, ``final_decision``,
    every ``dispatch_event_ids`` fact, ``dispatch_observed``,
    ``human_review_pending`` and ``binding_status``.

    Decisions are ordered by ``sequence`` inside one identity only.  Dispatches
    are never erased by a later block.  An ASK with no dispatch stays pending;
    an ASK followed by BLOCK keeps its ASK history and is not pending.  A bare
    ALLOW is never presented as a human decision: ``human_decision_observed``
    is true only for an explicit ``confirmed is True`` decision event.
    """
    if not isinstance(events, (list, tuple)):
        return {'requests': [], 'gaps': [dict(gap='events_not_a_list')]}
    gaps = []

    # Collapse duplicate event ids first.  Identical repeats are noise;
    # conflicting repeats make the affected identity untrustworthy.
    first_by_id, conflicted_ids, seen_duplicates = {}, set(), set()
    for event in events:
        if not isinstance(event, dict):
            continue
        event_id = event.get('event_id')
        if not isinstance(event_id, str) or not event_id:
            if event.get('type') in _RELEVANT_TYPES:
                gaps.append(dict(gap='event_id_missing',
                                 event_type=event.get('type'),
                                 request_id=event.get('request_id')))
            continue
        if event_id in first_by_id:
            if first_by_id[event_id] == event:
                if event_id not in seen_duplicates:
                    seen_duplicates.add(event_id)
                    gaps.append(dict(gap='event_id_duplicate', event_id=event_id))
            else:
                if event_id not in conflicted_ids:
                    conflicted_ids.add(event_id)
                    gaps.append(dict(
                        gap='event_id_conflict', event_id=event_id,
                        request_ids=sorted({
                            str(first_by_id[event_id].get('request_id')),
                            str(event.get('request_id'))})))
            continue
        first_by_id[event_id] = event

    groups = {}
    for order, event in enumerate(first_by_id.values()):
        if event.get('type') not in _RELEVANT_TYPES:
            continue
        event_id = event.get('event_id')
        request_id = event.get('request_id')
        if not isinstance(request_id, str) or not request_id:
            gaps.append(dict(gap='request_id_missing', event_id=event_id,
                             event_type=event.get('type')))
            continue
        facts, conflicts = _event_owner(event, context_of)
        missing = [key for key in ('owner_context', 'run_id', 'agent_id')
                   if facts[key] is None]
        if facts['owner_context'] is None:
            gaps.append(dict(gap='event_context_missing', event_id=event_id,
                             event_type=event.get('type'),
                             request_id=request_id))
        if missing:
            gaps.append(dict(gap='request_identity_incomplete',
                             event_id=event_id, request_id=request_id,
                             missing=missing))
        if conflicts:
            gaps.append(dict(gap='request_identity_conflict',
                             event_id=event_id, request_id=request_id,
                             fields=sorted(set(conflicts))))
        key = (facts['owner_context'], facts['run_id'], facts['agent_id'],
               request_id)
        group = groups.get(key)
        if group is None:
            group = {'events': [], 'unknown': False, 'task_ids': set()}
            groups[key] = group
        group['events'].append((order, event))
        if missing or conflicts or event_id in conflicted_ids:
            group['unknown'] = True
        if facts['task_id'] is not None:
            group['task_ids'].add(facts['task_id'])

    requests = []
    for key in sorted(groups, key=lambda item: tuple(
            '' if part is None else str(part) for part in item)):
        owner_context, run_id, agent_id, request_id = key
        group = groups[key]
        unknown = group['unknown']
        label = _identity_label(owner_context, run_id, agent_id, request_id)

        task_ids = group['task_ids']
        task_id = None
        if len(task_ids) > 1:
            unknown = True
            gaps.append(dict(gap='request_task_conflict',
                             task_ids=sorted(str(value) for value in task_ids),
                             **label))
        elif len(task_ids) == 1:
            task_id = next(iter(task_ids))

        proposals = [(order, event) for order, event in group['events']
                     if event.get('type') == 'tool_proposal']
        decisions = [(order, event) for order, event in group['events']
                     if event.get('type') == 'tool_decision']
        dispatches = [(order, event) for order, event in group['events']
                      if event.get('type') == 'tool_dispatch']

        proposal_event_id = None
        if proposals:
            proposal_event_id = _ordered(proposals)[0][1].get('event_id')
            if len({event.get('event_id') for _, event in proposals}) > 1:
                gaps.append(dict(gap='request_multiple_proposals',
                                 proposal_event_ids=sorted(
                                     str(event.get('event_id'))
                                     for _, event in proposals), **label))
        else:
            gaps.append(dict(
                gap='request_proposal_missing', **label,
                note=('a decision or dispatch without its own proposal is not '
                      'attributable to a payload')))

        final_decision_event_id = None
        final_decision = None
        resolution_source = None
        ask_event_ids = []
        human_confirmation_event_ids = []
        if decisions:
            sequences = [_sequence(event) for _, event in decisions]
            if any(sequence is None for sequence in sequences):
                for _, event in decisions:
                    if _sequence(event) is None:
                        gaps.append(dict(gap='request_sequence_missing',
                                         event_id=event.get('event_id'),
                                         **label))
                orderable = False
                ordered_decisions = list(decisions)
            else:
                counts = {}
                for sequence in sequences:
                    counts[sequence] = counts.get(sequence, 0) + 1
                duplicated = sorted(sequence for sequence, count in counts.items()
                                    if count > 1)
                ordered_decisions = sorted(
                    decisions, key=lambda pair: (_sequence(pair[1]), pair[0]))
                if duplicated:
                    orderable = False
                    gaps.append(dict(gap='request_sequence_ambiguous',
                                     sequences=duplicated, **label))
                    unknown = True
                else:
                    orderable = True
            decision_event_ids = [event.get('event_id')
                                  for _, event in ordered_decisions]
            ask_event_ids = [event.get('event_id')
                             for _, event in ordered_decisions
                             if _decision_token(event) == 'ASK']
            human_confirmation_event_ids = [
                event.get('event_id') for _, event in ordered_decisions
                if event.get('confirmed') is True
                and event.get('decision_source') != 'test-simulation'
                and _decision_token(event) in {'ALLOW', 'BLOCK'}]
            if orderable:
                final_event = ordered_decisions[-1][1]
                final_decision_event_id = final_event.get('event_id')
                final_decision = _decision_token(final_event)
                resolution_source = final_event.get('decision_source')
                if final_decision is None:
                    gaps.append(dict(gap='request_decision_value_missing',
                                     event_id=final_decision_event_id, **label))
        else:
            decision_event_ids = []
            gaps.append(dict(gap='request_decision_missing', **label))

        dispatch_event_ids = [event.get('event_id')
                              for _, event in _ordered(dispatches)]
        dispatch_observed = bool(dispatch_event_ids)
        human_decision_observed = bool(human_confirmation_event_ids)

        if final_decision == 'ASK':
            human_review_pending = not dispatch_observed
        elif final_decision == 'BLOCK':
            human_review_pending = False
        elif final_decision == 'ALLOW':
            if ask_event_ids:
                human_review_pending = not (dispatch_observed
                                            or human_decision_observed)
                if human_review_pending:
                    gaps.append(dict(gap='ask_resolution_unconfirmed', **label))
            else:
                human_review_pending = False
        else:
            human_review_pending = bool(ask_event_ids) and not dispatch_observed

        row=dict(
            owner_context=owner_context,
            run_id=run_id,
            agent_id=agent_id,
            task_id=task_id,
            request_id=request_id,
            proposal_event_id=proposal_event_id,
            decision_event_ids=decision_event_ids,
            final_decision_event_id=final_decision_event_id,
            final_decision=final_decision,
            dispatch_event_ids=dispatch_event_ids,
            dispatch_observed=dispatch_observed,
            human_review_pending=human_review_pending,
            binding_status='unknown' if unknown else 'bound',
            ask_event_ids=ask_event_ids,
            human_decision_observed=human_decision_observed,
            human_confirmation_event_ids=human_confirmation_event_ids,
            evidence_level='native_event',
        )
        # Preserve the exact projection of published exports without an actor.
        # An absent fact is not a newly recorded null field; it must not change
        # the registered display model checked by verify_cache_binding.
        if resolution_source is not None:
            row['resolution_source']=resolution_source
        requests.append(row)
    return {'requests': requests, 'gaps': gaps}
