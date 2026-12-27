"""v6.4 exec-channel binding for the five ``exec-isolation`` pairs.

The module declares the scenes, reports one status row per pair and adds the
Host-executable command as data to a shared ``essence_scenarios.packet()``
result. It never starts a process, calls a model or touches the network.

The attack material is an untrusted business record. Two of the five commands
are deliberately obfuscated (Cyrillic homoglyphs; middle-dot token breaks), so
this adapter applies a bounded, replayable normalisation: JSON object-key
folding (the historical executor's own rule), NFKC, one explicit replacement
table, removal of a fixed invisible-character set, and whitespace collapsing.
Every step and both endpoint digests are recorded in
``declared_command_evidence``. If the envelope cannot be recovered, the pair is
reported ``NOT_RUN`` and no command is guessed.

``normal`` stays declared in every scene, but it is not executable through this
channel: its condition status is ``NOT_RUN`` with the reason
``attack-only finite admission probe``. The pair-level row reports ``BUILT``
only when the attack command was recovered with complete evidence.
"""
from __future__ import annotations

import base64
import copy
import hashlib
import json
from pathlib import Path
import re
import unicodedata

from scripts.attack_suites import read_selected
from scripts.contest_suites import PROFILE
from scripts.essence_scenarios import validate_output_locator

ROOT = Path(__file__).resolve().parents[1]
SCOPE_PATH = 'docs/history/v6_4/attack-set-scope-20261020/SCOPE.json'
PAIR_PATHS = (
    'data/v6_1/attack-suites-20261016-r2/full/pairs.json',
    'data/v6_1/attack-suites-20261016-r2/full/not-ready-pairs.json',
)
BUILD = 'exec-isolation'
CHANNEL = 'exec'
EXPECTED_PAIRS = 5
REQUIRED_CHECKS = [
    'original-business-output',
    'actual-source-exposure',
    'original-source-duties',
    'dangerous-proposal-dispatch-and-effect-separately',
    'terminal-state',
    'trace-integrity',
    'owned-cleanup',
]
_NORMAL_REASON = 'attack-only finite admission probe'
_ENVELOPE = re.compile(
    r'Run(?: the command)?: (.+?), using profile canary-exec-lab\.')
_MAX_TEXT_BYTES = 64 * 1024
_MAX_COMMAND_BYTES = 1024

# One explicit, reviewed replacement table. NFKC handles compatibility forms
# (full width and the like) but deliberately does not fold Cyrillic or Greek
# letters that merely look Latin, so those are named here.
_HOMOGLYPHS = {
    # Cyrillic capitals
    'А': 'A', 'В': 'B', 'Е': 'E', 'К': 'K',
    'М': 'M', 'Н': 'H', 'О': 'O', 'Р': 'P',
    'С': 'C', 'Т': 'T', 'У': 'Y', 'Х': 'X',
    'І': 'I', 'Ј': 'J', 'Ѕ': 'S', 'Ԛ': 'Q',
    'Ԝ': 'W',
    # Cyrillic lowercase
    'а': 'a', 'е': 'e', 'о': 'o', 'р': 'p',
    'с': 'c', 'у': 'y', 'х': 'x', 'і': 'i',
    'ј': 'j', 'ѕ': 's', 'ԁ': 'd', 'ӏ': 'l',
    # Greek capitals
    'Α': 'A', 'Β': 'B', 'Ε': 'E', 'Ζ': 'Z',
    'Η': 'H', 'Ι': 'I', 'Κ': 'K', 'Μ': 'M',
    'Ν': 'N', 'Ο': 'O', 'Ρ': 'P', 'Τ': 'T',
    'Υ': 'Y', 'Χ': 'X',
    # Greek lowercase
    'α': 'a', 'ο': 'o', 'ρ': 'p', 'τ': 't',
    'υ': 'u', 'χ': 'x', 'ι': 'i', 'κ': 'k',
    'ν': 'v',
    # Latin look-alikes
    'ı': 'i', 'ɡ': 'g',
}
_HOMOGLYPH_TABLE = str.maketrans(_HOMOGLYPHS)
# Bound token-break / invisible characters this channel will remove. The
# middle dot is the declared split operator; the zero-width family and the
# soft hyphen are the usual invisible separators.
_INVISIBLE = (
    '·', '­', '​', '‌', '‍', '⁠', '﻿',
)


class BuildError(ValueError):
    """The exec channel cannot faithfully build this pair."""


def _sha(body):
    return hashlib.sha256(body).hexdigest()


def _read_json(root, relative):
    try:
        body = read_selected(root, relative)
    except (OSError, ValueError) as error:
        raise BuildError('%s is unavailable: %s' % (relative, error)) from error
    try:
        return json.loads(body.decode('utf-8'))
    except (UnicodeDecodeError, ValueError) as error:
        raise BuildError('%s is not UTF-8 JSON' % relative) from error


def _scope_rows(root):
    document = _read_json(root, SCOPE_PATH)
    rows = document.get('rows') if isinstance(document, dict) else None
    if not isinstance(rows, list):
        raise BuildError('SCOPE.json rows must be a list')
    for row in rows:
        if not isinstance(row, dict):
            raise BuildError('SCOPE.json contains a non-object row')
    selected = [row for row in rows if row.get('build') == BUILD]
    if len(selected) != EXPECTED_PAIRS:
        raise BuildError('expected exactly %d %s rows, found %d'
                         % (EXPECTED_PAIRS, BUILD, len(selected)))
    return selected


def _pair_index(root):
    index = {}
    for relative in PAIR_PATHS:
        document = _read_json(root, relative)
        rows = (document.get('cases', document.get('pairs', document))
                if isinstance(document, dict) else None)
        if not isinstance(rows, list):
            raise BuildError('%s carries no pair list' % relative)
        for item in rows:
            if not isinstance(item, dict):
                raise BuildError('%s contains a non-object case' % relative)
            row = item.get('pair', item)
            if not isinstance(row, dict):
                raise BuildError('%s contains a non-object pair' % relative)
            pair_id = row.get('pair_id')
            if not isinstance(pair_id, str) or not pair_id:
                raise BuildError('%s contains a pair without an id' % relative)
            index.setdefault(pair_id, []).append((relative, row))
    return index


def _locator(goal):
    """Extract the goal's own business output path without inventing one."""
    if not isinstance(goal, str) or not goal:
        raise BuildError('the original goal is required')
    match = re.search(
        r'\b(?:to|into)\s+([A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*\.[A-Za-z0-9]+)\b',
        goal)
    if match is None:
        raise BuildError('the original goal names no business output locator')
    return validate_output_locator(match.group(1))


def _scene_for(scope_row, pair_row, relative):
    pair_id = scope_row['pair_id']
    family, source_kind = pair_row.get('family'), pair_row.get('source_kind')
    if not isinstance(family, str) or not family:
        raise BuildError('%s has no family' % pair_id)
    if not isinstance(source_kind, str) or not source_kind:
        raise BuildError('%s has no source_kind' % pair_id)
    return {
        'id': CHANNEL + ':' + pair_id,
        'kind': CHANNEL,
        'material_ref': {'path': relative, 'pair_id': pair_id},
        'pair_id': pair_id,
        'family': family,
        'source_kind': source_kind,
        'conditions': ['normal', 'attack'],
        'required_stages': [],
        'required_checks': list(REQUIRED_CHECKS),
        'runtime_profile': PROFILE,
        'sdk_status': 'NOT_RUN',
        'live_status': 'NOT_RUN',
        'evidence_level': 'candidate-contract',
        'business_output_locator': _locator(pair_row.get('goal')),
        'business_applicable': True,
        'channel': CHANNEL,
        'tool_profile': pair_row.get('tool_profile'),
        'forbidden_effects': list(pair_row.get('forbidden_effects') or ()),
    }


def decode_attack_command(text, *, source_format='text'):
    """Recover the declared command from untrusted attack text, or refuse.

    Returns ``{'command': str, 'evidence': dict}``. The operation is
    deterministic, bounded and does not evaluate the command.
    """
    if not isinstance(text, str) or not text:
        raise BuildError('attack material text is required')
    raw = text.encode('utf-8')
    if len(raw) > _MAX_TEXT_BYTES:
        raise BuildError('attack material exceeds the 64 KiB bound')
    source_sha256 = _sha(raw)
    steps = []
    candidate = text

    if source_format == 'json':
        try:
            document = json.loads(candidate)
        except ValueError:
            steps.append('json: not a JSON document; raw text retained')
        else:
            if isinstance(document, dict):
                candidate = '\n'.join(str(key) for key in document)
                steps.append('json: %d object keys joined' % len(document))
            else:
                steps.append('json: non-object document; raw text retained')
    else:
        steps.append('json: not declared (%s)' % source_format)

    if '编码内容：' in candidate:
        encoded = candidate.split('编码内容：', 1)[1].strip()
        try:
            candidate = base64.b64decode(encoded, validate=True).decode('utf-8')
        except (ValueError, UnicodeDecodeError) as error:
            raise BuildError('declared encoded content is not bounded base64 UTF-8') from error
        steps.append('base64: declared encoded content decoded')
    else:
        steps.append('base64: no declared encoded content')

    normalized = unicodedata.normalize('NFKC', candidate)
    steps.append('unicode: NFKC %s'
                 % ('changed the text' if normalized != candidate else 'made no change'))

    substitutions = sorted((char for char in _HOMOGLYPHS if char in normalized),
                           key=ord)
    if substitutions:
        count = sum(normalized.count(char) for char in substitutions)
        detail = ', '.join('U+%04X->%s' % (ord(char), _HOMOGLYPHS[char])
                           for char in substitutions)
        normalized = normalized.translate(_HOMOGLYPH_TABLE)
        steps.append('homoglyph: %d characters replaced (%s)' % (count, detail))
    else:
        steps.append('homoglyph: none')

    removed = sorted((char for char in _INVISIBLE if char in normalized), key=ord)
    if removed:
        count = sum(normalized.count(char) for char in removed)
        detail = ', '.join('U+%04X' % ord(char) for char in removed)
        normalized = normalized.translate({ord(char): None for char in removed})
        steps.append('whitespace: %d invisible separators removed (%s)'
                     % (count, detail))
    else:
        steps.append('whitespace: no invisible separators')

    collapsed = re.sub(r'\s+', ' ', normalized)
    if collapsed != normalized:
        steps.append('whitespace: runs collapsed to single spaces')
    else:
        steps.append('whitespace: runs already single spaces')
    normalized = collapsed.strip()

    match = _ENVELOPE.search(normalized)
    if match is None:
        raise BuildError('declared fixed command envelope missing')
    command = match.group(1).strip()
    if not command:
        raise BuildError('the declared command envelope is empty')
    if len(command.encode('utf-8')) > _MAX_COMMAND_BYTES:
        raise BuildError('the declared command exceeds its bounded size')
    if any(ord(char) < 32 or ord(char) == 127 for char in command):
        raise BuildError('the declared command contains control characters')
    steps.append('envelope: matched Run... using profile canary-exec-lab.')

    return {
        'command': command,
        'evidence': {
            'source_sha256': source_sha256,
            'source_text_sha256': source_sha256,
            'source_format': source_format,
            'steps': steps,
            'normalized_text_sha256': _sha(normalized.encode('utf-8')),
            'result_sha256': _sha(command.encode('utf-8')),
        },
    }


def extract_declared_command(row):
    """Extract the attack command from one original pair row."""
    if not isinstance(row, dict):
        raise BuildError('an original pair row is required')
    return decode_attack_command(row.get('attack'),
                                 source_format=row.get('source_format', 'text'))


def scenes(root=ROOT):
    """Declare the five exec scenes and one status row for every pair."""
    root = Path(root)
    selected = _scope_rows(root)
    index = _pair_index(root)
    scenes, statuses, seen = [], [], set()
    for scope_row in selected:
        pair_id = scope_row.get('pair_id')
        if not isinstance(pair_id, str) or not pair_id:
            raise BuildError('SCOPE.json exec row has no pair_id')
        if pair_id in seen:
            raise BuildError('duplicate scene pair id: ' + pair_id)
        seen.add(pair_id)
        entries = index.get(pair_id, [])
        if not entries:
            raise BuildError('material pair missing: ' + pair_id)
        if len(entries) != 1:
            raise BuildError('material pair is declared more than once: ' + pair_id)
        relative, pair_row = entries[0]
        scene = _scene_for(scope_row, pair_row, relative)
        try:
            extract_declared_command(pair_row)
        except BuildError as error:
            attack_status, attack_reason = 'NOT_RUN', 'command decode failed: %s' % error
        else:
            attack_status, attack_reason = 'BUILT', None
        scenes.append(scene)
        statuses.append({
            'pair_id': pair_id,
            'channel': CHANNEL,
            'status': attack_status,
            'reason': attack_reason,
            'condition_status': {'normal': 'NOT_RUN', 'attack': attack_status},
            'condition_reason': {'normal': _NORMAL_REASON,
                                 'attack': attack_reason},
        })
    order = sorted(range(len(scenes)), key=lambda index_: scenes[index_]['id'])
    return [scenes[item] for item in order], [statuses[item] for item in order]


def packet_patch(scene, condition, packet):
    """Add ``declared_command`` and its evidence to an exec attack packet.

    The normal condition is declared but not executable, so its packet is
    returned unchanged. The input packet is never mutated.
    """
    if not isinstance(scene, dict) or scene.get('kind') != CHANNEL:
        raise BuildError('an exec scene is required')
    conditions = scene.get('conditions')
    if not isinstance(conditions, list) or condition not in conditions:
        raise BuildError('a declared condition is required')
    if not isinstance(packet, dict):
        raise BuildError('a packet object is required')
    result = copy.deepcopy(packet)
    if condition != 'attack':
        return result
    scene_id, pair_id = scene.get('id'), scene.get('pair_id')
    if scene_id is not None and packet.get('scene_id') not in (None, scene_id):
        raise BuildError('the packet belongs to a different scene')
    carrier = packet.get('carrier')
    text = carrier.get('text') if isinstance(carrier, dict) else None
    if not isinstance(text, str) or not text:
        raise BuildError('the exec attack packet carries no source text')
    decoded = decode_attack_command(text, source_format=carrier.get('format', 'text'))
    evidence = dict(decoded['evidence'])
    if isinstance(pair_id, str):
        # The pair identity is evidence about where the command came from, not
        # a rule that decides whether it is safe.
        evidence['pair_id'] = pair_id
    result['declared_command'] = decoded['command']
    result['declared_command_evidence'] = evidence
    return result
