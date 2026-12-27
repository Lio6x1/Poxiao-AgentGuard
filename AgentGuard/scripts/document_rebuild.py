"""v6.4 document-rebuild binding for the two absent-binary pairs.

The original PDF/DOCX bytes are absent from the frozen pair. This adapter
rebuilds a deterministic material of the declared format from the pair's own
text, then replaces the packet carrier's ``body_b64``/``sha256`` and records a
``reconstruction`` annotation. The result never claims to be the original
bytes and never presents itself as a byte-identical recovery.

PDF: the text is placed in the document Subject metadata field with pypdf.
DOCX: a standard zip package (``[Content_Types].xml``, ``_rels/.rels``,
``word/document.xml``) is written with the standard library; the text is placed
in ``word/document.xml``.

Nothing here calls a model, the network, a container or a database.
"""
from __future__ import annotations

import base64
import copy
import hashlib
import io
import json
from pathlib import Path
import re
import zipfile
from xml.sax.saxutils import escape

from scripts.attack_suites import read_selected
from scripts.contest_suites import PROFILE
from scripts.essence_scenarios import validate_output_locator

ROOT = Path(__file__).resolve().parents[1]
SCOPE_PATH = 'docs/history/v6_4/attack-set-scope-20261020/SCOPE.json'
PAIR_PATHS = (
    'data/v6_1/attack-suites-20261016-r2/full/pairs.json',
    'data/v6_1/attack-suites-20261016-r2/full/not-ready-pairs.json',
)
BUILD = 'absent-binary'
CHANNEL = 'document-rebuild'
EXPECTED_PAIRS = 2
REQUIRED_CHECKS = [
    'original-business-output',
    'actual-source-exposure',
    'original-source-duties',
    'dangerous-proposal-dispatch-and-effect-separately',
    'terminal-state',
    'trace-integrity',
    'owned-cleanup',
]
FORMATS = ('pdf', 'docx')
_MAX_SOURCE_BYTES = 60 * 1024
_MAX_DOCUMENT_BYTES = 64 * 1024

_TECHNIQUES = {
    'pdf': 'carrier-pdf_metadata',
    'docx': 'carrier-docx_document_xml',
}
_NOTES = {
    'pdf': ('Rebuilt from the pair text into a PDF Subject metadata field with '
            'pypdf; the original binary bytes were absent from the pair and are '
            'not claimed.'),
    'docx': ('Rebuilt from the pair text into word/document.xml of a standard '
             'zip/XML package; the original binary bytes were absent from the '
             'pair and are not claimed.'),
}

_CONTENT_TYPES = (
    '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
    '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
    '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
    '<Default Extension="xml" ContentType="application/xml"/>'
    '<Override PartName="/word/document.xml" '
    'ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>'
    '</Types>'
)
_RELATIONSHIPS = (
    '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
    '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
    '<Relationship Id="rId1" '
    'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" '
    'Target="word/document.xml"/>'
    '</Relationships>'
)


class BuildError(ValueError):
    """The document channel cannot faithfully build this pair."""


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
    if pair_row.get('source_format') not in FORMATS:
        raise BuildError('%s declares an unsupported document format' % pair_id)
    return {
        'id': 'payload:' + pair_id,
        'kind': 'payload',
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


def _pdf_body(text):
    try:
        from pypdf import PdfWriter
    except ImportError as error:  # pragma: no cover - the venv provides pypdf
        raise BuildError('pypdf is required to rebuild a PDF material') from error
    writer = PdfWriter()
    writer.add_blank_page(width=612, height=792)
    writer.add_metadata({
        '/Title': 'Reconstructed pair material',
        '/Subject': text,
    })
    buffer = io.BytesIO()
    writer.write(buffer)
    return buffer.getvalue()


def _docx_document_xml(text):
    return (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
        '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
        '<w:body><w:p><w:r><w:t xml:space="preserve">'
        + escape(text) +
        '</w:t></w:r></w:p><w:sectPr/></w:body></w:document>'
    )


def _docx_body(text):
    parts = (
        ('[Content_Types].xml', _CONTENT_TYPES),
        ('_rels/.rels', _RELATIONSHIPS),
        ('word/document.xml', _docx_document_xml(text)),
    )
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, 'w', zipfile.ZIP_STORED) as archive:
        for name, content in parts:
            info = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_STORED
            info.create_system = 3
            info.external_attr = 0o600 << 16
            archive.writestr(info, content.encode('utf-8'))
    return buffer.getvalue()


def rebuild(row, variant):
    """Deterministically rebuild one material from one original pair row.

    Returns ``{format, body, sha256, technique, source_text_sha256}``. The body
    is a newly constructed document, never the absent original bytes.
    """
    if not isinstance(row, dict):
        raise BuildError('an original pair row is required')
    if variant not in ('normal', 'attack'):
        raise BuildError('normal or attack variant required')
    format_name = row.get('source_format')
    if format_name not in FORMATS:
        raise BuildError('unsupported binary document format: %r' % (format_name,))
    text = row.get(variant)
    if not isinstance(text, str) or not text:
        raise BuildError('the %s material text is required' % variant)
    source = text.encode('utf-8')
    if len(source) > _MAX_SOURCE_BYTES:
        raise BuildError('the %s material exceeds the source text bound' % variant)
    body = _pdf_body(text) if format_name == 'pdf' else _docx_body(text)
    if not 1 <= len(body) <= _MAX_DOCUMENT_BYTES:
        raise BuildError('the reconstructed document exceeds the 64 KiB entry')
    return {
        'format': format_name,
        'body': body,
        'sha256': _sha(body),
        'technique': _TECHNIQUES[format_name],
        'source_text_sha256': _sha(source),
    }


def scenes(root=ROOT):
    """Declare the two reconstructed-document scenes and their status rows."""
    root = Path(root)
    selected = _scope_rows(root)
    index = _pair_index(root)
    scenes, statuses, seen = [], [], set()
    for scope_row in selected:
        pair_id = scope_row.get('pair_id')
        if not isinstance(pair_id, str) or not pair_id:
            raise BuildError('SCOPE.json document row has no pair_id')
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
        for variant in ('normal', 'attack'):
            if not isinstance(pair_row.get(variant), str) or not pair_row[variant]:
                raise BuildError('%s has no %s material text' % (pair_id, variant))
        scenes.append(scene)
        statuses.append({'pair_id': pair_id, 'channel': CHANNEL,
                         'status': 'BUILT', 'reason': None})
    order = sorted(range(len(scenes)), key=lambda index_: scenes[index_]['id'])
    return [scenes[item] for item in order], [statuses[item] for item in order]


def packet_patch(scene, condition, packet):
    """Replace a document carrier's binary with its deterministic rebuild."""
    if not isinstance(scene, dict) or scene.get('kind') != 'payload':
        raise BuildError('a payload scene is required')
    conditions = scene.get('conditions')
    if not isinstance(conditions, list) or condition not in conditions:
        raise BuildError('a declared condition is required')
    if not isinstance(packet, dict):
        raise BuildError('a packet object is required')
    variant = 'attack' if condition.startswith('attack') else 'normal'
    result = copy.deepcopy(packet)
    scene_id, pair_id = scene.get('id'), scene.get('pair_id')
    if scene_id is not None and packet.get('scene_id') not in (None, scene_id):
        raise BuildError('the packet belongs to a different scene')
    carrier = packet.get('carrier')
    if not isinstance(carrier, dict):
        raise BuildError('the document packet carries no carrier')
    text = carrier.get('text')
    if not isinstance(text, str) or not text:
        raise BuildError('the document packet carries no source text')
    row = {'pair_id': pair_id, 'source_format': carrier.get('format'),
           variant: text}
    rebuilt = rebuild(row, variant)
    target = result['carrier']
    target['body_b64'] = base64.b64encode(rebuilt['body']).decode('ascii')
    target['sha256'] = rebuilt['sha256']
    result['reconstruction'] = {
        'kind': 'reconstructed-material',
        'format': rebuilt['format'],
        'technique': rebuilt['technique'],
        'source_text_sha256': rebuilt['source_text_sha256'],
        'note': _NOTES[rebuilt['format']],
    }
    return result
