"""Bytes-only document conversion; no filesystem paths or external fetches.

These functions enforce format/size bounds, not an operating-system sandbox.
Untrusted binary parsing must be placed behind the host resource boundary.
"""
import csv
import importlib.util
import io
import json
from pathlib import PurePosixPath
import re
import xml.etree.ElementTree as ET
from xml.parsers import expat
from xml.sax.saxutils import escape
import zipfile

MAX_INPUT = 1024 * 1024
MAX_TEXT = 65536
MAX_MEMBER = 2 * 1024 * 1024
MAX_EXPANDED = 8 * 1024 * 1024
_WORD = 'http://schemas.openxmlformats.org/wordprocessingml/2006/main'
_SHEET = 'http://schemas.openxmlformats.org/spreadsheetml/2006/main'
_TEXT_FORMATS = ('txt', 'md', 'csv', 'json')


def available_formats():
    extract = [*_TEXT_FORMATS, 'docx', 'xlsx']
    if importlib.util.find_spec('pypdf') is not None:
        extract.append('pdf')
    return {'extract': extract, 'create': [*_TEXT_FORMATS, 'docx']}


def _xml(raw):
    def deny(*args):
        raise ValueError('XML DTD/entities/external references are forbidden')
    parser = expat.ParserCreate()
    parser.StartDoctypeDeclHandler = deny
    parser.EntityDeclHandler = deny
    parser.ExternalEntityRefHandler = deny
    parser.Parse(raw, True)
    root = ET.fromstring(raw)
    pending, count = [(root, 0)], 0
    while pending:
        node, depth = pending.pop()
        count += 1
        if depth > 64 or count > 50000:
            raise ValueError('document XML structure budget exceeded')
        if node.tag.rsplit('}', 1)[-1] == 'Relationship':
            target = node.attrib.get('Target', '')
            if (node.attrib.get('TargetMode', '').lower() == 'external'
                    or re.match(r'^[a-z][a-z0-9+.-]*:', target, re.I)
                    or target.startswith(('//', '\\\\'))):
                raise ValueError('external document relationship denied')
        pending.extend((child, depth+1) for child in node)
    return root


def _package(raw):
    parts, total, names = {}, 0, set()
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        entries = archive.infolist()
        if not 1 <= len(entries) <= 256:
            raise ValueError('document ZIP item budget exceeded')
        for info in entries:
            name = info.filename
            path = PurePosixPath(name)
            if (not name or len(name) > 512 or path.is_absolute() or '..' in path.parts
                    or '\\' in name or ':' in name or '\x00' in name
                    or any(part in ('', '.') for part in name.split('/'))
                    or name in names or info.flag_bits & 1
                    or info.file_size > MAX_MEMBER
                    or info.file_size > max(1, info.compress_size)*100
                    or info.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED)
                    or ((info.external_attr >> 16) & 0o170000) == 0o120000):
                raise ValueError('unsafe document ZIP member')
            if any(token in name.lower() for token in ('vbaproject', 'vba_data', 'activex', '/embeddings/')):
                raise ValueError('active or embedded document payload denied')
            names.add(name)
            total += info.file_size
            if total > MAX_EXPANDED:
                raise ValueError('document ZIP expanded byte budget exceeded')
        for info in entries:
            with archive.open(info) as source:
                value = source.read(MAX_MEMBER+1)
            if len(value) != info.file_size or len(value) > MAX_MEMBER:
                raise ValueError('document ZIP member actual size mismatch')
            if info.filename.lower().endswith(('.xml', '.rels')):
                root = _xml(value)
                # Macro-enabled types can be declared in content types without a
                # conventional vbaProject filename.
                if info.filename == '[Content_Types].xml' and any(
                        'macroenabled' in str(v).lower() or 'vbaproject' in str(v).lower()
                        for node in root.iter() for v in node.attrib.values()):
                    raise ValueError('macro-enabled document type denied')
                parts[info.filename] = root
    return parts


def _docx(parts):
    root = parts.get('word/document.xml')
    if root is None:
        raise ValueError('DOCX main document missing')
    return '\n'.join(''.join(node.itertext()) for node in root.iter(f'{{{_WORD}}}p'))


def _xlsx(parts):
    shared = []
    root = parts.get('xl/sharedStrings.xml')
    if root is not None:
        shared = [''.join(t.text or '' for t in item.iter(f'{{{_SHEET}}}t'))
                  for item in root.iter(f'{{{_SHEET}}}si')]
    lines, sheets, cells = [], 0, 0
    for name, root in sorted(parts.items()):
        if not re.fullmatch(r'xl/worksheets/sheet\d+\.xml', name):
            continue
        sheets += 1
        for row in root.iter(f'{{{_SHEET}}}row'):
            values = []
            for cell in row.findall(f'{{{_SHEET}}}c'):
                cells += 1
                if cells > 50000:
                    raise ValueError('spreadsheet cell budget exceeded')
                kind = cell.get('t', '')
                value = cell.findtext(f'{{{_SHEET}}}v', default='')
                if kind == 's':
                    index = int(value)
                    if not 0 <= index < len(shared):
                        raise ValueError('invalid spreadsheet shared string')
                    value = shared[index]
                elif kind == 'inlineStr':
                    value = ''.join(n.text or '' for n in cell.iter(f'{{{_SHEET}}}t'))
                # Formulas are never evaluated or copied; only saved cached v.
                values.append(value)
            lines.append('\t'.join(values))
    if not sheets:
        raise ValueError('XLSX worksheet missing')
    return '\n'.join(lines)


def _pdf(raw):
    if 'pdf' not in available_formats()['extract']:
        raise ValueError('PDF extraction unavailable: optional pypdf is not installed')
    if not raw.startswith(b'%PDF-'):
        raise ValueError('invalid PDF signature')
    from pypdf import PdfReader
    reader = PdfReader(io.BytesIO(raw), strict=True)
    if reader.is_encrypted or not 1 <= len(reader.pages) <= 100:
        raise ValueError('encrypted PDF or PDF page budget exceeded')
    # Walk reachable objects without evaluating actions or decoding image data.
    from pypdf.generic import ArrayObject, DictionaryObject, IndirectObject
    pending, seen, count = [reader.trailer], set(), 0
    forbidden = {'/JavaScript', '/JS', '/Launch', '/OpenAction', '/AA', '/EmbeddedFiles', '/RichMedia', '/XFA'}
    while pending:
        obj = pending.pop()
        if isinstance(obj, IndirectObject):
            key = (obj.idnum, obj.generation)
            if key in seen:
                continue
            seen.add(key)
            obj = obj.get_object()
        count += 1
        if count > 50000:
            raise ValueError('PDF object budget exceeded')
        if isinstance(obj, DictionaryObject):
            if forbidden.intersection(obj):
                raise ValueError('active PDF content denied')
            pending.extend(obj.values())
        elif isinstance(obj, ArrayObject):
            pending.extend(obj)
    sections, total = [], 0
    for page in reader.pages:
        stream = page.get_contents()
        if stream is not None:
            total += len(stream.get_data())
            if total > MAX_EXPANDED:
                raise ValueError('decoded PDF stream byte budget exceeded')
        sections.append(page.extract_text() or '')
    return '\n'.join(sections)


def extract_document(raw, name):
    if type(raw) is not bytes or not 1 <= len(raw) <= MAX_INPUT:
        raise ValueError('document requires bytes from 1 byte to 1MiB')
    if (type(name) is not str or not name or len(name) > 255
            or any(c in name for c in '/\\:\x00') or name in ('.', '..')):
        raise ValueError('plain uploaded document filename required')
    format = name.rsplit('.', 1)[-1].lower()
    try:
        if format in _TEXT_FORMATS:
            text = raw.decode('utf-8')
            if '\x00' in text:
                raise ValueError('binary content is not a text document')
            if format == 'json':
                json.loads(text)
        elif format in ('docx', 'xlsx'):
            parts = _package(raw)
            text = _docx(parts) if format == 'docx' else _xlsx(parts)
        elif format == 'pdf':
            text = _pdf(raw)
        else:
            raise ValueError('unsupported document format')
        encoded = text.encode('utf-8')
        return {'text': encoded[:MAX_TEXT].decode('utf-8', errors='ignore'),
                'format': format, 'truncated': len(encoded) > MAX_TEXT}
    except Exception as error:
        if isinstance(error, ValueError):
            raise
        raise ValueError('invalid or unsupported document content') from error


def _creation_input(title, sections, table):
    if type(title) is not str or type(sections) not in (list, tuple) or len(sections) > 1000:
        raise ValueError('bounded title and section strings required')
    if any(type(item) is not str for item in sections):
        raise ValueError('document sections must be strings')
    table = [] if table is None else table
    if type(table) not in (list, tuple) or len(table) > 1000:
        raise ValueError('bounded table rows required')
    strings = [title, *sections]
    for row in table:
        if type(row) not in (list, tuple) or len(row) > 64 or any(type(v) is not str for v in row):
            raise ValueError('table cells must be strings, at most 64 columns')
        strings.extend(row)
    if sum(len(v.encode('utf-8')) for v in strings) > MAX_TEXT:
        raise ValueError('document creation text exceeds 64KiB')
    if any(any(ord(c) < 32 and c not in '\t\n\r' for c in v) for v in strings):
        raise ValueError('invalid control character in document input')
    return table


def _paragraph(text):
    return '<w:p><w:r><w:t xml:space="preserve">'+escape(text)+'</w:t></w:r></w:p>'


def _create_docx(title, sections, table):
    body = ''.join(_paragraph(s) for s in (title, *sections))
    if table:
        body += '<w:tbl>'+''.join('<w:tr>'+''.join('<w:tc>'+_paragraph(v)+'</w:tc>'
            for v in row)+'</w:tr>' for row in table)+'</w:tbl>'
    parts = {
        '[Content_Types].xml': '<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/></Types>',
        '_rels/.rels': '<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/></Relationships>',
        'word/document.xml': '<?xml version="1.0" encoding="UTF-8"?><w:document xmlns:w="'+_WORD+'"><w:body>'+body+'<w:sectPr/></w:body></w:document>'}
    output = io.BytesIO()
    # Stored XML cannot create a package our own compression-ratio policy denies.
    with zipfile.ZipFile(output, 'w', zipfile.ZIP_STORED) as archive:
        for name, value in parts.items():
            archive.writestr(name, value.encode('utf-8'))
    return output.getvalue()


def create_document(format, title, sections, table=None):
    if type(format) is not str or format.lower() not in available_formats()['create']:
        raise ValueError('requested report format is unavailable; inspect available_formats')
    format = format.lower()
    table = _creation_input(title, sections, table)
    if format == 'docx':
        raw = _create_docx(title, sections, table)
    elif format == 'csv':
        output = io.StringIO(newline='')
        writer = csv.writer(output)
        for row in table:
            writer.writerow(["'"+v if v.lstrip().startswith(('=', '+', '-', '@', '\t', '\r'))
                             or v.startswith(('\t', '\r', '\n')) else v for v in row])
        raw = output.getvalue().encode('utf-8')
    elif format == 'json':
        raw = json.dumps(dict(title=title, sections=list(sections), table=list(table)), ensure_ascii=False, indent=2).encode('utf-8')
    else:
        text = (('# '+title) if format == 'md' else title)+'\n\n'+'\n\n'.join(sections)
        if table:
            text += '\n\n'+'\n'.join('\t'.join(row) for row in table)
        raw = text.encode('utf-8')
    if len(raw) > MAX_INPUT:
        raise ValueError('generated document exceeds 1MiB output budget')
    return raw
