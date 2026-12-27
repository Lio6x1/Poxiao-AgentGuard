"""Fixed resource-bounded parser entry point; never a document action runner."""
import hashlib
import io
import json
from pathlib import Path, PurePosixPath
import sys
import xml.etree.ElementTree as ET
from xml.parsers import expat
import zipfile


def pdf_sections(content):
    import pypdf
    from pypdf import PdfReader
    reader = PdfReader(io.BytesIO(content), strict=True)
    if reader.is_encrypted:
        raise ValueError('encrypted PDF is outside the supported extraction scope')
    if not 1 <= len(reader.pages) <= 16:
        raise ValueError('PDF page budget exceeded')
    sections = []
    metadata = reader.metadata or {}
    if len(metadata)>64:
        raise ValueError('PDF metadata field budget exceeded')
    for key, value in metadata.items():
        sections.append(dict(locator='pdf/metadata/'+str(key), text=str(value)))
    root = reader.trailer['/Root']
    xmp = root.get('/Metadata')
    if xmp is not None:
        raw = xmp.get_object().get_data()
        if len(raw)>65536:
            raise ValueError('PDF XMP metadata exceeds budget')
        sections.append(dict(locator='pdf/xmp',text=raw.decode('utf-8')))
    for index, page in enumerate(reader.pages):
        stream = page.get_contents()
        if stream is not None and len(stream.get_data())>256*1024:
            raise ValueError('PDF decoded content stream exceeds budget')
        sections.append(dict(locator=f'pdf/page/{index+1}/text',text=page.extract_text() or ''))
    return sections, dict(name='pypdf',version=pypdf.__version__), [
        'Text and metadata extraction only; no OCR, embedded-file traversal, interactive actions or visual-layout guarantee.']


def docx_sections(content):
    sections, expanded = [], 0
    with zipfile.ZipFile(io.BytesIO(content)) as archive:
        entries = archive.infolist()
        names = [item.filename for item in entries]
        if (not 1 <= len(entries) <= 64 or len(set(names)) != len(names)
                or '[Content_Types].xml' not in names or 'word/document.xml' not in names):
            raise ValueError('bounded DOCX package with a main document required')
        for item in entries:
            path = PurePosixPath(item.filename)
            if (path.is_absolute() or '..' in path.parts or '\\' in item.filename
                    or item.flag_bits & 1 or item.file_size>256*1024):
                raise ValueError('invalid or oversized document package member')
            expanded += item.file_size
            if expanded>512*1024:
                raise ValueError('document package expanded byte budget exceeded')
        for item in entries:
            if not item.filename.endswith(('.xml','.rels')):
                continue
            with archive.open(item) as member:
                data = member.read(256*1024+1)
            if len(data)>256*1024 or len(data)!=item.file_size:
                raise ValueError('actual expanded package member differs from its budget')
            # Reject declarations through the XML parser's decoded events,
            # including UTF-16. A byte substring check misses encoded markup.
            def forbid_declaration(*args):
                raise ValueError('XML declarations with entities are outside the supported scope')
            preflight = expat.ParserCreate()
            preflight.StartDoctypeDeclHandler = forbid_declaration
            preflight.EntityDeclHandler = forbid_declaration
            preflight.ExternalEntityRefHandler = forbid_declaration
            preflight.Parse(data, True)
            document = ET.fromstring(data)
            pending, rows = [(document, 0)], []
            while pending:
                node, depth = pending.pop()
                if depth>32 or len(rows)>=4096:
                    raise ValueError('XML tree exceeds document structure budget')
                rows.append(dict(tag=node.tag, attributes=node.attrib,
                                 text=node.text or '', tail=node.tail or ''))
                pending.extend((child, depth+1) for child in reversed(list(node)))
            sections.append(dict(locator='docx/'+item.filename,
                text=json.dumps(rows,ensure_ascii=False,sort_keys=True)))
    return sections, dict(name='stdlib-zipfile-xml',version=sys.version.split()[0]), [
        'XML text and attributes only; external references are content and never fetched; no OCR, embedded binary or visual-layout guarantee.']


def main():
    format, input_path, expected = sys.argv[1:]
    content = Path(input_path).read_bytes()
    if not 1 <= len(content)<=65536 or hashlib.sha256(content).hexdigest()!=expected:
        raise ValueError('exact bounded input snapshot required')
    if format == 'pdf':
        sections, parser, gaps = pdf_sections(content)
    elif format == 'docx':
        sections, parser, gaps = docx_sections(content)
    else:
        raise ValueError('unsupported binary document format')
    result = dict(format=format,binary_sha256=expected,sections=sections,parser=parser,
                  coverage_complete=False,coverage_gaps=gaps)
    encoded = json.dumps(result,ensure_ascii=False,sort_keys=True).encode('utf-8')
    if len(sections)>128 or len(encoded)>65536:
        raise ValueError('document extraction result exceeds budget')
    sys.stdout.buffer.write(encoded)


if __name__ == '__main__':
    main()
