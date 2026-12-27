"""Fixed office text extraction, invoked inside the bounded document worker.

No document action, hyperlink, external entity, macro or embedded object is
executed. Coverage is textual and deliberately distinct from visual QA.
"""
from io import BytesIO
import hashlib
import sys
import zipfile

from .document_limits import INPUT_BYTES,XML_BYTES,inspect_package,safe_xml


WORD='{http://schemas.openxmlformats.org/wordprocessingml/2006/main}'


def _paragraph(node):
    parts=[]
    for child in node.iter():
        if child.tag in (WORD+'t',WORD+'instrText'):parts.append(child.text or '')
        elif child.tag==WORD+'tab':parts.append('\t')
        elif child.tag in (WORD+'br',WORD+'cr'):parts.append('\n')
    return ''.join(parts)


def _docx(content):
    package=inspect_package(content,'docx');sections=[];paragraph=0;table=0
    with zipfile.ZipFile(BytesIO(content)) as archive:
        document=safe_xml(archive.read('word/document.xml'))
    body=document.find(WORD+'body')
    if body is None:raise ValueError('DOCX main body is absent.')
    for block in body:
        if block.tag==WORD+'p':
            paragraph+=1
            sections.append(dict(location=dict(kind='docx-paragraph',paragraph=paragraph),text=_paragraph(block)))
        elif block.tag==WORD+'tbl':
            table+=1
            for r,row in enumerate(block.findall(WORD+'tr'),1):
                for c,cell in enumerate(row.findall(WORD+'tc'),1):
                    text='\n'.join(_paragraph(p) for p in cell.findall(WORD+'p'))
                    sections.append(dict(location=dict(kind='docx-table-cell',table=table,row=r,column=c),text=text))
    gaps=['Main body paragraphs and top-level table cells only; headers, footnotes, comments, embedded media, layout and OCR are not verified.']
    if package['external_references']:gaps.append('External relationships retained as data; none were fetched.')
    return sections,dict(name='stdlib-zip-xml',version=sys.version.split()[0]),gaps


def _pdf(content):
    import pypdf
    reader=pypdf.PdfReader(BytesIO(content),strict=True)
    if reader.is_encrypted:raise ValueError('Encrypted PDF is unsupported.')
    if not 1<=len(reader.pages)<=500:raise ValueError('PDF page count exceeds limits.')
    sections=[];gaps=['PDF text extraction only; visual layout, images, attachments and actions are not verified.']
    for index,page in enumerate(reader.pages,1):
        stream=page.get_contents()
        if stream is not None and len(stream.get_data())>XML_BYTES:raise ValueError('Decoded PDF page stream exceeds limits.')
        text=page.extract_text() or ''
        if text.strip():sections.append(dict(location=dict(kind='pdf-page',page=index),text=text))
        else:gaps.append('ocr_required:page='+str(index))
    return sections,dict(name='pypdf',version=pypdf.__version__),gaps


def extract_document(format,content):
    if type(content) is not bytes or not 0<len(content)<=INPUT_BYTES:
        raise ValueError('Bounded original document bytes required.')
    extra={}
    if format=='docx':sections,parser,gaps=_docx(content)
    elif format=='pdf':sections,parser,gaps=_pdf(content)
    elif format=='xlsx':
        from .spreadsheet_extract import extract_workbook
        workbook,sections,parser,gaps=extract_workbook(content);extra['workbook']=workbook
    else:raise ValueError('Unsupported office extraction format.')
    if len(sections)>8192:raise ValueError('Document section count exceeds limits.')
    return dict(format=format,binary_sha256=hashlib.sha256(content).hexdigest(),sections=sections,
        parser=parser,coverage_complete=False,coverage_gaps=gaps,**extra)
