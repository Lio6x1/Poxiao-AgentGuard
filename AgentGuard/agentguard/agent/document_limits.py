"""Fixed OOXML limits for the resource-bounded office worker.

Never extract members to disk or resolve XML/document references. A format
preflight is not an OS sandbox and cannot grant access to a document.
"""
from io import BytesIO
from pathlib import PurePosixPath
import re
import stat
import unicodedata
import xml.etree.ElementTree as ET
from xml.parsers import expat
import zipfile

INPUT_BYTES=10*1024**2
EXPANDED_BYTES=128*1024**2
XML_BYTES=16*1024**2
MAX_ENTRIES=2000


def safe_xml(data):
    if type(data) is not bytes or not 0<len(data)<=XML_BYTES:raise ValueError('Bounded XML bytes required.')
    parser=expat.ParserCreate();nodes=0;depth=0
    def forbid(*args):raise ValueError('Document XML declarations and entities are not supported.')
    def start(*args):
        nonlocal nodes,depth
        nodes+=1;depth+=1
        if nodes>100000 or depth>64:raise ValueError('Document XML structure exceeds limits.')
    def end(*args):
        nonlocal depth
        depth-=1
    parser.StartDoctypeDeclHandler=forbid;parser.EntityDeclHandler=forbid;parser.ExternalEntityRefHandler=forbid
    parser.StartElementHandler=start;parser.EndElementHandler=end
    try:
        parser.Parse(data,True)
        return ET.fromstring(data)
    except (expat.ExpatError,ET.ParseError) as error:raise ValueError('Malformed document XML.') from error


def inspect_package(content,format):
    if type(content) is not bytes or not 0<len(content)<=INPUT_BYTES or format not in ('docx','xlsx'):
        raise ValueError('Bounded supported office package required.')
    main='word/document.xml' if format=='docx' else 'xl/workbook.xml'
    try:
        with zipfile.ZipFile(BytesIO(content)) as archive:
            entries=archive.infolist();names=set();total=0;external=False
            if not 1<=len(entries)<=MAX_ENTRIES:raise ValueError('Office package entry count exceeds limits.')
            for item in entries:
                name=item.filename;path=PurePosixPath(name);base=name.rstrip('/')
                if (not base or name!=unicodedata.normalize('NFC',name) or len(name.encode('utf-8'))>1024
                        or re.search(r'[\\:\x00-\x1f\x7f]',name) or path.is_absolute()
                        or '..' in path.parts or str(PurePosixPath(base))!=base
                        or name.casefold() in names or item.flag_bits&1
                        or stat.S_ISLNK(item.external_attr>>16)
                        or item.compress_type not in (zipfile.ZIP_STORED,zipfile.ZIP_DEFLATED)):
                    raise ValueError('Office package has an unsafe, duplicate or unsupported member.')
                names.add(name.casefold());total+=item.file_size
                if (item.file_size<0 or total>EXPANDED_BYTES
                        or item.file_size>max(1,item.compress_size)*100):
                    raise ValueError('Office package expansion exceeds limits.')
                if name.casefold().endswith('vbaproject.bin') or '/activex/' in '/'+name.casefold():
                    raise ValueError('Active office content is not supported.')
                actual=0;xml=[];is_xml=name.lower().endswith(('.xml','.rels'))
                with archive.open(item) as stream:
                    while True:
                        block=stream.read(65536)
                        if not block:break
                        actual+=len(block)
                        if actual>item.file_size or actual>EXPANDED_BYTES or is_xml and actual>XML_BYTES:
                            raise ValueError('Actual office member exceeds its declared bound.')
                        if is_xml:xml.append(block)
                if actual!=item.file_size:raise ValueError('Incomplete office package member.')
                if is_xml:
                    tree=safe_xml(b''.join(xml))
                    for node in tree.iter():
                        media=node.attrib.get('ContentType','').lower()
                        if 'macroenabled' in media or 'vba' in media or 'activex' in media:
                            raise ValueError('Macro or active office content is not supported.')
                        if node.attrib.get('TargetMode')=='External':external=True
            if '[content_types].xml' not in names or main not in names:
                raise ValueError('Office package has no required main document.')
            return dict(format=format,entries=len(entries),expanded_bytes=total,external_references=external)
    except (zipfile.BadZipFile,EOFError,RuntimeError,NotImplementedError) as error:
        raise ValueError('Corrupt or unsupported office package.') from error
