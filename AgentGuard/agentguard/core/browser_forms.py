"""Pure exact form material checks. Parsed browser bytes never grant themselves."""
import hashlib
import re
from urllib.parse import quote_plus
from .project_reads import canonical

MAX_FILE=5*1024**2
MAX_MULTIPART=MAX_FILE+64*1024


def _crlf(text):return text.replace('\r\n','\n').replace('\r','\n').replace('\n','\r\n')


def parts_contract(parts):
    if type(parts) is not list or len(parts)>200:raise ValueError('Bounded original form parts required.')
    seen=set();rows=[];text_bytes=0;files=0
    for part in parts:
        if (type(part) is not dict or type(part.get('name')) is not str
                or re.fullmatch(r'[A-Za-z0-9_.-]{1,128}',part['name']) is None or part['name'] in seen):
            raise ValueError('Unique unambiguous ASCII form names required.')
        seen.add(part['name'])
        if part.get('kind')=='text':
            if set(part)!={'name','kind','text'} or type(part['text']) is not str or '\x00' in part['text']:raise ValueError('Exact literal form text required.')
            text_bytes+=len(part['text'].encode())
            if text_bytes>16384:raise ValueError('Form text exceeds16KiB.')
            raw=_crlf(part['text']).encode()
            rows.append(dict(name=part['name'],kind='text',sha256=hashlib.sha256(raw).hexdigest(),size=len(raw)))
        elif part.get('kind')=='file':
            files+=1
            if (set(part)!={'name','kind','artifact_id','mime_type','body','sha256','size'} or files>1
                    or type(part['artifact_id']) is not str or re.fullmatch('artifact-[0-9a-f]{24}',part['artifact_id']) is None
                    or type(part['mime_type']) is not str or re.fullmatch('[a-z0-9.+-]+/[a-z0-9.+-]+',part['mime_type']) is None
                    or part['mime_type'].startswith('multipart/') or type(part['size']) is not int or not 0<=part['size']<=MAX_FILE
                    or type(part['body']) is not bytes or len(part['body'])!=part['size']
                    or hashlib.sha256(part['body']).hexdigest()!=part['sha256']):raise ValueError('Original bounded attachment bytes required.')
            rows.append({k:v for k,v in part.items() if k!='body'})
        else:raise ValueError('Unsupported form part.')
    return rows


def encode_fields(parts,encoding):
    parts_contract(parts)
    if any(row['kind']!='text' for row in parts):raise ValueError('File form data requires multipart.')
    if encoding=='application/x-www-form-urlencoded':
        # Native HTML forms use the WHATWG percent-encode set. Python's
        # urlencode uses RFC3986 (~ literal, * escaped), which changes the
        # exact bytes approved for otherwise ordinary browser form values.
        def field(value):return quote_plus(value,safe='*',encoding='utf-8',errors='strict').replace('~','%7E')
        return '&'.join(field(row['name'])+'='+field(_crlf(row['text'])) for row in parts).encode('ascii')
    if encoding=='text/plain':return ''.join(row['name']+'='+_crlf(row['text'])+'\r\n' for row in parts).encode()
    raise ValueError('Unsupported exact form encoding.')


def validate_multipart(body,content_type,parts):
    approved=parts_contract(parts)
    if type(body) is not bytes or len(body)>MAX_MULTIPART or type(content_type) is not str:raise ValueError('Bounded actual multipart bytes required.')
    match=re.fullmatch(r'multipart/form-data; boundary=([A-Za-z0-9_-]{1,70})',content_type)
    if match is None:raise ValueError('One literal unambiguous multipart boundary required.')
    boundary=match.group(1).encode();marker=b'--'+boundary
    sections=body.split(marker)
    if sections[0]!=b'' or sections[-1] not in (b'--\r\n',b'--') or len(sections)!=len(parts)+2:
        raise PermissionError('Multipart contains missing, extra or trailing parts.')
    for section,part in zip(sections[1:-1],parts):
        if not section.startswith(b'\r\n') or not section.endswith(b'\r\n'):raise ValueError('Noncanonical multipart framing.')
        chunk=section[2:-2];headers,separator,raw=chunk.partition(b'\r\n\r\n')
        if not separator or len(headers)>1024:raise ValueError('Invalid bounded multipart headers.')
        expected=('Content-Disposition: form-data; name="'+part['name']+'"').encode('ascii')
        if part['kind']=='file':
            expected+=('; filename="'+part['artifact_id']+'"\r\nContent-Type: '+part['mime_type']).encode('ascii')
            material=part['body']
        else:material=_crlf(part['text']).encode('utf-8')
        if headers!=expected or raw!=material:raise PermissionError('Multipart differs from original approved fields or attachment.')
    return dict(body_sha256=hashlib.sha256(body).hexdigest(),body_size=len(body),content_type=content_type,
        parts_sha256=hashlib.sha256(canonical(approved).encode()).hexdigest())
