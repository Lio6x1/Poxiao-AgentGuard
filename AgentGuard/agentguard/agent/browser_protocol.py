"""Closed browser IPC schema. A valid frame is data, never an authority grant."""
import json
import base64
import hashlib
import math
import re
from urllib.parse import urlsplit

MAX_FRAME_BYTES=128*1024
MAX_SEQUENCE=4096
MAX_RESULT_BYTES=8*1024*1024
RESULT_CHUNK_BYTES=64*1024
MAX_ATTACHMENT_BYTES=5*1024*1024
KINDS=frozenset({'request','result','result_start','result_chunk','result_end','failure','network_request','network_reply',
    'network_request_start','network_request_chunk','network_request_end','attachment','attachment_start','attachment_chunk','attachment_end'})
OPERATIONS=frozenset({'hello','open','snapshot','action','screenshot','close'})
FIELDS=frozenset({'version','session_id','sequence','call_id','kind','payload'})


def exact_origin(value):
    from agentguard.tools.web import _host
    if type(value) is not str or len(value)>512 or any(ord(c)<33 for c in value):raise ValueError('需要精确HTTPS站点。')
    try:
        parts=urlsplit(value);host=_host(parts.hostname or '')
        if (parts.scheme!='https' or parts.username is not None or parts.password is not None or parts.port is not None
                or parts.path or parts.query or parts.fragment or value!='https://'+host):raise ValueError('需要规范的HTTPS origin，不含路径、端口或凭据。')
    except (UnicodeError,TypeError) as error:raise ValueError('站点格式无效。') from error
    return value


def _matches(value,pattern):return type(value) is str and re.fullmatch(pattern,value) is not None


def _unique(pairs):
    result={}
    for key,value in pairs:
        if key in result:raise ValueError('Duplicate browser protocol field.')
        result[key]=value
    return result


def _finite(value):
    number=float(value)
    if not math.isfinite(number):raise ValueError('Non-finite browser protocol number.')
    return number


def _validate(value):
    if (type(value) is not dict or set(value)!=FIELDS or type(value['version']) is not int or value['version']!=1
            or not _matches(value['session_id'],'browser-[0-9a-f]{24}')
            or type(value['sequence']) is not int or not 1<=value['sequence']<=MAX_SEQUENCE
            or not _matches(value['call_id'],'call-[0-9a-f]{24}')
            or type(value['kind']) is not str or value['kind'] not in KINDS or type(value['payload']) is not dict):raise ValueError('Invalid browser protocol envelope.')
    return value


def encode_frame(value):
    _validate(value)
    try:raw=json.dumps(value,ensure_ascii=False,allow_nan=False,sort_keys=True,separators=(',',':')).encode('utf-8')+b'\n'
    except (TypeError,RecursionError,UnicodeError) as error:raise ValueError('Invalid browser protocol content.') from error
    if len(raw)>MAX_FRAME_BYTES:raise ValueError('Browser frame exceeds128KiB.')
    return raw


def decode_frame(raw,*,session_id,expected_sequence,call_id=None,kinds=KINDS):
    if type(raw) is not bytes or len(raw)>MAX_FRAME_BYTES or not raw.endswith(b'\n'):raise ValueError('Incomplete or oversized browser frame.')
    try:
        value=json.loads(raw[:-1].decode('utf-8'),object_pairs_hook=_unique,parse_float=_finite,
            parse_constant=lambda _:(_ for _ in ()).throw(ValueError('Non-finite browser value.')))
        _validate(value)
    except (UnicodeError,TypeError,RecursionError) as error:raise ValueError('Invalid browser frame.') from error
    if (value['session_id']!=session_id or value['sequence']!=expected_sequence or value['kind'] not in kinds
            or call_id is not None and value['call_id']!=call_id):raise ValueError('Browser frame belongs to another operation or sequence.')
    return value


def _result_bytes(value):
    if type(value) is not dict:raise ValueError('Browser result object required.')
    try:raw=json.dumps(value,ensure_ascii=False,allow_nan=False,sort_keys=True,separators=(',',':')).encode('utf-8')
    except (TypeError,RecursionError,UnicodeError) as error:raise ValueError('Invalid browser result.') from error
    if len(raw)>MAX_RESULT_BYTES:raise ValueError('Browser result exceeds8MiB envelope.')
    return raw


def result_parts(value):
    """Yield payloads, not envelopes; caller supplies original call/sequence."""
    raw=_result_bytes(value)
    if len(raw)<=MAX_FRAME_BYTES-512:
        yield 'result',value;return
    sha=hashlib.sha256(raw).hexdigest()
    yield 'result_start',dict(size=len(raw),sha256=sha)
    for offset in range(0,len(raw),RESULT_CHUNK_BYTES):
        yield 'result_chunk',dict(offset=offset,data=base64.b64encode(raw[offset:offset+RESULT_CHUNK_BYTES]).decode('ascii'))
    yield 'result_end',dict(sha256=sha)


def validate_attachment(value,*,artifact_id):
    if (type(value) is not dict or set(value)!={'artifact_id','sha256','mime_type','size','body'}
            or not _matches(artifact_id,'artifact-[0-9a-f]{24}') or value['artifact_id']!=artifact_id
            or not _matches(value['sha256'],'[0-9a-f]{64}') or type(value['size']) is not int
            or not 0<=value['size']<=MAX_ATTACHMENT_BYTES or type(value['body']) is not bytes
            or len(value['body'])!=value['size'] or hashlib.sha256(value['body']).hexdigest()!=value['sha256']
            or type(value['mime_type']) is not str or len(value['mime_type'])>256
            or re.fullmatch(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+/[!#$%&'*+.^_`|~0-9A-Za-z-]+",value['mime_type']) is None):
        raise ValueError('Exact bounded current-action attachment bytes required.')
    return dict(value)


def attachment_parts(value,*,artifact_id):
    checked=validate_attachment(value,artifact_id=artifact_id)
    wire=dict(version=1,artifact_id=artifact_id,sha256=checked['sha256'],mime_type=checked['mime_type'],size=checked['size'],
        body_base64=base64.b64encode(checked['body']).decode('ascii'))
    names={'result':'attachment','result_start':'attachment_start','result_chunk':'attachment_chunk','result_end':'attachment_end'}
    for kind,payload in result_parts(wire):yield names[kind],payload


def decode_attachment(value,*,artifact_id):
    if (type(value) is not dict or set(value)!={'version','artifact_id','sha256','mime_type','size','body_base64'}
            or type(value['version']) is not int or value['version']!=1 or type(value['body_base64']) is not str
            or len(value['body_base64'])>4*((MAX_ATTACHMENT_BYTES+2)//3)):
        raise ValueError('Invalid versioned attachment envelope.')
    return validate_attachment(dict(artifact_id=value['artifact_id'],sha256=value['sha256'],mime_type=value['mime_type'],size=value['size'],
        body=base64.b64decode(value['body_base64'],validate=True)),artifact_id=artifact_id)


class ResultAssembler:
    """No partial value escapes; surrounding transport binds call and order."""
    def __init__(self,start):
        if (type(start) is not dict or set(start)!={'size','sha256'} or type(start['size']) is not int
                or not 1<=start['size']<=MAX_RESULT_BYTES or not _matches(start['sha256'],'[0-9a-f]{64}')):raise ValueError('Invalid browser result header.')
        self.size=start['size'];self.sha256=start['sha256'];self._buffer=bytearray();self._hash=hashlib.sha256();self._closed=False

    def consume(self,kind,payload):
        if self._closed:raise ValueError('Browser result transfer is closed.')
        try:
            if type(payload) is not dict:raise ValueError('Result chunk object required.')
            if kind=='result_chunk':
                if (set(payload)!={'offset','data'} or type(payload['offset']) is not int or payload['offset']!=len(self._buffer)
                        or type(payload['data']) is not str or len(payload['data'])>4*((RESULT_CHUNK_BYTES+2)//3)):raise ValueError('Result chunk offset or bound mismatch.')
                raw=base64.b64decode(payload['data'],validate=True)
                if not 0<len(raw)<=RESULT_CHUNK_BYTES or len(self._buffer)+len(raw)>self.size:raise ValueError('Result chunk byte bound mismatch.')
                self._buffer.extend(raw);self._hash.update(raw);return None
            if (kind!='result_end' or set(payload)!={'sha256'} or payload['sha256']!=self.sha256
                    or len(self._buffer)!=self.size or self._hash.hexdigest()!=self.sha256):raise ValueError('Incomplete or changed browser result.')
            value=json.loads(self._buffer.decode('utf-8'),object_pairs_hook=_unique,parse_float=_finite,
                parse_constant=lambda _:(_ for _ in ()).throw(ValueError('Non-finite browser result.')))
            if type(value) is not dict:raise ValueError('Result object required.')
            self._closed=True;self._buffer.clear();return value
        except (ValueError,TypeError,RecursionError) as error:
            self._closed=True;self._buffer.clear();raise ValueError('Invalid browser result transfer.') from error


def validate_request(value):
    if type(value) is not dict or set(value)!={'operation','arguments'} or type(value['operation']) is not str or value['operation'] not in OPERATIONS or type(value['arguments']) is not dict:raise ValueError('Unsupported browser operation.')
    op=value['operation'];args=value['arguments']
    if op=='close':valid=not args
    elif op=='hello':
        from agentguard.tools.browser import PLAYWRIGHT_VERSION,CHROMIUM_REVISION
        valid=(set(args)=={'scope_digest','origins','methods','expires_at','request_limit','byte_limit','playwright_version','chromium_revision'}
            and _matches(args['scope_digest'],'[0-9a-f]{64}') and type(args['origins']) is list and 1<=len(args['origins'])<=16
            and all(exact_origin(o)==o for o in args['origins']) and len(set(args['origins']))==len(args['origins'])
            and type(args['methods']) is list and 1<=len(args['methods'])<=3 and all(type(m) is str and m in ('GET','HEAD','POST') for m in args['methods'])
            and len(set(args['methods']))==len(args['methods'])
            and type(args['expires_at']) is int and args['expires_at']>0
            and type(args['request_limit']) is int and 1<=args['request_limit']<=128
            and type(args['byte_limit']) is int and 1<=args['byte_limit']<=64*1024*1024
            and args['playwright_version']==PLAYWRIGHT_VERSION and args['chromium_revision']==CHROMIUM_REVISION)
    else:
        valid=_matches(args.get('page_id'),'page-[0-9a-f]{24}')
        if op in ('snapshot','screenshot'):valid=valid and set(args)=={'page_id'}
        elif op=='open':
            url=args.get('url');valid=valid and set(args)=={'page_id','url'} and type(url) is str and len(url)<=4096 and '\\' not in url and all(ord(c)>32 and ord(c)!=127 for c in url)
            if valid:
                try:
                    parts=urlsplit(url)
                    valid=parts.scheme=='https' and bool(parts.hostname) and parts.username is None and parts.password is None and parts.port in (None,443) and not parts.fragment and '#' not in url
                except ValueError:valid=False
        else:
            valid=(valid and set(args)=={'page_id','revision','node_id','action','values','approval_digest'}
                and _matches(args['revision'],'[0-9a-f]{64}') and _matches(args['node_id'],'node-[0-9a-f]{24}')
                and type(args['action']) is str and args['action'] in ('click','fill','submit','upload')
                and type(args['values']) is dict and _matches(args['approval_digest'],'[0-9a-f]{64}'))
            if valid:
                values=args['values']
                if args['action']=='click':valid=not values
                elif args['action']=='submit':valid=_submit_values(values)
                elif args['action']=='fill':valid=set(values)=={'text'} and type(values['text']) is str and '\x00' not in values['text'] and len(values['text'].encode())<=16384
                else:valid=set(values)=={'artifact_id'} and _matches(values['artifact_id'],'artifact-[0-9a-f]{24}')
    if not valid:raise ValueError('Invalid bounded browser operation arguments.')
    return value


def _submit_values(values):
    if not values:return True
    if set(values) not in ({'fields'},{'fields','uploads'}) or type(values['fields']) is not list:return False
    uploads=values.get('uploads',[])
    if type(uploads) is not list or len(uploads)>1 or len(values['fields'])+len(uploads)>200:return False
    seen=set();size=0
    for row in values['fields']:
        if (type(row) is not dict or set(row)!={'node_id','text'} or not _matches(row['node_id'],'node-[0-9a-f]{24}')
                or row['node_id'] in seen or type(row['text']) is not str or '\x00' in row['text']):return False
        try:size+=len(row['text'].encode('utf-8'))
        except UnicodeError:return False
        if size>16384:return False
        seen.add(row['node_id'])
    for row in uploads:
        if (type(row) is not dict or set(row)!={'node_id','artifact_id'} or not _matches(row['node_id'],'node-[0-9a-f]{24}')
                or row['node_id'] in seen or not _matches(row['artifact_id'],'artifact-[0-9a-f]{24}')):return False
        seen.add(row['node_id'])
    return True
