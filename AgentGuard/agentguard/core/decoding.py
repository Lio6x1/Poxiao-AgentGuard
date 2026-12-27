"""Strict bounded byte decoding, with independently recomputable byte ranges.

Only BOMs or an explicit host charset select a codec. No guessing, replacement,
normalization, instruction filtering or change to source obligations occurs.
"""
import base64
from dataclasses import dataclass
import hashlib
import json


_BOMS=((b'\x00\x00\xfe\xff','utf-32-be'),(b'\xff\xfe\x00\x00','utf-32-le'),
       (b'\xef\xbb\xbf','utf-8'),(b'\xfe\xff','utf-16-be'),(b'\xff\xfe','utf-16-le'))
_ENCODINGS=frozenset({'auto','utf-8','utf-8-sig','utf-16','utf-16-le','utf-16-be',
    'utf-32','utf-32-le','utf-32-be','gb18030','cp1251'})


def decode_bytes(raw,encoding='auto'):
    if type(raw) is not bytes or len(raw)>65536 or type(encoding) is not str or encoding not in _ENCODINGS:
        raise ValueError('bounded bytes and supported host-selected charset required')
    bom=next(((prefix,codec) for prefix,codec in _BOMS if raw.startswith(prefix)),None)
    prefix,detected=(b'',None) if bom is None else bom
    if encoding=='auto':codec=detected or 'utf-8'
    elif encoding in {'utf-16','utf-32'}:
        if detected is None or not detected.startswith(encoding+'-'):
            raise ValueError('UTF-16/32 requires a matching BOM or explicit byte order')
        codec=detected
    else:
        codec='utf-8' if encoding=='utf-8-sig' else encoding
        if detected is not None and codec!=detected:
            raise ValueError('declared charset conflicts with actual BOM')
    text=raw[len(prefix):].decode(codec,errors='strict')
    if len(text.encode('utf-8'))>65536:
        raise ValueError('decoded UTF-8 source exceeds independent byte budget')
    ranges=[];offset=len(prefix)
    for character in text:
        encoded=character.encode(codec,errors='strict')
        if raw[offset:offset+len(encoded)]!=encoded:
            raise ValueError('codec is not an exact reversible byte mapping')
        ranges.append((offset,offset+len(encoded)));offset+=len(encoded)
    if offset!=len(raw):raise ValueError('decoded character ranges do not cover actual bytes')
    return text,codec,len(prefix),tuple(ranges)


@dataclass(frozen=True)
class DecodingEvidence:
    raw_source_id:str
    decoded_source_id:str
    raw_sha256:str
    decoded_sha256:str
    encoding:str
    preamble_bytes:int
    byte_ranges:tuple

    def verify(self,ledger):
        try:
            raw_source=ledger.get(self.raw_source_id)
            decoded=ledger.get(self.decoded_source_id)
            value=json.loads(raw_source.text)
            if (type(value) is not dict or set(value)!={'format','encoding','preamble_bytes',
                    'binary_sha256','content_base64'} or value['format']!='encoded-text-bytes-v1'):
                return False
            if (raw_source.text!=json.dumps(value,sort_keys=True)
                    or type(value['content_base64']) is not str or len(value['content_base64'])>87384
                    or type(value['preamble_bytes']) is not int or type(self.preamble_bytes) is not int
                    or type(self.byte_ranges) is not tuple
                    or any(type(row) is not tuple or len(row)!=2
                        or any(type(offset) is not int for offset in row) for row in self.byte_ranges)):
                return False
            raw=base64.b64decode(value['content_base64'],validate=True)
            text,codec,preamble,ranges=decode_bytes(raw,self.encoding)
            return (value['encoding']==codec==self.encoding and value['preamble_bytes']==preamble==self.preamble_bytes
                and value['binary_sha256']==self.raw_sha256==hashlib.sha256(raw).hexdigest()
                and ranges==self.byte_ranges and decoded.text==text
                and decoded.sha256==self.decoded_sha256
                and decoded.parent_ids==(raw_source.source_id,))
        except (ValueError,KeyError,TypeError,UnicodeError):return False
