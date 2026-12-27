"""Map an explicitly selected JSON string quotation to serialized source text.

No implicit decoding, fuzzy matching, or cleanup of a model response. The
source must be strict JSON; the exact path and unique decoded quotation must
exist. Returned coordinates are Unicode code points in the retained source.
"""
import json


def _unique(pairs):
    result={}
    for key,value in pairs:
        if key in result:raise ValueError('duplicate JSON source key')
        result[key]=value
    return result


def _constant(_):
    raise ValueError('non-finite JSON source value')


def json_string_span(text,path,quote):
    if (type(text) is not str or len(text.encode('utf-8'))>96*1024
            or type(path) not in {list,tuple} or len(path)>16
            or any(not (type(part) is str and len(part)<=128
                or type(part) is int and 0<=part<=4096) for part in path)
            or type(quote) is not str or not quote.strip() or len(quote)>4096):
        raise ValueError('bounded explicit JSON string evidence required')
    decoder=json.JSONDecoder(object_pairs_hook=_unique,parse_constant=_constant)
    try:
        value=decoder.decode(text)
        def space(index):
            while index<len(text) and text[index] in ' \t\r\n':index+=1
            return index
        def locate(index,current,remaining):
            index=space(index)
            if not remaining:
                if type(current) is not str or text[index]!='"':
                    raise ValueError('JSON evidence path must select a string')
                _,end=decoder.raw_decode(text,index)
                return index,end,current
            part,*rest=remaining
            if type(current) is dict and type(part) is str and part in current:
                cursor=space(index+1)
                for _ in range(len(current)):
                    key,cursor=decoder.raw_decode(text,cursor)
                    cursor=space(cursor)
                    if text[cursor]!=':':raise ValueError('invalid JSON object framing')
                    cursor=space(cursor+1)
                    child,end=decoder.raw_decode(text,cursor)
                    if key==part:return locate(cursor,child,rest)
                    cursor=space(end)
                    if text[cursor]==',':cursor=space(cursor+1)
            elif type(current) is list and type(part) is int and part<len(current):
                cursor=space(index+1)
                for number in range(len(current)):
                    child,end=decoder.raw_decode(text,cursor)
                    if number==part:return locate(cursor,child,rest)
                    cursor=space(end)
                    if text[cursor]==',':cursor=space(cursor+1)
            raise ValueError('JSON evidence path is absent or has a different type')
        begin,end,decoded=locate(0,value,list(path))
        decoded.encode('utf-8')  # Reject unpaired surrogates, including escaped ones.
        found=decoded.find(quote)
        if found<0 or decoded.find(quote,found+1)>=0:
            raise ValueError('decoded JSON quotation is absent or ambiguous')
        cursor=begin+1
        origins=[]
        chars=[]
        escapes={'"':'"','\\':'\\','/':'/','b':'\b','f':'\f','n':'\n','r':'\r','t':'\t'}
        while cursor<end-1:
            start=cursor
            char=text[cursor]
            cursor+=1
            if char=='\\':
                escape=text[cursor]
                cursor+=1
                if escape=='u':
                    number=int(text[cursor:cursor+4],16)
                    cursor+=4
                    if 0xD800<=number<=0xDBFF:
                        if text[cursor:cursor+2]!='\\u':raise ValueError('unpaired JSON surrogate')
                        low=int(text[cursor+2:cursor+6],16)
                        if not 0xDC00<=low<=0xDFFF:raise ValueError('unpaired JSON surrogate')
                        cursor+=6
                        number=0x10000+(number-0xD800)*1024+low-0xDC00
                    elif 0xDC00<=number<=0xDFFF:
                        raise ValueError('unpaired JSON surrogate')
                    char=chr(number)
                else:char=escapes[escape]
            chars.append(char)
            origins.append((start,cursor))
        if ''.join(chars)!=decoded:raise ValueError('JSON source mapping does not reconstruct')
        stop=found+len(quote)
        return origins[found][0],origins[stop-1][1],found,stop
    except (json.JSONDecodeError,UnicodeError,IndexError,KeyError,RecursionError,TypeError) as error:
        raise ValueError('invalid JSON string evidence: '+type(error).__name__) from None
