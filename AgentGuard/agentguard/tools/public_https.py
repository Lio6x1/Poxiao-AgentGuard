"""Bounded raw public HTTPS, without redirects or ambient credentials.

This trusted-host transport is not a model tool or an authorization grant.
Callers must bind the full URL and method to their original approved scope.
The existing text WebReader contract remains unchanged.
"""
from __future__ import annotations
import hashlib
import http.client
import ipaddress
import math
import re
import socket
import threading
import time
from urllib.parse import urlsplit, urlunsplit
from .web import PinnedHTTPSConnection, _Response, _bounded_resolve, _host, _remaining, _resolve

MAX_BYTES = 5 * 1024 * 1024
POST_BODY_MAX = MAX_BYTES + 64 * 1024
STRIP_HEADERS = frozenset(('set-cookie','set-cookie2','connection','keep-alive','proxy-authenticate',
    'proxy-authorization','te','trailer','transfer-encoding','upgrade','content-length'))


def public_url(value):
    if (type(value) is not str or not value or len(value)>4096 or '\\' in value
            or any(ord(c)<33 or ord(c)==127 for c in value)):
        raise ValueError('Bounded public HTTPS URL required.')
    try:
        parts=urlsplit(value);host=_host(parts.hostname or '')
        if (parts.scheme!='https' or parts.username is not None or parts.password is not None
                or parts.port not in (None,443) or parts.fragment or '#' in value):
            raise ValueError('Public HTTPS default port without credentials required.')
    except (UnicodeError,ValueError) as error:
        raise ValueError('Invalid public HTTPS URL.') from error
    return urlunsplit(('https',host,parts.path or '/',parts.query,'')),host


def validate_request_body(method,body,content_type):
    """Only explicit body bytes and a single bounded MIME header cross here."""
    if type(method) is not str or method not in ('GET','HEAD','POST') or type(body) is not bytes or type(content_type) is not str:
        raise ValueError('Bounded exact HTTPS method and body required.')
    if method!='POST':
        if body or content_type:raise ValueError('Read-only HTTPS requests cannot carry a body or content type.')
        return
    if (not content_type or len(content_type)>256 or any(ord(c)<32 or ord(c)>126 for c in content_type)
            or re.fullmatch(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+/[!#$%&'*+.^_`|~0-9A-Za-z-]+(?:;[ -~]*)?",content_type) is None):
        raise ValueError('Exact bounded HTTP content type required.')
    limit=POST_BODY_MAX if content_type.split(';',1)[0].lower()=='multipart/form-data' else MAX_BYTES
    if len(body)>limit:raise ValueError('HTTPS request body exceeds its bound.')


def _transport(url,address,*,method,timeout,max_bytes,body=b'',content_type='',request_headers=None):
    validate_request_body(method,body,content_type)
    extra={} if request_headers is None else request_headers
    if (type(extra) is not dict or set(extra)-{'Accept','MCP-Protocol-Version','MCP-Session-Id'}
            or any(type(v) is not str or not v or len(v)>256 or any(ord(c)<33 and c!=' ' or ord(c)>126 for c in v) for v in extra.values())
            or 'Accept' in extra and extra['Accept']!='application/json, text/event-stream'
            or 'MCP-Protocol-Version' in extra and re.fullmatch('[0-9]{4}-[0-9]{2}-[0-9]{2}',extra['MCP-Protocol-Version']) is None
            or 'MCP-Session-Id' in extra and (len(extra['MCP-Session-Id'])>128 or ' ' in extra['MCP-Session-Id'])):
        raise ValueError('Only exact bounded MCP protocol headers are supported.')
    parts=urlsplit(url);deadline=time.monotonic()+timeout
    connection=PinnedHTTPSConnection(parts.hostname,address,timeout=timeout)
    def expire():
        sock=connection.sock
        if sock is not None:
            try:sock.shutdown(socket.SHUT_RDWR)
            except OSError:pass
            connection.close()
    watchdog=threading.Timer(timeout,expire);watchdog.daemon=True;watchdog.start()
    try:
        headers={'Accept':'*/*','Accept-Encoding':'identity','User-Agent':'AgentGuard-PublicGateway/1.0','Connection':'close',**extra}
        options={}
        if method=='POST':
            headers.update({'Content-Type':content_type,'Content-Length':str(len(body))});options['body']=body
        connection.request(method,urlunsplit(('', '', parts.path or '/',parts.query,'')),headers=headers,**options)
        if connection.sock is not None:connection.sock.settimeout(_remaining(deadline))
        response=connection.getresponse()
        result=_Response(connection,response,deadline,watchdog)
        result.headers=response.getheaders()  # Retain duplicates for strict validation.
        return result
    except BaseException:
        watchdog.cancel();connection.close();raise


def _headers(raw):
    pairs=list(raw.items()) if type(raw) is dict else list(raw)
    if len(pairs)>64:raise ValueError('HTTP header count exceeds bound.')
    result={};size=0
    for pair in pairs:
        if type(pair) not in (tuple,list) or len(pair)!=2:raise ValueError('Invalid HTTP header pair.')
        name,value=pair
        if (type(name) is not str or type(value) is not str or len(name)>100
                or re.fullmatch(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+",name) is None
                or any(ord(c)<32 and c!='\t' or ord(c)==127 for c in value)):
            raise ValueError('Invalid bounded HTTP headers.')
        size+=len(name.encode('utf-8'))+len(value.encode('utf-8'))
        if size>16384:raise ValueError('HTTP headers exceed16KiB.')
        name=name.lower()
        # Response cookies never enter the dedicated worker profile.
        if name in ('set-cookie','set-cookie2'):continue
        if name in result:raise ValueError('Ambiguous duplicate HTTP header.')
        result[name]=value
    return result


class PublicHTTPSClient:
    def __init__(self,*,transport=None,resolver=None):
        self.transport=transport or _transport;self.resolver=resolver or _resolve

    def fetch(self,url,*,method='GET',max_bytes=MAX_BYTES,timeout=15,account_bytes=None,stop_requested=None,body=b'',content_type=''):
        url,host=public_url(url)
        validate_request_body(method,body,content_type)
        if (type(max_bytes) is not int or not 1<=max_bytes<=MAX_BYTES
                or type(timeout) not in (int,float) or not math.isfinite(timeout) or not 0<timeout<=15
                or account_bytes is not None and not callable(account_bytes)
                or stop_requested is not None and not callable(stop_requested)):
            raise ValueError('Bounded exact HTTPS request required.')
        deadline=time.monotonic()+timeout
        def check():
            _remaining(deadline)
            if stop_requested is not None and stop_requested():raise ValueError('Public retrieval cancelled.')
        check();addresses=_bounded_resolve(self.resolver,host,deadline);check()
        if not addresses or len(addresses)>64:raise ValueError('Bounded public DNS answers required.')
        for address in addresses:
            try:ip=ipaddress.ip_address(address)
            except (ValueError,TypeError) as error:raise ValueError('DNS literal address required.') from error
            if (not ip.is_global or ip.is_multicast or ip.is_reserved
                    or getattr(ip,'ipv4_mapped',None) is not None or '%' in str(address)):
                raise ValueError('Non-public DNS address refused.')
        response=None
        try:
            options=dict(body=body,content_type=content_type) if method=='POST' else {}
            response=self.transport(url,addresses[0],method=method,timeout=_remaining(deadline),max_bytes=max_bytes,**options)
            check();headers=_headers(response.headers);status=response.status
            if type(status) is not int or not 200<=status<=599:raise ValueError('Invalid final HTTP status.')
            if headers.get('content-encoding','identity').lower()!='identity':raise ValueError('Encoded response is outside bounded raw scope.')
            length=None
            if 'content-length' in headers:
                value=headers['content-length']
                if re.fullmatch('[0-9]{1,19}',value) is None:raise ValueError('Invalid HTTP content length.')
                length=int(value)
                if method!='HEAD' and length>max_bytes:raise ValueError('HTTP body exceeds bound.')
            chunks=[];count=0
            if method!='HEAD':
                while True:
                    check();chunk=response.read(min(65536,max_bytes+1-count))
                    if type(chunk) is not bytes:raise ValueError('Invalid HTTP response bytes.')
                    count+=len(chunk)
                    if account_bytes is not None:account_bytes(len(chunk))
                    check()
                    if count>max_bytes:raise ValueError('HTTP body exceeds bound.')
                    if not chunk:break
                    chunks.append(chunk)
                if length is not None and status not in (204,304) and count!=length:
                    raise ValueError('HTTP body is incomplete.')
            body=b''.join(chunks)
            nominated={part.strip().lower() for part in headers.get('connection','').split(',')}
            clean={key:value for key,value in headers.items() if key not in STRIP_HEADERS and key not in nominated and not key.startswith('x-agentguard-')}
            return dict(url=url,status=status,headers=clean,body=body,sha256=hashlib.sha256(body).hexdigest())
        except PermissionError:
            # Host approval/budget callbacks may refuse after receiving bytes.
            # PermissionError is an OSError subclass, but is not a network fault.
            raise
        except (OSError,http.client.HTTPException) as error:
            raise ValueError('Public HTTPS retrieval failed.') from error
        finally:
            if response is not None:response.close()
