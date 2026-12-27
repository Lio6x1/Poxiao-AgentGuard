"""Private HTTPS form sign-in for one human-controlled browser page.

No form fields, request hashes, cookies or response bytes are recorded here.
The public browsing gateway never receives this network state.
"""
from dataclasses import dataclass
from email.utils import parsedate_to_datetime
import ipaddress
import re
import socket
import threading
import time
from http.cookies import SimpleCookie
from urllib.parse import parse_qsl, urljoin, urlsplit

from agentguard.agent.contracts import TaskContext
from .public_https import public_url
from .web import PinnedHTTPSConnection, _Response, _bounded_resolve, _remaining, _resolve


_FORM = 'application/x-www-form-urlencoded'
_MAX_FORM = 8192
_MAX_PAGE = 1024 * 1024
_MAX_COOKIES = 8


def _login_url(value, origin=None):
    url, host = public_url(value)
    path = urlsplit(url).path
    if (url != value or '.' not in host or host.endswith(('.local','.localhost'))
            or re.fullmatch(r'(?:[0-9]+\.)+[0-9]+',host)
            or '?' in url or re.fullmatch(r'/[A-Za-z0-9._~/-]{0,1023}',path) is None
            or any(part in ('.','..') for part in path.split('/'))
            or origin is not None and origin != 'https://' + host):
        raise PermissionError('Only an exact first-party public HTTPS sign-in path is supported.')
    return url, 'https://' + host


@dataclass(frozen=True)
class BrowserLoginScope:
    context: TaskContext
    session_id: str
    page_id: str
    login_url: str
    expires_at: int

    def __post_init__(self):
        _login_url(self.login_url)
        if (not isinstance(self.context,TaskContext) or type(self.session_id) is not str
                or type(self.page_id) is not str
                or re.fullmatch(r'browser-[0-9a-f]{24}',self.session_id) is None
                or re.fullmatch(r'page-[0-9a-f]{24}',self.page_id) is None
                or type(self.expires_at) is not int or not time.time()<self.expires_at<=time.time()+900):
            raise ValueError('The original browser sign-in scope is required.')


def _form(body,content_type):
    if (type(body) is not bytes or not 1<=len(body)<=_MAX_FORM or content_type != _FORM
            or re.search(rb'%(?![0-9a-fA-F]{2})',body)):
        raise ValueError('A bounded URL-encoded sign-in form is required.')
    try:
        fields=parse_qsl(body.decode('ascii'),strict_parsing=True,keep_blank_values=True,
            encoding='utf-8',errors='strict',max_num_fields=16)
    except (ValueError,UnicodeError):
        raise ValueError('The sign-in form encoding is invalid.') from None
    if (not fields or len({name for name,_ in fields})!=len(fields)
            or any(re.fullmatch(r'[A-Za-z_][A-Za-z0-9_.:\[\]-]{0,63}',name) is None
                   or any(ord(c)<32 or 127<=ord(c)<=159 for c in value) for name,value in fields)):
        raise ValueError('The sign-in form fields are invalid.')


def _transport(url,address,*,method,timeout,body,content_type,cookie):
    parts=urlsplit(url)
    deadline=time.monotonic()+timeout
    connection=PinnedHTTPSConnection(parts.hostname,address,timeout=timeout)

    def expire():
        if connection.sock is not None:
            try:connection.sock.shutdown(socket.SHUT_RDWR)
            except OSError:pass
        connection.close()

    watchdog=threading.Timer(timeout,expire)
    watchdog.daemon=True
    watchdog.start()
    try:
        headers={'Accept':'text/html, text/plain','Accept-Encoding':'identity','Connection':'close'}
        if cookie:headers['Cookie']=cookie
        if method=='POST':headers['Content-Type']=content_type
        connection.request(method,parts.path,body=body if method=='POST' else None,headers=headers)
        if connection.sock is not None:connection.sock.settimeout(_remaining(deadline))
        response=connection.getresponse()
        result=_Response(connection,response,deadline,watchdog)
        result.headers=response.getheaders()
        return result
    except BaseException:
        watchdog.cancel()
        connection.close()
        raise


def _safe_headers(values):
    if type(values) is dict:values=list(values.items())
    if type(values) not in (list,tuple) or len(values)>64:raise ValueError('Invalid sign-in HTTP headers.')
    output={}
    cookies=[]
    size=0
    for pair in values:
        if (type(pair) not in (list,tuple) or len(pair)!=2
                or any(type(item) is not str for item in pair)):
            raise ValueError('Invalid sign-in response headers.')
        key,value=pair
        size+=len(key)+len(value)
        if (size>16*1024 or re.fullmatch(r'[A-Za-z0-9-]{1,100}',key) is None
                or any(ord(c)<32 or ord(c)>126 for c in value)):
            raise ValueError('Invalid bounded sign-in HTTP headers.')
        key=key.lower()
        if key=='set-cookie':cookies.append(value)
        elif key in ('content-type','location','content-encoding','content-length'):
            if key in output:raise ValueError('Ambiguous sign-in response headers.')
            output[key]=value
    return output,cookies


class BrowserLoginNetwork:
    def __init__(self,scope,*,transport=None,resolver=None,stop_requested=None):
        if (not isinstance(scope,BrowserLoginScope)
                or any(callback is not None and not callable(callback)
                       for callback in (transport,resolver,stop_requested))):
            raise ValueError('Original browser scope and trusted HTTPS transport required.')
        self.scope=scope
        _,self.origin=_login_url(scope.login_url)
        self._transport=transport or _transport
        self._resolver=resolver or _resolve
        self._stop=stop_requested
        self._lock=threading.RLock()
        self._closed=threading.Event()
        self._phase='new'
        self._permit=None
        self._post_url=None
        self._redirect=None
        self._cookies={}
        self._address=None
        lifetime=max(0,scope.expires_at-time.time())
        self._deadline=time.monotonic()+lifetime
        self._expiry_timer=threading.Timer(lifetime,self.close)
        self._expiry_timer.daemon=True
        self._expiry_timer.start()

    def _check(self):
        if (self._closed.is_set() or time.time()>=self.scope.expires_at
                or time.monotonic()>=self._deadline or self._stop is not None and self._stop()):
            self.close()
            raise PermissionError('The original sign-in window ended.')

    def _bound(self,ctx,page_id):
        self._check()
        if ctx!=self.scope.context or page_id!=self.scope.page_id:
            raise PermissionError('The sign-in request belongs to another page or task.')

    def _cookie_header(self,url):
        request=urlsplit(url).path
        values=[]
        now=time.time()
        for name,path in sorted(self._cookies,key=lambda key:-len(key[1])):
            value,expiry=self._cookies[name,path]
            if now>=expiry:
                del self._cookies[name,path]
                continue
            if request==path or request.startswith(path if path.endswith('/') else path+'/'):
                values.append(name+'='+value)
        result='; '.join(values)
        if len(result)>4096:raise ValueError('Sign-in cookie bound exceeded.')
        return result

    def _set_cookies(self,url,values):
        if len(values)>_MAX_COOKIES:raise ValueError('Sign-in cookie count exceeded.')
        default_path=urlsplit(url).path.rsplit('/',1)[0] or '/'
        for value in values:
            jar=SimpleCookie()
            jar.load(value)
            if len(jar)!=1:raise ValueError('Invalid bounded sign-in cookie.')
            name,morsel=next(iter(jar.items()))
            path=morsel['path'] or default_path
            if (morsel['domain'] or morsel['secure'] is not True
                    or re.fullmatch(r'/[A-Za-z0-9._~/-]{0,1023}',path) is None
                    or re.fullmatch(r'[\x21\x23-\x2b\x2d-\x3a\x3c-\x5b\x5d-\x7e]{0,1024}',morsel.value) is None):
                continue
            now=time.time()
            expiry=self.scope.expires_at
            if morsel['max-age']:
                age=morsel['max-age']
                if re.fullmatch(r'-?[0-9]{1,9}',age) is None:continue
                expiry=min(expiry,now+int(age))
            elif morsel['expires']:
                try:
                    expires=parsedate_to_datetime(morsel['expires'])
                    if expires.tzinfo is None:continue
                    expiry=min(expiry,expires.timestamp())
                except (ValueError,OverflowError):
                    continue
            if expiry<=now:self._cookies.pop((name,path),None)
            else:self._cookies[name,path]=(morsel.value,expiry)
        if len(self._cookies)>_MAX_COOKIES:raise ValueError('Sign-in cookie capacity exceeded.')

    def _fetch(self,url,method,body=b''):
        response=None
        try:
            self._check()
            timeout=min(15,self.scope.expires_at-time.time(),_remaining(self._deadline))
            deadline=time.monotonic()+timeout
            hostname=urlsplit(url).hostname
            addresses=_bounded_resolve(self._resolver,hostname,deadline)
            if not addresses or len(addresses)>64:raise ValueError('Bounded public DNS answers required.')
            public=[]
            for address in addresses:
                ip=ipaddress.ip_address(address)
                if (not ip.is_global or ip.is_multicast or ip.is_reserved
                        or getattr(ip,'ipv4_mapped',None) is not None or '%' in str(address)):
                    raise ValueError('A non-public sign-in address was refused.')
                public.append(str(ip))
            if self._address is None:self._address=public[0]
            if self._address not in public:raise PermissionError('The original sign-in IP is no longer present.')
            self._check()
            response=self._transport(url,self._address,method=method,timeout=_remaining(deadline),
                body=body,content_type=_FORM if method=='POST' else '',cookie=self._cookie_header(url))
            status=response.status
            headers,cookies=_safe_headers(response.headers)
            if type(status) is not int or status not in ((200,302,303) if method=='POST' else (200,)):
                raise ValueError('This sign-in response or redirect method is unsupported.')
            if headers.get('content-encoding','identity').lower()!='identity':
                raise ValueError('Encoded sign-in responses are unsupported.')
            declared=headers.get('content-length')
            if declared is not None and (re.fullmatch(r'[0-9]{1,9}',declared) is None or int(declared)>_MAX_PAGE):
                raise ValueError('The sign-in response exceeds its byte bound.')
            parts=[]
            count=0
            while True:
                self._check()
                _remaining(deadline)
                data=response.read(min(64*1024,_MAX_PAGE+1-count))
                if type(data) is not bytes:raise ValueError('Invalid sign-in response bytes.')
                count+=len(data)
                if count>_MAX_PAGE:raise ValueError('The sign-in response exceeds its byte bound.')
                if not data:break
                parts.append(data)
            self._check()
            if declared is not None and int(declared)!=count:
                raise ValueError('The sign-in response was incomplete.')
            visible={}
            if status in (302,303):
                location=headers.get('location','')
                if not location or len(location)>1024 or location.startswith('//'):
                    raise PermissionError('The sign-in redirect target is outside scope.')
                redirect,_=_login_url(urljoin(url,location),self.origin)
                visible['location']=redirect
                self._redirect=redirect
            else:
                media=headers.get('content-type','text/html').split(';',1)[0].strip().lower()
                if media not in ('text/html','text/plain'):raise ValueError('Unsupported sign-in page type.')
                visible['content-type']=media
            self._set_cookies(url,cookies)
            completed=dict(url=url,status=status,headers=visible,body=b''.join(parts) if status==200 else b'')
            response.close()
            response=None
            self._check()
            return completed
        except PermissionError:
            self.close()
            raise PermissionError('The original sign-in request was refused or stopped.') from None
        except Exception:
            self.close()
            raise ValueError('The original private sign-in response is unavailable.') from None
        finally:
            if response is not None:
                try:response.close()
                except Exception:pass

    def open(self,ctx,page_id):
        with self._lock:
            self._bound(ctx,page_id)
            if self._phase!='new':raise PermissionError('The sign-in page was already requested.')
            self._phase='opening'
            result=self._fetch(self.scope.login_url,'GET')
            self._phase='opened'
            return result

    def allow_submit(self,ctx,page_id,click_id,*,post_url):
        with self._lock:
            self._bound(ctx,page_id)
            if (self._phase!='opened' or type(click_id) is not str
                    or re.fullmatch(r'[A-Za-z0-9_-]{1,80}',click_id) is None):
                raise PermissionError('An original human submit click is required.')
            self._post_url,_=_login_url(post_url,self.origin)
            self._permit=object()
            self._phase='approved'
            return self._permit

    def submit(self,ctx,page_id,permit,url,body,content_type):
        with self._lock:
            self._bound(ctx,page_id)
            if self._phase!='approved' or permit is not self._permit or url!=self._post_url:
                raise PermissionError('Only the exact original approved form may be submitted.')
            _form(body,content_type)
            self._permit=None
            self._phase='posting'
            result=self._fetch(url,'POST',body)
            self._phase='redirect' if result['status'] in (302,303) else 'completed'
            return result

    def follow(self,ctx,page_id,url):
        with self._lock:
            self._bound(ctx,page_id)
            if self._phase!='redirect' or url!=self._redirect:
                raise PermissionError('Only the original same-origin redirect may be followed.')
            self._redirect=None
            self._phase='following'
            result=self._fetch(url,'GET')
            self._phase='completed'
            return result

    def close(self):
        self._closed.set()
        self._expiry_timer.cancel()
        with self._lock:
            self._cookies.clear()
            self._address=None
            self._permit=None
            self._post_url=None
            self._redirect=None
            self._phase='closed'
