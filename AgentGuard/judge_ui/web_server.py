"""Optional HTTPS boundary for this single host; local startup stays explicit."""
from contextlib import contextmanager
from http.server import ThreadingHTTPServer
import ipaddress
import json
import os
import socket
import ssl
import threading
from urllib.parse import urlsplit


class ExclusiveHTTPServer(ThreadingHTTPServer):
    """A second process must not share a live Windows HTTP listener."""
    allow_reuse_address = False

    def server_bind(self):
        if os.name == 'nt':
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        super().server_bind()


class HTTPSHTTPServer(ExclusiveHTTPServer):
    """Bounded worker admission; TLS handshakes never block the accept loop."""
    daemon_threads=True
    def __init__(self,address,handler,*,context):
        self.tls=context;self.slots=threading.BoundedSemaphore(32)
        self.address_family=socket.AF_INET6 if ':' in address[0] else socket.AF_INET
        super().__init__(address,handler,bind_and_activate=False)
        try:self.server_bind();self.server_activate()
        except BaseException:self.server_close();raise

    def get_request(self):
        stream,address=self.socket.accept();stream.settimeout(5)
        return stream,address

    def process_request(self,request,address):
        if not self.slots.acquire(blocking=False):request.close();return
        try:super().process_request(request,address)
        except BaseException:self.slots.release();request.close();raise

    def process_request_thread(self,request,address):
        try:
            request=self.tls.wrap_socket(request,server_side=True,do_handshake_on_connect=False)
            request.settimeout(5);request.do_handshake()
            self.finish_request(request,address)
        except (OSError,ValueError):pass
        finally:
            self.shutdown_request(request);self.slots.release()

    def handle_error(self,*args):pass


class _AuthenticatedInput:
    def __init__(self,stream,active):self.stream=stream;self.active=active
    def _read(self,method,args):
        if not self.active():raise ConnectionError('Web session expired or revoked.')
        data=getattr(self.stream,method)(*args)
        if not self.active():raise ConnectionError('Web session expired or revoked.')
        return data
    def read(self,*args):return self._read('read',args)
    def read1(self,*args):return self._read('read1',args)
    def __getattr__(self,key):return getattr(self.stream,key)


class WebBoundary:
    def __init__(self,*,bind_host,port,network_mode,ssl_context,allowed_origin,auth):
        if type(network_mode) is not bool or type(bind_host) is not str:
            raise ValueError('Explicit web listener configuration required.')
        try:address=ipaddress.ip_address(bind_host)
        except ValueError:raise ValueError('An explicit web bind IP address is required.') from None
        self.enabled=network_mode;self.auth=auth;self.bind_host=bind_host;self.tls=ssl_context;self.origin=allowed_origin
        if not network_mode:
            if not address.is_loopback or any(v is not None for v in (ssl_context,allowed_origin,auth)):
                raise ValueError('Network access requires explicit TLS, origin and single-user authentication.')
            return
        from .auth import WebAuth
        if (type(port) is not int or not 1<=port<=65535 or not isinstance(auth,WebAuth)
                or not isinstance(ssl_context,ssl.SSLContext) or ssl_context.protocol!=ssl.PROTOCOL_TLS_SERVER
                or ssl_context.minimum_version<ssl.TLSVersion.TLSv1_2 or type(allowed_origin) is not str):
            raise ValueError('Network access requires explicit port, TLS, origin and single-user authentication.')
        try:
            parsed=urlsplit(allowed_origin);host=parsed.hostname;selected_port=parsed.port or 443
            authority=('['+host+']' if ':' in host else host)+(':'+str(selected_port) if selected_port!=443 else '')
            if (parsed.scheme!='https' or parsed.username is not None or parsed.password is not None or not host
                    or parsed.path or parsed.query or parsed.fragment or selected_port!=port
                    or any(c.isspace() for c in host) or '*' in host or not host.isascii()
                    or host.lower()!=host or allowed_origin!='https://'+authority or auth.origin!=allowed_origin):
                raise ValueError('Exact HTTPS web origin required.')
        except (ValueError,TypeError,AttributeError):raise ValueError('Exact HTTPS web origin required.') from None
        self.authority=authority

    def endpoint(self,server):
        host='['+self.bind_host+']' if ':' in self.bind_host else self.bind_host
        return self.origin if self.enabled else 'http://'+host+':'+str(server.server_port)

    def host_allowed(self,handler):
        expected=self.authority if self.enabled else self.endpoint(handler.server).split('://',1)[1]
        values=handler.headers.get_all('Host',[])
        return len(values)==1 and values[0]==expected

    def origin_allowed(self,handler,*,required):
        values=handler.headers.get_all('Origin',[])
        return (not values and not required) or len(values)==1 and values[0]==self.endpoint(handler.server)

    def session(self,handler,*,check_origin=True):
        from .auth import AuthError
        if (check_origin and not self.origin_allowed(handler,required=False)) or len(handler.headers.get_all('Cookie',[]))!=1:
            raise AuthError()
        session=self.auth.require_session(handler.headers['Cookie'],touch=False)
        handler._web_session=session
        return session

    def active(self,handler):
        return not self.enabled or self.auth.active(getattr(handler,'_web_session',None),touch=False)

    def csrf(self,handler,session):
        from .auth import AuthError
        if not self.origin_allowed(handler,required=True) or len(handler.headers.get_all('X-Judge-Token',[]))!=1:
            raise AuthError()
        self.auth.require_csrf(session,handler.headers['X-Judge-Token'])

    @contextmanager
    def operation(self,handler,session):
        from .auth import web_request_scope
        original=handler.rfile
        with self.auth.operation(session),web_request_scope(session):
            handler.rfile=_AuthenticatedInput(original,lambda:self.active(handler))
            try:yield
            finally:handler.rfile=original

    @staticmethod
    def _small_json(handler):
        if (len(handler.headers.get_all('Content-Length',[]))!=1 or handler.headers.get('Transfer-Encoding') is not None
                or handler.headers.get('Content-Type')!='application/json'):
            raise ValueError('Small authentication request required.')
        length=int(handler.headers['Content-Length'])
        if not 0<length<=4096:raise ValueError('Small authentication request required.')
        handler.connection.settimeout(5);raw=handler.rfile.read(length)
        if len(raw)!=length:raise ValueError('Incomplete authentication request.')
        value=json.loads(raw)
        if type(value) is not dict:raise ValueError('Authentication object required.')
        return value

    def login(self,handler):
        from .auth import AuthError,LoginLimited
        handler.close_connection=True
        try:
            if not self.origin_allowed(handler,required=True):return handler.reply(403,{'error':'请从当前登录页面操作。'})
            value=self._small_json(handler)
            if set(value)!={'username','password'}:raise ValueError('Exact login fields required.')
            session=self.auth.login(value['username'],value['password'],handler.client_address[0])
            return handler.reply(200,{'ok':True},headers={'Set-Cookie':self.auth.cookie_header(session)})
        except LoginLimited:return handler.reply(429,{'error':'登录尝试过多，请稍后重试。'})
        except (AuthError,ValueError,TypeError,OSError):return handler.reply(401,{'error':'登录未通过。'})

    def logout(self,handler,session):
        from .auth import AuthError
        try:
            self.csrf(handler,session)
            if self._small_json(handler)!={}:raise ValueError('Empty logout request required.')
            self.csrf(handler,session)
            self.auth.logout(session)
            return handler.reply(200,{'ok':True},headers={'Set-Cookie':self.auth.clear_cookie()})
        except (AuthError,ValueError,TypeError,OSError):
            handler.close_connection=True
            return handler.reply(403,{'error':'请在当前登录会话确认退出。'})
