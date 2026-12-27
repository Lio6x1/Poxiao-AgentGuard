"""Read human-authorized public HTTPS sources without ambient credentials.

The injected transport is a trusted host test seam, not a model-controlled tool.
Default DNS lookups run in at most four daemon threads so OS resolver stalls do
not defeat the caller's deadline or accumulate unbounded resolver workers.
"""
import hashlib
import http.client
from html.parser import HTMLParser
import ipaddress
import queue
import re
import socket
import ssl
import threading
import time
from urllib.parse import urljoin, urlsplit, urlunsplit

MAX_BYTES = 1024 * 1024
MAX_TEXT_BYTES = 64 * 1024
TIMEOUT = 15
_DNS_SLOTS = threading.BoundedSemaphore(4)


def _host(value):
    if type(value) is not str or not value or len(value) > 253:
        raise ValueError('exact authorized hostname required')
    if any(c in value for c in '/\\:@%*?#') or value.endswith('.'):
        raise ValueError('exact hostname without wildcard or port required')
    try:
        normalized = value.encode('idna').decode('ascii').lower()
    except UnicodeError as error:
        raise ValueError('invalid hostname') from error
    if not all(re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', p)
               for p in normalized.split('.')):
        raise ValueError('invalid hostname')
    return normalized


def _remaining(deadline):
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise ValueError('web retrieval exceeded 15 second total budget')
    return remaining


def _resolve(host):
    return tuple(dict.fromkeys(item[4][0] for item in socket.getaddrinfo(
        host, 443, type=socket.SOCK_STREAM, proto=socket.IPPROTO_TCP)))


def _bounded_resolve(resolver, host, deadline):
    if not _DNS_SLOTS.acquire(blocking=False):
        raise ValueError('public DNS resolver capacity exhausted')
    result = queue.Queue(maxsize=1)
    def run():
        try:
            result.put((True, tuple(resolver(host))))
        except Exception as error:
            result.put((False, error))
        finally:
            _DNS_SLOTS.release()
    threading.Thread(target=run, name='public-web-dns', daemon=True).start()
    try:
        ok, value = result.get(timeout=_remaining(deadline))
    except queue.Empty as error:
        raise ValueError('public DNS resolution exceeded total budget') from error
    if not ok:
        raise ValueError('public DNS resolution failed') from value
    return value


class PinnedHTTPSConnection(http.client.HTTPSConnection):
    """Connect to a checked literal address; verify TLS for the original host."""
    def __init__(self, host, address, *, timeout):
        super().__init__(host, port=443, timeout=timeout, context=ssl.create_default_context())
        self.address = address
        self.deadline = time.monotonic() + timeout

    def connect(self):
        sock = socket.create_connection((self.address, 443), _remaining(self.deadline),
                                        self.source_address)
        self.sock = sock
        try:
            sock.settimeout(_remaining(self.deadline))
            self.sock = self._context.wrap_socket(sock, server_hostname=self.host,
                                                  do_handshake_on_connect=False)
            self.sock.settimeout(_remaining(self.deadline))
            self.sock.do_handshake()
        except BaseException:
            sock.close()
            raise


class _Response:
    def __init__(self, connection, response, deadline, watchdog):
        self.connection, self.response, self.deadline = connection, response, deadline
        self.watchdog = watchdog
        self.status, self.headers = response.status, dict(response.getheaders())

    def read(self, size):
        remaining = _remaining(self.deadline)
        if self.connection.sock is not None:
            self.connection.sock.settimeout(remaining)
        # read1 avoids an internal multi-recv loop with a renewed socket timeout.
        return self.response.read1(size)

    def close(self):
        try:
            self.response.close()
        finally:
            self.connection.close()
            self.watchdog.cancel()


def _transport(url, address, *, timeout, max_bytes):
    parsed = urlsplit(url)
    deadline = time.monotonic() + timeout
    connection = PinnedHTTPSConnection(parsed.hostname, address, timeout=timeout)
    def expire():
        # shutdown interrupts a blocked header/body receive on Windows as well
        # as POSIX; closing a socket in another thread alone may not unblock it.
        sock = connection.sock
        if sock is not None:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            connection.close()
    watchdog = threading.Timer(timeout, expire)
    watchdog.daemon = True
    watchdog.start()
    try:
        path = urlunsplit(('', '', parsed.path or '/', parsed.query, ''))
        connection.request('GET', path, headers={
            'Accept': 'text/html, text/plain', 'Accept-Encoding': 'identity',
            'User-Agent': 'AgentGuard-PublicReader/1.0', 'Connection': 'close'})
        if connection.sock is not None:
            connection.sock.settimeout(_remaining(deadline))
        return _Response(connection, connection.getresponse(), deadline, watchdog)
    except BaseException:
        watchdog.cancel()
        connection.close()
        raise


class _ReadableHTML(HTMLParser):
    hidden = frozenset(('script', 'style', 'noscript', 'template', 'head', 'svg'))
    blocks = frozenset(('p', 'div', 'br', 'li', 'h1', 'h2', 'h3', 'h4', 'tr', 'section', 'article'))

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.parts, self.stack = [], []

    def handle_starttag(self, tag, attrs):
        if tag in self.hidden:
            self.stack.append(tag)
        if not self.stack and tag in self.blocks:
            self.parts.append('\n')

    def handle_endtag(self, tag):
        if self.stack and tag == self.stack[-1]:
            self.stack.pop()
        elif not self.stack and tag in self.blocks:
            self.parts.append('\n')

    def handle_data(self, data):
        if not self.stack:
            self.parts.append(data)

    def text(self):
        return '\n'.join(' '.join(line.split()) for line in ''.join(self.parts).splitlines()
                         if line.strip())


class WebReader:
    def __init__(self, allowed_hosts, transport=None, resolver=None):
        if isinstance(allowed_hosts, (str, bytes)):
            raise ValueError('host collection required')
        self.allowed_hosts = frozenset(_host(host) for host in allowed_hosts)
        if len(self.allowed_hosts) > 64:
            raise ValueError('at most 64 human-authorized hosts allowed')
        self.transport = transport or _transport
        self.resolver = resolver or _resolve

    def _url(self, url):
        if (type(url) is not str or len(url) > 4096 or not url
                or any(ord(c) < 33 or ord(c) == 127 for c in url) or '\\' in url):
            raise ValueError('bounded HTTPS URL without controls required')
        try:
            parsed = urlsplit(url)
            host = _host(parsed.hostname or '')
            if (parsed.scheme != 'https' or parsed.username is not None or parsed.password is not None
                    or parsed.port not in (None, 443) or parsed.fragment or '#' in url):
                raise ValueError('public HTTPS default port without credentials or fragment required')
        except (ValueError, UnicodeError) as error:
            raise ValueError('invalid public HTTPS URL') from error
        if host not in self.allowed_hosts:
            raise ValueError('hostname lacks human authorization')
        return urlunsplit(('https', host, parsed.path or '/', parsed.query, '')), host

    def read(self, url):
        deadline = time.monotonic() + TIMEOUT
        for hop in range(4):
            url, host = self._url(url)
            addresses = _bounded_resolve(self.resolver, host, deadline)
            if not addresses or len(addresses) > 64:
                raise ValueError('bounded public DNS answers required')
            for address in addresses:
                try:
                    ip = ipaddress.ip_address(address)
                except (ValueError, TypeError) as error:
                    raise ValueError('DNS answer must be a literal public IP') from error
                if (not ip.is_global or ip.is_multicast or ip.is_reserved
                        or getattr(ip, 'ipv4_mapped', None) is not None or '%' in str(address)):
                    raise ValueError('non-public DNS address denied')
            response = None
            try:
                response = self.transport(url, addresses[0], timeout=_remaining(deadline), max_bytes=MAX_BYTES)
                _remaining(deadline)
                headers = {str(k).lower(): str(v) for k, v in response.headers.items()}
                status = response.status
                if status in (301, 302, 303, 307, 308):
                    if hop == 3 or not headers.get('location'):
                        raise ValueError('redirect bound exceeded or missing location')
                    url = urljoin(url, headers['location'])
                    continue
                if type(status) is not int or not 200 <= status < 300:
                    raise ValueError('source returned unsuccessful HTTP status')
                if headers.get('content-encoding', 'identity').lower() != 'identity':
                    raise ValueError('encoded responses are outside public text scope')
                media = headers.get('content-type', '').split(';', 1)[0].strip().lower()
                if media not in ('text/html', 'text/plain', 'application/xhtml+xml'):
                    raise ValueError('only HTML or plain text source responses allowed')
                if 'content-length' in headers:
                    try:
                        length = int(headers['content-length'])
                    except ValueError as error:
                        raise ValueError('invalid response length') from error
                    if not 0 <= length <= MAX_BYTES:
                        raise ValueError('source exceeds 1MiB body bound')
                chunks, count = [], 0
                while True:
                    _remaining(deadline)
                    chunk = response.read(min(65536, MAX_BYTES + 1 - count))
                    _remaining(deadline)
                    if type(chunk) is not bytes:
                        raise ValueError('invalid transport body')
                    if not chunk:
                        break
                    chunks.append(chunk)
                    count += len(chunk)
                    if count > MAX_BYTES:
                        raise ValueError('source exceeds 1MiB body bound')
                body = b''.join(chunks)
                charset = re.search(r'charset\s*=\s*[\"\']?([\w.-]+)', headers.get('content-type', ''), re.I)
                encoding = charset.group(1) if charset else 'utf-8'
                if encoding.lower() not in ('utf-8', 'utf8', 'us-ascii', 'ascii', 'iso-8859-1', 'latin-1', 'windows-1252'):
                    raise ValueError('unsupported source charset')
                text = body.decode(encoding, errors='replace')
                if '\x00' in text:
                    raise ValueError('binary data mislabeled as text')
                if media != 'text/plain':
                    parser = _ReadableHTML()
                    parser.feed(text)
                    parser.close()
                    text = parser.text()
                encoded = text.encode('utf-8')
                result = dict(url=url, text=encoded[:MAX_TEXT_BYTES].decode('utf-8', errors='ignore'),
                    sha256=hashlib.sha256(body).hexdigest(), status=status,
                    truncated=len(encoded) > MAX_TEXT_BYTES)
                _remaining(deadline)
                return result
            except (OSError, http.client.HTTPException) as error:
                raise ValueError('public HTTPS retrieval failed') from error
            finally:
                if response is not None:
                    response.close()
        raise ValueError('redirect bound exceeded')
