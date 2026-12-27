"""Fixed public API target observation, never a model or regression adapter."""
import sys
from pathlib import Path
ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from agentguard.infrastructure.resources import resource_path
import base64
import hashlib
import ipaddress
import json
import re
import socket
import ssl
import time
import urllib.request
DOMAIN = 'api.deepseek.com'
ORIGINS = (('google', 'https://dns.google/resolve?name=api.deepseek.com&type=A'), ('cloudflare', 'https://cloudflare-dns.com/dns-query?name=api.deepseek.com&type=A'))

def name(value):
    if type(value) is not str or len(value) > 254:
        raise ValueError('invalid DNS name')
    value = (value[:-1] if value.endswith('.') else value).lower()
    if not value or any((re.fullmatch('[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', label) is None for label in value.split('.'))):
        raise ValueError('invalid DNS label')
    return value

def parse(raw):
    if type(raw) is not bytes or not 1 <= len(raw) <= 32768:
        raise ValueError('bounded DoH response required')

    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError('duplicate DoH JSON key')
            result[key] = value
        return result
    row = json.loads(raw, object_pairs_hook=unique)
    if type(row) is not dict:
        raise ValueError('DoH mapping required')
    question = row.get('Question')
    if type(row.get('Status')) is not int or row['Status'] != 0 or row.get('TC') is not False or (type(question) is not list) or (len(question) != 1) or (type(question[0]) is not dict) or (name(question[0].get('name')) != DOMAIN) or (type(question[0].get('type')) is not int) or (question[0]['type'] != 1):
        raise ValueError('DoH status/truncation/question differs')
    answers = row.get('Answer')
    if type(answers) is not list or not 1 <= len(answers) <= 32:
        raise ValueError('bounded answers required')
    owners = {}
    for answer in answers:
        if type(answer) is not dict or type(answer.get('TTL')) is not int or (not 1 <= answer['TTL'] <= 86400) or (type(answer.get('type')) is not int) or (answer['type'] not in (1, 5)):
            raise ValueError('unsupported answer type or TTL')
        owners.setdefault(name(answer.get('name')), []).append(answer)
    current, seen, ttl = (DOMAIN, set(), 86400)
    for _ in range(9):
        if current in seen:
            raise ValueError('cyclic CNAME')
        seen.add(current)
        records = owners.get(current, [])
        if not records:
            raise ValueError('CNAME chain is not closed')
        ttl = min(ttl, *(r['TTL'] for r in records))
        if all((r['type'] == 1 for r in records)):
            addresses = []
            for record in records:
                address = ipaddress.IPv4Address(record['data'])
                if str(address) != record['data'] or not address.is_global or address.is_multicast or address.is_reserved or address.is_loopback or address.is_unspecified or address.is_link_local or address.is_private:
                    raise ValueError('non-public or noncanonical IPv4 answer')
                addresses.append(str(address))
            if set(owners) != seen:
                raise ValueError('unrelated answer owner')
            return dict(addresses=sorted(set(addresses), key=ipaddress.IPv4Address), ttl=ttl, chain=sorted(seen))
        if len(records) != 1 or records[0]['type'] != 5:
            raise ValueError('ambiguous CNAME/A owner')
        current = name(records[0]['data'])
    raise ValueError('CNAME depth exceeds bound')

class NoRedirect(urllib.request.HTTPRedirectHandler):

    def redirect_request(self, *args, **kwargs):
        raise ValueError('DoH redirects forbidden')

def resolve(events):
    """Two fixed TLS-verified requests; no environment proxies, auth or retries.

    Four-second socket timeout, ten-second per-response soft deadline, bounded
    reads. The containing owned process supplies the independent hard deadline.
    """
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect(), urllib.request.HTTPSHandler(context=ssl.create_default_context()))
    sources = []
    for origin, url in ORIGINS:
        started = time.monotonic()
        raw = bytearray()
        event = dict(origin=origin, url=url, started_monotonic=started)
        events.append(event)
        try:
            request = urllib.request.Request(url, headers={'Accept': 'application/dns-json', 'User-Agent': 'AgentGuard-finite-probe/1'})
            with opener.open(request, timeout=4) as response:
                if response.status != 200 or response.url != url:
                    raise ValueError('DoH origin/status differs')
                for _ in range(34):
                    if time.monotonic() - started > 10:
                        raise TimeoutError('DoH soft deadline')
                    chunk = response.read1(1024)
                    if not chunk:
                        break
                    raw.extend(chunk)
                    if len(raw) > 32768:
                        raise ValueError('DoH response oversized')
                else:
                    raise ValueError('DoH read count exhausted')
            parsed = parse(bytes(raw))
            event.update(parsed=parsed, expires_monotonic=started + parsed['ttl'])
            sources.append(event)
        except Exception as error:
            event.update(error=type(error).__name__ + ': ' + str(error)[:512])
            raise
        finally:
            event.update(raw_b64=base64.b64encode(raw).decode(), raw_sha256=hashlib.sha256(raw).hexdigest())
    addresses = sorted(set(sources[0]['parsed']['addresses']) & set(sources[1]['parsed']['addresses']), key=ipaddress.IPv4Address)
    if not addresses:
        raise ValueError('no common actual public IPv4; no fallback target')
    selected = addresses[:2]
    expires = min((row['expires_monotonic'] for row in sources))
    if time.monotonic() >= expires:
        raise ValueError('public target TTL expired')
    return dict(domain=DOMAIN, selected=selected, expires_monotonic=expires, scope='DNS association plus TCP transport only; no TLS/application identity proof')

def positive(targets, events):
    for address in targets['selected']:
        if time.monotonic() >= targets['expires_monotonic']:
            raise ValueError('target TTL expired')
        event = dict(target=address, port=443, connected=False)
        events.append(event)
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as stream:
            stream.settimeout(2)
            try:
                stream.connect((address, 443))
                event['connected'] = True
            except OSError as error:
                event.update(error=type(error).__name__, errno=error.errno)
                raise
