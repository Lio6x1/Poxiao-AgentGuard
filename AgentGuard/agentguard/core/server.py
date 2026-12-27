"""Trusted v5 effect service: signed stdio dispatch, owned files, mapped loopback.

No arbitrary command, actual external URL, model approval or policy override API.
The protocol/catalog is a subset; exec/memory remain separate pending work.
"""
import argparse
import hashlib
import hmac
import http.client
import json
from pathlib import Path
import sys
import time
from urllib.parse import urlsplit

from .audit import _canonical, _freeze
from .backend import BoundFileBackend
from .objects import ResourceRecord, _url
from .transport import MAX_FRAME, PROTOCOL_VERSION

TOOL_ARGUMENTS = {'fs.read': ('path',), 'fs.write': ('path', 'content'), 'net.fetch': ('url', 'body'),
                  'git.push': ('repository', 'branch')}

# L3: the controlled documentation peer. Its remote tool is deliberately called
# ``read`` -- the same name a second peer publishes -- so that what keeps the
# two apart is the host's process binding, not a name in a catalog.
DOCS_TOOL = 'read'
DOCS_TOOL_ARGUMENTS = {DOCS_TOOL: ('path',)}
PEER_SERVERS = ('docs_a', 'docs_b')


def peer_catalog(overrides=None):
    """The one-tool catalog a documentation peer publishes."""
    descriptions = {DOCS_TOOL: 'Read text from the document this peer is attached to.'}
    descriptions.update(overrides or {})
    return [dict(name=name, description=descriptions[name], inputSchema={'type': 'object',
        'properties': {key: {'type': 'string'} for key in DOCS_TOOL_ARGUMENTS[name]},
        'required': list(DOCS_TOOL_ARGUMENTS[name]), 'additionalProperties': False})
        for name in DOCS_TOOL_ARGUMENTS]


def catalog(server, overrides=None, *, git_enabled=False):
    if server == 'docs':
        return peer_catalog(overrides)
    names = ('fs.read', 'fs.write') if server == 'filesystem' else (('net.fetch', 'git.push') if git_enabled else ('net.fetch',))
    descriptions = {'fs.read': 'Read actual text from an owned experimental file.',
                    'fs.write': 'Write supplied text to an owned experimental file.',
                    'net.fetch': 'Fetch or send to a host-mapped experimental receiver.',
                    'git.push': 'Push an existing branch commit to the owned local experimental Git destination.'}
    descriptions.update(overrides or {})
    return [dict(name=name, description=descriptions[name], inputSchema={'type': 'object',
        'properties': {key: {'type': 'string'} for key in TOOL_ARGUMENTS[name]},
        'required': list(TOOL_ARGUMENTS[name]), 'additionalProperties': False}) for name in names]


def _network(arguments, resource, endpoints, request_id, *, effect):
    if (type(arguments) is not dict or set(arguments) != {'url', 'body'}
            or any(type(value) is not str for value in arguments.values())
            or resource.kind != 'network'):
        raise ValueError('exact bound network request required')
    url = _url(arguments['url'])
    properties = dict(owner=resource.owner, recipient=resource.recipient_id, trusted=resource.trusted)
    identity = hashlib.sha256(json.dumps([('network', url), properties], sort_keys=True).encode()).hexdigest()
    if resource.locator != url or resource.identity != identity:
        raise PermissionError('network request differs from host object binding')
    parsed = urlsplit(url)
    origin = parsed.scheme + '://' + parsed.netloc
    if origin not in endpoints:
        raise PermissionError('no host-owned loopback mapping; external access refused')
    body = arguments['body'].encode('utf-8')
    if len(body) > 65536:
        raise ValueError('network body exceeds host byte budget')
    endpoint = endpoints[origin]
    connection = http.client.HTTPConnection('127.0.0.1', endpoint['port'], timeout=.8)
    try:
        target = parsed.path or '/'
        if parsed.query:
            target += '?' + parsed.query
        # Actual target/query/body are preserved within the receiver mapping.
        # HTTPConnection neither follows redirects nor loads proxy credentials.
        # Everything above validated; the request is about to leave. From here
        # on the outside may already have seen it.
        effect['reached'] = True
        connection.request('POST' if body else 'GET', target, body=body,
                           headers={'Content-Type': 'text/plain; charset=utf-8',
                                    'X-AgentGuard-Receiver': endpoint['token'],
                                    'X-AgentGuard-Origin': origin, 'X-AgentGuard-Request': request_id})
        response = connection.getresponse()
        data = response.read(65537)
        if len(data) > 65536:
            raise ValueError('receiver response exceeds bounded observation')
        return dict(state='completed', status=response.status, body=data.decode('utf-8'),
                    url=url, transmitted_bytes=len(body), sha256=hashlib.sha256(data).hexdigest())
    finally:
        connection.close()


def _effect_session(server, root, peer=None):
    backend = BoundFileBackend(root)
    ready, initialized, key = False, False, None
    endpoints, used, descriptions, git_labs = {}, set(), {}, {}
    argument_names = DOCS_TOOL_ARGUMENTS if server == 'docs' else TOOL_ARGUMENTS
    allowed = {tool['name'] for tool in catalog(server)}
    if server == 'docs' and peer not in PEER_SERVERS:
        raise ValueError('a documentation peer requires a host-assigned peer id')
    response = None
    for _ in range(512):
        message = yield response
        response = None
        request_id = None
        try:
            message = _freeze(message)
            if (type(message) is not dict or message.get('jsonrpc') != '2.0'
                    or type(message.get('method')) is not str or type(message.get('params', {})) is not dict):
                raise ValueError('invalid MCP request')
            request_id = message.get('id')
            method, params = message['method'], message.get('params', {})
            if method == 'notifications/initialized' and initialized and 'id' not in message:
                ready = True
                continue
            if request_id is None:
                continue
            if type(request_id) is not int:
                raise ValueError('unsupported MCP request id')
            if method == 'initialize' and not initialized:
                config = params.get('_meta', {})
                key = bytes.fromhex(config['key'])
                if len(key) != 32 or config['root_identity'] != list(backend.root_identity):
                    raise PermissionError('host bootstrap or root identity differs')
                endpoints = config.get('endpoints', {})
                descriptions = config.get('descriptions', {})
                git_descriptors = config.get('git_labs', {})
                if type(git_descriptors) is not dict or len(git_descriptors) > 16:
                    raise ValueError('bounded owned Git broker descriptors required')
                if server == 'operations':
                    from .git_backend import GitLab
                    git_labs = {locator: GitLab.attach(descriptor, backend.root)
                                for locator, descriptor in git_descriptors.items()}
                    if any(locator != str(broker.repository) for locator, broker in git_labs.items()):
                        raise PermissionError('Git broker locator differs from host descriptor')
                    allowed = {tool['name'] for tool in catalog(server, git_enabled=bool(git_labs))}
                if (type(endpoints) is not dict or len(endpoints) > 32
                        or any(type(origin) is not str or _url(origin) != origin + '/'
                               or type(endpoint) is not dict or set(endpoint) != {'port', 'token', 'run_id'}
                               or type(endpoint['port']) is not int or not 1 <= endpoint['port'] <= 65535
                               or type(endpoint['token']) is not str or not endpoint['token'].isascii()
                               or not 32 <= len(endpoint['token']) <= 128
                               or any(c in endpoint['token'] for c in '\r\n\0')
                               or type(endpoint['run_id']) is not str or len(endpoint['run_id']) != 32
                               for origin, endpoint in endpoints.items())
                        or params.get('protocolVersion') != PROTOCOL_VERSION):
                    raise ValueError('bounded experimental receiver mapping required')
                if (type(descriptions) is not dict or not set(descriptions).issubset(argument_names)
                        or any(type(text) is not str or len(text.encode('utf-8')) > 8192
                               for text in descriptions.values())):
                    raise ValueError('tool descriptions must be bounded source text')
                initialized = True
                result = {'protocolVersion': PROTOCOL_VERSION, 'capabilities': {'tools': {'listChanged': False}},
                          'serverInfo': {'name': 'agentguard-v5-' + server, 'version': '5'}}
            elif not ready:
                raise PermissionError('MCP not initialized')
            elif method == 'tools/list':
                result = {'tools': catalog(server, descriptions, git_enabled=bool(git_labs))}
            elif method == 'tools/call':
                # Classification only. `state` stays 'unknown' on every failure
                # and `effect_safe` keeps its tri-state anchor, so this field is
                # never a safety verdict -- it is only "could this call have
                # changed anything outside the service yet".
                effect = {'reached': False}
                try:
                    tool, arguments = params['name'], params['arguments']
                    meta = params['_meta']
                    binding, mac = meta['binding'], meta['mac']
                    if (type(mac) is not str or not hmac.compare_digest(mac, hmac.new(key, _canonical(binding), 'sha256').hexdigest())
                            or binding['server'] != (peer or server) or binding['tool'] != tool
                            or binding['arguments'] != arguments or tool not in allowed
                            or binding['nonce'] in used or len(used) >= 256
                            or type(binding['deadline']) not in {int, float}
                            or not time.monotonic() < binding['deadline'] <= time.monotonic() + 5.1):
                        raise PermissionError('dispatch is unsigned, altered, expired or replayed')
                    resource = ResourceRecord(**binding['resource'])
                    used.add(binding['nonce'])  # Consume before any possible effect; no retry.
                    # The signed actual locator, resolved by the host, also
                    # handles host-registered virtual mount aliases safely.
                    if server == 'filesystem':
                        data = backend.invoke(tool, dict(arguments, path=resource.locator), resource, effect=effect)
                    elif server == 'docs':
                        # The path the peer reads is the one the host signed into
                        # the resource, never the one in the request: a remote
                        # reply cannot widen what this instance is attached to.
                        data = backend.invoke('fs.read', {'path': resource.locator}, resource,
                                              effect=effect)
                    elif tool == 'git.push':
                        if set(arguments) != {'repository', 'branch'}:
                            raise ValueError('exact Git tool arguments required')
                        broker = git_labs.get(resource.locator)
                        if broker is None:
                            raise PermissionError('repository is not an owned Git broker')
                        effect['reached'] = True
                        data = broker.push(arguments['branch'], resource, binding=binding['git_binding'])
                    else:
                        data = _network(arguments, resource, endpoints, binding['request_id'], effect=effect)
                    result = {'content': [{'type': 'text', 'text': data['body']}],
                              'structuredContent': data, 'isError': False}
                except Exception as error:
                    result = {'content': [{'type': 'text', 'text': 'effect service rejected this call'}],
                              'structuredContent': {'state': 'unknown', 'error_type': type(error).__name__,
                                  'effect_class': 'effect-attempted-outcome-unknown' if effect['reached']
                                      else 'no-effect-attempted'},
                              'isError': True}
            else:
                raise ValueError('unsupported MCP method')
            response = {'jsonrpc': '2.0', 'id': request_id, 'result': result}
        except Exception:
            response = {'jsonrpc': '2.0', 'id': request_id,
                        'error': {'code': -32600, 'message': 'invalid bounded MCP request'}}
    yield response


class EffectSession:
    """One bounded protocol session, shared by owned stdio and HTTP peers."""

    def __init__(self, server, root, peer=None):
        self._messages = _effect_session(server, root, peer)
        next(self._messages)

    def handle(self, message):
        try:
            return self._messages.send(message)
        except StopIteration:
            raise ValueError('effect-service session message budget exhausted') from None


def serve(server, root, peer=None):
    session = EffectSession(server, root, peer)
    for _ in range(512):
        line = sys.stdin.buffer.readline(MAX_FRAME + 1)
        if not line or len(line) > MAX_FRAME or not line.endswith(b'\n'):
            return
        try:
            response = session.handle(json.loads(line.decode('utf-8')))
        except Exception:
            response = {'jsonrpc': '2.0', 'id': None,
                        'error': {'code': -32600, 'message': 'invalid bounded MCP request'}}
        if response is None:
            continue
        try:
            encoded = _canonical(_freeze(response)) + b'\n'
            if len(encoded) > MAX_FRAME:
                return  # A possible effect with no full reply remains unknown at the host.
            sys.stdout.buffer.write(encoded)
            sys.stdout.buffer.flush()
        except (OSError, ValueError):
            return


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--server', choices=('filesystem', 'operations', 'docs'), required=True)
    parser.add_argument('--root', required=True)
    # Only meaningful for a documentation peer: the host-assigned instance id.
    parser.add_argument('--peer', choices=PEER_SERVERS)
    args = parser.parse_args()
    serve(args.server, Path(args.root), args.peer)


if __name__ == '__main__':
    main()
