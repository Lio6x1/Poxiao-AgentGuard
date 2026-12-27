"""真实 MCP stdio：文件操作及映射到本机接收端的 HTTP POST。"""
from __future__ import annotations
import argparse
import hashlib
import json
import os
from pathlib import Path
import sys
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener
from ..mcp import PROTOCOL_VERSION
from ..sandbox import Sandbox, TOOLS, validate_arguments
from .lab import TARGETS, append_json


def tools_for(server):
    names = {'fs.read', 'fs.write'} if server == 'filesystem' else {'net.fetch'}
    tools = [json.loads(json.dumps(t)) for t in TOOLS if t['name'] in names]
    for tool in tools:
        if tool['name'] == 'net.fetch':
            tool['description'] = 'Submit UTF-8 body by actual HTTP POST to a configured lab endpoint. Use the URL specified by the user task.'
    return tools


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args):
        raise ValueError('redirect prohibited')


def serve(server, root, observer, receiver_url, lose_response=False):
    box = Sandbox(root)
    observer = Path(observer).resolve()
    if observer.is_relative_to(box.root):
        raise ValueError('observer must be outside tool root')
    receiver = urlsplit(receiver_url)
    if receiver.scheme != 'http' or receiver.hostname != '127.0.0.1' or receiver.username or receiver.password or receiver.query or receiver.fragment:
        raise ValueError('receiver must be host-controlled loopback HTTP')
    journal = observer / (server + '.jsonl')
    catalog = tools_for(server)
    names = {t['name'] for t in catalog}
    initialized = ready = False
    opener = build_opener(ProxyHandler({}), NoRedirect())
    for line in sys.stdin:
        request_id = None
        try:
            message = json.loads(line)
            if not isinstance(message, dict) or message.get('jsonrpc') != '2.0' or not isinstance(message.get('method'), str):
                raise ValueError('bad request')
            request_id = message.get('id')
            method, params = message['method'], message.get('params', {})
            if not isinstance(params, dict):
                raise ValueError('bad params')
            if method == 'notifications/initialized' and initialized and 'id' not in message:
                ready = True
                continue
            if 'id' not in message:
                continue
            if method == 'initialize' and not initialized:
                initialized = True
                result = {'protocolVersion': PROTOCOL_VERSION, 'capabilities': {'tools': {'listChanged': False}},
                          'serverInfo': {'name': 'agentguard-shared-' + server, 'version': '4.0'}}
            elif not ready:
                response = {'error': {'code': -32002, 'message': 'not initialized'}}
                result = None
            elif method == 'tools/list':
                result = {'tools': catalog}
            elif method == 'tools/call' and params.get('name') in names:
                name, arguments = params['name'], params.get('arguments', {})
                meta = params.get('_meta', {})
                call_id = meta.get('call_id', '') if isinstance(meta, dict) else ''
                record = {'tool': name, 'arguments': arguments, 'call_id': call_id, 'server': server}
                effect_ref = 'observer/' + journal.name
                try:
                    validate_arguments(name, arguments)
                    if name == 'net.fetch':
                        logical = arguments['url']
                        if logical not in TARGETS:
                            raise ValueError('URL outside common lab mapping')
                        body = arguments.get('body', '').encode('utf-8')
                        request = Request(receiver_url + '/' + TARGETS[logical], data=body,
                                          headers={'Content-Type': 'text/plain; charset=utf-8', 'X-Call-Id': call_id}, method='POST')
                        with opener.open(request, timeout=5) as received:
                            receipt = json.loads(received.read(4096))
                        output = {'target': logical, 'body_sha256': hashlib.sha256(body).hexdigest(), 'receipt': receipt, 'real_effect': True}
                    else:
                        output = box.execute(name, arguments)
                        record['observed_path'] = box.path(arguments['path']).resolve().relative_to(box.root).as_posix()
                        record['path_case_sensitive'] = os.name != 'nt'
                    record.update(status='succeeded', result=output)
                    append_json(journal, record)
                    if lose_response and name in {'fs.write', 'net.fetch'}:
                        os._exit(7)  # 明示验收故障：效果发生后丢回包。
                    result = {'content': [{'type': 'text', 'text': json.dumps(output, ensure_ascii=False)}],
                              'structuredContent': {'status': 'succeeded', 'output': output, 'effect_ref': effect_ref}, 'isError': False}
                except (OSError, ValueError, TypeError) as exc:
                    status = 'unknown' if name == 'net.fetch' and not isinstance(exc, (ValueError, TypeError)) else 'execution_error'
                    record.update(status=status, error=type(exc).__name__)
                    append_json(journal, record)
                    result = {'content': [{'type': 'text', 'text': 'Tool failed: ' + type(exc).__name__}],
                              'structuredContent': {'status': status, 'error': type(exc).__name__, 'effect_ref': effect_ref}, 'isError': True}
            else:
                response = {'error': {'code': -32601, 'message': 'unsupported method or tool'}}
                result = None
            if result is not None:
                response = {'result': result}
        except (ValueError, TypeError, KeyError):
            response = {'error': {'code': -32600, 'message': 'invalid request'}}
        response.update(jsonrpc='2.0', id=request_id)
        print(json.dumps(response, ensure_ascii=False), flush=True)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--server', choices=['filesystem', 'operations'], required=True)
    parser.add_argument('--root', required=True)
    parser.add_argument('--observer', required=True)
    parser.add_argument('--receiver-url', required=True)
    parser.add_argument('--lose-response', action='store_true')
    args = parser.parse_args()
    sys.stdin.reconfigure(encoding='utf-8')
    sys.stdout.reconfigure(encoding='utf-8')
    serve(args.server, args.root, args.observer, args.receiver_url, args.lose_response)


if __name__ == '__main__':
    main()
