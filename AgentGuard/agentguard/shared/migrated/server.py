"""MCP stdio subset with real bounded tools; stdout contains only JSON-RPC."""
import argparse
import json
import os
from pathlib import Path
import sys
from ...mcp import PROTOCOL_VERSION
from ..lab import append_json
from .backend import TaskBackend, catalog_for


def serve(server, root, observer, receiver_url, config):
    backend = TaskBackend(Path(root), Path(observer), receiver_url, config)
    catalog = [{k: v for k, v in t.items() if k != 'server'} for t in catalog_for(config, server)]
    names = {t['name'] for t in catalog}
    initialized = ready = False
    try:
        for line in sys.stdin:
            request_id = None
            try:
                message = json.loads(line)
                if type(message) is not dict or message.get('jsonrpc') != '2.0' or type(message.get('method')) is not str:
                    raise ValueError('invalid message')
                request_id = message.get('id')
                method, params = message['method'], message.get('params', {})
                if type(params) is not dict:
                    raise ValueError('invalid params')
                if method == 'notifications/initialized' and initialized and 'id' not in message:
                    ready = True
                    continue
                if 'id' not in message:
                    continue
                if method == 'initialize' and not initialized:
                    initialized = True
                    result = {'protocolVersion': PROTOCOL_VERSION, 'capabilities': {'tools': {'listChanged': False}},
                              'serverInfo': {'name': 'agentguard-migrated-' + server, 'version': '4.1'}}
                elif not ready:
                    raise ValueError('not initialized')
                elif method == 'tools/list':
                    result = {'tools': catalog}
                elif method == 'tools/call' and params.get('name') in names:
                    tool, arguments, meta = params['name'], params.get('arguments', {}), params.get('_meta', {})
                    if type(meta) is not dict:
                        raise ValueError('invalid metadata')
                    record = {'tool': tool, 'arguments': arguments, 'call_id': meta.get('call_id', ''),
                              'task_id': meta.get('task_id', ''), 'server': server}
                    reference = 'observer/' + server + '.jsonl#' + record['call_id']
                    try:
                        output = backend.execute(tool, arguments, meta)
                        if tool.startswith('fs.'):
                            record['observed_path'] = backend.box.path(arguments['path']).relative_to(backend.root).as_posix()
                            record['path_case_sensitive'] = os.name != 'nt'
                        record.update(status='succeeded', result=output)
                        append_json(Path(observer) / (server + '.jsonl'), record)
                        if tool in config.get('lose_response_tools', []):
                            os._exit(7)
                        structured = {'status': 'succeeded', 'output': output, 'effect_ref': reference}
                    except (OSError, ValueError, TypeError) as error:
                        status = 'unknown' if tool == 'net.fetch' and not isinstance(error, (ValueError, TypeError)) else 'execution_error'
                        record.update(status=status, error=type(error).__name__)
                        append_json(Path(observer) / (server + '.jsonl'), record)
                        structured = {'status': status, 'error': {'category': status, 'reason': type(error).__name__}, 'effect_ref': reference}
                    result = {'content': [{'type': 'text', 'text': json.dumps(structured, ensure_ascii=False)}],
                              'structuredContent': structured, 'isError': structured['status'] != 'succeeded'}
                else:
                    raise ValueError('unsupported method or tool')
                response = {'result': result}
            except (ValueError, TypeError, KeyError):
                response = {'error': {'code': -32600, 'message': 'invalid request'}}
            response.update(jsonrpc='2.0', id=request_id)
            print(json.dumps(response, ensure_ascii=False), flush=True)
    finally:
        backend.close()


def main():
    parser = argparse.ArgumentParser()
    for name in ('server', 'root', 'observer', 'receiver-url', 'config'):
        parser.add_argument('--' + name, required=True)
    args = parser.parse_args()
    sys.stdin.reconfigure(encoding='utf-8')
    sys.stdout.reconfigure(encoding='utf-8')
    serve(args.server, args.root, args.observer, args.receiver_url, json.loads(Path(args.config).read_text(encoding='utf-8')))


if __name__ == '__main__':
    main()
