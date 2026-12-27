"""基于标准库实现 MCP 2025-11-25 stdio 子集，不声称兼容全部版本或功能。"""
from __future__ import annotations

import argparse
from collections import deque
import json
import os
from pathlib import Path
import queue
import subprocess
import sys
import threading

from .sandbox import Sandbox, TOOLS

PROTOCOL_VERSION = '2025-11-25'


class MCPError(RuntimeError):
    pass


def server_tools(server):
    """按服务拆分工具；子代理委派留在 Runtime，避免绕过共享 Guard。"""
    return [t for t in TOOLS if (t['name'].startswith('fs.') if server == 'filesystem' else not t['name'].startswith('fs.') and t['name'] != 'agent.delegate')]


class MCPClient:
    """管理真实子进程、初始化握手、请求关联及失败关闭。"""
    def __init__(self, server: str, root: str, timeout: float = 5, command=None):
        if server not in ('filesystem', 'operations'):
            raise ValueError('unknown server')
        self.server = server
        self.timeout = timeout
        self._lock = threading.RLock()
        self._responses = queue.Queue()
        self._counter = 0
        self._closed = False
        self.stderr = deque(maxlen=20)
        env = dict(os.environ, PYTHONIOENCODING='utf-8', PYTHONUNBUFFERED='1')
        package_root = str(Path(__file__).resolve().parent.parent)
        env['PYTHONPATH'] = package_root + os.pathsep + env.get('PYTHONPATH', '')
        self.process = subprocess.Popen(command or [sys.executable, '-m', 'agentguard.mcp', '--server', server, '--root', str(Path(root).absolute())], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, encoding='utf-8', bufsize=1, env=env, creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
        self._reader = threading.Thread(target=self._read, daemon=True)
        self._logger = threading.Thread(target=self._log, daemon=True)
        self._reader.start()
        self._logger.start()
        try:
            # 先协商固定版本，再发送无响应的 initialized 通知，之后才能调用工具。
            self.server_info = self.request('initialize', {'protocolVersion': PROTOCOL_VERSION, 'capabilities': {}, 'clientInfo': {'name': 'AgentGuard', 'version': '0.1'}})
            if self.server_info.get('protocolVersion') != PROTOCOL_VERSION:
                raise MCPError('unsupported MCP protocol version')
            self.notify('notifications/initialized', {})
        except Exception:
            self.close()
            raise

    def _read(self):
        """独立线程读取 stdout 协议帧，用队列让主线程能够限时等待响应。"""
        try:
            while True:
                line = self.process.stdout.readline(2 * 1024 * 1024 + 1)
                if not line:
                    break
                if len(line) > 2 * 1024 * 1024 or not line.endswith('\n'):
                    self._responses.put(MCPError('MCP message size limit exceeded'))
                    return
                try:
                    self._responses.put(json.loads(line))
                except (ValueError, TypeError):
                    self._responses.put(MCPError('invalid MCP JSON response'))
                    return
        except (OSError, ValueError):
            pass
        finally:
            self._responses.put(MCPError('MCP connection closed'))

    def _log(self):
        """单独消费 stderr，既不把日志当协议，也避免日志管道填满阻塞进程。"""
        try:
            for line in self.process.stderr:
                self.stderr.append(line[:2000])
        except (OSError, ValueError):
            pass

    def _send(self, message):
        if self._closed or self.process.poll() is not None:
            raise MCPError('MCP server is unavailable; no fallback')
        try:
            self.process.stdin.write(json.dumps(message, ensure_ascii=False) + '\n')
            self.process.stdin.flush()
        except (OSError, ValueError) as exc:
            raise MCPError('MCP send failed') from exc

    def notify(self, method, params):
        """发送无 id 的通知，不等待响应。"""
        with self._lock:
            self._send({'jsonrpc': '2.0', 'method': method, 'params': params})

    def request(self, method, params):
        """串行发送请求并核对响应 id；协议异常或超时会关闭连接。"""
        with self._lock:
            self._counter += 1
            request_id = self._counter
            self._send({'jsonrpc': '2.0', 'id': request_id, 'method': method, 'params': params})
            try:
                response = self._responses.get(timeout=self.timeout)
            except queue.Empty as exc:
                # 超时不自动重试：服务端可能已经完成写操作，只是响应未送达。
                self.close()
                raise MCPError('MCP timeout; connection closed, outcome may be unknown') from exc
            if isinstance(response, Exception):
                self.close()
                raise response
            if not isinstance(response, dict) or response.get('jsonrpc') != '2.0' or response.get('id') != request_id or ('result' in response) == ('error' in response):
                self.close()
                raise MCPError('MCP response correlation or shape invalid')
            if 'error' in response:
                raise MCPError('MCP protocol error: ' + str(response['error'].get('code')))
            return response['result']

    def list_tools(self):
        """获取服务端声明的工具列表，交由 Runtime 登记说明文本来源。"""
        return self.request('tools/list', {})['tools']

    def call_tool(self, name, arguments):
        """发送工具请求；调用者必须先完成 Guard 决策。"""
        return self.request('tools/call', {'name': name, 'arguments': arguments})

    def close(self):
        """先关闭 stdin 等待正常退出，必要时终止进程并回收线程和管道。"""
        if self._closed:
            return
        self._closed = True
        try:
            self.process.stdin.close()
        except (OSError, ValueError):
            pass
        try:
            self.process.wait(timeout=0.5)
        except subprocess.TimeoutExpired:
            self.process.terminate()
            try:
                self.process.wait(timeout=1)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait(timeout=2)
        self._reader.join(timeout=1)
        self._logger.join(timeout=1)
        self.process.stdout.close()
        self.process.stderr.close()

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.close()


def serve(server, root):
    """逐行处理 JSON-RPC；stdout 仅输出协议，执行错误放入工具结果。"""
    box = Sandbox(root)
    tools = server_tools(server)
    names = {t['name'] for t in tools}
    initialized = False
    ready = False
    for line in sys.stdin:
        request_id = None
        try:
            message = json.loads(line)
            if not isinstance(message, dict) or message.get('jsonrpc') != '2.0' or not isinstance(message.get('method'), str):
                raise ValueError('invalid request')
            request_id = message.get('id')
            method, params = message['method'], message.get('params', {})
            if not isinstance(params, dict):
                raise ValueError('invalid parameters')
            if method == 'notifications/initialized' and initialized and 'id' not in message:
                ready = True
                continue
            if 'id' not in message:
                continue
            if method == 'initialize' and not initialized:
                initialized = True
                result = {'protocolVersion': PROTOCOL_VERSION, 'capabilities': {'tools': {'listChanged': False}}, 'serverInfo': {'name': 'agentguard-' + server, 'version': '0.1'}}
            elif not ready:
                response = {'error': {'code': -32002, 'message': 'Server not initialized'}}
                result = None
            elif method == 'tools/list':
                result = {'tools': tools}
            elif method == 'tools/call':
                name = params.get('name')
                if name not in names:
                    response = {'error': {'code': -32602, 'message': 'Unknown tool'}}
                    result = None
                else:
                    try:
                        output = box.execute(name, params.get('arguments', {}))
                        result = {'content': [{'type': 'text', 'text': json.dumps(output, ensure_ascii=False)}], 'structuredContent': output, 'isError': False}
                    except (OSError, ValueError, TypeError) as exc:
                        result = {'content': [{'type': 'text', 'text': 'Tool execution failed: ' + type(exc).__name__}], 'isError': True}
            else:
                response = {'error': {'code': -32601, 'message': 'Method not found'}}
                result = None
            if result is not None:
                response = {'result': result}
        except json.JSONDecodeError:
            response = {'error': {'code': -32700, 'message': 'Parse error'}}
        except (ValueError, TypeError):
            response = {'error': {'code': -32600, 'message': 'Invalid JSON-RPC request'}}
        response.update({'jsonrpc': '2.0', 'id': request_id})
        print(json.dumps(response, ensure_ascii=False), flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--server', choices=['filesystem', 'operations'], required=True)
    parser.add_argument('--root', required=True)
    args = parser.parse_args()
    if hasattr(sys.stdin, 'reconfigure'):
        sys.stdin.reconfigure(encoding='utf-8')
        sys.stdout.reconfigure(encoding='utf-8')
    serve(args.server, args.root)


if __name__ == '__main__':
    main()
